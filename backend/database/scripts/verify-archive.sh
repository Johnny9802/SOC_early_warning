#!/bin/bash

################################################################################
# CTI Platform - Verify Archive Integrity Script
# Version: 1.0
# Date: 2025-10-26
# Description: Verify integrity of archived data with checksums, record counts,
#              and optional test restores to ensure archives are recoverable
################################################################################

set -euo pipefail

# ============================================================================
# CONFIGURATION
# ============================================================================

# Database connection
DB_HOST="${DB_HOST:-localhost}"
DB_PORT="${DB_PORT:-5432}"
DB_NAME="${DB_NAME:-cti_platform}"
DB_USER="${DB_USER:-postgres}"
export PGPASSWORD="${DB_PASSWORD:-}"

# Verification configuration
VERIFY_DIR="${VERIFY_DIR:-/tmp/cti-verify}"
TEMP_DB="${TEMP_DB:-cti_platform_verify}"

# S3/MinIO configuration
S3_ENABLED="${S3_ENABLED:-true}"
S3_ENDPOINT="${S3_ENDPOINT:-https://s3.amazonaws.com}"
S3_BUCKET="${S3_BUCKET:-cti-platform-archives}"
S3_REGION="${S3_REGION:-us-east-1}"
AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:-}"
AWS_SECRET_ACCESS_KEY="${AWS_SECRET_ACCESS_KEY:-}"

# MinIO specific
MINIO_ENABLED="${MINIO_ENABLED:-false}"
MINIO_ENDPOINT="${MINIO_ENDPOINT:-http://localhost:9000}"
MINIO_ACCESS_KEY="${MINIO_ACCESS_KEY:-minioadmin}"
MINIO_SECRET_KEY="${MINIO_SECRET_KEY:-minioadmin}"

# Verification options
VERIFY_CHECKSUM="${VERIFY_CHECKSUM:-true}"
VERIFY_DECOMPRESSION="${VERIFY_DECOMPRESSION:-true}"
VERIFY_TEST_RESTORE="${VERIFY_TEST_RESTORE:-false}"  # More intensive
VERIFY_ALL="${VERIFY_ALL:-false}"
MAX_ARCHIVES_TO_VERIFY="${MAX_ARCHIVES_TO_VERIFY:-50}"

# Logging
LOG_DIR="${LOG_DIR:-/var/log/cti-platform}"
LOG_FILE="${LOG_DIR}/verify-$(date +%Y%m%d-%H%M%S).log"

# Statistics
TOTAL_VERIFIED=0
TOTAL_FAILED=0
TOTAL_WARNINGS=0

# ============================================================================
# LOGGING FUNCTIONS
# ============================================================================

log() {
    local level=$1
    shift
    local message="$@"
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[${timestamp}] [${level}] ${message}" | tee -a "${LOG_FILE}"
}

log_info() {
    log "INFO" "$@"
}

log_warn() {
    log "WARN" "$@"
    ((TOTAL_WARNINGS++))
}

log_error() {
    log "ERROR" "$@"
    ((TOTAL_FAILED++))
}

log_success() {
    log "SUCCESS" "$@"
    ((TOTAL_VERIFIED++))
}

# ============================================================================
# USAGE INFORMATION
# ============================================================================

usage() {
    cat << EOF
Usage: $0 [OPTIONS]

Verify integrity of CTI Platform archived data.

OPTIONS:
    -h, --help                 Show this help message
    -a, --archive-id UUID      Verify specific archive by ID
    -t, --table TABLE          Verify all archives for specific table
    --all                      Verify all archives (may take a long time)
    --max N                    Maximum archives to verify (default: 50)
    --checksum-only            Only verify checksums (fast)
    --test-restore             Perform test restore to temporary database (slow)
    --skip-checksum            Skip checksum verification
    --skip-decompression       Skip decompression test

EXAMPLES:
    # Verify specific archive
    $0 --archive-id a1b2c3d4-e5f6-7890-abcd-ef1234567890

    # Verify all archives for a table
    $0 --table scans

    # Verify all archives with checksum only (fast)
    $0 --all --checksum-only --max 100

    # Deep verification with test restore
    $0 --archive-id UUID --test-restore

VERIFICATION LEVELS:
    1. Checksum verification (fast)
       - Compares SHA256 hash of archive file
       - Detects corruption during storage/transfer

    2. Decompression test (medium)
       - Attempts to decompress archive
       - Verifies archive file format integrity

    3. Test restore (slow)
       - Creates temporary database
       - Restores archive to temp database
       - Verifies record count matches

EOF
    exit 0
}

# ============================================================================
# INITIALIZATION
# ============================================================================

init() {
    log_info "============================================="
    log_info "CTI Platform Archive Verification"
    log_info "============================================="
    log_info "Configuration:"
    log_info "  Database: ${DB_NAME}@${DB_HOST}:${DB_PORT}"
    log_info "  Verification Directory: ${VERIFY_DIR}"
    log_info "  Verify Checksum: ${VERIFY_CHECKSUM}"
    log_info "  Verify Decompression: ${VERIFY_DECOMPRESSION}"
    log_info "  Verify Test Restore: ${VERIFY_TEST_RESTORE}"
    log_info "============================================="

    # Create directories
    mkdir -p "${VERIFY_DIR}"
    mkdir -p "${LOG_DIR}"

    # Check dependencies
    check_dependencies
}

check_dependencies() {
    local missing_deps=()

    command -v psql >/dev/null 2>&1 || missing_deps+=("psql")
    command -v gunzip >/dev/null 2>&1 || missing_deps+=("gunzip")
    command -v zstd >/dev/null 2>&1 || missing_deps+=("zstd")

    if [[ "${S3_ENABLED}" == "true" ]] || [[ "${MINIO_ENABLED}" == "true" ]]; then
        command -v aws >/dev/null 2>&1 || missing_deps+=("aws-cli")
    fi

    command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || missing_deps+=("sha256sum")

    if [[ ${#missing_deps[@]} -gt 0 ]]; then
        log_error "Missing dependencies: ${missing_deps[*]}"
        log_error "Please install missing dependencies and try again"
        exit 1
    fi

    log_info "All dependencies satisfied"
}

# ============================================================================
# DATABASE FUNCTIONS
# ============================================================================

execute_sql() {
    local sql="$1"
    psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" -t -c "${sql}"
}

# ============================================================================
# S3/MinIO FUNCTIONS
# ============================================================================

download_from_s3() {
    local s3_path="$1"
    local local_path="$2"

    # Extract bucket and key from s3:// path
    local bucket_and_key="${s3_path#s3://}"
    local bucket="${bucket_and_key%%/*}"
    local key="${bucket_and_key#*/}"

    if [[ "${MINIO_ENABLED}" == "true" ]]; then
        AWS_ACCESS_KEY_ID="${MINIO_ACCESS_KEY}" \
        AWS_SECRET_ACCESS_KEY="${MINIO_SECRET_KEY}" \
        aws s3 cp "s3://${bucket}/${key}" "${local_path}" \
            --endpoint-url "${MINIO_ENDPOINT}" \
            --no-verify-ssl \
            2>&1
    else
        aws s3 cp "s3://${bucket}/${key}" "${local_path}" \
            --region "${S3_REGION}" \
            2>&1
    fi

    return $?
}

check_s3_exists() {
    local s3_path="$1"

    local bucket_and_key="${s3_path#s3://}"
    local bucket="${bucket_and_key%%/*}"
    local key="${bucket_and_key#*/}"

    if [[ "${MINIO_ENABLED}" == "true" ]]; then
        AWS_ACCESS_KEY_ID="${MINIO_ACCESS_KEY}" \
        AWS_SECRET_ACCESS_KEY="${MINIO_SECRET_KEY}" \
        aws s3 ls "s3://${bucket}/${key}" \
            --endpoint-url "${MINIO_ENDPOINT}" \
            --no-verify-ssl \
            >/dev/null 2>&1
    else
        aws s3 ls "s3://${bucket}/${key}" \
            --region "${S3_REGION}" \
            >/dev/null 2>&1
    fi

    return $?
}

# ============================================================================
# VERIFICATION FUNCTIONS
# ============================================================================

verify_checksum() {
    local file_path="$1"
    local expected_checksum="$2"

    if [[ -z "${expected_checksum}" ]] || [[ "${expected_checksum}" == "(null)" ]]; then
        log_warn "No checksum stored for archive - cannot verify"
        return 2  # Warning, not failure
    fi

    local actual_checksum=""
    if command -v sha256sum >/dev/null 2>&1; then
        actual_checksum=$(sha256sum "${file_path}" | awk '{print $1}')
    else
        actual_checksum=$(shasum -a 256 "${file_path}" | awk '{print $1}')
    fi

    if [[ "${actual_checksum}" == "${expected_checksum}" ]]; then
        return 0
    else
        log_error "Checksum mismatch!"
        log_error "  Expected: ${expected_checksum}"
        log_error "  Actual:   ${actual_checksum}"
        return 1
    fi
}

verify_decompression() {
    local archive_file="$1"
    local compression_format="$2"

    local test_output="${VERIFY_DIR}/decompress_test.sql"

    if [[ "${compression_format}" == "gzip" ]] || [[ "${archive_file}" == *.gz ]]; then
        if gunzip -t "${archive_file}" 2>&1; then
            return 0
        else
            log_error "Decompression test failed (gzip)"
            return 1
        fi
    elif [[ "${compression_format}" == "zstd" ]] || [[ "${archive_file}" == *.zst ]]; then
        if zstd -t "${archive_file}" 2>&1; then
            return 0
        else
            log_error "Decompression test failed (zstd)"
            return 1
        fi
    else
        # No compression, verify it's a valid SQL file
        if head -1 "${archive_file}" | grep -q "^--" ; then
            return 0
        else
            log_warn "File does not appear to be a SQL file"
            return 2
        fi
    fi
}

verify_test_restore() {
    local archive_file="$1"
    local compression_format="$2"
    local expected_records="$3"

    log_info "  Performing test restore to temporary database"

    # Create temporary database
    if ! psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d postgres \
        -c "DROP DATABASE IF EXISTS ${TEMP_DB}" 2>&1 | grep -v "does not exist"; then
        log_error "Failed to drop temporary database"
        return 1
    fi

    if ! psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d postgres \
        -c "CREATE DATABASE ${TEMP_DB}" 2>&1; then
        log_error "Failed to create temporary database"
        return 1
    fi

    # Decompress archive
    local sql_file="${VERIFY_DIR}/test_restore.sql"
    if [[ "${compression_format}" == "gzip" ]] || [[ "${archive_file}" == *.gz ]]; then
        gunzip -c "${archive_file}" > "${sql_file}"
    elif [[ "${compression_format}" == "zstd" ]] || [[ "${archive_file}" == *.zst ]]; then
        zstd -d "${archive_file}" -o "${sql_file}"
    else
        cp "${archive_file}" "${sql_file}"
    fi

    # Restore to temp database
    if ! psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${TEMP_DB}" \
        -f "${sql_file}" 2>&1 | head -20; then
        log_error "Failed to restore archive to temporary database"
        rm -f "${sql_file}"
        psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d postgres \
            -c "DROP DATABASE ${TEMP_DB}" 2>&1
        return 1
    fi

    # Verify record count
    local table_name=$(grep "^COPY " "${sql_file}" | head -1 | awk '{print $2}')

    if [[ -n "${table_name}" ]]; then
        local actual_records=$(psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" \
            -d "${TEMP_DB}" -t -c "SELECT COUNT(*) FROM ${table_name}" 2>&1 | tr -d '[:space:]')

        if [[ "${actual_records}" -eq "${expected_records}" ]]; then
            log_success "  Test restore successful: ${actual_records} records"
        else
            log_error "  Record count mismatch: expected ${expected_records}, got ${actual_records}"
            rm -f "${sql_file}"
            psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d postgres \
                -c "DROP DATABASE ${TEMP_DB}" 2>&1
            return 1
        fi
    else
        log_warn "  Could not determine table name from archive"
    fi

    # Cleanup
    rm -f "${sql_file}"
    psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d postgres \
        -c "DROP DATABASE ${TEMP_DB}" 2>&1

    return 0
}

# ============================================================================
# ARCHIVE VERIFICATION
# ============================================================================

verify_archive() {
    local archive_id="$1"

    log_info "Verifying archive: ${archive_id}"

    # Get archive information
    local archive_info=$(execute_sql "
        SELECT
            table_name,
            partition_name,
            records_archived,
            archive_path,
            checksum_sha256,
            compression_format,
            status
        FROM archival_log
        WHERE archive_id = '${archive_id}'
    ")

    if [[ -z "${archive_info}" ]]; then
        log_error "Archive not found: ${archive_id}"
        return 1
    fi

    # Parse archive info
    local table_name=$(echo "${archive_info}" | awk 'NR==1 {print $1}' | tr -d '[:space:]')
    local partition_name=$(echo "${archive_info}" | awk 'NR==2 {print $1}' | tr -d '[:space:]')
    local records_archived=$(echo "${archive_info}" | awk 'NR==3 {print $1}' | tr -d '[:space:]')
    local archive_path=$(echo "${archive_info}" | awk 'NR==4 {print $1}' | tr -d '[:space:]')
    local checksum_sha256=$(echo "${archive_info}" | awk 'NR==5 {print $1}' | tr -d '[:space:]')
    local compression_format=$(echo "${archive_info}" | awk 'NR==6 {print $1}' | tr -d '[:space:]')
    local status=$(echo "${archive_info}" | awk 'NR==7 {print $1}' | tr -d '[:space:]')

    log_info "  Table: ${table_name}"
    log_info "  Partition: ${partition_name}"
    log_info "  Records: ${records_archived}"
    log_info "  Path: ${archive_path}"
    log_info "  Current Status: ${status}"

    local verification_passed=true
    local verification_notes=""

    # Check if archive file exists
    local local_archive_path="${archive_path}"
    if [[ "${archive_path}" =~ ^s3:// ]]; then
        log_info "  Checking S3/MinIO archive existence..."

        if ! check_s3_exists "${archive_path}"; then
            log_error "  Archive file not found in S3/MinIO: ${archive_path}"
            verification_passed=false
            verification_notes="Archive file not found in S3"
        else
            log_success "  Archive exists in S3/MinIO"

            # Download for verification
            local_archive_path="${VERIFY_DIR}/$(basename ${archive_path})"
            log_info "  Downloading archive for verification..."

            if ! download_from_s3 "${archive_path}" "${local_archive_path}"; then
                log_error "  Failed to download archive from S3/MinIO"
                verification_passed=false
                verification_notes="Failed to download from S3"
            fi
        fi
    else
        # Local file
        if [[ ! -f "${archive_path}" ]]; then
            log_error "  Archive file not found: ${archive_path}"
            verification_passed=false
            verification_notes="Archive file not found locally"
        else
            log_success "  Archive file exists locally"
        fi
    fi

    # Verify checksum
    if [[ "${verification_passed}" == "true" ]] && [[ "${VERIFY_CHECKSUM}" == "true" ]]; then
        log_info "  Verifying checksum..."

        local checksum_result=0
        verify_checksum "${local_archive_path}" "${checksum_sha256}" || checksum_result=$?

        if [[ ${checksum_result} -eq 0 ]]; then
            log_success "  Checksum verified"
        elif [[ ${checksum_result} -eq 2 ]]; then
            # Warning - no checksum stored
            verification_notes="${verification_notes}; No checksum stored"
        else
            verification_passed=false
            verification_notes="${verification_notes}; Checksum verification failed"
        fi
    fi

    # Verify decompression
    if [[ "${verification_passed}" == "true" ]] && [[ "${VERIFY_DECOMPRESSION}" == "true" ]]; then
        log_info "  Testing decompression..."

        local decompress_result=0
        verify_decompression "${local_archive_path}" "${compression_format}" || decompress_result=$?

        if [[ ${decompress_result} -eq 0 ]]; then
            log_success "  Decompression test passed"
        elif [[ ${decompress_result} -eq 2 ]]; then
            verification_notes="${verification_notes}; Decompression warning"
        else
            verification_passed=false
            verification_notes="${verification_notes}; Decompression failed"
        fi
    fi

    # Test restore
    if [[ "${verification_passed}" == "true" ]] && [[ "${VERIFY_TEST_RESTORE}" == "true" ]]; then
        if verify_test_restore "${local_archive_path}" "${compression_format}" "${records_archived}"; then
            log_success "  Test restore passed"
        else
            verification_passed=false
            verification_notes="${verification_notes}; Test restore failed"
        fi
    fi

    # Cleanup downloaded file
    if [[ "${archive_path}" =~ ^s3:// ]] && [[ -f "${local_archive_path}" ]]; then
        rm -f "${local_archive_path}"
    fi

    # Update archive verification status in database
    if [[ "${verification_passed}" == "true" ]]; then
        execute_sql "SELECT verify_archive('${archive_id}', true, 'Verified successfully')"
        log_success "Archive verification PASSED"
        return 0
    else
        execute_sql "SELECT verify_archive('${archive_id}', false, '${verification_notes}')"
        log_error "Archive verification FAILED: ${verification_notes}"
        return 1
    fi
}

# ============================================================================
# BATCH VERIFICATION
# ============================================================================

verify_all_archives() {
    local table_filter="${1:-}"

    log_info "Retrieving archives to verify..."

    local where_clause=""
    if [[ -n "${table_filter}" ]]; then
        where_clause="WHERE table_name = '${table_filter}' AND"
    else
        where_clause="WHERE"
    fi

    # Get archives that need verification (status = 'completed' but not 'verified')
    local archives=$(execute_sql "
        SELECT archive_id::TEXT
        FROM archival_log
        ${where_clause} status IN ('completed', 'verified')
        ORDER BY created_at DESC
        LIMIT ${MAX_ARCHIVES_TO_VERIFY}
    ")

    if [[ -z "${archives}" ]]; then
        log_info "No archives found to verify"
        return 0
    fi

    local total_archives=$(echo "${archives}" | wc -l | tr -d '[:space:]')
    log_info "Found ${total_archives} archives to verify"

    local current=0
    while IFS= read -r archive_id; do
        archive_id=$(echo "${archive_id}" | tr -d '[:space:]')
        [[ -z "${archive_id}" ]] && continue

        ((current++))
        log_info "[$current/${total_archives}] Verifying archive ${archive_id}"

        verify_archive "${archive_id}" || true  # Continue even if verification fails
    done <<< "${archives}"
}

# ============================================================================
# REPORTING
# ============================================================================

generate_report() {
    log_info ""
    log_info "============================================="
    log_info "VERIFICATION SUMMARY"
    log_info "============================================="
    log_info "Total Verified: ${TOTAL_VERIFIED}"
    log_info "Total Failed: ${TOTAL_FAILED}"
    log_info "Total Warnings: ${TOTAL_WARNINGS}"
    log_info "============================================="

    # Generate detailed report from database
    log_info ""
    log_info "Archive Status Summary:"

    psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" << 'EOF'
SELECT
    status,
    COUNT(*) as count,
    pg_size_pretty(SUM(compressed_size_bytes)) as total_size
FROM archival_log
GROUP BY status
ORDER BY status;
EOF

    log_info ""
    log_info "Archives by Table:"

    psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" << 'EOF'
SELECT
    table_name,
    COUNT(*) as total_archives,
    COUNT(*) FILTER (WHERE status = 'verified') as verified,
    COUNT(*) FILTER (WHERE status = 'failed') as failed,
    pg_size_pretty(SUM(compressed_size_bytes)) as total_size
FROM archival_log
GROUP BY table_name
ORDER BY total_archives DESC;
EOF

    log_info ""
    log_info "Recent Verification Failures:"

    psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" << 'EOF'
SELECT
    archive_id,
    table_name,
    partition_name,
    status,
    error_message,
    notes,
    created_at
FROM archival_log
WHERE status = 'failed'
OR notes LIKE '%failed%'
ORDER BY created_at DESC
LIMIT 10;
EOF
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

main() {
    local action=""
    local archive_id=""
    local table_name=""

    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            -h|--help)
                usage
                ;;
            -a|--archive-id)
                archive_id="$2"
                action="verify_single"
                shift 2
                ;;
            -t|--table)
                table_name="$2"
                action="verify_table"
                shift 2
                ;;
            --all)
                VERIFY_ALL="true"
                action="verify_all"
                shift
                ;;
            --max)
                MAX_ARCHIVES_TO_VERIFY="$2"
                shift 2
                ;;
            --checksum-only)
                VERIFY_CHECKSUM="true"
                VERIFY_DECOMPRESSION="false"
                VERIFY_TEST_RESTORE="false"
                shift
                ;;
            --test-restore)
                VERIFY_TEST_RESTORE="true"
                shift
                ;;
            --skip-checksum)
                VERIFY_CHECKSUM="false"
                shift
                ;;
            --skip-decompression)
                VERIFY_DECOMPRESSION="false"
                shift
                ;;
            *)
                log_error "Unknown option: $1"
                usage
                ;;
        esac
    done

    # Initialize
    init

    # Execute action
    case "${action}" in
        "verify_single")
            if [[ -z "${archive_id}" ]]; then
                log_error "Archive ID required"
                exit 1
            fi
            verify_archive "${archive_id}"
            ;;
        "verify_table")
            if [[ -z "${table_name}" ]]; then
                log_error "Table name required"
                exit 1
            fi
            verify_all_archives "${table_name}"
            ;;
        "verify_all")
            verify_all_archives
            ;;
        *)
            log_error "No action specified. Use --help for usage information"
            exit 1
            ;;
    esac

    # Generate report
    generate_report

    log_success "Verification completed"
    log_info "Full log: ${LOG_FILE}"

    # Exit with error if any verifications failed
    if [[ ${TOTAL_FAILED} -gt 0 ]]; then
        exit 1
    fi
}

# Run main function
main "$@"
