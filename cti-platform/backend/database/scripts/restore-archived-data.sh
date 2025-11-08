#!/bin/bash

################################################################################
# CTI Platform - Restore Archived Data Script
# Version: 1.0
# Date: 2025-10-26
# Description: Restore archived database partitions and tables from MinIO/S3
#              with integrity verification and safe restoration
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

# Restore configuration
RESTORE_BASE_DIR="${RESTORE_BASE_DIR:-/var/lib/cti-platform/restores}"
TEMP_DIR="${TEMP_DIR:-/tmp/cti-restores}"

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

# Execution configuration
DRY_RUN="${DRY_RUN:-false}"
VERIFY_CHECKSUM="${VERIFY_CHECKSUM:-true}"
REATTACH_PARTITION="${REATTACH_PARTITION:-true}"
VERBOSE="${VERBOSE:-true}"

# Logging
LOG_DIR="${LOG_DIR:-/var/log/cti-platform}"
LOG_FILE="${LOG_DIR}/restore-$(date +%Y%m%d-%H%M%S).log"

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
}

log_error() {
    log "ERROR" "$@"
}

log_success() {
    log "SUCCESS" "$@"
}

# ============================================================================
# USAGE INFORMATION
# ============================================================================

usage() {
    cat << EOF
Usage: $0 [OPTIONS]

Restore archived CTI Platform database data from backups.

OPTIONS:
    -h, --help                 Show this help message
    -a, --archive-id UUID      Restore specific archive by ID
    -t, --table TABLE          Restore all archives for specific table
    -p, --partition NAME       Restore specific partition
    -l, --list                 List available archives
    -d, --dry-run              Perform a dry run without actual restore
    -v, --verify               Verify archive integrity before restore
    --no-reattach              Don't reattach partition after restore

EXAMPLES:
    # List all available archives
    $0 --list

    # Restore specific archive by ID
    $0 --archive-id a1b2c3d4-e5f6-7890-abcd-ef1234567890

    # Restore all archives for a table
    $0 --table scans

    # Restore specific partition (dry run)
    $0 --partition vulnerabilities_2023 --dry-run

    # Restore with checksum verification
    $0 --archive-id UUID --verify

ENVIRONMENT VARIABLES:
    DB_HOST                Database host (default: localhost)
    DB_PORT                Database port (default: 5432)
    DB_NAME                Database name (default: cti_platform)
    DB_USER                Database user (default: postgres)
    DB_PASSWORD            Database password
    S3_BUCKET              S3 bucket name
    S3_REGION              S3 region
    MINIO_ENDPOINT         MinIO endpoint URL
    MINIO_ACCESS_KEY       MinIO access key
    MINIO_SECRET_KEY       MinIO secret key

EOF
    exit 0
}

# ============================================================================
# INITIALIZATION
# ============================================================================

init() {
    log_info "============================================="
    log_info "CTI Platform Restore Script"
    log_info "============================================="
    log_info "Configuration:"
    log_info "  Database: ${DB_NAME}@${DB_HOST}:${DB_PORT}"
    log_info "  Restore Directory: ${RESTORE_BASE_DIR}"
    log_info "  S3 Enabled: ${S3_ENABLED}"
    log_info "  MinIO Enabled: ${MINIO_ENABLED}"
    log_info "  Verify Checksum: ${VERIFY_CHECKSUM}"
    log_info "  Dry Run: ${DRY_RUN}"
    log_info "============================================="

    # Create directories
    mkdir -p "${RESTORE_BASE_DIR}"
    mkdir -p "${TEMP_DIR}"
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

execute_sql_quiet() {
    local sql="$1"
    psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" -q -t -c "${sql}" 2>&1
}

execute_sql_file() {
    local file="$1"
    psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" -f "${file}"
}

# ============================================================================
# ARCHIVE LISTING FUNCTIONS
# ============================================================================

list_archives() {
    log_info "Available archives:"
    log_info ""

    psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" << 'EOF'
\x on
SELECT
    archive_id,
    table_name,
    partition_name,
    archive_type,
    records_archived,
    pg_size_pretty(compressed_size_bytes) as archive_size,
    status,
    verified_at,
    deletion_status,
    archive_path,
    created_at
FROM archival_log
WHERE status = 'verified'
ORDER BY created_at DESC;
EOF
}

list_archives_for_table() {
    local table_name="$1"

    log_info "Archives for table: ${table_name}"
    log_info ""

    psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" << EOF
\x on
SELECT
    archive_id,
    partition_name,
    archive_type,
    records_archived,
    pg_size_pretty(compressed_size_bytes) as archive_size,
    status,
    deletion_status,
    archive_path,
    created_at
FROM archival_log
WHERE table_name = '${table_name}'
AND status = 'verified'
ORDER BY created_at DESC;
EOF
}

get_archive_info() {
    local archive_id="$1"

    execute_sql "
        SELECT
            table_name,
            partition_name,
            archive_type,
            records_archived,
            archive_path,
            checksum_sha256,
            compression_format,
            deletion_status
        FROM archival_log
        WHERE archive_id = '${archive_id}'
    "
}

# ============================================================================
# DOWNLOAD FUNCTIONS
# ============================================================================

download_from_s3() {
    local s3_path="$1"
    local local_path="$2"

    log_info "Downloading archive from ${s3_path}"

    # Extract bucket and key from s3:// path
    local bucket_and_key="${s3_path#s3://}"
    local bucket="${bucket_and_key%%/*}"
    local key="${bucket_and_key#*/}"

    if [[ "${MINIO_ENABLED}" == "true" ]]; then
        # MinIO download
        AWS_ACCESS_KEY_ID="${MINIO_ACCESS_KEY}" \
        AWS_SECRET_ACCESS_KEY="${MINIO_SECRET_KEY}" \
        aws s3 cp "s3://${bucket}/${key}" "${local_path}" \
            --endpoint-url "${MINIO_ENDPOINT}" \
            --no-verify-ssl
    else
        # AWS S3 download
        aws s3 cp "s3://${bucket}/${key}" "${local_path}" \
            --region "${S3_REGION}"
    fi

    return $?
}

# ============================================================================
# VERIFICATION FUNCTIONS
# ============================================================================

verify_checksum() {
    local file_path="$1"
    local expected_checksum="$2"

    log_info "Verifying checksum for $(basename ${file_path})"

    local actual_checksum=""
    if command -v sha256sum >/dev/null 2>&1; then
        actual_checksum=$(sha256sum "${file_path}" | awk '{print $1}')
    else
        actual_checksum=$(shasum -a 256 "${file_path}" | awk '{print $1}')
    fi

    if [[ "${actual_checksum}" == "${expected_checksum}" ]]; then
        log_success "  Checksum verified: ${actual_checksum}"
        return 0
    else
        log_error "  Checksum mismatch!"
        log_error "  Expected: ${expected_checksum}"
        log_error "  Actual:   ${actual_checksum}"
        return 1
    fi
}

# ============================================================================
# DECOMPRESSION FUNCTIONS
# ============================================================================

decompress_archive() {
    local compressed_file="$1"
    local output_file="$2"

    log_info "Decompressing archive: $(basename ${compressed_file})"

    if [[ "${compressed_file}" == *.gz ]]; then
        gunzip -c "${compressed_file}" > "${output_file}"
    elif [[ "${compressed_file}" == *.zst ]]; then
        zstd -d "${compressed_file}" -o "${output_file}"
    else
        # No compression, just copy
        cp "${compressed_file}" "${output_file}"
    fi

    return $?
}

# ============================================================================
# RESTORE FUNCTIONS
# ============================================================================

restore_archive() {
    local archive_id="$1"

    log_info "Restoring archive: ${archive_id}"

    # Get archive information
    local archive_info=$(get_archive_info "${archive_id}")

    if [[ -z "${archive_info}" ]]; then
        log_error "Archive not found: ${archive_id}"
        return 1
    fi

    # Parse archive info
    local table_name=$(echo "${archive_info}" | awk 'NR==1 {print $1}' | tr -d '[:space:]')
    local partition_name=$(echo "${archive_info}" | awk 'NR==2 {print $1}' | tr -d '[:space:]')
    local archive_type=$(echo "${archive_info}" | awk 'NR==3 {print $1}' | tr -d '[:space:]')
    local records_archived=$(echo "${archive_info}" | awk 'NR==4 {print $1}' | tr -d '[:space:]')
    local archive_path=$(echo "${archive_info}" | awk 'NR==5 {print $1}' | tr -d '[:space:]')
    local checksum_sha256=$(echo "${archive_info}" | awk 'NR==6 {print $1}' | tr -d '[:space:]')
    local compression_format=$(echo "${archive_info}" | awk 'NR==7 {print $1}' | tr -d '[:space:]')
    local deletion_status=$(echo "${archive_info}" | awk 'NR==8 {print $1}' | tr -d '[:space:]')

    log_info "  Table: ${table_name}"
    log_info "  Partition: ${partition_name}"
    log_info "  Archive Type: ${archive_type}"
    log_info "  Records: ${records_archived}"
    log_info "  Archive Path: ${archive_path}"

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_info "  [DRY RUN] Would restore archive ${archive_id}"
        return 0
    fi

    # Download archive if from S3
    local local_archive_path="${archive_path}"
    if [[ "${archive_path}" =~ ^s3:// ]]; then
        local_archive_path="${TEMP_DIR}/$(basename ${archive_path})"

        if ! download_from_s3 "${archive_path}" "${local_archive_path}"; then
            log_error "Failed to download archive from S3"
            return 1
        fi
    fi

    # Verify checksum if requested
    if [[ "${VERIFY_CHECKSUM}" == "true" ]] && [[ -n "${checksum_sha256}" ]]; then
        if ! verify_checksum "${local_archive_path}" "${checksum_sha256}"; then
            log_error "Checksum verification failed - aborting restore"
            return 1
        fi
    fi

    # Decompress archive
    local sql_file="${TEMP_DIR}/restore_${archive_id}.sql"
    if ! decompress_archive "${local_archive_path}" "${sql_file}"; then
        log_error "Failed to decompress archive"
        return 1
    fi

    log_info "Decompressed to: ${sql_file}"

    # Restore based on archive type
    case "${archive_type}" in
        "partition")
            restore_partition "${table_name}" "${partition_name}" "${sql_file}"
            ;;
        "row_range")
            restore_table_rows "${table_name}" "${sql_file}"
            ;;
        *)
            log_error "Unsupported archive type: ${archive_type}"
            return 1
            ;;
    esac

    local restore_result=$?

    # Cleanup
    rm -f "${sql_file}"
    [[ "${archive_path}" =~ ^s3:// ]] && rm -f "${local_archive_path}"

    if [[ ${restore_result} -eq 0 ]]; then
        log_success "Archive restored successfully"

        # Log restoration event
        execute_sql "
            INSERT INTO audit_logs (action, resource_type, resource_id, user_id, changes)
            VALUES (
                'archive_restored',
                'archival_log',
                '${archive_id}',
                'restore-script',
                '{\"table\": \"${table_name}\", \"partition\": \"${partition_name}\", \"records\": ${records_archived}}'::jsonb
            )
        "
    else
        log_error "Archive restoration failed"
    fi

    return ${restore_result}
}

restore_partition() {
    local parent_table="$1"
    local partition_name="$2"
    local sql_file="$3"

    log_info "Restoring partition: ${partition_name} to ${parent_table}"

    # Check if partition already exists
    local partition_exists=$(execute_sql "
        SELECT COUNT(*)
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relname = '${partition_name}'
        AND n.nspname = 'public'
    " | tr -d '[:space:]')

    if [[ ${partition_exists} -gt 0 ]]; then
        log_error "Partition ${partition_name} already exists!"
        log_error "Please drop or rename the existing partition before restoring"
        return 1
    fi

    # Restore table from SQL dump
    log_info "Executing SQL dump to restore partition"

    if ! execute_sql_file "${sql_file}"; then
        log_error "Failed to execute SQL dump"
        return 1
    fi

    # Verify record count
    local restored_count=$(execute_sql "SELECT COUNT(*) FROM ${partition_name}" | tr -d '[:space:]')
    log_info "Restored ${restored_count} records to ${partition_name}"

    # Reattach partition if requested
    if [[ "${REATTACH_PARTITION}" == "true" ]]; then
        log_info "Reattaching partition to parent table"

        # Extract year from partition name (e.g., vulnerabilities_2023 -> 2023)
        local year=$(echo "${partition_name}" | grep -oE '[0-9]{4}$')

        if [[ -z "${year}" ]]; then
            log_warn "Could not extract year from partition name - skipping reattach"
            log_warn "You will need to manually attach this partition"
            return 0
        fi

        local start_year=${year}
        local end_year=$((year + 1))

        if execute_sql "
            ALTER TABLE ${parent_table}
            ATTACH PARTITION ${partition_name}
            FOR VALUES FROM (${start_year}) TO (${end_year})
        "; then
            log_success "Partition reattached to ${parent_table}"
        else
            log_error "Failed to reattach partition"
            log_error "The partition has been restored but is not attached"
            log_error "You may need to manually attach it using:"
            log_error "  ALTER TABLE ${parent_table} ATTACH PARTITION ${partition_name} FOR VALUES FROM (${start_year}) TO (${end_year});"
            return 1
        fi
    else
        log_info "Partition restored but not reattached (--no-reattach specified)"
        log_info "To attach manually, run:"
        log_info "  ALTER TABLE ${parent_table} ATTACH PARTITION ${partition_name} FOR VALUES FROM (...) TO (...);"
    fi

    return 0
}

restore_table_rows() {
    local table_name="$1"
    local sql_file="$2"

    log_info "Restoring rows to table: ${table_name}"

    # Check if table exists
    local table_exists=$(execute_sql "
        SELECT COUNT(*)
        FROM information_schema.tables
        WHERE table_schema = 'public'
        AND table_name = '${table_name}'
    " | tr -d '[:space:]')

    if [[ ${table_exists} -eq 0 ]]; then
        log_error "Table ${table_name} does not exist!"
        return 1
    fi

    # Get count before restore
    local before_count=$(execute_sql "SELECT COUNT(*) FROM ${table_name}" | tr -d '[:space:]')

    # Execute SQL dump
    log_info "Executing SQL dump to restore rows"

    if ! execute_sql_file "${sql_file}"; then
        log_error "Failed to execute SQL dump"
        return 1
    fi

    # Get count after restore
    local after_count=$(execute_sql "SELECT COUNT(*) FROM ${table_name}" | tr -d '[:space:]')
    local restored_count=$((after_count - before_count))

    log_success "Restored ${restored_count} rows to ${table_name}"
    log_info "  Before: ${before_count} rows"
    log_info "  After:  ${after_count} rows"

    return 0
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

main() {
    local action=""
    local archive_id=""
    local table_name=""
    local partition_name=""

    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            -h|--help)
                usage
                ;;
            -a|--archive-id)
                archive_id="$2"
                action="restore_archive"
                shift 2
                ;;
            -t|--table)
                table_name="$2"
                action="restore_table"
                shift 2
                ;;
            -p|--partition)
                partition_name="$2"
                action="restore_partition_by_name"
                shift 2
                ;;
            -l|--list)
                action="list"
                shift
                ;;
            -d|--dry-run)
                DRY_RUN="true"
                shift
                ;;
            -v|--verify)
                VERIFY_CHECKSUM="true"
                shift
                ;;
            --no-reattach)
                REATTACH_PARTITION="false"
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
        "list")
            list_archives
            ;;
        "restore_archive")
            if [[ -z "${archive_id}" ]]; then
                log_error "Archive ID required"
                exit 1
            fi
            restore_archive "${archive_id}"
            ;;
        "restore_table")
            if [[ -z "${table_name}" ]]; then
                log_error "Table name required"
                exit 1
            fi
            list_archives_for_table "${table_name}"
            ;;
        "restore_partition_by_name")
            if [[ -z "${partition_name}" ]]; then
                log_error "Partition name required"
                exit 1
            fi
            # Find archive by partition name
            local found_archive_id=$(execute_sql "
                SELECT archive_id::TEXT
                FROM archival_log
                WHERE partition_name = '${partition_name}'
                AND status = 'verified'
                ORDER BY created_at DESC
                LIMIT 1
            " | tr -d '[:space:]')

            if [[ -z "${found_archive_id}" ]]; then
                log_error "No verified archive found for partition: ${partition_name}"
                exit 1
            fi

            restore_archive "${found_archive_id}"
            ;;
        *)
            log_error "No action specified"
            usage
            ;;
    esac

    log_success "Restore script completed"
}

# Run main function
main "$@"
