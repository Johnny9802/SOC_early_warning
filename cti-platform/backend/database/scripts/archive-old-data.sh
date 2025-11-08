#!/bin/bash

################################################################################
# CTI Platform - Archive Old Data Script
# Version: 1.0
# Date: 2025-10-26
# Description: Archive old database partitions and tables to MinIO/S3
#              with compression, checksums, and integrity verification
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

# Archive configuration
ARCHIVE_BASE_DIR="${ARCHIVE_BASE_DIR:-/var/lib/cti-platform/archives}"
TEMP_DIR="${TEMP_DIR:-/tmp/cti-archives}"
COMPRESSION_FORMAT="${COMPRESSION_FORMAT:-gzip}" # gzip, zstd, none
COMPRESSION_LEVEL="${COMPRESSION_LEVEL:-6}"      # 1-9 for gzip, 1-22 for zstd

# S3/MinIO configuration
S3_ENABLED="${S3_ENABLED:-true}"
S3_ENDPOINT="${S3_ENDPOINT:-https://s3.amazonaws.com}"
S3_BUCKET="${S3_BUCKET:-cti-platform-archives}"
S3_REGION="${S3_REGION:-us-east-1}"
AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:-}"
AWS_SECRET_ACCESS_KEY="${AWS_SECRET_ACCESS_KEY:-}"

# MinIO specific (if using MinIO instead of AWS S3)
MINIO_ENABLED="${MINIO_ENABLED:-false}"
MINIO_ENDPOINT="${MINIO_ENDPOINT:-http://localhost:9000}"
MINIO_ACCESS_KEY="${MINIO_ACCESS_KEY:-minioadmin}"
MINIO_SECRET_KEY="${MINIO_SECRET_KEY:-minioadmin}"

# Retention configuration (days)
VULNERABILITIES_RETENTION="${VULNERABILITIES_RETENTION:-730}" # 2 years
SCANS_RETENTION="${SCANS_RETENTION:-90}"                      # 90 days
CASE_TIMELINE_RETENTION="${CASE_TIMELINE_RETENTION:-730}"     # 2 years
GEO_THREATS_RETENTION="${GEO_THREATS_RETENTION:-365}"         # 1 year
AUDIT_LOGS_RETENTION="${AUDIT_LOGS_RETENTION:-2555}"          # 7 years

# Execution configuration
DRY_RUN="${DRY_RUN:-false}"
VERBOSE="${VERBOSE:-true}"
DELETE_AFTER_ARCHIVE="${DELETE_AFTER_ARCHIVE:-true}"
VERIFY_BEFORE_DELETE="${VERIFY_BEFORE_DELETE:-true}"

# Logging
LOG_DIR="${LOG_DIR:-/var/log/cti-platform}"
LOG_FILE="${LOG_DIR}/archive-$(date +%Y%m%d-%H%M%S).log"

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
# INITIALIZATION
# ============================================================================

init() {
    log_info "============================================="
    log_info "CTI Platform Archive Script"
    log_info "============================================="
    log_info "Configuration:"
    log_info "  Database: ${DB_NAME}@${DB_HOST}:${DB_PORT}"
    log_info "  Archive Directory: ${ARCHIVE_BASE_DIR}"
    log_info "  S3 Enabled: ${S3_ENABLED}"
    log_info "  MinIO Enabled: ${MINIO_ENABLED}"
    log_info "  Compression: ${COMPRESSION_FORMAT}"
    log_info "  Dry Run: ${DRY_RUN}"
    log_info "============================================="

    # Create directories
    mkdir -p "${ARCHIVE_BASE_DIR}"
    mkdir -p "${TEMP_DIR}"
    mkdir -p "${LOG_DIR}"

    # Check dependencies
    check_dependencies
}

check_dependencies() {
    local missing_deps=()

    command -v pg_dump >/dev/null 2>&1 || missing_deps+=("pg_dump")
    command -v psql >/dev/null 2>&1 || missing_deps+=("psql")

    if [[ "${COMPRESSION_FORMAT}" == "gzip" ]]; then
        command -v gzip >/dev/null 2>&1 || missing_deps+=("gzip")
    elif [[ "${COMPRESSION_FORMAT}" == "zstd" ]]; then
        command -v zstd >/dev/null 2>&1 || missing_deps+=("zstd")
    fi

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

execute_sql_file() {
    local file="$1"
    psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" -f "${file}"
}

# ============================================================================
# ARCHIVAL FUNCTIONS
# ============================================================================

# Archive a table partition
archive_partition() {
    local parent_table="$1"
    local partition_name="$2"
    local archive_type="partition"

    log_info "Archiving partition: ${partition_name} from ${parent_table}"

    # Get partition statistics
    local record_count=$(execute_sql "SELECT COUNT(*) FROM ${partition_name}")
    local size_bytes=$(execute_sql "SELECT pg_total_relation_size('${partition_name}')")

    log_info "  Records: ${record_count}"
    log_info "  Size: $(numfmt --to=iec-i --suffix=B ${size_bytes})"

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_info "  [DRY RUN] Would archive ${partition_name}"
        return 0
    fi

    # Generate archive filename
    local timestamp=$(date +%Y%m%d-%H%M%S)
    local archive_filename="${partition_name}_${timestamp}.sql"
    local archive_path="${TEMP_DIR}/${archive_filename}"

    # Create archive record in database
    local archive_id=$(execute_sql "
        SELECT create_archive_record(
            '${parent_table}',
            '${partition_name}',
            '${archive_type}',
            NULL,
            NULL,
            ${record_count},
            '${archive_path}',
            'archive-script'
        )::TEXT
    " | tr -d '[:space:]')

    log_info "  Archive ID: ${archive_id}"

    # Update status to in_progress
    execute_sql "SELECT update_archive_status('${archive_id}', 'in_progress')"

    # Dump partition to SQL file
    log_info "  Dumping partition to ${archive_path}"
    local start_time=$(date +%s)

    if ! pg_dump -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" \
        --table="${partition_name}" \
        --no-owner --no-privileges \
        --format=plain \
        > "${archive_path}"; then
        log_error "  Failed to dump partition ${partition_name}"
        execute_sql "SELECT update_archive_status('${archive_id}', 'failed', NULL, NULL, 'pg_dump failed')"
        return 1
    fi

    local dump_time=$(($(date +%s) - start_time))
    log_info "  Dump completed in ${dump_time} seconds"

    # Compress the archive
    local compressed_path="${archive_path}"
    if [[ "${COMPRESSION_FORMAT}" == "gzip" ]]; then
        log_info "  Compressing with gzip (level ${COMPRESSION_LEVEL})"
        gzip -${COMPRESSION_LEVEL} "${archive_path}"
        compressed_path="${archive_path}.gz"
        archive_filename="${archive_filename}.gz"
    elif [[ "${COMPRESSION_FORMAT}" == "zstd" ]]; then
        log_info "  Compressing with zstd (level ${COMPRESSION_LEVEL})"
        zstd -${COMPRESSION_LEVEL} --rm "${archive_path}"
        compressed_path="${archive_path}.zst"
        archive_filename="${archive_filename}.zst"
    fi

    # Calculate checksums
    local checksum_sha256=""
    if command -v sha256sum >/dev/null 2>&1; then
        checksum_sha256=$(sha256sum "${compressed_path}" | awk '{print $1}')
    else
        checksum_sha256=$(shasum -a 256 "${compressed_path}" | awk '{print $1}')
    fi

    local compressed_size=$(stat -f%z "${compressed_path}" 2>/dev/null || stat -c%s "${compressed_path}")

    log_info "  SHA256: ${checksum_sha256}"
    log_info "  Compressed size: $(numfmt --to=iec-i --suffix=B ${compressed_size})"

    # Upload to S3/MinIO if enabled
    local final_path="${compressed_path}"
    if [[ "${S3_ENABLED}" == "true" ]] || [[ "${MINIO_ENABLED}" == "true" ]]; then
        if upload_to_s3 "${compressed_path}" "${parent_table}/${archive_filename}"; then
            final_path="s3://${S3_BUCKET}/${parent_table}/${archive_filename}"
            log_success "  Uploaded to ${final_path}"
        else
            log_error "  Failed to upload to S3/MinIO"
            execute_sql "SELECT update_archive_status('${archive_id}', 'failed', NULL, NULL, 'S3 upload failed')"
            return 1
        fi
    else
        # Move to permanent archive directory
        mkdir -p "${ARCHIVE_BASE_DIR}/${parent_table}"
        mv "${compressed_path}" "${ARCHIVE_BASE_DIR}/${parent_table}/"
        final_path="${ARCHIVE_BASE_DIR}/${parent_table}/${archive_filename}"
        log_info "  Moved to ${final_path}"
    fi

    # Update archive record with completion status
    execute_sql "
        SELECT update_archive_status(
            '${archive_id}',
            'completed',
            '${checksum_sha256}',
            ${compressed_size}
        )
    "

    # Update archival log with final path
    execute_sql "UPDATE archival_log SET archive_path = '${final_path}' WHERE archive_id = '${archive_id}'"

    log_success "  Archive completed: ${final_path}"

    # Verify archive if requested
    if [[ "${VERIFY_BEFORE_DELETE}" == "true" ]]; then
        if verify_archive "${final_path}" "${checksum_sha256}"; then
            execute_sql "SELECT verify_archive('${archive_id}', true)"
            log_success "  Archive verified"
        else
            execute_sql "SELECT verify_archive('${archive_id}', false, 'Checksum verification failed')"
            log_error "  Archive verification failed - NOT deleting source data"
            return 1
        fi
    fi

    # Delete source partition if requested
    if [[ "${DELETE_AFTER_ARCHIVE}" == "true" ]]; then
        log_info "  Detaching and dropping partition ${partition_name}"

        if execute_sql "ALTER TABLE ${parent_table} DETACH PARTITION ${partition_name}"; then
            if execute_sql "DROP TABLE ${partition_name}"; then
                execute_sql "SELECT mark_archive_deleted('${archive_id}', true)"
                log_success "  Partition ${partition_name} dropped"
            else
                log_error "  Failed to drop partition ${partition_name}"
                execute_sql "SELECT mark_archive_deleted('${archive_id}', false, 'DROP TABLE failed')"
                return 1
            fi
        else
            log_error "  Failed to detach partition ${partition_name}"
            execute_sql "SELECT mark_archive_deleted('${archive_id}', false, 'DETACH PARTITION failed')"
            return 1
        fi
    fi

    return 0
}

# Archive table rows based on date range
archive_table_rows() {
    local table_name="$1"
    local date_column="$2"
    local retention_days="$3"

    log_info "Archiving old rows from table: ${table_name}"

    local cutoff_date=$(date -u -d "${retention_days} days ago" '+%Y-%m-%d' 2>/dev/null || date -u -v-${retention_days}d '+%Y-%m-%d')

    log_info "  Cutoff date: ${cutoff_date}"

    # Get count of records to archive
    local record_count=$(execute_sql "SELECT COUNT(*) FROM ${table_name} WHERE ${date_column} < '${cutoff_date}'")

    if [[ ${record_count} -eq 0 ]]; then
        log_info "  No records to archive"
        return 0
    fi

    log_info "  Records to archive: ${record_count}"

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_info "  [DRY RUN] Would archive ${record_count} records from ${table_name}"
        return 0
    fi

    # Generate archive filename
    local timestamp=$(date +%Y%m%d-%H%M%S)
    local archive_filename="${table_name}_${cutoff_date}_${timestamp}.sql"
    local archive_path="${TEMP_DIR}/${archive_filename}"

    # Create archive record
    local archive_id=$(execute_sql "
        SELECT create_archive_record(
            '${table_name}',
            NULL,
            'row_range',
            NULL,
            '${cutoff_date}'::TIMESTAMP,
            ${record_count},
            '${archive_path}',
            'archive-script'
        )::TEXT
    " | tr -d '[:space:]')

    log_info "  Archive ID: ${archive_id}"

    execute_sql "SELECT update_archive_status('${archive_id}', 'in_progress')"

    # Dump old records to SQL file
    log_info "  Dumping records to ${archive_path}"

    # Create temporary table with old records
    execute_sql "CREATE TEMP TABLE temp_archive_${table_name} AS SELECT * FROM ${table_name} WHERE ${date_column} < '${cutoff_date}'"

    if ! pg_dump -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" \
        --table="temp_archive_${table_name}" \
        --no-owner --no-privileges \
        --format=plain \
        > "${archive_path}"; then
        log_error "  Failed to dump records from ${table_name}"
        execute_sql "DROP TABLE IF EXISTS temp_archive_${table_name}"
        execute_sql "SELECT update_archive_status('${archive_id}', 'failed', NULL, NULL, 'pg_dump failed')"
        return 1
    fi

    execute_sql "DROP TABLE temp_archive_${table_name}"

    # Compress, checksum, and upload (same as partition archival)
    local compressed_path="${archive_path}"
    if [[ "${COMPRESSION_FORMAT}" == "gzip" ]]; then
        gzip -${COMPRESSION_LEVEL} "${archive_path}"
        compressed_path="${archive_path}.gz"
        archive_filename="${archive_filename}.gz"
    elif [[ "${COMPRESSION_FORMAT}" == "zstd" ]]; then
        zstd -${COMPRESSION_LEVEL} --rm "${archive_path}"
        compressed_path="${archive_path}.zst"
        archive_filename="${archive_filename}.zst"
    fi

    local checksum_sha256=""
    if command -v sha256sum >/dev/null 2>&1; then
        checksum_sha256=$(sha256sum "${compressed_path}" | awk '{print $1}')
    else
        checksum_sha256=$(shasum -a 256 "${compressed_path}" | awk '{print $1}')
    fi

    local compressed_size=$(stat -f%z "${compressed_path}" 2>/dev/null || stat -c%s "${compressed_path}")

    # Upload or move to archive directory
    local final_path="${compressed_path}"
    if [[ "${S3_ENABLED}" == "true" ]] || [[ "${MINIO_ENABLED}" == "true" ]]; then
        if upload_to_s3 "${compressed_path}" "${table_name}/${archive_filename}"; then
            final_path="s3://${S3_BUCKET}/${table_name}/${archive_filename}"
            log_success "  Uploaded to ${final_path}"
        else
            log_error "  Failed to upload to S3/MinIO"
            execute_sql "SELECT update_archive_status('${archive_id}', 'failed', NULL, NULL, 'S3 upload failed')"
            return 1
        fi
    else
        mkdir -p "${ARCHIVE_BASE_DIR}/${table_name}"
        mv "${compressed_path}" "${ARCHIVE_BASE_DIR}/${table_name}/"
        final_path="${ARCHIVE_BASE_DIR}/${table_name}/${archive_filename}"
    fi

    execute_sql "
        SELECT update_archive_status(
            '${archive_id}',
            'completed',
            '${checksum_sha256}',
            ${compressed_size}
        )
    "

    execute_sql "UPDATE archival_log SET archive_path = '${final_path}' WHERE archive_id = '${archive_id}'"

    log_success "  Archive completed: ${final_path}"

    # Delete archived rows if requested
    if [[ "${DELETE_AFTER_ARCHIVE}" == "true" ]]; then
        log_info "  Deleting archived records from ${table_name}"

        local deleted_count=$(execute_sql "
            WITH deleted AS (
                DELETE FROM ${table_name}
                WHERE ${date_column} < '${cutoff_date}'
                RETURNING *
            )
            SELECT COUNT(*) FROM deleted
        ")

        if [[ ${deleted_count} -eq ${record_count} ]]; then
            execute_sql "SELECT mark_archive_deleted('${archive_id}', true)"
            log_success "  Deleted ${deleted_count} records"
        else
            log_error "  Expected to delete ${record_count} records but deleted ${deleted_count}"
            execute_sql "SELECT mark_archive_deleted('${archive_id}', false, 'Record count mismatch')"
            return 1
        fi
    fi

    return 0
}

# ============================================================================
# S3/MinIO FUNCTIONS
# ============================================================================

upload_to_s3() {
    local local_file="$1"
    local s3_key="$2"

    if [[ "${MINIO_ENABLED}" == "true" ]]; then
        # MinIO upload
        AWS_ACCESS_KEY_ID="${MINIO_ACCESS_KEY}" \
        AWS_SECRET_ACCESS_KEY="${MINIO_SECRET_KEY}" \
        aws s3 cp "${local_file}" "s3://${S3_BUCKET}/${s3_key}" \
            --endpoint-url "${MINIO_ENDPOINT}" \
            --no-verify-ssl \
            2>&1 | tee -a "${LOG_FILE}"
    else
        # AWS S3 upload
        aws s3 cp "${local_file}" "s3://${S3_BUCKET}/${s3_key}" \
            --region "${S3_REGION}" \
            --storage-class GLACIER_IR \
            2>&1 | tee -a "${LOG_FILE}"
    fi

    return $?
}

verify_archive() {
    local archive_path="$1"
    local expected_checksum="$2"

    if [[ "${archive_path}" =~ ^s3:// ]]; then
        # Download from S3 to temp location for verification
        local temp_file="${TEMP_DIR}/verify_$(basename ${archive_path})"

        if [[ "${MINIO_ENABLED}" == "true" ]]; then
            AWS_ACCESS_KEY_ID="${MINIO_ACCESS_KEY}" \
            AWS_SECRET_ACCESS_KEY="${MINIO_SECRET_KEY}" \
            aws s3 cp "${archive_path}" "${temp_file}" \
                --endpoint-url "${MINIO_ENDPOINT}" \
                --no-verify-ssl
        else
            aws s3 cp "${archive_path}" "${temp_file}" --region "${S3_REGION}"
        fi

        archive_path="${temp_file}"
    fi

    # Calculate checksum
    local actual_checksum=""
    if command -v sha256sum >/dev/null 2>&1; then
        actual_checksum=$(sha256sum "${archive_path}" | awk '{print $1}')
    else
        actual_checksum=$(shasum -a 256 "${archive_path}" | awk '{print $1}')
    fi

    # Clean up temp file
    [[ -f "${temp_file}" ]] && rm -f "${temp_file}"

    if [[ "${actual_checksum}" == "${expected_checksum}" ]]; then
        return 0
    else
        log_error "Checksum mismatch: expected ${expected_checksum}, got ${actual_checksum}"
        return 1
    fi
}

# ============================================================================
# MAIN ARCHIVAL WORKFLOW
# ============================================================================

archive_vulnerabilities() {
    log_info "Processing vulnerabilities table archival"

    # Get archivable partitions
    local partitions=$(execute_sql "
        SELECT partition_name
        FROM get_archivable_partitions('vulnerabilities', ${VULNERABILITIES_RETENTION})
        WHERE eligible_for_archival = true
    ")

    if [[ -z "${partitions}" ]]; then
        log_info "  No partitions eligible for archival"
        return 0
    fi

    while IFS= read -r partition; do
        partition=$(echo "${partition}" | tr -d '[:space:]')
        [[ -z "${partition}" ]] && continue

        archive_partition "vulnerabilities" "${partition}"
    done <<< "${partitions}"
}

archive_scans() {
    log_info "Processing scans table archival"

    # Get archivable partitions
    local partitions=$(execute_sql "
        SELECT partition_name
        FROM get_archivable_partitions('scans', ${SCANS_RETENTION})
        WHERE eligible_for_archival = true
    ")

    if [[ -z "${partitions}" ]]; then
        log_info "  No partitions eligible for archival"
        return 0
    fi

    while IFS= read -r partition; do
        partition=$(echo "${partition}" | tr -d '[:space:]')
        [[ -z "${partition}" ]] && continue

        archive_partition "scans" "${partition}"
    done <<< "${partitions}"
}

archive_case_timeline() {
    log_info "Processing case_timeline archival"
    archive_table_rows "case_timeline" "created_at" "${CASE_TIMELINE_RETENTION}"
}

archive_geographic_threats() {
    log_info "Processing geographic_threats archival"
    archive_table_rows "geographic_threats" "observed_at" "${GEO_THREATS_RETENTION}"
}

# ============================================================================
# CLEANUP AND FINALIZATION
# ============================================================================

cleanup() {
    log_info "Cleaning up temporary files"
    rm -rf "${TEMP_DIR}"/*

    # Vacuum analyze archived tables to reclaim space
    if [[ "${DELETE_AFTER_ARCHIVE}" == "true" ]] && [[ "${DRY_RUN}" == "false" ]]; then
        log_info "Running VACUUM ANALYZE on archived tables"
        execute_sql "VACUUM ANALYZE scans"
        execute_sql "VACUUM ANALYZE vulnerabilities"
        execute_sql "VACUUM ANALYZE case_timeline"
        execute_sql "VACUUM ANALYZE geographic_threats"
    fi
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

main() {
    local start_time=$(date +%s)

    init

    # Execute archival workflows
    archive_vulnerabilities
    archive_scans
    archive_case_timeline
    archive_geographic_threats

    cleanup

    local end_time=$(date +%s)
    local duration=$((end_time - start_time))

    log_success "============================================="
    log_success "Archive completed in ${duration} seconds"
    log_success "============================================="

    # Display summary
    log_info "Archive Summary:"
    execute_sql "SELECT * FROM archival_summary" | tee -a "${LOG_FILE}"
}

# Run main function
main "$@"
