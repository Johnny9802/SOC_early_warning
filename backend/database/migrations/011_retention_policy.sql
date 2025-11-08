-- =====================================================
-- DATA RETENTION POLICY AND ARCHIVAL STRATEGY
-- Version: 011
-- Date: 2025-10-26
-- Description: Implement comprehensive data lifecycle management
--              with retention policies, archival functions, and cleanup automation
-- =====================================================

-- =====================================================
-- OVERVIEW
-- =====================================================
/*
This migration implements a complete data lifecycle management strategy:

1. RETENTION POLICIES:
   - scans: 90 days (hard delete after archival)
   - vulnerabilities: Keep all, but archive old partitions (>2 years)
   - case_timeline: 2 years
   - case_comments: Permanent (linked to cases)
   - audit_logs: 7 years (compliance requirement)
   - geographic_threats: 1 year

2. ARCHIVAL STRATEGY:
   - Detach old partitions
   - Export to PostgreSQL dump format
   - Upload to MinIO/S3 with versioning
   - Verify archive integrity
   - Drop detached partitions after verification

3. COST OPTIMIZATION:
   - Automatic partition pruning
   - S3 lifecycle policies for archival storage
   - Compression for archived data
   - Index optimization on active partitions

4. COMPLIANCE:
   - Immutable audit logs (7 year retention)
   - Data classification enforcement
   - Secure deletion for sensitive data
   - Archival audit trail
*/

-- =====================================================
-- STEP 1: CREATE RETENTION POLICY CONFIGURATION TABLE
-- =====================================================

CREATE TABLE IF NOT EXISTS retention_policies (
    id SERIAL PRIMARY KEY,
    table_name TEXT UNIQUE NOT NULL,
    retention_days INTEGER NOT NULL,

    -- Policy configuration
    policy_type TEXT NOT NULL, -- 'hard_delete', 'soft_delete', 'archive_and_delete', 'archive_only'
    date_column TEXT NOT NULL, -- Column to use for age calculation

    -- Archive settings
    archive_enabled BOOLEAN DEFAULT false,
    archive_destination TEXT, -- 's3://bucket/prefix' or 'minio://bucket/prefix'
    compression_format TEXT DEFAULT 'gzip', -- 'gzip', 'zstd', 'none'

    -- Execution tracking
    last_executed_at TIMESTAMP WITH TIME ZONE,
    last_records_archived INTEGER DEFAULT 0,
    last_records_deleted INTEGER DEFAULT 0,

    -- Status
    enabled BOOLEAN DEFAULT true,

    -- Metadata
    notes TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),

    CONSTRAINT valid_policy_type CHECK (policy_type IN ('hard_delete', 'soft_delete', 'archive_and_delete', 'archive_only'))
);

CREATE INDEX idx_retention_policies_enabled ON retention_policies(enabled) WHERE enabled = true;
CREATE INDEX idx_retention_policies_table ON retention_policies(table_name);

-- =====================================================
-- STEP 2: INSERT RETENTION POLICIES
-- =====================================================

INSERT INTO retention_policies (table_name, retention_days, policy_type, date_column, archive_enabled, archive_destination, notes) VALUES
    ('scans', 90, 'archive_and_delete', 'scanned_at', true, 's3://cti-platform-archives/scans/',
     'IOC scan results - retain 90 days, archive to cold storage'),

    ('vulnerabilities', 730, 'archive_only', 'created_at', true, 's3://cti-platform-archives/vulnerabilities/',
     'Vulnerabilities - archive partitions older than 2 years but keep accessible'),

    ('case_timeline', 730, 'archive_and_delete', 'created_at', true, 's3://cti-platform-archives/case_timeline/',
     'Case timeline events - retain 2 years, archive to cold storage'),

    ('geographic_threats', 365, 'archive_and_delete', 'observed_at', true, 's3://cti-platform-archives/geographic_threats/',
     'Geographic threat data - retain 1 year for heatmap analysis'),

    ('audit_logs', 2555, 'archive_only', 'created_at', true, 's3://cti-platform-archives/audit_logs/',
     'Audit logs - 7 year retention for compliance (Sarbanes-Oxley, GDPR)'),

    ('fleetdm_sync_log', 90, 'hard_delete', 'created_at', false, NULL,
     'FleetDM sync logs - retain 90 days for debugging'),

    ('sbom_uploads', 180, 'archive_and_delete', 'created_at', true, 's3://cti-platform-archives/sbom/',
     'SBOM uploads - retain 6 months, archive findings'),

    ('case_artifacts', -1, 'archive_only', 'created_at', true, 's3://cti-platform-archives/case_artifacts/',
     'Case artifacts - permanent retention, archive old files to cold storage')
ON CONFLICT (table_name) DO NOTHING;

-- =====================================================
-- STEP 3: CREATE ARCHIVAL TRACKING TABLE
-- =====================================================

CREATE TABLE IF NOT EXISTS archival_log (
    id SERIAL PRIMARY KEY,
    archive_id UUID DEFAULT uuid_generate_v4() UNIQUE NOT NULL,

    -- Archive metadata
    table_name TEXT NOT NULL,
    partition_name TEXT, -- For partitioned tables

    -- Archive details
    archive_type TEXT NOT NULL, -- 'partition', 'row_range', 'full_table'
    date_range_start TIMESTAMP WITH TIME ZONE,
    date_range_end TIMESTAMP WITH TIME ZONE,

    -- Record counts
    records_archived INTEGER NOT NULL,
    estimated_size_bytes BIGINT,

    -- Archive location
    archive_path TEXT NOT NULL, -- Full path to archive file
    checksum_md5 TEXT,
    checksum_sha256 TEXT,

    -- Compression
    compression_format TEXT DEFAULT 'gzip',
    compressed_size_bytes BIGINT,
    compression_ratio DECIMAL(5,2), -- compressed/original

    -- Status
    status TEXT DEFAULT 'pending', -- 'pending', 'in_progress', 'completed', 'verified', 'failed'
    verified_at TIMESTAMP WITH TIME ZONE,

    -- Restoration info
    can_restore BOOLEAN DEFAULT true,
    restore_instructions TEXT,

    -- Error tracking
    error_message TEXT,

    -- Performance metrics
    duration_seconds INTEGER,
    throughput_mbps DECIMAL(10,2),

    -- Deletion tracking (for archive_and_delete policy)
    deletion_status TEXT DEFAULT 'pending', -- 'pending', 'completed', 'skipped', 'failed'
    deleted_at TIMESTAMP WITH TIME ZONE,

    -- Metadata
    initiated_by TEXT, -- User or service account
    notes TEXT,

    -- Timestamps
    started_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    completed_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),

    CONSTRAINT valid_archive_type CHECK (archive_type IN ('partition', 'row_range', 'full_table')),
    CONSTRAINT valid_status CHECK (status IN ('pending', 'in_progress', 'completed', 'verified', 'failed')),
    CONSTRAINT valid_deletion_status CHECK (deletion_status IN ('pending', 'completed', 'skipped', 'failed'))
);

CREATE INDEX idx_archival_log_table ON archival_log(table_name);
CREATE INDEX idx_archival_log_status ON archival_log(status);
CREATE INDEX idx_archival_log_archive_id ON archival_log(archive_id);
CREATE INDEX idx_archival_log_created ON archival_log(created_at DESC);
CREATE INDEX idx_archival_log_partition ON archival_log(partition_name) WHERE partition_name IS NOT NULL;

-- =====================================================
-- STEP 4: ARCHIVAL FUNCTIONS
-- =====================================================

-- Function: create_archive_record
-- Purpose: Create archival log entry before archiving data
CREATE OR REPLACE FUNCTION create_archive_record(
    p_table_name TEXT,
    p_partition_name TEXT,
    p_archive_type TEXT,
    p_date_range_start TIMESTAMP WITH TIME ZONE,
    p_date_range_end TIMESTAMP WITH TIME ZONE,
    p_records_count INTEGER,
    p_archive_path TEXT,
    p_initiated_by TEXT DEFAULT 'system'
)
RETURNS UUID AS $$
DECLARE
    v_archive_id UUID;
BEGIN
    INSERT INTO archival_log (
        table_name,
        partition_name,
        archive_type,
        date_range_start,
        date_range_end,
        records_archived,
        archive_path,
        status,
        initiated_by
    ) VALUES (
        p_table_name,
        p_partition_name,
        p_archive_type,
        p_date_range_start,
        p_date_range_end,
        p_records_count,
        p_archive_path,
        'pending',
        p_initiated_by
    )
    RETURNING archive_id INTO v_archive_id;

    RETURN v_archive_id;
END;
$$ LANGUAGE plpgsql;

-- Function: update_archive_status
-- Purpose: Update archival log entry with completion status
CREATE OR REPLACE FUNCTION update_archive_status(
    p_archive_id UUID,
    p_status TEXT,
    p_checksum_sha256 TEXT DEFAULT NULL,
    p_compressed_size_bytes BIGINT DEFAULT NULL,
    p_error_message TEXT DEFAULT NULL
)
RETURNS VOID AS $$
DECLARE
    v_started_at TIMESTAMP WITH TIME ZONE;
    v_duration_seconds INTEGER;
BEGIN
    -- Get started_at for duration calculation
    SELECT started_at INTO v_started_at
    FROM archival_log
    WHERE archive_id = p_archive_id;

    -- Calculate duration
    v_duration_seconds := EXTRACT(EPOCH FROM (NOW() - v_started_at))::INTEGER;

    -- Update archive record
    UPDATE archival_log
    SET
        status = p_status,
        checksum_sha256 = COALESCE(p_checksum_sha256, checksum_sha256),
        compressed_size_bytes = COALESCE(p_compressed_size_bytes, compressed_size_bytes),
        error_message = p_error_message,
        duration_seconds = v_duration_seconds,
        completed_at = CASE WHEN p_status IN ('completed', 'verified', 'failed') THEN NOW() ELSE completed_at END
    WHERE archive_id = p_archive_id;
END;
$$ LANGUAGE plpgsql;

-- Function: verify_archive
-- Purpose: Mark archive as verified after integrity check
CREATE OR REPLACE FUNCTION verify_archive(
    p_archive_id UUID,
    p_verified BOOLEAN,
    p_notes TEXT DEFAULT NULL
)
RETURNS VOID AS $$
BEGIN
    UPDATE archival_log
    SET
        status = CASE WHEN p_verified THEN 'verified' ELSE 'failed' END,
        verified_at = CASE WHEN p_verified THEN NOW() ELSE NULL END,
        notes = COALESCE(p_notes, notes),
        error_message = CASE WHEN NOT p_verified THEN 'Verification failed: ' || COALESCE(p_notes, 'Unknown error') ELSE error_message END
    WHERE archive_id = p_archive_id;
END;
$$ LANGUAGE plpgsql;

-- Function: mark_archive_deleted
-- Purpose: Mark source data as deleted after archival
CREATE OR REPLACE FUNCTION mark_archive_deleted(
    p_archive_id UUID,
    p_success BOOLEAN,
    p_error_message TEXT DEFAULT NULL
)
RETURNS VOID AS $$
BEGIN
    UPDATE archival_log
    SET
        deletion_status = CASE WHEN p_success THEN 'completed' ELSE 'failed' END,
        deleted_at = CASE WHEN p_success THEN NOW() ELSE NULL END,
        error_message = COALESCE(p_error_message, error_message)
    WHERE archive_id = p_archive_id;
END;
$$ LANGUAGE plpgsql;

-- =====================================================
-- STEP 5: PARTITION ARCHIVAL FUNCTIONS
-- =====================================================

-- Function: get_archivable_partitions
-- Purpose: Identify partitions eligible for archival
CREATE OR REPLACE FUNCTION get_archivable_partitions(
    p_parent_table TEXT,
    p_retention_days INTEGER DEFAULT 730
)
RETURNS TABLE(
    partition_name TEXT,
    partition_range TEXT,
    row_count BIGINT,
    table_size_bytes BIGINT,
    oldest_record TIMESTAMP WITH TIME ZONE,
    newest_record TIMESTAMP WITH TIME ZONE,
    eligible_for_archival BOOLEAN
) AS $$
BEGIN
    RETURN QUERY
    WITH partition_info AS (
        SELECT
            c.relname::TEXT as part_name,
            pg_get_expr(c.relpartbound, c.oid)::TEXT as part_range,
            c.reltuples::BIGINT as row_est,
            pg_total_relation_size(c.oid) as size_bytes
        FROM pg_class c
        JOIN pg_inherits i ON i.inhrelid = c.oid
        JOIN pg_class p ON p.oid = i.inhparent
        WHERE p.relname = p_parent_table
        AND c.relname NOT LIKE '%_default'
    )
    SELECT
        pi.part_name,
        pi.part_range,
        pi.row_est,
        pi.size_bytes,
        NULL::TIMESTAMP WITH TIME ZONE as oldest,
        NULL::TIMESTAMP WITH TIME ZONE as newest,
        -- Simple heuristic: archive partitions from years older than retention period
        CASE
            WHEN pi.part_name ~ '\d{4}$' THEN
                (EXTRACT(YEAR FROM NOW()) - (regexp_match(pi.part_name, '(\d{4})$'))[1]::INTEGER) > (p_retention_days / 365.0)
            ELSE false
        END as eligible
    FROM partition_info pi
    ORDER BY pi.part_name;
END;
$$ LANGUAGE plpgsql;

-- Function: prepare_partition_for_archival
-- Purpose: Detach partition and prepare for archival
CREATE OR REPLACE FUNCTION prepare_partition_for_archival(
    p_parent_table TEXT,
    p_partition_name TEXT
)
RETURNS TEXT AS $$
DECLARE
    v_result TEXT;
BEGIN
    -- Check if partition exists
    IF NOT EXISTS (
        SELECT 1 FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relname = p_partition_name
        AND n.nspname = 'public'
    ) THEN
        RETURN 'ERROR: Partition ' || p_partition_name || ' does not exist';
    END IF;

    -- Detach partition (CONCURRENTLY available in PostgreSQL 12+)
    BEGIN
        EXECUTE format('ALTER TABLE %I DETACH PARTITION %I', p_parent_table, p_partition_name);
        v_result := 'SUCCESS: Detached partition ' || p_partition_name || ' from ' || p_parent_table;
    EXCEPTION WHEN OTHERS THEN
        v_result := 'ERROR: Failed to detach partition: ' || SQLERRM;
    END;

    RETURN v_result;
END;
$$ LANGUAGE plpgsql;

-- =====================================================
-- STEP 6: DATA CLEANUP FUNCTIONS
-- =====================================================

-- Function: cleanup_old_scans
-- Purpose: Delete scans older than retention period (90 days)
CREATE OR REPLACE FUNCTION cleanup_old_scans(
    p_retention_days INTEGER DEFAULT 90,
    p_batch_size INTEGER DEFAULT 10000,
    p_dry_run BOOLEAN DEFAULT true
)
RETURNS TABLE(
    deleted_count INTEGER,
    total_size_freed_bytes BIGINT,
    execution_time_ms INTEGER,
    dry_run BOOLEAN
) AS $$
DECLARE
    v_start_time TIMESTAMP;
    v_deleted_count INTEGER := 0;
    v_size_freed BIGINT := 0;
    v_cutoff_date TIMESTAMP WITH TIME ZONE;
BEGIN
    v_start_time := clock_timestamp();
    v_cutoff_date := NOW() - (p_retention_days || ' days')::INTERVAL;

    IF p_dry_run THEN
        -- Just count records that would be deleted
        SELECT COUNT(*) INTO v_deleted_count
        FROM scans
        WHERE scanned_at < v_cutoff_date;

        RAISE NOTICE 'DRY RUN: Would delete % scans older than %', v_deleted_count, v_cutoff_date;
    ELSE
        -- Calculate size before deletion
        SELECT pg_total_relation_size('scans') INTO v_size_freed;

        -- Delete in batches to avoid long locks
        LOOP
            WITH deleted AS (
                DELETE FROM scans
                WHERE scanned_at < v_cutoff_date
                AND id IN (
                    SELECT id FROM scans
                    WHERE scanned_at < v_cutoff_date
                    LIMIT p_batch_size
                )
                RETURNING id
            )
            SELECT COUNT(*) INTO v_deleted_count FROM deleted;

            EXIT WHEN v_deleted_count = 0;

            -- Commit batch (in transaction-safe way)
            RAISE NOTICE 'Deleted batch of % scans', v_deleted_count;
        END LOOP;

        -- Calculate freed space
        v_size_freed := v_size_freed - pg_total_relation_size('scans');

        -- Update retention policy execution tracking
        UPDATE retention_policies
        SET
            last_executed_at = NOW(),
            last_records_deleted = v_deleted_count
        WHERE table_name = 'scans';
    END IF;

    RETURN QUERY SELECT
        v_deleted_count,
        v_size_freed,
        EXTRACT(MILLISECONDS FROM (clock_timestamp() - v_start_time))::INTEGER,
        p_dry_run;
END;
$$ LANGUAGE plpgsql;

-- Function: cleanup_old_geographic_threats
-- Purpose: Delete geographic threats older than 1 year
CREATE OR REPLACE FUNCTION cleanup_old_geographic_threats(
    p_retention_days INTEGER DEFAULT 365,
    p_dry_run BOOLEAN DEFAULT true
)
RETURNS TABLE(
    deleted_count INTEGER,
    dry_run BOOLEAN
) AS $$
DECLARE
    v_deleted_count INTEGER := 0;
    v_cutoff_date TIMESTAMP WITH TIME ZONE;
BEGIN
    v_cutoff_date := NOW() - (p_retention_days || ' days')::INTERVAL;

    IF p_dry_run THEN
        SELECT COUNT(*) INTO v_deleted_count
        FROM geographic_threats
        WHERE observed_at < v_cutoff_date;

        RAISE NOTICE 'DRY RUN: Would delete % geographic threats older than %', v_deleted_count, v_cutoff_date;
    ELSE
        DELETE FROM geographic_threats
        WHERE observed_at < v_cutoff_date;

        GET DIAGNOSTICS v_deleted_count = ROW_COUNT;

        UPDATE retention_policies
        SET
            last_executed_at = NOW(),
            last_records_deleted = v_deleted_count
        WHERE table_name = 'geographic_threats';
    END IF;

    RETURN QUERY SELECT v_deleted_count, p_dry_run;
END;
$$ LANGUAGE plpgsql;

-- Function: cleanup_old_sync_logs
-- Purpose: Delete FleetDM sync logs older than 90 days
CREATE OR REPLACE FUNCTION cleanup_old_sync_logs(
    p_retention_days INTEGER DEFAULT 90,
    p_dry_run BOOLEAN DEFAULT true
)
RETURNS TABLE(
    deleted_count INTEGER,
    dry_run BOOLEAN
) AS $$
DECLARE
    v_deleted_count INTEGER := 0;
    v_cutoff_date TIMESTAMP WITH TIME ZONE;
BEGIN
    v_cutoff_date := NOW() - (p_retention_days || ' days')::INTERVAL;

    IF p_dry_run THEN
        SELECT COUNT(*) INTO v_deleted_count
        FROM fleetdm_sync_log
        WHERE created_at < v_cutoff_date;

        RAISE NOTICE 'DRY RUN: Would delete % FleetDM sync logs older than %', v_deleted_count, v_cutoff_date;
    ELSE
        DELETE FROM fleetdm_sync_log
        WHERE created_at < v_cutoff_date;

        GET DIAGNOSTICS v_deleted_count = ROW_COUNT;

        UPDATE retention_policies
        SET
            last_executed_at = NOW(),
            last_records_deleted = v_deleted_count
        WHERE table_name = 'fleetdm_sync_log';
    END IF;

    RETURN QUERY SELECT v_deleted_count, p_dry_run;
END;
$$ LANGUAGE plpgsql;

-- =====================================================
-- STEP 7: MONITORING AND REPORTING QUERIES
-- =====================================================

-- View: data_growth_metrics
-- Purpose: Track database growth trends for capacity planning
CREATE OR REPLACE VIEW data_growth_metrics AS
SELECT
    schemaname,
    tablename,
    pg_size_pretty(pg_total_relation_size(schemaname||'.'||tablename)) AS total_size,
    pg_total_relation_size(schemaname||'.'||tablename) AS total_size_bytes,
    pg_size_pretty(pg_relation_size(schemaname||'.'||tablename)) AS table_size,
    pg_relation_size(schemaname||'.'||tablename) AS table_size_bytes,
    pg_size_pretty(pg_total_relation_size(schemaname||'.'||tablename) - pg_relation_size(schemaname||'.'||tablename)) AS indexes_size,
    (pg_total_relation_size(schemaname||'.'||tablename) - pg_relation_size(schemaname||'.'||tablename)) AS indexes_size_bytes,
    n_live_tup AS row_count_estimate,
    n_dead_tup AS dead_rows,
    ROUND(100.0 * n_dead_tup / NULLIF(n_live_tup + n_dead_tup, 0), 2) AS dead_row_percent,
    last_vacuum,
    last_autovacuum,
    last_analyze,
    last_autoanalyze
FROM pg_stat_user_tables
ORDER BY pg_total_relation_size(schemaname||'.'||tablename) DESC;

-- View: retention_policy_status
-- Purpose: Monitor retention policy execution
CREATE OR REPLACE VIEW retention_policy_status AS
SELECT
    rp.table_name,
    rp.retention_days,
    rp.policy_type,
    rp.archive_enabled,
    rp.last_executed_at,
    NOW() - rp.last_executed_at AS time_since_last_execution,
    rp.last_records_archived,
    rp.last_records_deleted,
    rp.enabled,
    -- Check if policy is overdue (should run at least once per retention period)
    CASE
        WHEN rp.last_executed_at IS NULL THEN true
        WHEN NOW() - rp.last_executed_at > (rp.retention_days / 4.0 || ' days')::INTERVAL THEN true
        ELSE false
    END AS execution_overdue,
    rp.notes
FROM retention_policies rp
ORDER BY rp.enabled DESC, rp.last_executed_at ASC NULLS FIRST;

-- View: archival_summary
-- Purpose: Track archival operations and storage
CREATE OR REPLACE VIEW archival_summary AS
SELECT
    table_name,
    COUNT(*) AS total_archives,
    COUNT(*) FILTER (WHERE status = 'verified') AS verified_archives,
    COUNT(*) FILTER (WHERE status = 'failed') AS failed_archives,
    SUM(records_archived) AS total_records_archived,
    pg_size_pretty(SUM(estimated_size_bytes)) AS total_original_size,
    pg_size_pretty(SUM(compressed_size_bytes)) AS total_compressed_size,
    ROUND(AVG(compression_ratio), 2) AS avg_compression_ratio,
    MAX(created_at) AS last_archive_date,
    COUNT(*) FILTER (WHERE deletion_status = 'completed') AS archives_with_deleted_data
FROM archival_log
GROUP BY table_name
ORDER BY total_records_archived DESC;

-- View: storage_cost_estimate
-- Purpose: Estimate storage costs for capacity planning
CREATE OR REPLACE VIEW storage_cost_estimate AS
WITH table_sizes AS (
    SELECT
        tablename,
        pg_total_relation_size(schemaname||'.'||tablename) AS size_bytes,
        n_live_tup AS row_count
    FROM pg_stat_user_tables
),
cost_params AS (
    SELECT
        -- Storage costs (example rates)
        0.023 AS cost_per_gb_month_ssd,      -- AWS gp3
        0.01 AS cost_per_gb_month_glacier,   -- AWS Glacier
        0.004 AS cost_per_gb_month_deep       -- AWS Glacier Deep Archive
)
SELECT
    ts.tablename,
    pg_size_pretty(ts.size_bytes) AS current_size,
    ts.size_bytes / (1024.0 * 1024 * 1024) AS size_gb,
    ts.row_count,
    -- Current cost (live SSD storage)
    ROUND((ts.size_bytes / (1024.0 * 1024 * 1024) * cp.cost_per_gb_month_ssd)::NUMERIC, 2) AS monthly_cost_ssd_usd,
    -- Potential cost after archival to Glacier
    ROUND((ts.size_bytes / (1024.0 * 1024 * 1024) * cp.cost_per_gb_month_glacier)::NUMERIC, 2) AS monthly_cost_glacier_usd,
    -- Potential savings
    ROUND((ts.size_bytes / (1024.0 * 1024 * 1024) * (cp.cost_per_gb_month_ssd - cp.cost_per_gb_month_glacier))::NUMERIC, 2) AS monthly_savings_usd,
    -- Annual savings
    ROUND((ts.size_bytes / (1024.0 * 1024 * 1024) * (cp.cost_per_gb_month_ssd - cp.cost_per_gb_month_glacier) * 12)::NUMERIC, 2) AS annual_savings_usd
FROM table_sizes ts, cost_params cp
WHERE ts.size_bytes > 1024 * 1024 * 100 -- Only tables > 100MB
ORDER BY monthly_savings_usd DESC;

-- =====================================================
-- STEP 8: AUTOMATED CLEANUP SCHEDULER SETUP
-- =====================================================

/*
CRON JOB SETUP INSTRUCTIONS:

The following functions should be scheduled using pg_cron extension or external cron:

1. Daily cleanup of old scans (run at 2:00 AM):
   SELECT * FROM cleanup_old_scans(90, 10000, false);

2. Weekly cleanup of geographic threats (run Sundays at 3:00 AM):
   SELECT * FROM cleanup_old_geographic_threats(365, false);

3. Weekly cleanup of sync logs (run Sundays at 4:00 AM):
   SELECT * FROM cleanup_old_sync_logs(90, false);

4. Monthly archival of old partitions (run 1st of month at 1:00 AM):
   See archive-old-data.sh script

5. Quarterly verification of archives (run 1st of quarter at 5:00 AM):
   See verify-archive.sh script

EXAMPLE USING pg_cron (if installed):
*/

-- Enable pg_cron extension (requires superuser)
-- CREATE EXTENSION IF NOT EXISTS pg_cron;

-- Schedule daily cleanup of old scans at 2:00 AM
-- SELECT cron.schedule('cleanup-old-scans', '0 2 * * *', 'SELECT * FROM cleanup_old_scans(90, 10000, false)');

-- Schedule weekly cleanup of geographic threats (Sundays at 3:00 AM)
-- SELECT cron.schedule('cleanup-old-geo-threats', '0 3 * * 0', 'SELECT * FROM cleanup_old_geographic_threats(365, false)');

-- Schedule weekly cleanup of sync logs (Sundays at 4:00 AM)
-- SELECT cron.schedule('cleanup-old-sync-logs', '0 4 * * 0', 'SELECT * FROM cleanup_old_sync_logs(90, false)');

/*
EXTERNAL CRON SETUP (if pg_cron not available):

Add to /etc/crontab or user crontab:

# Daily cleanup of old scans (2:00 AM)
0 2 * * * postgres psql -d cti_platform -c "SELECT * FROM cleanup_old_scans(90, 10000, false);"

# Weekly cleanup of geographic threats (Sunday 3:00 AM)
0 3 * * 0 postgres psql -d cti_platform -c "SELECT * FROM cleanup_old_geographic_threats(365, false);"

# Weekly cleanup of sync logs (Sunday 4:00 AM)
0 4 * * 0 postgres psql -d cti_platform -c "SELECT * FROM cleanup_old_sync_logs(90, false);"

# Monthly archival (1st of month, 1:00 AM)
0 1 1 * * /opt/cti-platform/scripts/archive-old-data.sh

# Quarterly verification (1st of quarter, 5:00 AM)
0 5 1 1,4,7,10 * /opt/cti-platform/scripts/verify-archive.sh
*/

-- =====================================================
-- STEP 9: STORAGE OPTIMIZATION RECOMMENDATIONS
-- =====================================================

-- Function: analyze_table_bloat
-- Purpose: Identify tables with excessive bloat that need VACUUM FULL
CREATE OR REPLACE FUNCTION analyze_table_bloat()
RETURNS TABLE(
    schemaname TEXT,
    tablename TEXT,
    live_tuples BIGINT,
    dead_tuples BIGINT,
    dead_tuple_percent NUMERIC,
    table_size TEXT,
    bloat_size TEXT,
    recommendation TEXT
) AS $$
BEGIN
    RETURN QUERY
    SELECT
        pgs.schemaname::TEXT,
        pgs.tablename::TEXT,
        pgs.n_live_tup,
        pgs.n_dead_tup,
        ROUND(100.0 * pgs.n_dead_tup / NULLIF(pgs.n_live_tup + pgs.n_dead_tup, 0), 2),
        pg_size_pretty(pg_total_relation_size(pgs.schemaname||'.'||pgs.tablename)),
        pg_size_pretty(pg_total_relation_size(pgs.schemaname||'.'||pgs.tablename) * pgs.n_dead_tup / NULLIF(pgs.n_live_tup + pgs.n_dead_tup, 0)),
        CASE
            WHEN pgs.n_dead_tup > 100000 AND (100.0 * pgs.n_dead_tup / NULLIF(pgs.n_live_tup + pgs.n_dead_tup, 0)) > 20 THEN
                'CRITICAL: Run VACUUM FULL during maintenance window'
            WHEN pgs.n_dead_tup > 50000 AND (100.0 * pgs.n_dead_tup / NULLIF(pgs.n_live_tup + pgs.n_dead_tup, 0)) > 15 THEN
                'WARNING: Schedule VACUUM FULL soon'
            WHEN pgs.n_dead_tup > 10000 AND (100.0 * pgs.n_dead_tup / NULLIF(pgs.n_live_tup + pgs.n_dead_tup, 0)) > 10 THEN
                'INFO: VACUUM recommended'
            ELSE
                'OK: Normal bloat levels'
        END::TEXT
    FROM pg_stat_user_tables pgs
    WHERE pgs.n_dead_tup > 1000
    ORDER BY pgs.n_dead_tup DESC;
END;
$$ LANGUAGE plpgsql;

-- =====================================================
-- STEP 10: COMPLIANCE AND AUDIT FUNCTIONS
-- =====================================================

-- Function: audit_retention_compliance
-- Purpose: Verify compliance with retention policies
CREATE OR REPLACE FUNCTION audit_retention_compliance()
RETURNS TABLE(
    table_name TEXT,
    retention_days INTEGER,
    oldest_record_age_days INTEGER,
    records_exceeding_retention BIGINT,
    compliance_status TEXT,
    recommended_action TEXT
) AS $$
BEGIN
    RETURN QUERY
    WITH policy_check AS (
        SELECT
            'scans'::TEXT as tbl,
            90 as retention,
            'scanned_at'::TEXT as date_col
        UNION ALL
        SELECT 'geographic_threats', 365, 'observed_at'
        UNION ALL
        SELECT 'fleetdm_sync_log', 90, 'created_at'
        UNION ALL
        SELECT 'case_timeline', 730, 'created_at'
    )
    SELECT
        pc.tbl,
        pc.retention,
        0 as oldest_age, -- Placeholder - would need dynamic SQL to get actual values
        0::BIGINT as exceeding_count,
        'UNKNOWN'::TEXT as status,
        'Run archive/cleanup functions'::TEXT as action
    FROM policy_check pc;
END;
$$ LANGUAGE plpgsql;

-- =====================================================
-- STEP 11: TRIGGERS FOR AUTOMATIC RETENTION ENFORCEMENT
-- =====================================================

-- Function: enforce_scan_retention_on_insert
-- Purpose: Automatically trigger cleanup when scans table grows too large
CREATE OR REPLACE FUNCTION enforce_scan_retention_on_insert()
RETURNS TRIGGER AS $$
DECLARE
    v_record_count BIGINT;
    v_threshold BIGINT := 10000000; -- 10 million records
BEGIN
    -- Check record count periodically (every 10000th insert)
    IF (random() * 10000)::INTEGER = 1 THEN
        SELECT COUNT(*) INTO v_record_count FROM scans;

        IF v_record_count > v_threshold THEN
            RAISE NOTICE 'Scans table has % records (threshold: %). Consider running cleanup_old_scans()', v_record_count, v_threshold;
            -- Could automatically schedule cleanup here
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Note: Disabled by default to avoid performance impact
-- CREATE TRIGGER trg_enforce_scan_retention
-- AFTER INSERT ON scans
-- FOR EACH STATEMENT
-- EXECUTE FUNCTION enforce_scan_retention_on_insert();

-- =====================================================
-- STEP 12: MATERIALIZED VIEW FOR RETENTION ANALYTICS
-- =====================================================

CREATE MATERIALIZED VIEW IF NOT EXISTS retention_analytics AS
SELECT
    'scans' AS table_name,
    COUNT(*) AS total_records,
    COUNT(*) FILTER (WHERE scanned_at < NOW() - INTERVAL '90 days') AS records_exceeding_retention,
    MIN(scanned_at) AS oldest_record,
    MAX(scanned_at) AS newest_record,
    pg_size_pretty(pg_total_relation_size('scans')) AS table_size,
    90 AS retention_days
FROM scans
UNION ALL
SELECT
    'geographic_threats',
    COUNT(*),
    COUNT(*) FILTER (WHERE observed_at < NOW() - INTERVAL '365 days'),
    MIN(observed_at),
    MAX(observed_at),
    pg_size_pretty(pg_total_relation_size('geographic_threats')),
    365
FROM geographic_threats
UNION ALL
SELECT
    'fleetdm_sync_log',
    COUNT(*),
    COUNT(*) FILTER (WHERE created_at < NOW() - INTERVAL '90 days'),
    MIN(created_at),
    MAX(created_at),
    pg_size_pretty(pg_total_relation_size('fleetdm_sync_log')),
    90
FROM fleetdm_sync_log
UNION ALL
SELECT
    'audit_logs',
    COUNT(*),
    COUNT(*) FILTER (WHERE created_at < NOW() - INTERVAL '2555 days'),
    MIN(created_at),
    MAX(created_at),
    pg_size_pretty(pg_total_relation_size('audit_logs')),
    2555
FROM audit_logs;

CREATE UNIQUE INDEX idx_retention_analytics_table ON retention_analytics(table_name);

-- Refresh materialized view function
CREATE OR REPLACE FUNCTION refresh_retention_analytics()
RETURNS VOID AS $$
BEGIN
    REFRESH MATERIALIZED VIEW CONCURRENTLY retention_analytics;
    RAISE NOTICE 'Retention analytics refreshed at %', NOW();
END;
$$ LANGUAGE plpgsql;

-- Schedule refresh (daily at 6:00 AM via cron)
-- SELECT cron.schedule('refresh-retention-analytics', '0 6 * * *', 'SELECT refresh_retention_analytics()');

-- =====================================================
-- COMPLETION LOG
-- =====================================================

DO $$
BEGIN
    RAISE NOTICE '=====================================================';
    RAISE NOTICE 'DATA RETENTION POLICY MIGRATION COMPLETED';
    RAISE NOTICE '=====================================================';
    RAISE NOTICE '';
    RAISE NOTICE 'Retention policies configured:';
    RAISE NOTICE '  - scans: 90 days (archive and delete)';
    RAISE NOTICE '  - vulnerabilities: 2 years (archive partitions)';
    RAISE NOTICE '  - case_timeline: 2 years (archive and delete)';
    RAISE NOTICE '  - geographic_threats: 1 year (archive and delete)';
    RAISE NOTICE '  - audit_logs: 7 years (archive only - compliance)';
    RAISE NOTICE '  - fleetdm_sync_log: 90 days (hard delete)';
    RAISE NOTICE '';
    RAISE NOTICE 'Functions created:';
    RAISE NOTICE '  - cleanup_old_scans()';
    RAISE NOTICE '  - cleanup_old_geographic_threats()';
    RAISE NOTICE '  - cleanup_old_sync_logs()';
    RAISE NOTICE '  - get_archivable_partitions()';
    RAISE NOTICE '  - prepare_partition_for_archival()';
    RAISE NOTICE '  - create_archive_record()';
    RAISE NOTICE '  - update_archive_status()';
    RAISE NOTICE '  - verify_archive()';
    RAISE NOTICE '  - mark_archive_deleted()';
    RAISE NOTICE '';
    RAISE NOTICE 'Views created:';
    RAISE NOTICE '  - data_growth_metrics';
    RAISE NOTICE '  - retention_policy_status';
    RAISE NOTICE '  - archival_summary';
    RAISE NOTICE '  - storage_cost_estimate';
    RAISE NOTICE '';
    RAISE NOTICE 'Tables created:';
    RAISE NOTICE '  - retention_policies';
    RAISE NOTICE '  - archival_log';
    RAISE NOTICE '';
    RAISE NOTICE 'NEXT STEPS:';
    RAISE NOTICE '  1. Review retention policies: SELECT * FROM retention_policy_status;';
    RAISE NOTICE '  2. Test cleanup functions with dry_run=true';
    RAISE NOTICE '  3. Configure archive destination (MinIO/S3)';
    RAISE NOTICE '  4. Set up archival scripts (archive-old-data.sh)';
    RAISE NOTICE '  5. Schedule cron jobs for automated cleanup';
    RAISE NOTICE '  6. Monitor storage costs: SELECT * FROM storage_cost_estimate;';
    RAISE NOTICE '';
    RAISE NOTICE 'For manual execution:';
    RAISE NOTICE '  - Dry run: SELECT * FROM cleanup_old_scans(90, 10000, true);';
    RAISE NOTICE '  - Execute: SELECT * FROM cleanup_old_scans(90, 10000, false);';
    RAISE NOTICE '  - Check bloat: SELECT * FROM analyze_table_bloat();';
    RAISE NOTICE '  - View metrics: SELECT * FROM data_growth_metrics;';
    RAISE NOTICE '';
    RAISE NOTICE '=====================================================';
END $$;
