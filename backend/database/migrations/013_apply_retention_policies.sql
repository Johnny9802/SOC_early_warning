-- =====================================================
-- APPLY DATA RETENTION POLICIES
-- Migration: 013
-- Date: 2025-10-30
-- Description: Apply and activate data retention policies from migration 011
-- =====================================================

-- This migration applies the retention policy framework and executes initial cleanup
-- Prerequisites: Migration 011 (retention_policy.sql) must exist but not be executed yet

BEGIN;

-- =====================================================
-- STEP 1: SOURCE AND APPLY RETENTION POLICY FRAMEWORK
-- =====================================================

-- Check if retention_policies table already exists
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM information_schema.tables
                   WHERE table_schema = 'public'
                   AND table_name = 'retention_policies') THEN

        -- Execute migration 011 to create retention framework
        \i /Users/giovannino/Desktop/test_finale/cti-platform/backend/database/migrations/011_retention_policy.sql

        RAISE NOTICE '✅ Retention policy framework created successfully';
    ELSE
        RAISE NOTICE '⚠️  Retention policy framework already exists, skipping creation';
    END IF;
END $$;

-- =====================================================
-- STEP 2: VERIFY RETENTION POLICIES ARE CONFIGURED
-- =====================================================

DO $$
DECLARE
    policy_count INTEGER;
BEGIN
    SELECT COUNT(*) INTO policy_count FROM retention_policies WHERE enabled = true;

    IF policy_count = 0 THEN
        RAISE EXCEPTION 'No retention policies configured. Please check migration 011.';
    END IF;

    RAISE NOTICE '✅ Found % active retention policies', policy_count;
END $$;

-- =====================================================
-- STEP 3: DISPLAY CURRENT RETENTION POLICY STATUS
-- =====================================================

SELECT
    table_name,
    retention_days,
    policy_type,
    archive_enabled,
    enabled,
    notes
FROM retention_policies
ORDER BY enabled DESC, retention_days ASC;

-- =====================================================
-- STEP 4: RUN DRY-RUN CLEANUP TO ASSESS IMPACT
-- =====================================================

-- Check scans table cleanup impact
DO $$
DECLARE
    dry_run_result RECORD;
BEGIN
    RAISE NOTICE '========================================';
    RAISE NOTICE 'DRY RUN: Assessing cleanup impact';
    RAISE NOTICE '========================================';

    -- Assess scans cleanup
    FOR dry_run_result IN
        SELECT * FROM cleanup_old_scans(90, 10000, true)
    LOOP
        RAISE NOTICE 'SCANS: Would delete % records, free % bytes',
            dry_run_result.deleted_count,
            dry_run_result.total_size_freed_bytes;
    END LOOP;

    -- Assess geographic threats cleanup
    FOR dry_run_result IN
        SELECT * FROM cleanup_old_geographic_threats(365, true)
    LOOP
        RAISE NOTICE 'GEOGRAPHIC_THREATS: Would delete % records',
            dry_run_result.deleted_count;
    END LOOP;

    -- Assess sync logs cleanup
    FOR dry_run_result IN
        SELECT * FROM cleanup_old_sync_logs(90, true)
    LOOP
        RAISE NOTICE 'FLEETDM_SYNC_LOG: Would delete % records',
            dry_run_result.deleted_count;
    END LOOP;
END $$;

-- =====================================================
-- STEP 5: OPTIONAL - EXECUTE ACTUAL CLEANUP
-- =====================================================
-- UNCOMMENT THE FOLLOWING SECTION TO EXECUTE REAL CLEANUP
-- WARNING: This will permanently delete data older than retention period

/*
DO $$
DECLARE
    cleanup_result RECORD;
BEGIN
    RAISE NOTICE '========================================';
    RAISE NOTICE 'EXECUTING: Real data cleanup';
    RAISE NOTICE '========================================';

    -- Execute scans cleanup
    FOR cleanup_result IN
        SELECT * FROM cleanup_old_scans(90, 10000, false)
    LOOP
        RAISE NOTICE '✅ SCANS: Deleted % records, freed % bytes in %ms',
            cleanup_result.deleted_count,
            cleanup_result.total_size_freed_bytes,
            cleanup_result.execution_time_ms;
    END LOOP;

    -- Execute geographic threats cleanup
    FOR cleanup_result IN
        SELECT * FROM cleanup_old_geographic_threats(365, false)
    LOOP
        RAISE NOTICE '✅ GEOGRAPHIC_THREATS: Deleted % records',
            cleanup_result.deleted_count;
    END LOOP;

    -- Execute sync logs cleanup
    FOR cleanup_result IN
        SELECT * FROM cleanup_old_sync_logs(90, false)
    LOOP
        RAISE NOTICE '✅ FLEETDM_SYNC_LOG: Deleted % records',
            cleanup_result.deleted_count;
    END LOOP;
END $$;
*/

-- =====================================================
-- STEP 6: CREATE SCHEDULED CLEANUP CRON JOBS
-- =====================================================

-- Check if pg_cron extension is available
DO $$
BEGIN
    -- Try to create pg_cron extension (requires superuser)
    BEGIN
        CREATE EXTENSION IF NOT EXISTS pg_cron;
        RAISE NOTICE '✅ pg_cron extension enabled';

        -- Schedule daily cleanup of old scans (2:00 AM)
        PERFORM cron.schedule(
            'cleanup-old-scans',
            '0 2 * * *',
            'SELECT * FROM cleanup_old_scans(90, 10000, false)'
        );

        -- Schedule weekly cleanup of geographic threats (Sundays 3:00 AM)
        PERFORM cron.schedule(
            'cleanup-old-geo-threats',
            '0 3 * * 0',
            'SELECT * FROM cleanup_old_geographic_threats(365, false)'
        );

        -- Schedule weekly cleanup of sync logs (Sundays 4:00 AM)
        PERFORM cron.schedule(
            'cleanup-old-sync-logs',
            '0 4 * * 0',
            'SELECT * FROM cleanup_old_sync_logs(90, false)'
        );

        RAISE NOTICE '✅ Scheduled cleanup jobs created';

    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE '⚠️  pg_cron extension requires superuser privileges';
        RAISE NOTICE '⚠️  Please configure external cron jobs instead';
        RAISE NOTICE '';
        RAISE NOTICE 'Add to crontab:';
        RAISE NOTICE '0 2 * * * docker exec cti-postgres psql -U cti_user -d cti_platform -c "SELECT * FROM cleanup_old_scans(90, 10000, false);"';
        RAISE NOTICE '0 3 * * 0 docker exec cti-postgres psql -U cti_user -d cti_platform -c "SELECT * FROM cleanup_old_geographic_threats(365, false);"';
        RAISE NOTICE '0 4 * * 0 docker exec cti-postgres psql -U cti_user -d cti_platform -c "SELECT * FROM cleanup_old_sync_logs(90, false);"';
    WHEN OTHERS THEN
        RAISE NOTICE '⚠️  Could not enable pg_cron: %', SQLERRM;
    END;
END $$;

-- =====================================================
-- STEP 7: CREATE MONITORING VIEW FOR RETENTION METRICS
-- =====================================================

-- Drop existing view if it exists
DROP VIEW IF EXISTS retention_health_dashboard CASCADE;

CREATE VIEW retention_health_dashboard AS
WITH table_metrics AS (
    SELECT
        'vulnerabilities' as table_name,
        COUNT(*) as total_records,
        pg_size_pretty(pg_total_relation_size('vulnerabilities')) as table_size,
        pg_total_relation_size('vulnerabilities') as size_bytes,
        730 as retention_days,
        MIN(created_at) as oldest_record,
        MAX(created_at) as newest_record,
        COUNT(*) FILTER (WHERE created_at < NOW() - INTERVAL '730 days') as records_exceeding_retention
    FROM vulnerabilities

    UNION ALL

    SELECT
        'scans',
        COUNT(*),
        pg_size_pretty(pg_total_relation_size('scans')),
        pg_total_relation_size('scans'),
        90,
        MIN(scanned_at),
        MAX(scanned_at),
        COUNT(*) FILTER (WHERE scanned_at < NOW() - INTERVAL '90 days')
    FROM scans

    UNION ALL

    SELECT
        'geographic_threats',
        COUNT(*),
        pg_size_pretty(pg_total_relation_size('geographic_threats')),
        pg_total_relation_size('geographic_threats'),
        365,
        MIN(observed_at),
        MAX(observed_at),
        COUNT(*) FILTER (WHERE observed_at < NOW() - INTERVAL '365 days')
    FROM geographic_threats

    UNION ALL

    SELECT
        'audit_logs',
        COUNT(*),
        pg_size_pretty(pg_total_relation_size('audit_logs')),
        pg_total_relation_size('audit_logs'),
        2555,
        MIN(created_at),
        MAX(created_at),
        COUNT(*) FILTER (WHERE created_at < NOW() - INTERVAL '2555 days')
    FROM audit_logs
)
SELECT
    tm.table_name,
    tm.total_records,
    tm.table_size,
    tm.retention_days,
    tm.oldest_record,
    tm.newest_record,
    tm.records_exceeding_retention,
    ROUND(100.0 * tm.records_exceeding_retention / NULLIF(tm.total_records, 0), 2) as pct_exceeding_retention,
    CASE
        WHEN tm.records_exceeding_retention > tm.total_records * 0.2 THEN 'CRITICAL: >20% records exceed retention'
        WHEN tm.records_exceeding_retention > tm.total_records * 0.1 THEN 'WARNING: >10% records exceed retention'
        WHEN tm.records_exceeding_retention > 0 THEN 'INFO: Cleanup recommended'
        ELSE 'OK: Within retention policy'
    END as health_status
FROM table_metrics tm
ORDER BY tm.records_exceeding_retention DESC;

COMMENT ON VIEW retention_health_dashboard IS
    'Monitoring dashboard for data retention policy compliance and health';

-- =====================================================
-- STEP 8: GRANT NECESSARY PERMISSIONS
-- =====================================================

-- Grant execute permissions on cleanup functions
GRANT EXECUTE ON FUNCTION cleanup_old_scans(INTEGER, INTEGER, BOOLEAN) TO cti_user;
GRANT EXECUTE ON FUNCTION cleanup_old_geographic_threats(INTEGER, BOOLEAN) TO cti_user;
GRANT EXECUTE ON FUNCTION cleanup_old_sync_logs(INTEGER, BOOLEAN) TO cti_user;

-- Grant read access to retention monitoring views
GRANT SELECT ON retention_health_dashboard TO cti_user;
GRANT SELECT ON retention_policies TO cti_user;
GRANT SELECT ON archival_log TO cti_user;

-- =====================================================
-- STEP 9: FINAL VERIFICATION AND SUMMARY
-- =====================================================

DO $$
DECLARE
    total_db_size_bytes BIGINT;
    total_db_size_pretty TEXT;
    vuln_count BIGINT;
    oldest_cve TIMESTAMP WITH TIME ZONE;
    newest_cve TIMESTAMP WITH TIME ZONE;
BEGIN
    -- Get database metrics
    SELECT pg_database_size('cti_platform') INTO total_db_size_bytes;
    SELECT pg_size_pretty(pg_database_size('cti_platform')) INTO total_db_size_pretty;

    -- Get CVE metrics
    SELECT COUNT(*), MIN(published_at), MAX(published_at)
    INTO vuln_count, oldest_cve, newest_cve
    FROM vulnerabilities;

    RAISE NOTICE '=====================================================';
    RAISE NOTICE 'RETENTION POLICY MIGRATION COMPLETED';
    RAISE NOTICE '=====================================================';
    RAISE NOTICE '';
    RAISE NOTICE 'DATABASE OVERVIEW:';
    RAISE NOTICE '  - Total Database Size: %', total_db_size_pretty;
    RAISE NOTICE '  - Total CVE Records: %', vuln_count;
    RAISE NOTICE '  - CVE Date Range: % to %', oldest_cve, newest_cve;
    RAISE NOTICE '';
    RAISE NOTICE 'RETENTION POLICIES ACTIVE:';
    RAISE NOTICE '  - scans: 90 days (archive and delete)';
    RAISE NOTICE '  - vulnerabilities: 730 days / 2 years (archive partitions)';
    RAISE NOTICE '  - geographic_threats: 365 days / 1 year (archive and delete)';
    RAISE NOTICE '  - audit_logs: 2555 days / 7 years (compliance - archive only)';
    RAISE NOTICE '  - fleetdm_sync_log: 90 days (hard delete)';
    RAISE NOTICE '';
    RAISE NOTICE 'MONITORING:';
    RAISE NOTICE '  - View health status: SELECT * FROM retention_health_dashboard;';
    RAISE NOTICE '  - View policies: SELECT * FROM retention_policies;';
    RAISE NOTICE '  - View archival log: SELECT * FROM archival_log;';
    RAISE NOTICE '';
    RAISE NOTICE 'MANUAL CLEANUP COMMANDS:';
    RAISE NOTICE '  - Dry run scans: SELECT * FROM cleanup_old_scans(90, 10000, true);';
    RAISE NOTICE '  - Execute scans: SELECT * FROM cleanup_old_scans(90, 10000, false);';
    RAISE NOTICE '  - Check bloat: SELECT * FROM analyze_table_bloat();';
    RAISE NOTICE '';
    RAISE NOTICE '⚠️  IMPORTANT: Review and uncomment STEP 5 to execute actual cleanup';
    RAISE NOTICE '=====================================================';
END $$;

COMMIT;

-- =====================================================
-- ROLLBACK INSTRUCTIONS
-- =====================================================
/*
To rollback this migration:

BEGIN;

-- Drop monitoring views
DROP VIEW IF EXISTS retention_health_dashboard CASCADE;

-- Remove cron jobs (if pg_cron was enabled)
SELECT cron.unschedule('cleanup-old-scans');
SELECT cron.unschedule('cleanup-old-geo-threats');
SELECT cron.unschedule('cleanup-old-sync-logs');

-- Drop retention policy tables and functions
DROP TABLE IF EXISTS retention_policies CASCADE;
DROP TABLE IF EXISTS archival_log CASCADE;
DROP FUNCTION IF EXISTS cleanup_old_scans(INTEGER, INTEGER, BOOLEAN) CASCADE;
DROP FUNCTION IF EXISTS cleanup_old_geographic_threats(INTEGER, BOOLEAN) CASCADE;
DROP FUNCTION IF EXISTS cleanup_old_sync_logs(INTEGER, BOOLEAN) CASCADE;

COMMIT;
*/
