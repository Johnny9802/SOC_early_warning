-- =====================================================
-- CTI PLATFORM - RETENTION & ARCHIVAL MONITORING QUERIES
-- Version: 1.0
-- Date: 2025-10-26
-- =====================================================

\echo '====================================================================='
\echo 'CTI Platform - Data Retention & Archival Monitoring'
\echo '====================================================================='
\echo ''

-- =====================================================
-- 1. RETENTION POLICY STATUS
-- =====================================================

\echo '1. Retention Policy Status'
\echo '---------------------------------------------------------------------'

SELECT
    table_name,
    retention_days,
    ROUND(retention_days::NUMERIC / 365, 1) AS retention_years,
    policy_type,
    archive_enabled,
    last_executed_at,
    AGE(NOW(), last_executed_at) AS time_since_execution,
    last_records_archived,
    last_records_deleted,
    CASE
        WHEN last_executed_at IS NULL THEN 'NEVER RUN'
        WHEN AGE(NOW(), last_executed_at) > (retention_days / 4.0 || ' days')::INTERVAL THEN 'OVERDUE'
        ELSE 'OK'
    END AS status,
    enabled
FROM retention_policies
ORDER BY enabled DESC, last_executed_at ASC NULLS FIRST;

\echo ''

-- =====================================================
-- 2. DATABASE GROWTH METRICS
-- =====================================================

\echo '2. Database Growth Metrics (Top 10 Tables)'
\echo '---------------------------------------------------------------------'

SELECT
    tablename,
    total_size,
    table_size,
    indexes_size,
    row_count_estimate AS rows,
    dead_rows,
    dead_row_percent || '%' AS bloat_pct,
    last_vacuum,
    last_autovacuum
FROM data_growth_metrics
LIMIT 10;

\echo ''

-- =====================================================
-- 3. ARCHIVAL SUMMARY
-- =====================================================

\echo '3. Archival Summary by Table'
\echo '---------------------------------------------------------------------'

SELECT
    table_name,
    total_archives,
    verified_archives,
    failed_archives,
    total_records_archived,
    total_original_size,
    total_compressed_size,
    avg_compression_ratio || ':1' AS compression_ratio,
    last_archive_date,
    archives_with_deleted_data
FROM archival_summary
ORDER BY total_records_archived DESC;

\echo ''

-- =====================================================
-- 4. RECENT ARCHIVAL OPERATIONS
-- =====================================================

\echo '4. Recent Archival Operations (Last 7 Days)'
\echo '---------------------------------------------------------------------'

SELECT
    archive_id,
    table_name,
    partition_name,
    archive_type,
    records_archived,
    pg_size_pretty(compressed_size_bytes) AS archive_size,
    ROUND(compression_ratio, 2) || ':1' AS compression,
    status,
    deletion_status,
    EXTRACT(EPOCH FROM (completed_at - started_at))::INTEGER AS duration_sec,
    created_at
FROM archival_log
WHERE created_at > NOW() - INTERVAL '7 days'
ORDER BY created_at DESC
LIMIT 20;

\echo ''

-- =====================================================
-- 5. FAILED ARCHIVES
-- =====================================================

\echo '5. Failed Archives (Last 30 Days)'
\echo '---------------------------------------------------------------------'

SELECT
    archive_id,
    table_name,
    partition_name,
    status,
    error_message,
    notes,
    created_at,
    AGE(NOW(), created_at) AS age
FROM archival_log
WHERE (status = 'failed' OR notes LIKE '%failed%')
AND created_at > NOW() - INTERVAL '30 days'
ORDER BY created_at DESC
LIMIT 10;

\echo ''

-- =====================================================
-- 6. STORAGE COST ESTIMATE
-- =====================================================

\echo '6. Storage Cost Estimate (Tables > 100MB)'
\echo '---------------------------------------------------------------------'

SELECT
    tablename,
    current_size,
    ROUND(size_gb, 2) AS size_gb,
    row_count,
    monthly_cost_ssd_usd AS current_monthly,
    monthly_cost_glacier_usd AS archived_monthly,
    monthly_savings_usd AS monthly_savings,
    annual_savings_usd AS annual_savings
FROM storage_cost_estimate
ORDER BY annual_savings_usd DESC
LIMIT 15;

\echo ''

-- =====================================================
-- 7. TABLE BLOAT ANALYSIS
-- =====================================================

\echo '7. Table Bloat Analysis'
\echo '---------------------------------------------------------------------'

SELECT
    tablename,
    live_tuples,
    dead_tuples,
    dead_tuple_percent || '%' AS bloat_pct,
    table_size,
    bloat_size,
    recommendation
FROM analyze_table_bloat()
ORDER BY dead_tuples DESC
LIMIT 10;

\echo ''

-- =====================================================
-- 8. RETENTION ANALYTICS
-- =====================================================

\echo '8. Retention Analytics (Materialized View)'
\echo '---------------------------------------------------------------------'

SELECT
    table_name,
    total_records,
    records_exceeding_retention,
    ROUND(100.0 * records_exceeding_retention / NULLIF(total_records, 0), 2) || '%' AS exceeding_pct,
    oldest_record,
    newest_record,
    table_size,
    retention_days
FROM retention_analytics
ORDER BY records_exceeding_retention DESC;

\echo ''

-- =====================================================
-- 9. PARTITION STATUS
-- =====================================================

\echo '9. Partition Status - Vulnerabilities'
\echo '---------------------------------------------------------------------'

SELECT * FROM list_partitions('vulnerabilities');

\echo ''
\echo '10. Partition Status - Scans'
\echo '---------------------------------------------------------------------'

SELECT * FROM list_partitions('scans');

\echo ''

-- =====================================================
-- 11. ARCHIVABLE PARTITIONS
-- =====================================================

\echo '11. Archivable Partitions (Vulnerabilities - 2 years)'
\echo '---------------------------------------------------------------------'

SELECT
    partition_name,
    row_count,
    pg_size_pretty(table_size_bytes) AS partition_size,
    eligible_for_archival
FROM get_archivable_partitions('vulnerabilities', 730)
WHERE eligible_for_archival = true;

\echo ''
\echo '12. Archivable Partitions (Scans - 90 days)'
\echo '---------------------------------------------------------------------'

SELECT
    partition_name,
    row_count,
    pg_size_pretty(table_size_bytes) AS partition_size,
    eligible_for_archival
FROM get_archivable_partitions('scans', 90)
WHERE eligible_for_archival = true;

\echo ''

-- =====================================================
-- 13. ARCHIVE VERIFICATION STATUS
-- =====================================================

\echo '13. Archive Verification Status'
\echo '---------------------------------------------------------------------'

SELECT
    status,
    COUNT(*) AS count,
    pg_size_pretty(SUM(compressed_size_bytes)) AS total_size,
    MIN(created_at) AS oldest,
    MAX(created_at) AS newest
FROM archival_log
GROUP BY status
ORDER BY
    CASE status
        WHEN 'verified' THEN 1
        WHEN 'completed' THEN 2
        WHEN 'in_progress' THEN 3
        WHEN 'pending' THEN 4
        WHEN 'failed' THEN 5
        ELSE 6
    END;

\echo ''

-- =====================================================
-- 14. DAILY ARCHIVAL STATISTICS (Last 30 Days)
-- =====================================================

\echo '14. Daily Archival Statistics (Last 30 Days)'
\echo '---------------------------------------------------------------------'

SELECT
    DATE_TRUNC('day', created_at)::DATE AS archive_date,
    COUNT(*) AS total,
    COUNT(*) FILTER (WHERE status = 'verified') AS verified,
    COUNT(*) FILTER (WHERE status = 'failed') AS failed,
    SUM(records_archived) AS total_records,
    pg_size_pretty(SUM(compressed_size_bytes)) AS total_size,
    ROUND(AVG(compression_ratio), 2) || ':1' AS avg_compression
FROM archival_log
WHERE created_at > NOW() - INTERVAL '30 days'
GROUP BY DATE_TRUNC('day', created_at)
ORDER BY archive_date DESC
LIMIT 30;

\echo ''

-- =====================================================
-- 15. AUDIT LOGS RETENTION COMPLIANCE
-- =====================================================

\echo '15. Audit Logs Retention (7 Years / 2555 Days)'
\echo '---------------------------------------------------------------------'

SELECT
    COUNT(*) AS total_audit_logs,
    MIN(created_at) AS oldest_log,
    MAX(created_at) AS newest_log,
    AGE(NOW(), MIN(created_at)) AS oldest_age,
    COUNT(*) FILTER (WHERE created_at < NOW() - INTERVAL '2555 days') AS exceeding_retention,
    pg_size_pretty(pg_total_relation_size('audit_logs')) AS table_size
FROM audit_logs;

\echo ''

-- =====================================================
-- 16. SCANS RETENTION COMPLIANCE (90 Days)
-- =====================================================

\echo '16. Scans Retention (90 Days)'
\echo '---------------------------------------------------------------------'

SELECT
    COUNT(*) AS total_scans,
    COUNT(*) FILTER (WHERE scanned_at < NOW() - INTERVAL '90 days') AS exceeding_retention,
    ROUND(100.0 * COUNT(*) FILTER (WHERE scanned_at < NOW() - INTERVAL '90 days') / NULLIF(COUNT(*), 0), 2) || '%' AS exceeding_pct,
    MIN(scanned_at) AS oldest_scan,
    MAX(scanned_at) AS newest_scan,
    pg_size_pretty(pg_total_relation_size('scans')) AS table_size
FROM scans;

\echo ''

-- =====================================================
-- 17. S3 ARCHIVE INVENTORY
-- =====================================================

\echo '17. S3 Archive Inventory'
\echo '---------------------------------------------------------------------'

SELECT
    SUBSTRING(archive_path FROM 's3://([^/]+)/') AS s3_bucket,
    table_name,
    COUNT(*) AS archive_count,
    pg_size_pretty(SUM(compressed_size_bytes)) AS total_size,
    MAX(created_at) AS latest_archive
FROM archival_log
WHERE archive_path LIKE 's3://%'
AND status = 'verified'
GROUP BY SUBSTRING(archive_path FROM 's3://([^/]+)/'), table_name
ORDER BY table_name;

\echo ''

-- =====================================================
-- 18. MONTHLY COST SUMMARY
-- =====================================================

\echo '18. Monthly Storage Cost Summary'
\echo '---------------------------------------------------------------------'

WITH costs AS (
    SELECT
        SUM(monthly_cost_ssd_usd) AS current_ssd,
        SUM(monthly_cost_glacier_usd) AS potential_glacier,
        SUM(monthly_savings_usd) AS potential_savings
    FROM storage_cost_estimate
)
SELECT
    ROUND(current_ssd, 2) AS current_monthly_cost_usd,
    ROUND(potential_glacier, 2) AS with_archival_usd,
    ROUND(potential_savings, 2) AS monthly_savings_usd,
    ROUND(potential_savings * 12, 2) AS annual_savings_usd,
    ROUND(100.0 * potential_savings / NULLIF(current_ssd, 0), 1) || '%' AS savings_percentage
FROM costs;

\echo ''

-- =====================================================
-- 19. VACUUM RECOMMENDATIONS
-- =====================================================

\echo '19. VACUUM Recommendations'
\echo '---------------------------------------------------------------------'

SELECT
    schemaname || '.' || tablename AS table_name,
    n_live_tup AS live_tuples,
    n_dead_tup AS dead_tuples,
    ROUND(100.0 * n_dead_tup / NULLIF(n_live_tup + n_dead_tup, 0), 2) AS dead_pct,
    last_vacuum,
    last_autovacuum,
    CASE
        WHEN n_dead_tup > 100000 AND (100.0 * n_dead_tup / NULLIF(n_live_tup + n_dead_tup, 0)) > 20 THEN
            'CRITICAL: VACUUM FULL needed'
        WHEN n_dead_tup > 50000 AND (100.0 * n_dead_tup / NULLIF(n_live_tup + n_dead_tup, 0)) > 15 THEN
            'WARNING: Schedule VACUUM FULL'
        WHEN n_dead_tup > 10000 AND (100.0 * n_dead_tup / NULLIF(n_live_tup + n_dead_tup, 0)) > 10 THEN
            'INFO: VACUUM recommended'
        ELSE
            'OK'
    END AS recommendation
FROM pg_stat_user_tables
WHERE n_dead_tup > 1000
ORDER BY n_dead_tup DESC
LIMIT 10;

\echo ''

-- =====================================================
-- 20. SYSTEM HEALTH CHECK
-- =====================================================

\echo '20. System Health Check'
\echo '---------------------------------------------------------------------'

SELECT
    'Database Size' AS metric,
    pg_size_pretty(pg_database_size(current_database())) AS value,
    'Total database size' AS description
UNION ALL
SELECT
    'Active Retention Policies',
    COUNT(*)::TEXT,
    'Number of enabled policies'
FROM retention_policies WHERE enabled = true
UNION ALL
SELECT
    'Total Archives',
    COUNT(*)::TEXT,
    'All archival operations'
FROM archival_log
UNION ALL
SELECT
    'Verified Archives',
    COUNT(*)::TEXT,
    'Successfully verified archives'
FROM archival_log WHERE status = 'verified'
UNION ALL
SELECT
    'Failed Archives (Last 7d)',
    COUNT(*)::TEXT,
    'Failed in last 7 days'
FROM archival_log
WHERE status = 'failed'
AND created_at > NOW() - INTERVAL '7 days'
UNION ALL
SELECT
    'Overdue Policies',
    COUNT(*)::TEXT,
    'Policies not executed recently'
FROM retention_policy_status
WHERE execution_overdue = true
UNION ALL
SELECT
    'Tables with Bloat',
    COUNT(*)::TEXT,
    'Tables needing VACUUM'
FROM analyze_table_bloat()
WHERE recommendation LIKE '%VACUUM%';

\echo ''
\echo '====================================================================='
\echo 'End of Monitoring Report'
\echo 'Generated at: ' || NOW()::TEXT
\echo '====================================================================='
