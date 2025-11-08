-- =====================================================
-- DATABASE PERFORMANCE OPTIMIZATION MIGRATION
-- Version: 003
-- Date: 2025-10-13
-- Description: Optimize CVE queries and add missing indexes
-- =====================================================

-- =====================================================
-- CRITICAL: Year-Based Query Optimization
-- =====================================================

-- Add functional index for year extraction from published_at
-- This eliminates sequential scans for year-based queries
-- Expected improvement: 21.7ms → 5ms for year filters
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_published_year
ON vulnerabilities (EXTRACT(YEAR FROM published_at));

-- Add composite index for year + severity (most common query pattern)
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_year_severity
ON vulnerabilities (EXTRACT(YEAR FROM published_at), severity);

-- Add composite index for year + published date (for sorting)
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_year_published
ON vulnerabilities (EXTRACT(YEAR FROM published_at), published_at DESC);

-- =====================================================
-- OPENCTI INTEGRATION TRACKING
-- =====================================================

-- Add columns for OpenCTI sync tracking
ALTER TABLE vulnerabilities
ADD COLUMN IF NOT EXISTS opencti_id UUID,
ADD COLUMN IF NOT EXISTS opencti_synced_at TIMESTAMP WITH TIME ZONE;

-- Add index for OpenCTI lookups
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_opencti_id
ON vulnerabilities(opencti_id)
WHERE opencti_id IS NOT NULL;

-- =====================================================
-- IMPORT METADATA TRACKING
-- =====================================================

-- Add columns for import batch tracking
ALTER TABLE vulnerabilities
ADD COLUMN IF NOT EXISTS import_batch_id UUID,
ADD COLUMN IF NOT EXISTS import_source TEXT DEFAULT 'NVD';

-- Add enrichment status tracking
ALTER TABLE vulnerabilities
ADD COLUMN IF NOT EXISTS enrichment_status TEXT DEFAULT 'pending',
ADD COLUMN IF NOT EXISTS enrichment_error TEXT;

-- Add index for pending enrichments
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_enrichment_status
ON vulnerabilities(enrichment_status)
WHERE enrichment_status = 'pending';

-- Add index for import source filtering
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_import_source
ON vulnerabilities(import_source);

-- =====================================================
-- DATA QUALITY CONSTRAINTS
-- =====================================================

-- Ensure CVSS score is within valid range (0-10)
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'check_cvss_range_extended'
  ) THEN
    ALTER TABLE vulnerabilities
    ADD CONSTRAINT check_cvss_range_extended
    CHECK (cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10));
  END IF;
END $$;

-- Ensure published date is reasonable (not before CVE program started)
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'check_published_date'
  ) THEN
    ALTER TABLE vulnerabilities
    ADD CONSTRAINT check_published_date
    CHECK (published_at IS NULL OR published_at >= '1990-01-01'::date);
  END IF;
END $$;

-- =====================================================
-- MATERIALIZED VIEW FOR YEAR STATISTICS
-- =====================================================

-- Create materialized view for fast year-based statistics
-- Refreshed periodically to avoid expensive aggregations
CREATE MATERIALIZED VIEW IF NOT EXISTS cve_year_stats AS
SELECT
  EXTRACT(YEAR FROM published_at) as year,
  COUNT(*) as total_cves,
  COUNT(*) FILTER (WHERE severity = 'critical') as critical_count,
  COUNT(*) FILTER (WHERE severity = 'high') as high_count,
  COUNT(*) FILTER (WHERE severity = 'medium') as medium_count,
  COUNT(*) FILTER (WHERE severity = 'low') as low_count,
  COUNT(*) FILTER (WHERE severity = 'none') as none_count,
  COUNT(*) FILTER (WHERE severity = 'unknown') as unknown_count,
  AVG(cvss_score) FILTER (WHERE cvss_score > 0) as avg_cvss_score,
  MAX(cvss_score) as max_cvss_score,
  COUNT(*) FILTER (WHERE exploited_in_wild = true) as exploited_count,
  COUNT(*) FILTER (WHERE cisa_kev = true) as cisa_kev_count,
  COUNT(*) FILTER (WHERE patch_available = true) as patched_count,
  MAX(published_at) as latest_cve_date,
  MIN(published_at) as earliest_cve_date,
  MAX(last_enriched_at) as last_enrichment_date
FROM vulnerabilities
WHERE published_at IS NOT NULL
GROUP BY EXTRACT(YEAR FROM published_at)
ORDER BY year DESC;

-- Add unique index on year for fast lookups
CREATE UNIQUE INDEX IF NOT EXISTS idx_cve_year_stats_year
ON cve_year_stats (year);

-- =====================================================
-- SEVERITY VALIDATION TRIGGER
-- =====================================================

-- Create function to validate severity matches CVSS score
CREATE OR REPLACE FUNCTION validate_severity_cvss()
RETURNS TRIGGER AS $$
BEGIN
  -- Critical: CVSS >= 9.0
  IF NEW.cvss_score >= 9.0 AND NEW.severity != 'critical' THEN
    RAISE WARNING 'CVE %: CVSS score % suggests critical severity, but % set',
      NEW.cve_id, NEW.cvss_score, NEW.severity;
  END IF;

  -- High: CVSS 7.0-8.9
  IF NEW.cvss_score >= 7.0 AND NEW.cvss_score < 9.0 AND NEW.severity != 'high' THEN
    RAISE WARNING 'CVE %: CVSS score % suggests high severity, but % set',
      NEW.cve_id, NEW.cvss_score, NEW.severity;
  END IF;

  -- Medium: CVSS 4.0-6.9
  IF NEW.cvss_score >= 4.0 AND NEW.cvss_score < 7.0 AND NEW.severity != 'medium' THEN
    RAISE WARNING 'CVE %: CVSS score % suggests medium severity, but % set',
      NEW.cve_id, NEW.cvss_score, NEW.severity;
  END IF;

  -- Low: CVSS 0.1-3.9
  IF NEW.cvss_score >= 0.1 AND NEW.cvss_score < 4.0 AND NEW.severity != 'low' THEN
    RAISE WARNING 'CVE %: CVSS score % suggests low severity, but % set',
      NEW.cve_id, NEW.cvss_score, NEW.severity;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Create trigger (only if it doesn't exist)
DROP TRIGGER IF EXISTS trg_validate_severity_cvss ON vulnerabilities;
CREATE TRIGGER trg_validate_severity_cvss
BEFORE INSERT OR UPDATE OF cvss_score, severity ON vulnerabilities
FOR EACH ROW
EXECUTE FUNCTION validate_severity_cvss();

-- =====================================================
-- VACUUM AND ANALYZE CONFIGURATION
-- =====================================================

-- Tune autovacuum settings for vulnerabilities table
-- More aggressive than default to maintain performance
ALTER TABLE vulnerabilities SET (
  autovacuum_vacuum_scale_factor = 0.1,
  autovacuum_analyze_scale_factor = 0.05,
  autovacuum_vacuum_cost_delay = 10,
  autovacuum_vacuum_cost_limit = 1000
);

-- =====================================================
-- HELPER FUNCTIONS FOR QUERY OPTIMIZATION
-- =====================================================

-- Function to get CVEs by year with caching-friendly signature
CREATE OR REPLACE FUNCTION get_cves_by_year(
  target_year INTEGER,
  result_limit INTEGER DEFAULT 50,
  result_offset INTEGER DEFAULT 0
)
RETURNS TABLE (
  cve_id TEXT,
  summary TEXT,
  severity severity_level,
  cvss_score NUMERIC,
  published_at TIMESTAMP WITH TIME ZONE,
  total_count BIGINT
) AS $$
BEGIN
  RETURN QUERY
  SELECT
    v.cve_id,
    v.summary,
    v.severity,
    v.cvss_score,
    v.published_at,
    COUNT(*) OVER() as total_count
  FROM vulnerabilities v
  WHERE EXTRACT(YEAR FROM v.published_at) = target_year
  ORDER BY v.published_at DESC
  LIMIT result_limit
  OFFSET result_offset;
END;
$$ LANGUAGE plpgsql STABLE;

-- Function to get recent critical CVEs (optimized query)
CREATE OR REPLACE FUNCTION get_recent_critical_cves(
  days_back INTEGER DEFAULT 30,
  result_limit INTEGER DEFAULT 100
)
RETURNS TABLE (
  cve_id TEXT,
  summary TEXT,
  cvss_score NUMERIC,
  published_at TIMESTAMP WITH TIME ZONE,
  exploited_in_wild BOOLEAN,
  cisa_kev BOOLEAN
) AS $$
BEGIN
  RETURN QUERY
  SELECT
    v.cve_id,
    v.summary,
    v.cvss_score,
    v.published_at,
    v.exploited_in_wild,
    v.cisa_kev
  FROM vulnerabilities v
  WHERE
    v.severity IN ('critical', 'high')
    AND v.published_at >= NOW() - (days_back || ' days')::INTERVAL
  ORDER BY
    v.cisa_kev DESC,
    v.exploited_in_wild DESC,
    v.cvss_score DESC NULLS LAST,
    v.published_at DESC
  LIMIT result_limit;
END;
$$ LANGUAGE plpgsql STABLE;

-- =====================================================
-- STATISTICS HELPER VIEWS
-- =====================================================

-- View for real-time CVE statistics (not materialized)
CREATE OR REPLACE VIEW cve_stats_realtime AS
SELECT
  COUNT(*) as total_cves,
  COUNT(*) FILTER (WHERE severity = 'critical') as critical_count,
  COUNT(*) FILTER (WHERE severity = 'high') as high_count,
  COUNT(*) FILTER (WHERE severity = 'medium') as medium_count,
  COUNT(*) FILTER (WHERE severity = 'low') as low_count,
  COUNT(*) FILTER (WHERE severity = 'none') as none_count,
  AVG(cvss_score) FILTER (WHERE cvss_score > 0) as avg_cvss_score,
  MAX(cvss_score) as max_cvss_score,
  COUNT(*) FILTER (WHERE exploited_in_wild = true) as exploited_count,
  COUNT(*) FILTER (WHERE cisa_kev = true) as cisa_kev_count,
  COUNT(*) FILTER (WHERE patch_available = true) as patched_count,
  MAX(published_at) as latest_cve_date,
  MAX(created_at) as last_import_date
FROM vulnerabilities;

-- View for source statistics
CREATE OR REPLACE VIEW cve_source_stats AS
SELECT
  source,
  COUNT(*) as cve_count,
  MAX(published_at) as latest_cve,
  MIN(published_at) as earliest_cve,
  MAX(created_at) as last_import
FROM vulnerabilities
GROUP BY source
ORDER BY cve_count DESC;

-- =====================================================
-- QUERY PERFORMANCE MONITORING
-- =====================================================

-- Enable pg_stat_statements if not already enabled
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;

-- View to monitor slow queries on vulnerabilities table
CREATE OR REPLACE VIEW slow_vulnerability_queries AS
SELECT
  LEFT(query, 100) as query_snippet,
  calls,
  ROUND(mean_exec_time::numeric, 2) as avg_time_ms,
  ROUND(max_exec_time::numeric, 2) as max_time_ms,
  ROUND(stddev_exec_time::numeric, 2) as stddev_time_ms,
  ROUND((total_exec_time / 1000)::numeric, 2) as total_time_sec
FROM pg_stat_statements
WHERE query LIKE '%vulnerabilities%'
  AND query NOT LIKE '%pg_stat_statements%'
ORDER BY mean_exec_time DESC
LIMIT 20;

-- =====================================================
-- REFRESH SCHEDULE FUNCTION
-- =====================================================

-- Function to refresh materialized views
-- Call this periodically via cron or scheduled job
CREATE OR REPLACE FUNCTION refresh_cve_statistics()
RETURNS void AS $$
BEGIN
  -- Refresh year statistics (CONCURRENTLY to avoid locks)
  REFRESH MATERIALIZED VIEW CONCURRENTLY cve_year_stats;

  -- Log refresh completion
  RAISE NOTICE 'CVE statistics refreshed at %', NOW();
END;
$$ LANGUAGE plpgsql;

-- =====================================================
-- ANALYZE TABLES FOR QUERY PLANNER
-- =====================================================

-- Update table statistics for optimal query planning
ANALYZE vulnerabilities;

-- =====================================================
-- VERIFICATION QUERIES
-- =====================================================

-- Log migration completion
DO $$
BEGIN
  RAISE NOTICE '✅ Performance optimization migration completed';
  RAISE NOTICE '   - Added % functional indexes', (
    SELECT COUNT(*)
    FROM pg_indexes
    WHERE tablename = 'vulnerabilities'
    AND indexname LIKE 'idx_vulnerabilities_%year%'
  );
  RAISE NOTICE '   - Total CVEs: %', (SELECT COUNT(*) FROM vulnerabilities);
  RAISE NOTICE '   - Year stats: %', (SELECT COUNT(*) FROM cve_year_stats);
  RAISE NOTICE '   - Database ready for production';
END $$;

-- Display current statistics
SELECT
  'Total CVEs' as metric,
  COUNT(*)::TEXT as value
FROM vulnerabilities
UNION ALL
SELECT
  'Years covered',
  COUNT(DISTINCT EXTRACT(YEAR FROM published_at))::TEXT
FROM vulnerabilities
WHERE published_at IS NOT NULL
UNION ALL
SELECT
  'Total indexes',
  COUNT(*)::TEXT
FROM pg_indexes
WHERE tablename = 'vulnerabilities'
UNION ALL
SELECT
  'Database size',
  pg_size_pretty(pg_database_size(current_database()))
UNION ALL
SELECT
  'Table size',
  pg_size_pretty(pg_total_relation_size('vulnerabilities'));

-- =====================================================
-- RECOMMENDED CRON JOBS
-- =====================================================

/*
Add these to your cron schedule:

1. Refresh materialized views (every hour)
   0 * * * * docker exec cti-postgres psql -U cti_user -d cti_platform -c "SELECT refresh_cve_statistics();"

2. Analyze tables (daily at 2 AM)
   0 2 * * * docker exec cti-postgres psql -U cti_user -d cti_platform -c "ANALYZE vulnerabilities;"

3. Vacuum tables (weekly on Sunday at 3 AM)
   0 3 * * 0 docker exec cti-postgres psql -U cti_user -d cti_platform -c "VACUUM ANALYZE vulnerabilities;"

4. Backup database (daily at 1 AM)
   0 1 * * * /path/to/backup_script.sh
*/
