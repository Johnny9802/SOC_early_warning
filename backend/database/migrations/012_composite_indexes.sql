-- ✅ FIXED CRITICAL #7: Composite Indexes for Query Optimization
-- Migration: Add composite indexes for common query patterns
-- Date: 2025-10-30
-- Description: Creates composite indexes to improve query performance on large datasets

-- =====================================================
-- COMPOSITE INDEX #1: CVSS + EPSS Score (Priority Sorting)
-- =====================================================
-- Usage: Queries that sort by both CVSS and EPSS scores for priority ranking
-- Example: SELECT * FROM vulnerabilities ORDER BY cvss_score DESC, epss_score DESC;

CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cvss_epss
  ON vulnerabilities(cvss_score DESC, epss_score DESC)
  WHERE cvss_score IS NOT NULL AND epss_score IS NOT NULL;

COMMENT ON INDEX idx_vulnerabilities_cvss_epss IS
  'Composite index for priority sorting by CVSS and EPSS scores';

-- =====================================================
-- COMPOSITE INDEX #2: Year + Severity (Common Filter Pattern)
-- =====================================================
-- Usage: Queries filtering by publication year and severity
-- Example: SELECT * FROM vulnerabilities WHERE EXTRACT(YEAR FROM published_at) = 2024 AND severity = 'critical';

CREATE INDEX IF NOT EXISTS idx_vulnerabilities_year_severity
  ON vulnerabilities(EXTRACT(YEAR FROM published_at), severity)
  WHERE published_at IS NOT NULL;

COMMENT ON INDEX idx_vulnerabilities_year_severity IS
  'Composite index for year and severity filtering (common dashboard query)';

-- Alternative functional index for year extraction (faster for range queries)
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_published_year
  ON vulnerabilities((EXTRACT(YEAR FROM published_at)::INTEGER))
  WHERE published_at IS NOT NULL;

COMMENT ON INDEX idx_vulnerabilities_published_year IS
  'Functional index for extracting year from published_at for efficient year-based queries';

-- =====================================================
-- COMPOSITE INDEX #3: CISA KEV + Published Date (Critical Vulnerabilities)
-- =====================================================
-- Usage: Queries for CISA Known Exploited Vulnerabilities sorted by recency
-- Example: SELECT * FROM vulnerabilities WHERE cisa_kev = true ORDER BY published_at DESC;

CREATE INDEX IF NOT EXISTS idx_vulnerabilities_kev_published
  ON vulnerabilities(cisa_kev, published_at DESC)
  WHERE cisa_kev = true;

COMMENT ON INDEX idx_vulnerabilities_kev_published IS
  'Composite index for CISA KEV vulnerabilities sorted by publication date';

-- =====================================================
-- ADDITIONAL PERFORMANCE INDEXES
-- =====================================================

-- Index for severity + priority score (common dashboard filter)
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity_priority
  ON vulnerabilities(severity, priority_score DESC NULLS LAST)
  WHERE priority_score IS NOT NULL;

COMMENT ON INDEX idx_vulnerabilities_severity_priority IS
  'Composite index for filtering by severity and sorting by priority score';

-- Index for exploitation status + CVSS (high-risk CVEs)
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_exploited_cvss
  ON vulnerabilities(exploited_in_wild, cvss_score DESC)
  WHERE exploited_in_wild = true;

COMMENT ON INDEX idx_vulnerabilities_exploited_cvss IS
  'Composite index for exploited vulnerabilities sorted by CVSS score';

-- Index for source + published date (source-specific queries)
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_source_published
  ON vulnerabilities(source, published_at DESC)
  WHERE source IS NOT NULL;

COMMENT ON INDEX idx_vulnerabilities_source_published IS
  'Composite index for filtering by data source and sorting by publication date';

-- =====================================================
-- COVERING INDEX for Common SELECT Queries
-- =====================================================
-- This index includes commonly selected columns to avoid table lookups

CREATE INDEX IF NOT EXISTS idx_vulnerabilities_list_covering
  ON vulnerabilities(published_at DESC, severity, cvss_score)
  INCLUDE (cve_id, summary, cisa_kev, exploited_in_wild, priority_score);

COMMENT ON INDEX idx_vulnerabilities_list_covering IS
  'Covering index for vulnerability list queries (reduces table lookups)';

-- =====================================================
-- VALIDATION & STATISTICS
-- =====================================================

-- Display index statistics
DO $$
DECLARE
  index_count INTEGER;
BEGIN
  SELECT COUNT(*) INTO index_count
  FROM pg_indexes
  WHERE tablename = 'vulnerabilities';

  RAISE NOTICE '✅ Composite indexes migration completed';
  RAISE NOTICE 'Total indexes on vulnerabilities table: %', index_count;
END $$;

-- Analyze table to update statistics for query planner
ANALYZE vulnerabilities;
