-- =====================================================
-- CVE Workflow Enhancement Migration
-- Version: 1.0
-- Date: 2025-10-14
-- Description: Adds tables and columns for CVE collection,
--              priority scoring, and device tracking
-- =====================================================

-- Add priority scoring columns to vulnerabilities table
ALTER TABLE vulnerabilities
  ADD COLUMN IF NOT EXISTS priority_score NUMERIC(5,2) DEFAULT 0,
  ADD COLUMN IF NOT EXISTS epss_score NUMERIC(5,4),
  ADD COLUMN IF NOT EXISTS epss_percentile NUMERIC(5,2),
  ADD COLUMN IF NOT EXISTS affects_configured_device BOOLEAN DEFAULT false,
  ADD COLUMN IF NOT EXISTS exploit_available BOOLEAN DEFAULT false,
  ADD COLUMN IF NOT EXISTS last_enriched_at TIMESTAMP;

-- Add indexes for priority queries
CREATE INDEX IF NOT EXISTS idx_vuln_priority_score
  ON vulnerabilities(priority_score DESC) WHERE priority_score > 70;

CREATE INDEX IF NOT EXISTS idx_vuln_affects_device
  ON vulnerabilities(affects_configured_device) WHERE affects_configured_device = true;

CREATE INDEX IF NOT EXISTS idx_vuln_severity_priority
  ON vulnerabilities(severity, priority_score DESC);

-- =====================================================
-- Table: cve_collection_jobs
-- Purpose: Track CVE collection job history
-- =====================================================
CREATE TABLE IF NOT EXISTS cve_collection_jobs (
  id SERIAL PRIMARY KEY,
  job_type VARCHAR(50) NOT NULL, -- 'daily', 'vendor_specific', 'manual'
  status VARCHAR(20) NOT NULL DEFAULT 'pending', -- 'pending', 'running', 'completed', 'failed'

  -- Collection parameters
  parameters JSONB NOT NULL DEFAULT '{}',

  -- Results
  cves_collected INTEGER DEFAULT 0,
  cves_new INTEGER DEFAULT 0,
  cves_updated INTEGER DEFAULT 0,
  cves_enriched INTEGER DEFAULT 0,

  -- Error tracking
  errors JSONB DEFAULT '[]',
  error_message TEXT,

  -- Timestamps
  started_at TIMESTAMP,
  completed_at TIMESTAMP,
  created_at TIMESTAMP DEFAULT NOW(),

  -- Metadata
  source VARCHAR(50), -- 'NVD', 'CIRCL', 'CVE.org'
  collection_scope TEXT -- 'all', 'vendor:cisco', 'year:2025'
);

CREATE INDEX IF NOT EXISTS idx_cve_jobs_status ON cve_collection_jobs(status);
CREATE INDEX IF NOT EXISTS idx_cve_jobs_created ON cve_collection_jobs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_cve_jobs_type ON cve_collection_jobs(job_type);

-- =====================================================
-- Table: configured_devices
-- Purpose: Track organization's device inventory for CVE matching
-- =====================================================
CREATE TABLE IF NOT EXISTS configured_devices (
  id SERIAL PRIMARY KEY,
  vendor VARCHAR(100) NOT NULL,
  product VARCHAR(200) NOT NULL,
  versions TEXT[] NOT NULL, -- Array of version patterns ['10.x', '11.x']

  -- Priority weighting
  priority INTEGER DEFAULT 50, -- 0-100 scale
  criticality VARCHAR(20) DEFAULT 'medium', -- 'low', 'medium', 'high', 'critical'

  -- Status
  active BOOLEAN DEFAULT true,
  monitored BOOLEAN DEFAULT true,

  -- Metadata
  location VARCHAR(100),
  department VARCHAR(100),
  asset_tag VARCHAR(50),
  notes TEXT,

  -- Timestamps
  created_at TIMESTAMP DEFAULT NOW(),
  updated_at TIMESTAMP DEFAULT NOW(),

  -- Ensure no duplicate vendor/product combinations
  UNIQUE(vendor, product)
);

-- Insert default configured devices (Palo Alto, Cisco Firepower, Cisco ESA)
INSERT INTO configured_devices (vendor, product, versions, priority, criticality, notes)
VALUES
  ('Palo Alto Networks', 'PAN-OS', ARRAY['10.x', '11.x', '9.x'], 90, 'critical', 'Main firewall infrastructure'),
  ('Cisco', 'Firepower', ARRAY['6.x', '7.x'], 85, 'critical', 'Network security appliances'),
  ('Cisco', 'Email Security Appliance', ARRAY['14.x', '15.x'], 80, 'high', 'Email gateway protection')
ON CONFLICT (vendor, product) DO NOTHING;

CREATE INDEX IF NOT EXISTS idx_devices_active ON configured_devices(active) WHERE active = true;
CREATE INDEX IF NOT EXISTS idx_devices_vendor ON configured_devices(vendor);
CREATE INDEX IF NOT EXISTS idx_devices_priority ON configured_devices(priority DESC);

-- =====================================================
-- Table: daily_briefings
-- Purpose: Store generated daily CVE briefings
-- =====================================================
CREATE TABLE IF NOT EXISTS daily_briefings (
  id SERIAL PRIMARY KEY,
  briefing_date DATE NOT NULL UNIQUE,

  -- Critical CVEs for configured devices
  critical_cves JSONB NOT NULL DEFAULT '[]',
  critical_count INTEGER DEFAULT 0,

  -- APT activity
  apt_activity JSONB DEFAULT '[]',
  apt_count INTEGER DEFAULT 0,

  -- Vendor-specific alerts
  vendor_alerts JSONB DEFAULT '{}',

  -- Summary statistics
  total_new_cves INTEGER DEFAULT 0,
  high_priority_count INTEGER DEFAULT 0,
  exploited_in_wild_count INTEGER DEFAULT 0,

  -- Status
  generated_at TIMESTAMP DEFAULT NOW(),
  viewed_at TIMESTAMP,
  dismissed_at TIMESTAMP,

  -- Metadata
  generation_duration_ms INTEGER,
  sources JSONB DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_briefings_date ON daily_briefings(briefing_date DESC);
CREATE INDEX IF NOT EXISTS idx_briefings_unviewed ON daily_briefings(briefing_date) WHERE viewed_at IS NULL;

-- =====================================================
-- View: priority_cves_dashboard
-- Purpose: Fast query for high-priority CVEs affecting configured devices
-- =====================================================
CREATE OR REPLACE VIEW priority_cves_dashboard AS
SELECT
  v.id,
  v.cve_id,
  v.summary,
  v.description,
  v.cvss_score,
  v.severity,
  v.priority_score,
  v.epss_score,
  v.epss_percentile,
  v.apt_groups,
  v.vulnerable_products,
  v.published_at,
  v.affects_configured_device,
  v.exploit_available,
  -- Matched device info
  COALESCE(
    (SELECT json_agg(json_build_object(
      'vendor', cd.vendor,
      'product', cd.product,
      'priority', cd.priority,
      'criticality', cd.criticality
    ))
    FROM configured_devices cd
    WHERE cd.active = true
      AND v.vulnerable_products::text ILIKE '%' || cd.product || '%'
    ), '[]'::json
  ) as matched_devices
FROM vulnerabilities v
WHERE v.priority_score > 70
  OR v.affects_configured_device = true
  OR v.severity IN ('critical', 'high')
ORDER BY v.priority_score DESC, v.cvss_score DESC
LIMIT 100;

-- =====================================================
-- Function: update_device_modified_timestamp
-- Purpose: Auto-update updated_at on configured_devices changes
-- =====================================================
CREATE OR REPLACE FUNCTION update_device_modified_timestamp()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trigger_update_device_timestamp
  BEFORE UPDATE ON configured_devices
  FOR EACH ROW
  EXECUTE FUNCTION update_device_modified_timestamp();

-- =====================================================
-- Function: calculate_priority_score
-- Purpose: Calculate priority score based on multiple factors
-- Formula: CVSS (40pts) + EPSS (25pts) + Device (20pts) + APT (15pts)
-- =====================================================
CREATE OR REPLACE FUNCTION calculate_priority_score(
  cvss NUMERIC,
  epss NUMERIC,
  affects_device BOOLEAN,
  apt_count INTEGER
)
RETURNS NUMERIC AS $$
DECLARE
  score NUMERIC := 0;
BEGIN
  -- CVSS component (0-40 points)
  score := score + (COALESCE(cvss, 0) / 10.0 * 40);

  -- EPSS component (0-25 points)
  score := score + (COALESCE(epss, 0) * 25);

  -- Device match component (0-20 points)
  IF affects_device THEN
    score := score + 20;
  END IF;

  -- APT exploitation component (0-15 points)
  IF apt_count > 0 THEN
    score := score + LEAST(apt_count * 5, 15);
  END IF;

  RETURN ROUND(score, 2);
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- =====================================================
-- Seed some test data for cve_collection_jobs
-- =====================================================
INSERT INTO cve_collection_jobs (job_type, status, parameters, source, collection_scope, created_at)
VALUES
  ('daily', 'completed', '{"hours": 24, "sources": ["NVD", "CIRCL"]}'::jsonb, 'NVD', 'all', NOW() - INTERVAL '1 day'),
  ('vendor_specific', 'completed', '{"vendor": "Cisco", "products": ["Firepower", "ESA"]}'::jsonb, 'NVD', 'vendor:cisco', NOW() - INTERVAL '6 hours')
ON CONFLICT DO NOTHING;

-- =====================================================
-- Performance indexes for common queries
-- =====================================================
CREATE INDEX IF NOT EXISTS idx_vuln_published_at_desc
  ON vulnerabilities(published_at DESC NULLS LAST);

CREATE INDEX IF NOT EXISTS idx_vuln_cvss_high
  ON vulnerabilities(cvss_score DESC) WHERE cvss_score >= 7.0;

CREATE INDEX IF NOT EXISTS idx_vuln_year
  ON vulnerabilities(EXTRACT(YEAR FROM published_at));

-- Composite index for filtered searches
CREATE INDEX IF NOT EXISTS idx_vuln_severity_cvss_published
  ON vulnerabilities(severity, cvss_score DESC, published_at DESC);

-- =====================================================
-- Grant permissions (adjust as needed for your user)
-- =====================================================
-- GRANT ALL ON vulnerabilities TO cti_user;
-- GRANT ALL ON cve_collection_jobs TO cti_user;
-- GRANT ALL ON configured_devices TO cti_user;
-- GRANT ALL ON daily_briefings TO cti_user;

-- =====================================================
-- Migration complete
-- =====================================================
COMMENT ON TABLE cve_collection_jobs IS 'Tracks automated CVE collection job history and statistics';
COMMENT ON TABLE configured_devices IS 'Organization device inventory for CVE priority matching';
COMMENT ON TABLE daily_briefings IS 'Pre-generated daily security briefings with priority CVEs';
COMMENT ON VIEW priority_cves_dashboard IS 'Real-time view of high-priority CVEs affecting configured devices';
COMMENT ON FUNCTION calculate_priority_score IS 'Multi-factor priority scoring: CVSS + EPSS + Device + APT';

-- Print success message
DO $$
BEGIN
  RAISE NOTICE '✅ CVE Workflow migration completed successfully';
  RAISE NOTICE '   - Added priority scoring columns to vulnerabilities';
  RAISE NOTICE '   - Created cve_collection_jobs table';
  RAISE NOTICE '   - Created configured_devices table (with default devices)';
  RAISE NOTICE '   - Created daily_briefings table';
  RAISE NOTICE '   - Created priority_cves_dashboard view';
  RAISE NOTICE '   - Created calculate_priority_score() function';
  RAISE NOTICE '   - Added performance indexes';
  RAISE NOTICE '';
  RAISE NOTICE '🎯 Next steps:';
  RAISE NOTICE '   1. Review configured_devices and add your organization devices';
  RAISE NOTICE '   2. Run CVE collection service to populate priority scores';
  RAISE NOTICE '   3. Check priority_cves_dashboard view for critical CVEs';
END $$;
