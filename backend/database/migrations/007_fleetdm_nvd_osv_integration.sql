-- =====================================================
-- Migration 007: FleetDM/NVD/OSV Integration
-- Version: 1.0
-- Date: 2025-10-24
-- Description: Adds comprehensive vulnerability management
--              with FleetDM, NVD CPE Match, and OSV.dev support
-- =====================================================

-- =====================================================
-- Table: cpe_match
-- Purpose: Store CPE Match Criteria from NVD API 2.0
--          for accurate version range resolution
-- =====================================================
CREATE TABLE IF NOT EXISTS cpe_match (
  id SERIAL PRIMARY KEY,
  match_criteria_id TEXT UNIQUE NOT NULL, -- UUID from NVD CPE Match API

  -- CPE URIs
  criteria TEXT NOT NULL,                 -- Full CPE 2.3 string
  match_string TEXT,                      -- Match string (if different from criteria)

  -- Parsed CPE components
  vendor TEXT,
  product TEXT,
  version TEXT,

  -- Version range matching (from versionStartIncluding, versionEndExcluding, etc.)
  version_start_including TEXT,
  version_start_excluding TEXT,
  version_end_including TEXT,
  version_end_excluding TEXT,

  -- Status
  status TEXT,                            -- 'Active', 'Inactive', 'Deprecated'
  vulnerable BOOLEAN DEFAULT true,

  -- NVD metadata
  last_modified TIMESTAMP,
  created TIMESTAMP,

  -- FleetDM metadata
  fleetdm_synced_at TIMESTAMP,

  -- Timestamps
  created_at TIMESTAMP DEFAULT NOW(),
  updated_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cpe_match_criteria ON cpe_match(criteria);
CREATE INDEX IF NOT EXISTS idx_cpe_match_vendor_product ON cpe_match(vendor, product);
CREATE INDEX IF NOT EXISTS idx_cpe_match_match_criteria_id ON cpe_match(match_criteria_id);
CREATE INDEX IF NOT EXISTS idx_cpe_match_status ON cpe_match(status) WHERE status = 'Active';

-- =====================================================
-- Table: vendor_alias
-- Purpose: Map vendor name variations to canonical names
--          (e.g., "cisco" -> "Cisco Systems", "paloalto" -> "Palo Alto Networks")
-- =====================================================
CREATE TABLE IF NOT EXISTS vendor_alias (
  id SERIAL PRIMARY KEY,
  alias TEXT NOT NULL,                    -- Variation (e.g., "cisco", "palo alto")
  canonical_name TEXT NOT NULL,           -- Official name (e.g., "Cisco Systems")

  -- Metadata
  confidence NUMERIC(3,2) DEFAULT 1.0,    -- Match confidence 0.0-1.0
  source TEXT DEFAULT 'manual',           -- 'manual', 'nvd', 'fleetdm', 'osv'

  created_at TIMESTAMP DEFAULT NOW(),
  updated_at TIMESTAMP DEFAULT NOW(),

  UNIQUE(alias, canonical_name)
);

CREATE INDEX IF NOT EXISTS idx_vendor_alias_alias ON vendor_alias(LOWER(alias));
CREATE INDEX IF NOT EXISTS idx_vendor_alias_canonical ON vendor_alias(LOWER(canonical_name));

-- Insert default vendor aliases
INSERT INTO vendor_alias (alias, canonical_name, source) VALUES
  ('cisco', 'Cisco Systems', 'manual'),
  ('cisco systems', 'Cisco Systems', 'manual'),
  ('paloalto', 'Palo Alto Networks', 'manual'),
  ('palo alto', 'Palo Alto Networks', 'manual'),
  ('paloaltonetworks', 'Palo Alto Networks', 'manual'),
  ('microsoft', 'Microsoft Corporation', 'manual'),
  ('ms', 'Microsoft Corporation', 'manual'),
  ('squid', 'Squid Cache', 'manual'),
  ('squid-cache', 'Squid Cache', 'manual'),
  ('apache', 'Apache Software Foundation', 'manual'),
  ('redhat', 'Red Hat', 'manual'),
  ('red hat', 'Red Hat', 'manual'),
  ('oracle', 'Oracle Corporation', 'manual'),
  ('google', 'Google LLC', 'manual'),
  ('apple', 'Apple Inc.', 'manual')
ON CONFLICT (alias, canonical_name) DO NOTHING;

-- =====================================================
-- Table: package_vuln
-- Purpose: Store OSV.dev package vulnerabilities
--          (npm, PyPI, Go, Maven, etc.)
-- =====================================================
CREATE TABLE IF NOT EXISTS package_vuln (
  id SERIAL PRIMARY KEY,
  osv_id TEXT UNIQUE NOT NULL,            -- OSV ID (e.g., "GHSA-xxxx-xxxx-xxxx", "PYSEC-2024-123")

  -- Package info
  ecosystem TEXT NOT NULL,                -- 'npm', 'PyPI', 'Go', 'Maven', 'RubyGems', etc.
  package_name TEXT NOT NULL,

  -- Affected versions (JSONB for complex ranges)
  affected_ranges JSONB DEFAULT '[]'::jsonb,
  affected_versions TEXT[],

  -- Vulnerability details
  summary TEXT,
  details TEXT,

  -- Severity (OSV uses different scoring)
  severity TEXT,                          -- 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'
  cvss_vector TEXT,
  cvss_score NUMERIC(3,1),

  -- Related CVEs
  related_cves TEXT[],                    -- CVE IDs associated with this OSV vuln

  -- References
  references JSONB DEFAULT '[]'::jsonb,

  -- Database specific fields
  database_specific JSONB DEFAULT '{}'::jsonb,

  -- Timestamps
  published TIMESTAMP,
  modified TIMESTAMP,
  withdrawn TIMESTAMP,

  -- FleetDM metadata
  fleetdm_synced_at TIMESTAMP,

  created_at TIMESTAMP DEFAULT NOW(),
  updated_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_package_vuln_osv_id ON package_vuln(osv_id);
CREATE INDEX IF NOT EXISTS idx_package_vuln_ecosystem ON package_vuln(ecosystem);
CREATE INDEX IF NOT EXISTS idx_package_vuln_package ON package_vuln(ecosystem, package_name);
CREATE INDEX IF NOT EXISTS idx_package_vuln_cves ON package_vuln USING gin(related_cves);
CREATE INDEX IF NOT EXISTS idx_package_vuln_published ON package_vuln(published DESC);

-- =====================================================
-- Enhance vulnerabilities table with FleetDM tracking
-- =====================================================

-- Add FleetDM specific columns
ALTER TABLE vulnerabilities
  ADD COLUMN IF NOT EXISTS fleetdm_id TEXT,
  ADD COLUMN IF NOT EXISTS fleetdm_source TEXT,           -- 'hourly_feed', 'daily_db', 'nvd_api'
  ADD COLUMN IF NOT EXISTS fleetdm_synced_at TIMESTAMP,
  ADD COLUMN IF NOT EXISTS fleetdm_modified_at TIMESTAMP,

  -- CPE matching results
  ADD COLUMN IF NOT EXISTS matched_cpes TEXT[],           -- Array of matched CPE strings
  ADD COLUMN IF NOT EXISTS cpe_match_string TEXT,         -- Primary CPE match used for device matching

  -- OSV.dev enrichment
  ADD COLUMN IF NOT EXISTS osv_enriched BOOLEAN DEFAULT false,
  ADD COLUMN IF NOT EXISTS osv_ids TEXT[],                -- Related OSV vulnerability IDs

  -- Enhanced exploitation tracking
  ADD COLUMN IF NOT EXISTS exploit_db_id TEXT,            -- Exploit-DB ID if available
  ADD COLUMN IF NOT EXISTS metasploit_module TEXT,        -- Metasploit module name
  ADD COLUMN IF NOT EXISTS nuclei_template TEXT;          -- Nuclei template ID

-- Create indexes for FleetDM tracking
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_fleetdm_id ON vulnerabilities(fleetdm_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_fleetdm_source ON vulnerabilities(fleetdm_source);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_fleetdm_synced ON vulnerabilities(fleetdm_synced_at DESC);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_matched_cpes ON vulnerabilities USING gin(matched_cpes);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_osv_ids ON vulnerabilities USING gin(osv_ids);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_osv_enriched ON vulnerabilities(osv_enriched) WHERE osv_enriched = true;

-- =====================================================
-- Table: fleetdm_sync_log
-- Purpose: Track FleetDM sync operations (hourly/daily)
-- =====================================================
CREATE TABLE IF NOT EXISTS fleetdm_sync_log (
  id SERIAL PRIMARY KEY,
  sync_type TEXT NOT NULL,                -- 'hourly_feed', 'daily_db', 'nvd_cpe_match', 'osv_enrichment'
  status TEXT NOT NULL DEFAULT 'pending', -- 'pending', 'running', 'completed', 'failed'

  -- Sync parameters
  parameters JSONB DEFAULT '{}'::jsonb,

  -- Results
  records_fetched INTEGER DEFAULT 0,
  records_new INTEGER DEFAULT 0,
  records_updated INTEGER DEFAULT 0,
  records_skipped INTEGER DEFAULT 0,

  -- Error tracking
  errors JSONB DEFAULT '[]'::jsonb,
  error_message TEXT,

  -- Performance
  duration_ms INTEGER,

  -- Timestamps
  started_at TIMESTAMP,
  completed_at TIMESTAMP,
  created_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_fleetdm_sync_type ON fleetdm_sync_log(sync_type);
CREATE INDEX IF NOT EXISTS idx_fleetdm_sync_status ON fleetdm_sync_log(status);
CREATE INDEX IF NOT EXISTS idx_fleetdm_sync_created ON fleetdm_sync_log(created_at DESC);

-- =====================================================
-- Table: sbom_uploads
-- Purpose: Store uploaded SBOM files (SPDX/CycloneDX)
--          for vulnerability analysis
-- =====================================================
CREATE TABLE IF NOT EXISTS sbom_uploads (
  id SERIAL PRIMARY KEY,
  upload_id UUID DEFAULT uuid_generate_v4() UNIQUE NOT NULL,

  -- File info
  filename TEXT NOT NULL,
  format TEXT NOT NULL,                   -- 'spdx', 'cyclonedx'
  format_version TEXT,

  -- SBOM content
  sbom_data JSONB NOT NULL,               -- Full SBOM JSON

  -- Analysis results
  total_components INTEGER DEFAULT 0,
  vulnerable_components INTEGER DEFAULT 0,
  critical_vulns INTEGER DEFAULT 0,
  high_vulns INTEGER DEFAULT 0,
  medium_vulns INTEGER DEFAULT 0,
  low_vulns INTEGER DEFAULT 0,

  -- Vulnerability findings
  findings JSONB DEFAULT '[]'::jsonb,     -- Array of {component, vulnerabilities[]}

  -- Status
  status TEXT DEFAULT 'pending',          -- 'pending', 'analyzing', 'completed', 'failed'
  analysis_started_at TIMESTAMP,
  analysis_completed_at TIMESTAMP,

  -- User tracking
  uploaded_by TEXT,

  -- Timestamps
  created_at TIMESTAMP DEFAULT NOW(),
  updated_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sbom_uploads_upload_id ON sbom_uploads(upload_id);
CREATE INDEX IF NOT EXISTS idx_sbom_uploads_status ON sbom_uploads(status);
CREATE INDEX IF NOT EXISTS idx_sbom_uploads_created ON sbom_uploads(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sbom_uploads_uploaded_by ON sbom_uploads(uploaded_by);

-- =====================================================
-- Views for FleetDM vulnerability management
-- =====================================================

-- View: fleetdm_vulnerabilities
-- Purpose: Quick view of vulnerabilities from FleetDM
CREATE OR REPLACE VIEW fleetdm_vulnerabilities AS
SELECT
  id,
  cve_id,
  summary,
  cvss_score,
  severity,
  priority_score,
  exploited_in_wild,
  cisa_kev,
  fleetdm_source,
  fleetdm_synced_at,
  matched_cpes,
  vulnerable_products,
  published_at
FROM vulnerabilities
WHERE fleetdm_source IS NOT NULL
ORDER BY fleetdm_synced_at DESC, priority_score DESC;

-- View: osv_enriched_vulnerabilities
-- Purpose: Vulnerabilities enriched with OSV.dev data
CREATE OR REPLACE VIEW osv_enriched_vulnerabilities AS
SELECT
  v.id,
  v.cve_id,
  v.summary,
  v.cvss_score,
  v.severity,
  v.osv_ids,
  array_agg(DISTINCT pv.osv_id) as related_osv_vulns,
  array_agg(DISTINCT pv.ecosystem) as affected_ecosystems,
  array_agg(DISTINCT pv.package_name) as affected_packages
FROM vulnerabilities v
LEFT JOIN package_vuln pv ON pv.related_cves @> ARRAY[v.cve_id]
WHERE v.osv_enriched = true OR pv.id IS NOT NULL
GROUP BY v.id, v.cve_id, v.summary, v.cvss_score, v.severity, v.osv_ids
ORDER BY v.priority_score DESC NULLS LAST;

-- View: recent_fleetdm_sync_status
-- Purpose: Monitor FleetDM sync health
CREATE OR REPLACE VIEW recent_fleetdm_sync_status AS
SELECT
  sync_type,
  status,
  records_fetched,
  records_new,
  records_updated,
  duration_ms,
  started_at,
  completed_at,
  error_message
FROM fleetdm_sync_log
WHERE created_at > NOW() - INTERVAL '7 days'
ORDER BY created_at DESC
LIMIT 50;

-- =====================================================
-- Functions for CPE matching and version comparison
-- =====================================================

-- Function: match_cpe_version
-- Purpose: Check if a version matches CPE version range
CREATE OR REPLACE FUNCTION match_cpe_version(
  target_version TEXT,
  start_including TEXT,
  start_excluding TEXT,
  end_including TEXT,
  end_excluding TEXT
)
RETURNS BOOLEAN AS $$
BEGIN
  -- Simple string comparison (production should use semantic versioning)
  -- This is a placeholder - real implementation should handle version semantics

  IF start_including IS NOT NULL AND target_version < start_including THEN
    RETURN false;
  END IF;

  IF start_excluding IS NOT NULL AND target_version <= start_excluding THEN
    RETURN false;
  END IF;

  IF end_including IS NOT NULL AND target_version > end_including THEN
    RETURN false;
  END IF;

  IF end_excluding IS NOT NULL AND target_version >= end_excluding THEN
    RETURN false;
  END IF;

  RETURN true;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Function: update_fleetdm_timestamp
-- Purpose: Auto-update updated_at on table changes
CREATE OR REPLACE FUNCTION update_fleetdm_timestamp()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Apply triggers
CREATE TRIGGER update_cpe_match_timestamp
  BEFORE UPDATE ON cpe_match
  FOR EACH ROW
  EXECUTE FUNCTION update_fleetdm_timestamp();

CREATE TRIGGER update_vendor_alias_timestamp
  BEFORE UPDATE ON vendor_alias
  FOR EACH ROW
  EXECUTE FUNCTION update_fleetdm_timestamp();

CREATE TRIGGER update_package_vuln_timestamp
  BEFORE UPDATE ON package_vuln
  FOR EACH ROW
  EXECUTE FUNCTION update_fleetdm_timestamp();

CREATE TRIGGER update_sbom_uploads_timestamp
  BEFORE UPDATE ON sbom_uploads
  FOR EACH ROW
  EXECUTE FUNCTION update_fleetdm_timestamp();

-- =====================================================
-- Grant permissions
-- =====================================================
-- GRANT ALL ON cpe_match TO cti_user;
-- GRANT ALL ON vendor_alias TO cti_user;
-- GRANT ALL ON package_vuln TO cti_user;
-- GRANT ALL ON fleetdm_sync_log TO cti_user;
-- GRANT ALL ON sbom_uploads TO cti_user;

-- =====================================================
-- Comments
-- =====================================================
COMMENT ON TABLE cpe_match IS 'NVD CPE Match Criteria for version range resolution (from NVD API 2.0)';
COMMENT ON TABLE vendor_alias IS 'Vendor name normalization mapping (handles vendor name variations)';
COMMENT ON TABLE package_vuln IS 'OSV.dev package vulnerabilities (npm, PyPI, Go, Maven, etc.)';
COMMENT ON TABLE fleetdm_sync_log IS 'FleetDM synchronization job tracking (hourly feed + daily DB dump)';
COMMENT ON TABLE sbom_uploads IS 'SBOM file uploads for vulnerability analysis (SPDX/CycloneDX)';
COMMENT ON VIEW fleetdm_vulnerabilities IS 'Vulnerabilities sourced from FleetDM';
COMMENT ON VIEW osv_enriched_vulnerabilities IS 'CVEs enriched with OSV.dev package vulnerability data';
COMMENT ON FUNCTION match_cpe_version IS 'Check if version falls within CPE version range (versionStart/End)';

-- =====================================================
-- Migration complete
-- =====================================================
DO $$
BEGIN
  RAISE NOTICE '✅ Migration 007: FleetDM/NVD/OSV Integration completed';
  RAISE NOTICE '   - Created cpe_match table (NVD CPE Match Criteria)';
  RAISE NOTICE '   - Created vendor_alias table (vendor name normalization)';
  RAISE NOTICE '   - Created package_vuln table (OSV.dev vulnerabilities)';
  RAISE NOTICE '   - Created fleetdm_sync_log table (sync tracking)';
  RAISE NOTICE '   - Created sbom_uploads table (SBOM analysis)';
  RAISE NOTICE '   - Enhanced vulnerabilities table with FleetDM columns';
  RAISE NOTICE '   - Created views: fleetdm_vulnerabilities, osv_enriched_vulnerabilities';
  RAISE NOTICE '   - Created match_cpe_version() function';
  RAISE NOTICE '';
  RAISE NOTICE '🎯 Next steps:';
  RAISE NOTICE '   1. Implement FleetDM sync services (hourly/daily)';
  RAISE NOTICE '   2. Implement NVD CPE Match resolver';
  RAISE NOTICE '   3. Implement OSV.dev enrichment service';
  RAISE NOTICE '   4. Create API endpoints for vulnerability queries';
  RAISE NOTICE '   5. Set up scheduler for automated syncs';
END $$;
