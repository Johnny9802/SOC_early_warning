-- =====================================================
-- Migration 008: F5 BIG-IP Support
-- Version: 1.0
-- Date: 2025-10-24
-- Description: Adds comprehensive F5 BIG-IP support
--              including CPE patterns, vendor aliases,
--              and device matching enhancements
-- =====================================================

-- =====================================================
-- Add F5 vendor aliases
-- =====================================================
INSERT INTO vendor_alias (alias, canonical_name, source) VALUES
  ('f5', 'F5 Networks', 'manual'),
  ('f5networks', 'F5 Networks', 'manual'),
  ('f5 networks', 'F5 Networks', 'manual'),
  ('f5-networks', 'F5 Networks', 'manual'),
  ('bigip', 'F5 Networks', 'manual'),
  ('big-ip', 'F5 Networks', 'manual'),
  ('big ip', 'F5 Networks', 'manual'),
  ('f5 big-ip', 'F5 Networks', 'manual'),
  ('f5_big-ip', 'F5 Networks', 'manual'),
  ('bigiq', 'F5 Networks', 'manual'),
  ('big-iq', 'F5 Networks', 'manual'),
  ('big iq', 'F5 Networks', 'manual')
ON CONFLICT (alias, canonical_name) DO NOTHING;

-- =====================================================
-- Add F5 BIG-IP CPE patterns
-- =====================================================
-- Insert common F5 BIG-IP CPE matches for quick lookup
INSERT INTO cpe_match (
  match_criteria_id,
  criteria,
  match_string,
  vendor,
  product,
  version,
  status,
  vulnerable,
  created
) VALUES
  -- F5 BIG-IP (general pattern)
  (
    'f5-bigip-wildcard-001',
    'cpe:2.3:a:f5:big-ip:*:*:*:*:*:*:*:*',
    'cpe:2.3:a:f5:big-ip:*:*:*:*:*:*:*:*',
    'f5',
    'big-ip',
    '*',
    'Active',
    true,
    NOW()
  ),
  -- F5 BIG-IP Access Policy Manager
  (
    'f5-bigip-apm-wildcard-001',
    'cpe:2.3:a:f5:big-ip_access_policy_manager:*:*:*:*:*:*:*:*',
    'cpe:2.3:a:f5:big-ip_access_policy_manager:*:*:*:*:*:*:*:*',
    'f5',
    'big-ip_access_policy_manager',
    '*',
    'Active',
    true,
    NOW()
  ),
  -- F5 BIG-IP Application Security Manager
  (
    'f5-bigip-asm-wildcard-001',
    'cpe:2.3:a:f5:big-ip_application_security_manager:*:*:*:*:*:*:*:*',
    'cpe:2.3:a:f5:big-ip_application_security_manager:*:*:*:*:*:*:*:*',
    'f5',
    'big-ip_application_security_manager',
    '*',
    'Active',
    true,
    NOW()
  ),
  -- F5 BIG-IP Local Traffic Manager
  (
    'f5-bigip-ltm-wildcard-001',
    'cpe:2.3:a:f5:big-ip_local_traffic_manager:*:*:*:*:*:*:*:*',
    'cpe:2.3:a:f5:big-ip_local_traffic_manager:*:*:*:*:*:*:*:*',
    'f5',
    'big-ip_local_traffic_manager',
    '*',
    'Active',
    true,
    NOW()
  ),
  -- F5 BIG-IP Advanced Firewall Manager
  (
    'f5-bigip-afm-wildcard-001',
    'cpe:2.3:a:f5:big-ip_advanced_firewall_manager:*:*:*:*:*:*:*:*',
    'cpe:2.3:a:f5:big-ip_advanced_firewall_manager:*:*:*:*:*:*:*:*',
    'f5',
    'big-ip_advanced_firewall_manager',
    '*',
    'Active',
    true,
    NOW()
  ),
  -- F5 BIG-IP Global Traffic Manager
  (
    'f5-bigip-gtm-wildcard-001',
    'cpe:2.3:a:f5:big-ip_global_traffic_manager:*:*:*:*:*:*:*:*',
    'cpe:2.3:a:f5:big-ip_global_traffic_manager:*:*:*:*:*:*:*:*',
    'f5',
    'big-ip_global_traffic_manager',
    '*',
    'Active',
    true,
    NOW()
  ),
  -- F5 BIG-IQ Centralized Management
  (
    'f5-bigiq-wildcard-001',
    'cpe:2.3:a:f5:big-iq_centralized_management:*:*:*:*:*:*:*:*',
    'cpe:2.3:a:f5:big-iq_centralized_management:*:*:*:*:*:*:*:*',
    'f5',
    'big-iq_centralized_management',
    '*',
    'Active',
    true,
    NOW()
  )
ON CONFLICT (match_criteria_id) DO UPDATE SET
  criteria = EXCLUDED.criteria,
  match_string = EXCLUDED.match_string,
  status = EXCLUDED.status,
  updated_at = NOW();

-- =====================================================
-- Create F5-specific views
-- =====================================================

-- View: f5_vulnerabilities
-- Purpose: Quick access to F5 BIG-IP vulnerabilities
CREATE OR REPLACE VIEW f5_vulnerabilities AS
SELECT
  v.id,
  v.cve_id,
  v.summary,
  v.cvss_score,
  v.severity,
  v.priority_score,
  v.exploited_in_wild,
  v.cisa_kev,
  v.vulnerable_products,
  v.matched_cpes,
  v.published_at,
  v.modified_at,
  v.fleetdm_source,
  v.fleetdm_synced_at,
  v.references
FROM vulnerabilities v
WHERE
  -- Match F5 in vulnerable products
  EXISTS (
    SELECT 1 FROM unnest(v.vulnerable_products) AS product
    WHERE product ILIKE '%f5%' OR product ILIKE '%big-ip%' OR product ILIKE '%big-iq%'
  )
  OR
  -- Match F5 in CPE strings
  EXISTS (
    SELECT 1 FROM unnest(v.matched_cpes) AS cpe
    WHERE cpe ILIKE '%:f5:%' OR cpe ILIKE '%big-ip%' OR cpe ILIKE '%big-iq%'
  )
  OR
  -- Match F5 in summary/description
  v.summary ILIKE '%f5%' OR v.summary ILIKE '%big-ip%' OR v.summary ILIKE '%big-iq%'
ORDER BY
  v.priority_score DESC NULLS LAST,
  v.cvss_score DESC,
  v.published_at DESC;

-- View: f5_critical_vulnerabilities
-- Purpose: Critical and High severity F5 vulnerabilities
CREATE OR REPLACE VIEW f5_critical_vulnerabilities AS
SELECT
  v.*,
  CASE
    WHEN v.exploited_in_wild = true THEN 'ACTIVE_EXPLOITATION'
    WHEN v.cisa_kev = true THEN 'CISA_KEV'
    WHEN v.cvss_score >= 9.0 THEN 'CRITICAL'
    WHEN v.cvss_score >= 7.0 THEN 'HIGH'
    ELSE 'MEDIUM'
  END as risk_level
FROM f5_vulnerabilities v
WHERE
  v.severity IN ('CRITICAL', 'HIGH')
  OR v.cvss_score >= 7.0
  OR v.exploited_in_wild = true
  OR v.cisa_kev = true
ORDER BY
  v.exploited_in_wild DESC NULLS LAST,
  v.cisa_kev DESC NULLS LAST,
  v.cvss_score DESC,
  v.published_at DESC;

-- View: f5_recent_vulnerabilities
-- Purpose: F5 vulnerabilities from last 90 days
CREATE OR REPLACE VIEW f5_recent_vulnerabilities AS
SELECT
  v.*,
  EXTRACT(DAY FROM NOW() - v.published_at) as days_old
FROM f5_vulnerabilities v
WHERE v.published_at > NOW() - INTERVAL '90 days'
ORDER BY v.published_at DESC, v.priority_score DESC;

-- =====================================================
-- Create F5 statistics function
-- =====================================================
CREATE OR REPLACE FUNCTION get_f5_vulnerability_stats()
RETURNS TABLE (
  total_vulnerabilities BIGINT,
  critical_count BIGINT,
  high_count BIGINT,
  medium_count BIGINT,
  low_count BIGINT,
  exploited_count BIGINT,
  cisa_kev_count BIGINT,
  recent_30_days BIGINT,
  recent_7_days BIGINT,
  avg_cvss_score NUMERIC,
  max_cvss_score NUMERIC,
  latest_vulnerability TIMESTAMP
) AS $$
BEGIN
  RETURN QUERY
  SELECT
    COUNT(*)::BIGINT as total_vulnerabilities,
    COUNT(*) FILTER (WHERE severity = 'CRITICAL')::BIGINT as critical_count,
    COUNT(*) FILTER (WHERE severity = 'HIGH')::BIGINT as high_count,
    COUNT(*) FILTER (WHERE severity = 'MEDIUM')::BIGINT as medium_count,
    COUNT(*) FILTER (WHERE severity = 'LOW')::BIGINT as low_count,
    COUNT(*) FILTER (WHERE exploited_in_wild = true)::BIGINT as exploited_count,
    COUNT(*) FILTER (WHERE cisa_kev = true)::BIGINT as cisa_kev_count,
    COUNT(*) FILTER (WHERE published_at > NOW() - INTERVAL '30 days')::BIGINT as recent_30_days,
    COUNT(*) FILTER (WHERE published_at > NOW() - INTERVAL '7 days')::BIGINT as recent_7_days,
    ROUND(AVG(cvss_score), 2) as avg_cvss_score,
    MAX(cvss_score) as max_cvss_score,
    MAX(published_at) as latest_vulnerability
  FROM f5_vulnerabilities;
END;
$$ LANGUAGE plpgsql;

-- =====================================================
-- Create indexes for F5 queries
-- =====================================================
-- GIN index for array searches on vulnerable_products
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_f5_products
ON vulnerabilities USING gin(vulnerable_products)
WHERE vulnerable_products && ARRAY['%f5%', '%big-ip%', '%big-iq%'];

-- Index for F5-related text searches
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_f5_summary
ON vulnerabilities(summary)
WHERE summary ILIKE '%f5%' OR summary ILIKE '%big-ip%' OR summary ILIKE '%big-iq%';

-- =====================================================
-- Create F5 device configurations table
-- =====================================================
CREATE TABLE IF NOT EXISTS f5_device_configurations (
  id SERIAL PRIMARY KEY,
  device_id TEXT UNIQUE NOT NULL,

  -- Device identification
  hostname TEXT,
  management_ip TEXT,

  -- F5 BIG-IP specific info
  platform TEXT,                        -- 'BIG-IP', 'BIG-IQ', 'NGINX'
  model TEXT,                           -- 'i2600', 'i4800', 'Virtual Edition', etc.
  version TEXT NOT NULL,                -- e.g., '15.1.5', '16.1.2'
  build TEXT,                           -- e.g., '2.0.0.9'

  -- Modules/Licensing
  modules_licensed TEXT[],              -- ['LTM', 'ASM', 'APM', 'AFM', 'GTM']
  modules_provisioned TEXT[],           -- Active modules

  -- Configuration
  high_availability_mode TEXT,          -- 'standalone', 'active-standby', 'active-active'
  ha_peer_ip TEXT,

  -- Security posture
  last_config_backup TIMESTAMP,
  ssl_tls_version TEXT,
  admin_gui_exposed BOOLEAN DEFAULT false,
  ssh_exposed BOOLEAN DEFAULT false,

  -- Vulnerability tracking
  vulnerable_to_cves TEXT[],            -- Array of CVE IDs
  vulnerability_scan_date TIMESTAMP,

  -- Metadata
  location TEXT,
  environment TEXT,                     -- 'production', 'staging', 'development'
  criticality TEXT,                     -- 'critical', 'high', 'medium', 'low'
  owner TEXT,
  notes TEXT,

  -- Timestamps
  created_at TIMESTAMP DEFAULT NOW(),
  updated_at TIMESTAMP DEFAULT NOW(),
  last_seen_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_f5_devices_version ON f5_device_configurations(version);
CREATE INDEX IF NOT EXISTS idx_f5_devices_platform ON f5_device_configurations(platform);
CREATE INDEX IF NOT EXISTS idx_f5_devices_modules ON f5_device_configurations USING gin(modules_licensed);
CREATE INDEX IF NOT EXISTS idx_f5_devices_vulnerable_cves ON f5_device_configurations USING gin(vulnerable_to_cves);
CREATE INDEX IF NOT EXISTS idx_f5_devices_criticality ON f5_device_configurations(criticality);

-- =====================================================
-- Create trigger for F5 device configurations
-- =====================================================
CREATE TRIGGER update_f5_device_timestamp
  BEFORE UPDATE ON f5_device_configurations
  FOR EACH ROW
  EXECUTE FUNCTION update_fleetdm_timestamp();

-- =====================================================
-- Comments
-- =====================================================
COMMENT ON VIEW f5_vulnerabilities IS 'All vulnerabilities affecting F5 products (BIG-IP, BIG-IQ, NGINX)';
COMMENT ON VIEW f5_critical_vulnerabilities IS 'Critical and High severity F5 vulnerabilities with risk classification';
COMMENT ON VIEW f5_recent_vulnerabilities IS 'F5 vulnerabilities discovered in the last 90 days';
COMMENT ON FUNCTION get_f5_vulnerability_stats IS 'Statistical summary of F5 vulnerabilities';
COMMENT ON TABLE f5_device_configurations IS 'F5 BIG-IP device inventory with configuration and vulnerability tracking';

-- =====================================================
-- Migration complete
-- =====================================================
DO $$
BEGIN
  RAISE NOTICE '✅ Migration 008: F5 BIG-IP Support completed';
  RAISE NOTICE '   - Added 12 F5 vendor aliases (f5, bigip, big-ip, etc.)';
  RAISE NOTICE '   - Added 7 CPE patterns for F5 products';
  RAISE NOTICE '   - Created f5_vulnerabilities view';
  RAISE NOTICE '   - Created f5_critical_vulnerabilities view';
  RAISE NOTICE '   - Created f5_recent_vulnerabilities view';
  RAISE NOTICE '   - Created get_f5_vulnerability_stats() function';
  RAISE NOTICE '   - Created f5_device_configurations table';
  RAISE NOTICE '   - Added optimized indexes for F5 queries';
  RAISE NOTICE '';
  RAISE NOTICE '🎯 Next steps:';
  RAISE NOTICE '   1. Run F5 BIG-IP CVE import: node scripts/import-f5-cves.js';
  RAISE NOTICE '   2. Test F5 vulnerability queries: SELECT * FROM f5_vulnerabilities LIMIT 10;';
  RAISE NOTICE '   3. Add F5 devices: INSERT INTO f5_device_configurations ...';
  RAISE NOTICE '   4. View statistics: SELECT * FROM get_f5_vulnerability_stats();';
END $$;
