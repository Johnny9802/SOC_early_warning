-- =====================================================
-- OpenCTI Persistence Migration - UNIFIED
-- Version: 2.1.0
-- Date: 2025-10-10
-- Purpose: Complete schema for OpenCTI data persistence
-- =====================================================

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm"; -- For text search optimization

-- =====================================================
-- OPENCTI INDICATORS (Threat Indicators/IOCs)
-- =====================================================

CREATE TABLE IF NOT EXISTS opencti_indicators (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),

    -- OpenCTI identifiers
    opencti_id TEXT UNIQUE NOT NULL,
    standard_id TEXT,

    -- Indicator details
    indicator_type TEXT NOT NULL, -- 'ipv4-addr', 'domain-name', 'file', 'url', etc.
    pattern TEXT NOT NULL, -- STIX pattern
    pattern_type TEXT, -- 'stix', 'pcre', 'sigma', 'snort', 'suricata', 'yara'

    name TEXT,
    description TEXT,

    -- Classification
    indicator_types TEXT[], -- Array of types: ['malicious-activity', 'attribution', etc.]

    -- Validity
    valid_from TIMESTAMP WITH TIME ZONE,
    valid_until TIMESTAMP WITH TIME ZONE,

    -- Confidence & severity
    confidence INTEGER CHECK (confidence BETWEEN 0 AND 100),
    severity TEXT, -- 'low', 'medium', 'high', 'critical'

    -- Detection metadata
    detection_enabled BOOLEAN DEFAULT false,
    detection_rule TEXT,

    -- Relationships (denormalized for performance)
    related_threat_actors TEXT[], -- Names of associated threat actors
    related_malware TEXT[], -- Names of associated malware
    related_campaigns TEXT[], -- Names of associated campaigns

    -- Kill chain phases
    kill_chain_phases JSONB DEFAULT '[]'::jsonb,

    -- Labels & tags
    labels TEXT[],

    -- Source tracking
    source TEXT DEFAULT 'OpenCTI',
    created_by TEXT, -- OpenCTI user/organization

    -- Data freshness
    opencti_created_at TIMESTAMP WITH TIME ZONE,
    opencti_modified_at TIMESTAMP WITH TIME ZONE,
    last_sync_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),

    -- Local metadata
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_opencti_indicators_opencti_id ON opencti_indicators(opencti_id);
CREATE INDEX IF NOT EXISTS idx_opencti_indicators_type ON opencti_indicators(indicator_type);
CREATE INDEX IF NOT EXISTS idx_opencti_indicators_pattern ON opencti_indicators USING gin (pattern gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_opencti_indicators_valid ON opencti_indicators(valid_from, valid_until);
CREATE INDEX IF NOT EXISTS idx_opencti_indicators_labels ON opencti_indicators USING gin(labels);
CREATE INDEX IF NOT EXISTS idx_opencti_indicators_sync ON opencti_indicators(last_sync_at DESC);
CREATE INDEX IF NOT EXISTS idx_opencti_indicators_threat_actors ON opencti_indicators USING gin(related_threat_actors);

-- =====================================================
-- OPENCTI REPORTS (Intelligence reports)
-- =====================================================

CREATE TABLE IF NOT EXISTS opencti_reports (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),

    -- OpenCTI identifiers
    opencti_id TEXT UNIQUE NOT NULL,
    standard_id TEXT,

    -- Report details
    name TEXT NOT NULL,
    description TEXT,
    report_types TEXT[], -- 'threat-report', 'internal-report', etc.

    -- Content
    content TEXT, -- Full report content (markdown/text)
    content_html TEXT, -- HTML version if available

    -- Publication
    published TIMESTAMP WITH TIME ZONE,

    -- Confidence & reliability
    confidence INTEGER CHECK (confidence BETWEEN 0 AND 100),
    reliability TEXT, -- 'A' (completely reliable) to 'F' (unreliable)

    -- Associated entities (denormalized)
    threat_actors TEXT[],
    malware_families TEXT[],
    vulnerabilities TEXT[], -- CVE IDs
    campaigns TEXT[],
    indicators TEXT[], -- OpenCTI indicator IDs

    -- MITRE ATT&CK
    attack_patterns JSONB DEFAULT '[]'::jsonb, -- MITRE techniques

    -- Labels & tags
    labels TEXT[],
    external_references JSONB DEFAULT '[]'::jsonb,

    -- Source tracking
    source TEXT DEFAULT 'OpenCTI',
    created_by TEXT,

    -- Data freshness
    opencti_created_at TIMESTAMP WITH TIME ZONE,
    opencti_modified_at TIMESTAMP WITH TIME ZONE,
    last_sync_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),

    -- Local metadata
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_opencti_reports_opencti_id ON opencti_reports(opencti_id);
CREATE INDEX IF NOT EXISTS idx_opencti_reports_name ON opencti_reports USING gin (name gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_opencti_reports_published ON opencti_reports(published DESC);
CREATE INDEX IF NOT EXISTS idx_opencti_reports_types ON opencti_reports USING gin(report_types);
CREATE INDEX IF NOT EXISTS idx_opencti_reports_labels ON opencti_reports USING gin(labels);
CREATE INDEX IF NOT EXISTS idx_opencti_reports_sync ON opencti_reports(last_sync_at DESC);

-- =====================================================
-- OPENCTI RELATIONSHIPS (Entity relationships)
-- =====================================================

CREATE TABLE IF NOT EXISTS opencti_relationships (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),

    -- OpenCTI identifiers
    opencti_id TEXT UNIQUE NOT NULL,
    standard_id TEXT,

    -- Relationship details
    relationship_type TEXT NOT NULL, -- 'indicates', 'uses', 'targets', 'attributed-to', etc.

    -- Source and target (OpenCTI IDs)
    source_id TEXT NOT NULL,
    source_type TEXT, -- 'threat-actor', 'malware', 'indicator', etc.
    source_name TEXT,

    target_id TEXT NOT NULL,
    target_type TEXT,
    target_name TEXT,

    -- Metadata
    description TEXT,
    confidence INTEGER CHECK (confidence BETWEEN 0 AND 100),

    -- Validity
    start_time TIMESTAMP WITH TIME ZONE,
    stop_time TIMESTAMP WITH TIME ZONE,

    -- Source tracking
    source TEXT DEFAULT 'OpenCTI',
    created_by TEXT,

    -- Data freshness
    opencti_created_at TIMESTAMP WITH TIME ZONE,
    opencti_modified_at TIMESTAMP WITH TIME ZONE,
    last_sync_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),

    -- Local metadata
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_opencti_relationships_opencti_id ON opencti_relationships(opencti_id);
CREATE INDEX IF NOT EXISTS idx_opencti_relationships_type ON opencti_relationships(relationship_type);
CREATE INDEX IF NOT EXISTS idx_opencti_relationships_source ON opencti_relationships(source_id, source_type);
CREATE INDEX IF NOT EXISTS idx_opencti_relationships_target ON opencti_relationships(target_id, target_type);
CREATE INDEX IF NOT EXISTS idx_opencti_relationships_sync ON opencti_relationships(last_sync_at DESC);

-- =====================================================
-- OPENCTI ATTACK PATTERNS (MITRE ATT&CK)
-- =====================================================

CREATE TABLE IF NOT EXISTS opencti_attack_patterns (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),

    -- OpenCTI identifiers
    opencti_id TEXT UNIQUE NOT NULL,
    standard_id TEXT,

    -- MITRE ATT&CK details
    mitre_id TEXT, -- e.g., 'T1566.001'
    name TEXT NOT NULL,
    description TEXT,

    -- Kill chain
    kill_chain_phases JSONB DEFAULT '[]'::jsonb,

    -- Platform
    platforms TEXT[], -- 'Windows', 'Linux', 'macOS', etc.

    -- Detection
    detection_methods TEXT,

    -- Metadata
    external_references JSONB DEFAULT '[]'::jsonb,

    -- Source tracking
    source TEXT DEFAULT 'OpenCTI',
    created_by TEXT,

    -- Data freshness
    opencti_created_at TIMESTAMP WITH TIME ZONE,
    opencti_modified_at TIMESTAMP WITH TIME ZONE,
    last_sync_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),

    -- Local metadata
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_opencti_attack_patterns_opencti_id ON opencti_attack_patterns(opencti_id);
CREATE INDEX IF NOT EXISTS idx_opencti_attack_patterns_mitre_id ON opencti_attack_patterns(mitre_id);
CREATE INDEX IF NOT EXISTS idx_opencti_attack_patterns_name ON opencti_attack_patterns USING gin (name gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_opencti_attack_patterns_platforms ON opencti_attack_patterns USING gin(platforms);

-- =====================================================
-- OPENCTI SYNC METADATA (Track sync status)
-- =====================================================

CREATE TABLE IF NOT EXISTS opencti_sync_metadata (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),

    entity_type TEXT NOT NULL, -- 'threat_actors', 'malware', 'indicators', 'reports', etc.

    -- Sync status
    last_sync_at TIMESTAMP WITH TIME ZONE,
    last_sync_status TEXT, -- 'success', 'partial', 'failed'
    last_sync_error TEXT,

    -- Statistics
    total_entities INTEGER DEFAULT 0,
    entities_added INTEGER DEFAULT 0,
    entities_updated INTEGER DEFAULT 0,
    entities_failed INTEGER DEFAULT 0,

    -- Configuration
    sync_interval_hours INTEGER DEFAULT 24,
    enabled BOOLEAN DEFAULT true,

    -- Next sync calculation
    next_sync_at TIMESTAMP WITH TIME ZONE,

    -- Metadata
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),

    UNIQUE(entity_type)
);

CREATE INDEX IF NOT EXISTS idx_opencti_sync_entity_type ON opencti_sync_metadata(entity_type);
CREATE INDEX IF NOT EXISTS idx_opencti_sync_next_sync ON opencti_sync_metadata(next_sync_at);

-- =====================================================
-- ENHANCEMENT: Add OpenCTI reference to existing tables
-- =====================================================

-- Add OpenCTI tracking to threat_actors
ALTER TABLE threat_actors
    ADD COLUMN IF NOT EXISTS opencti_id TEXT,
    ADD COLUMN IF NOT EXISTS last_sync_at TIMESTAMP WITH TIME ZONE;

CREATE UNIQUE INDEX IF NOT EXISTS idx_threat_actors_opencti_id ON threat_actors(opencti_id) WHERE opencti_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_threat_actors_sync ON threat_actors(last_sync_at DESC);

-- Add OpenCTI tracking to malware
ALTER TABLE malware
    ADD COLUMN IF NOT EXISTS opencti_id TEXT,
    ADD COLUMN IF NOT EXISTS last_sync_at TIMESTAMP WITH TIME ZONE;

CREATE UNIQUE INDEX IF NOT EXISTS idx_malware_opencti_id ON malware(opencti_id) WHERE opencti_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_malware_sync ON malware(last_sync_at DESC);

-- Add OpenCTI tracking to campaigns (if exists)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'campaigns') THEN
        ALTER TABLE campaigns
            ADD COLUMN IF NOT EXISTS opencti_id TEXT,
            ADD COLUMN IF NOT EXISTS last_sync_at TIMESTAMP WITH TIME ZONE;

        CREATE UNIQUE INDEX IF NOT EXISTS idx_campaigns_opencti_id ON campaigns(opencti_id) WHERE opencti_id IS NOT NULL;
        CREATE INDEX IF NOT EXISTS idx_campaigns_sync ON campaigns(last_sync_at DESC);
    END IF;
END $$;

-- =====================================================
-- TRIGGERS
-- =====================================================

-- Create update_updated_at_column function if not exists
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER IF NOT EXISTS update_opencti_indicators_updated_at
    BEFORE UPDATE ON opencti_indicators
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER IF NOT EXISTS update_opencti_reports_updated_at
    BEFORE UPDATE ON opencti_reports
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER IF NOT EXISTS update_opencti_relationships_updated_at
    BEFORE UPDATE ON opencti_relationships
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER IF NOT EXISTS update_opencti_attack_patterns_updated_at
    BEFORE UPDATE ON opencti_attack_patterns
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER IF NOT EXISTS update_opencti_sync_metadata_updated_at
    BEFORE UPDATE ON opencti_sync_metadata
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- =====================================================
-- SEED DATA
-- =====================================================

-- Initialize sync metadata for all entity types
INSERT INTO opencti_sync_metadata (entity_type, sync_interval_hours, enabled) VALUES
    ('threat_actors', 24, true),
    ('malware', 24, true),
    ('indicators', 12, true),
    ('reports', 24, true),
    ('relationships', 24, true),
    ('attack_patterns', 168, true), -- Weekly for MITRE ATT&CK
    ('campaigns', 24, true)
ON CONFLICT (entity_type) DO NOTHING;

-- =====================================================
-- VIEWS
-- =====================================================

-- Active indicators view (valid and high confidence)
CREATE OR REPLACE VIEW opencti_active_indicators AS
SELECT
    i.*,
    CASE
        WHEN i.valid_until IS NULL OR i.valid_until > NOW() THEN true
        ELSE false
    END as is_valid,
    EXTRACT(EPOCH FROM (NOW() - i.last_sync_at))/3600 as hours_since_sync
FROM opencti_indicators i
WHERE (i.valid_until IS NULL OR i.valid_until > NOW())
  AND i.confidence >= 50
ORDER BY i.confidence DESC, i.opencti_modified_at DESC;

-- Recent reports view
CREATE OR REPLACE VIEW opencti_recent_reports AS
SELECT
    r.*,
    EXTRACT(EPOCH FROM (NOW() - r.last_sync_at))/3600 as hours_since_sync,
    array_length(r.threat_actors, 1) as threat_actor_count,
    array_length(r.malware_families, 1) as malware_count,
    array_length(r.vulnerabilities, 1) as vulnerability_count
FROM opencti_reports r
WHERE r.published > NOW() - INTERVAL '90 days'
ORDER BY r.published DESC;

-- Stale data view (data that needs refresh)
CREATE OR REPLACE VIEW opencti_stale_data AS
SELECT
    entity_type,
    last_sync_at,
    EXTRACT(EPOCH FROM (NOW() - last_sync_at))/3600 as hours_since_sync,
    sync_interval_hours,
    next_sync_at,
    total_entities,
    last_sync_status
FROM opencti_sync_metadata
WHERE enabled = true
  AND (
    last_sync_at IS NULL
    OR EXTRACT(EPOCH FROM (NOW() - last_sync_at))/3600 > sync_interval_hours
  )
ORDER BY
    CASE last_sync_status
        WHEN 'failed' THEN 1
        WHEN 'partial' THEN 2
        ELSE 3
    END,
    hours_since_sync DESC NULLS FIRST;

-- =====================================================
-- FUNCTIONS FOR MAINTENANCE
-- =====================================================

-- Function to clean up expired indicators
CREATE OR REPLACE FUNCTION cleanup_expired_opencti_indicators()
RETURNS INTEGER AS $$
DECLARE
  deleted_count INTEGER;
BEGIN
  DELETE FROM opencti_indicators
  WHERE valid_until IS NOT NULL
    AND valid_until < NOW() - INTERVAL '30 days';

  GET DIAGNOSTICS deleted_count = ROW_COUNT;
  RETURN deleted_count;
END;
$$ LANGUAGE plpgsql;

-- =====================================================
-- GRANTS
-- =====================================================

-- Grant permissions to cti_user (adjust username as needed)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cti_user') THEN
        GRANT ALL PRIVILEGES ON opencti_indicators TO cti_user;
        GRANT ALL PRIVILEGES ON opencti_reports TO cti_user;
        GRANT ALL PRIVILEGES ON opencti_relationships TO cti_user;
        GRANT ALL PRIVILEGES ON opencti_attack_patterns TO cti_user;
        GRANT ALL PRIVILEGES ON opencti_sync_metadata TO cti_user;
    END IF;
END $$;

-- =====================================================
-- COMMENTS
-- =====================================================

COMMENT ON TABLE opencti_indicators IS 'Persistent storage for OpenCTI threat indicators with intelligent caching';
COMMENT ON TABLE opencti_reports IS 'Persistent storage for OpenCTI intelligence reports';
COMMENT ON TABLE opencti_relationships IS 'Persistent storage for OpenCTI entity relationships';
COMMENT ON TABLE opencti_attack_patterns IS 'Persistent storage for MITRE ATT&CK techniques from OpenCTI';
COMMENT ON TABLE opencti_sync_metadata IS 'Tracks synchronization status for OpenCTI entities';

COMMENT ON COLUMN opencti_indicators.pattern IS 'STIX pattern or detection signature';
COMMENT ON COLUMN opencti_indicators.last_sync_at IS 'Last time this indicator was synced from OpenCTI';
COMMENT ON COLUMN opencti_sync_metadata.next_sync_at IS 'Calculated next sync time based on interval';

-- =====================================================
-- MIGRATION COMPLETE
-- =====================================================

DO $$
BEGIN
  RAISE NOTICE '=======================================================';
  RAISE NOTICE 'OpenCTI Persistence Migration Completed Successfully';
  RAISE NOTICE '=======================================================';
  RAISE NOTICE 'Created tables:';
  RAISE NOTICE '  - opencti_indicators';
  RAISE NOTICE '  - opencti_reports';
  RAISE NOTICE '  - opencti_relationships';
  RAISE NOTICE '  - opencti_attack_patterns';
  RAISE NOTICE '  - opencti_sync_metadata';
  RAISE NOTICE '';
  RAISE NOTICE 'Enhanced existing tables:';
  RAISE NOTICE '  - threat_actors (added opencti_id, last_sync_at)';
  RAISE NOTICE '  - malware (added opencti_id, last_sync_at)';
  RAISE NOTICE '  - campaigns (added opencti_id, last_sync_at if exists)';
  RAISE NOTICE '';
  RAISE NOTICE 'Created views:';
  RAISE NOTICE '  - opencti_active_indicators';
  RAISE NOTICE '  - opencti_recent_reports';
  RAISE NOTICE '  - opencti_stale_data';
  RAISE NOTICE '';
  RAISE NOTICE 'Created functions:';
  RAISE NOTICE '  - cleanup_expired_opencti_indicators()';
  RAISE NOTICE '';
  RAISE NOTICE 'Sync intervals configured:';
  RAISE NOTICE '  - threat_actors: 24 hours';
  RAISE NOTICE '  - malware: 24 hours';
  RAISE NOTICE '  - indicators: 12 hours';
  RAISE NOTICE '  - reports: 24 hours';
  RAISE NOTICE '  - attack_patterns: 168 hours (weekly)';
  RAISE NOTICE '=======================================================';
END $$;
