-- =====================================================
-- OpenCTI Data Persistence Schema
-- Migration: 001_opencti_persistence.sql
-- Purpose: Create tables for caching OpenCTI data locally
-- =====================================================

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm"; -- For text search optimization

-- =====================================================
-- THREAT INDICATORS (IOCs from OpenCTI)
-- =====================================================

CREATE TABLE IF NOT EXISTS opencti_indicators (
  id SERIAL PRIMARY KEY,
  opencti_id VARCHAR(255) UNIQUE NOT NULL,
  standard_id VARCHAR(255),

  -- Indicator details
  pattern TEXT NOT NULL,
  pattern_type VARCHAR(100) NOT NULL, -- ipv4-addr, domain-name, file:hashes.MD5, etc.
  indicator_types TEXT[], -- malicious-activity, attribution, etc.
  name VARCHAR(500),
  description TEXT,

  -- Classification
  valid_from TIMESTAMP WITH TIME ZONE,
  valid_until TIMESTAMP WITH TIME ZONE,
  confidence INTEGER DEFAULT 50, -- 0-100
  severity VARCHAR(50), -- low, medium, high, critical
  score INTEGER, -- 0-100

  -- Context
  created_by VARCHAR(255),
  labels TEXT[],
  external_references JSONB DEFAULT '[]'::jsonb,

  -- Kill chain phases
  kill_chain_phases JSONB DEFAULT '[]'::jsonb,

  -- Relationships (stored as references)
  related_threat_actors TEXT[],
  related_malware TEXT[],
  related_campaigns TEXT[],

  -- Raw data from OpenCTI
  raw_data JSONB,

  -- Metadata
  source VARCHAR(100) DEFAULT 'OpenCTI',
  last_synced_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Indexes for indicators
CREATE INDEX IF NOT EXISTS idx_opencti_indicators_opencti_id ON opencti_indicators(opencti_id);
CREATE INDEX IF NOT EXISTS idx_opencti_indicators_pattern_type ON opencti_indicators(pattern_type);
CREATE INDEX IF NOT EXISTS idx_opencti_indicators_confidence ON opencti_indicators(confidence DESC);
CREATE INDEX IF NOT EXISTS idx_opencti_indicators_valid_from ON opencti_indicators(valid_from);
CREATE INDEX IF NOT EXISTS idx_opencti_indicators_valid_until ON opencti_indicators(valid_until);
CREATE INDEX IF NOT EXISTS idx_opencti_indicators_labels ON opencti_indicators USING GIN(labels);
CREATE INDEX IF NOT EXISTS idx_opencti_indicators_pattern_search ON opencti_indicators USING GIN(pattern gin_trgm_ops);

-- =====================================================
-- OPENCTI REPORTS
-- =====================================================

CREATE TABLE IF NOT EXISTS opencti_reports (
  id SERIAL PRIMARY KEY,
  opencti_id VARCHAR(255) UNIQUE NOT NULL,
  standard_id VARCHAR(255),

  -- Report details
  name VARCHAR(500) NOT NULL,
  description TEXT,
  report_types TEXT[], -- threat-report, internal-report, etc.
  published TIMESTAMP WITH TIME ZONE,

  -- Content
  content TEXT,
  content_mapping JSONB,

  -- Classification
  confidence INTEGER DEFAULT 50,
  reliability VARCHAR(50), -- A (completely reliable) to F (unreliable)

  -- Context
  created_by VARCHAR(255),
  labels TEXT[],
  external_references JSONB DEFAULT '[]'::jsonb,

  -- Related entities
  object_refs TEXT[], -- References to other OpenCTI entities

  -- Raw data
  raw_data JSONB,

  -- Metadata
  source VARCHAR(100) DEFAULT 'OpenCTI',
  last_synced_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Indexes for reports
CREATE INDEX IF NOT EXISTS idx_opencti_reports_opencti_id ON opencti_reports(opencti_id);
CREATE INDEX IF NOT EXISTS idx_opencti_reports_published ON opencti_reports(published DESC);
CREATE INDEX IF NOT EXISTS idx_opencti_reports_confidence ON opencti_reports(confidence DESC);
CREATE INDEX IF NOT EXISTS idx_opencti_reports_labels ON opencti_reports USING GIN(labels);
CREATE INDEX IF NOT EXISTS idx_opencti_reports_name_search ON opencti_reports USING GIN(name gin_trgm_ops);

-- =====================================================
-- OPENCTI CAMPAIGNS
-- =====================================================

CREATE TABLE IF NOT EXISTS opencti_campaigns (
  id SERIAL PRIMARY KEY,
  opencti_id VARCHAR(255) UNIQUE NOT NULL,
  standard_id VARCHAR(255),

  -- Campaign details
  name VARCHAR(500) NOT NULL,
  description TEXT,
  aliases TEXT[],

  -- Timeline
  first_seen TIMESTAMP WITH TIME ZONE,
  last_seen TIMESTAMP WITH TIME ZONE,

  -- Objective
  objective TEXT,

  -- Classification
  confidence INTEGER DEFAULT 50,

  -- Context
  created_by VARCHAR(255),
  labels TEXT[],
  external_references JSONB DEFAULT '[]'::jsonb,

  -- Raw data
  raw_data JSONB,

  -- Metadata
  source VARCHAR(100) DEFAULT 'OpenCTI',
  last_synced_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Indexes for campaigns
CREATE INDEX IF NOT EXISTS idx_opencti_campaigns_opencti_id ON opencti_campaigns(opencti_id);
CREATE INDEX IF NOT EXISTS idx_opencti_campaigns_first_seen ON opencti_campaigns(first_seen DESC);
CREATE INDEX IF NOT EXISTS idx_opencti_campaigns_labels ON opencti_campaigns USING GIN(labels);

-- =====================================================
-- OPENCTI RELATIONSHIPS
-- =====================================================

CREATE TABLE IF NOT EXISTS opencti_relationships (
  id SERIAL PRIMARY KEY,
  opencti_id VARCHAR(255) UNIQUE NOT NULL,
  standard_id VARCHAR(255),

  -- Relationship
  relationship_type VARCHAR(100) NOT NULL, -- indicates, targets, uses, attributed-to, etc.
  source_ref VARCHAR(255) NOT NULL, -- OpenCTI ID of source
  target_ref VARCHAR(255) NOT NULL, -- OpenCTI ID of target

  -- Details
  description TEXT,
  start_time TIMESTAMP WITH TIME ZONE,
  stop_time TIMESTAMP WITH TIME ZONE,

  -- Classification
  confidence INTEGER DEFAULT 50,

  -- Context
  created_by VARCHAR(255),
  labels TEXT[],

  -- Raw data
  raw_data JSONB,

  -- Metadata
  source VARCHAR(100) DEFAULT 'OpenCTI',
  last_synced_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Indexes for relationships
CREATE INDEX IF NOT EXISTS idx_opencti_relationships_opencti_id ON opencti_relationships(opencti_id);
CREATE INDEX IF NOT EXISTS idx_opencti_relationships_type ON opencti_relationships(relationship_type);
CREATE INDEX IF NOT EXISTS idx_opencti_relationships_source ON opencti_relationships(source_ref);
CREATE INDEX IF NOT EXISTS idx_opencti_relationships_target ON opencti_relationships(target_ref);
CREATE INDEX IF NOT EXISTS idx_opencti_relationships_confidence ON opencti_relationships(confidence DESC);

-- =====================================================
-- OPENCTI SYNC STATUS
-- =====================================================

CREATE TABLE IF NOT EXISTS opencti_sync_status (
  id SERIAL PRIMARY KEY,
  entity_type VARCHAR(100) UNIQUE NOT NULL, -- indicators, reports, threat-actors, malware, etc.

  -- Sync tracking
  last_successful_sync TIMESTAMP WITH TIME ZONE,
  last_failed_sync TIMESTAMP WITH TIME ZONE,
  last_sync_duration_ms INTEGER,

  -- Statistics
  total_entities_synced INTEGER DEFAULT 0,
  entities_added INTEGER DEFAULT 0,
  entities_updated INTEGER DEFAULT 0,
  consecutive_failures INTEGER DEFAULT 0,

  -- Configuration
  sync_enabled BOOLEAN DEFAULT TRUE,
  sync_interval_hours INTEGER DEFAULT 24, -- How often to refresh
  max_age_hours INTEGER DEFAULT 48, -- When data is considered stale

  -- Error tracking
  last_error TEXT,
  error_count INTEGER DEFAULT 0,

  -- Metadata
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Initialize sync status for common entity types
INSERT INTO opencti_sync_status (entity_type, sync_interval_hours, max_age_hours)
VALUES
  ('indicators', 12, 24),
  ('reports', 24, 48),
  ('threat-actors', 24, 48),
  ('malware', 24, 48),
  ('campaigns', 24, 48),
  ('relationships', 12, 24)
ON CONFLICT (entity_type) DO NOTHING;

-- =====================================================
-- ENHANCED THREAT ACTORS TABLE (add OpenCTI specific fields)
-- =====================================================

-- Add opencti_id to existing threat_actors table if not exists
ALTER TABLE threat_actors
  ADD COLUMN IF NOT EXISTS opencti_id VARCHAR(255),
  ADD COLUMN IF NOT EXISTS standard_id VARCHAR(255),
  ADD COLUMN IF NOT EXISTS last_synced_at TIMESTAMP WITH TIME ZONE;

CREATE UNIQUE INDEX IF NOT EXISTS idx_threat_actors_opencti_id
  ON threat_actors(opencti_id) WHERE opencti_id IS NOT NULL;

-- =====================================================
-- ENHANCED MALWARE TABLE (add OpenCTI specific fields)
-- =====================================================

-- Add opencti_id to existing malware table if not exists
ALTER TABLE malware
  ADD COLUMN IF NOT EXISTS opencti_id VARCHAR(255),
  ADD COLUMN IF NOT EXISTS standard_id VARCHAR(255),
  ADD COLUMN IF NOT EXISTS last_synced_at TIMESTAMP WITH TIME ZONE;

CREATE UNIQUE INDEX IF NOT EXISTS idx_malware_opencti_id
  ON malware(opencti_id) WHERE opencti_id IS NOT NULL;

-- =====================================================
-- VIEWS FOR EASY QUERYING
-- =====================================================

-- Active indicators view (only valid ones)
CREATE OR REPLACE VIEW opencti_active_indicators AS
SELECT
  i.*,
  CASE
    WHEN i.valid_until IS NULL THEN TRUE
    WHEN i.valid_until > NOW() THEN TRUE
    ELSE FALSE
  END as is_valid,
  EXTRACT(EPOCH FROM (NOW() - i.last_synced_at))/3600 as hours_since_sync
FROM opencti_indicators i
WHERE
  (i.valid_until IS NULL OR i.valid_until > NOW())
  AND i.confidence >= 50;

-- Recent reports view
CREATE OR REPLACE VIEW opencti_recent_reports AS
SELECT
  r.*,
  EXTRACT(EPOCH FROM (NOW() - r.last_synced_at))/3600 as hours_since_sync
FROM opencti_reports r
WHERE r.published > NOW() - INTERVAL '90 days'
ORDER BY r.published DESC;

-- Stale data view (needs refresh)
CREATE OR REPLACE VIEW opencti_stale_entities AS
SELECT
  entity_type,
  last_successful_sync,
  EXTRACT(EPOCH FROM (NOW() - last_successful_sync))/3600 as hours_since_sync,
  max_age_hours,
  consecutive_failures
FROM opencti_sync_status
WHERE
  sync_enabled = TRUE
  AND (
    last_successful_sync IS NULL
    OR EXTRACT(EPOCH FROM (NOW() - last_successful_sync))/3600 > max_age_hours
  )
ORDER BY consecutive_failures DESC, hours_since_sync DESC;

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

-- Function to update sync status
CREATE OR REPLACE FUNCTION update_opencti_sync_status(
  p_entity_type VARCHAR,
  p_success BOOLEAN,
  p_duration_ms INTEGER DEFAULT NULL,
  p_entities_added INTEGER DEFAULT 0,
  p_entities_updated INTEGER DEFAULT 0,
  p_error TEXT DEFAULT NULL
)
RETURNS VOID AS $$
BEGIN
  IF p_success THEN
    UPDATE opencti_sync_status SET
      last_successful_sync = NOW(),
      last_sync_duration_ms = COALESCE(p_duration_ms, last_sync_duration_ms),
      total_entities_synced = total_entities_synced + p_entities_added + p_entities_updated,
      entities_added = p_entities_added,
      entities_updated = p_entities_updated,
      consecutive_failures = 0,
      last_error = NULL,
      updated_at = NOW()
    WHERE entity_type = p_entity_type;
  ELSE
    UPDATE opencti_sync_status SET
      last_failed_sync = NOW(),
      consecutive_failures = consecutive_failures + 1,
      last_error = p_error,
      error_count = error_count + 1,
      updated_at = NOW()
    WHERE entity_type = p_entity_type;
  END IF;
END;
$$ LANGUAGE plpgsql;

-- =====================================================
-- GRANT PERMISSIONS (adjust user as needed)
-- =====================================================

-- Assuming 'cti_user' is the application database user
-- GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO cti_user;
-- GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO cti_user;
-- GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO cti_user;

-- =====================================================
-- MIGRATION COMPLETE
-- =====================================================

-- Log migration completion
DO $$
BEGIN
  RAISE NOTICE 'OpenCTI persistence schema migration completed successfully';
  RAISE NOTICE 'Created tables: opencti_indicators, opencti_reports, opencti_campaigns, opencti_relationships, opencti_sync_status';
  RAISE NOTICE 'Enhanced tables: threat_actors, malware';
  RAISE NOTICE 'Created views: opencti_active_indicators, opencti_recent_reports, opencti_stale_entities';
  RAISE NOTICE 'Created functions: cleanup_expired_opencti_indicators, update_opencti_sync_status';
END $$;
