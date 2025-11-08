-- =====================================================
-- Migration 012: EPSS-Plus CVE Prediction System
-- Version: 1.0
-- Date: 2025-10-29
-- Description: Adds EPSS-Plus scoring system with:
--              - Actor Intelligence (APT profiling & matching)
--              - Organization profiles with sector/country targeting
--              - Configurable weights for scoring
--              - EPSS timeseries tracking
--              - Actor Pressure Score (APS) calculation
-- =====================================================

-- =====================================================
-- Table: org_profiles
-- Purpose: Store organization profiles for contextualized scoring
-- =====================================================
CREATE TABLE IF NOT EXISTS org_profiles (
    id SERIAL PRIMARY KEY,
    org_name VARCHAR(255) NOT NULL,

    -- Targeting context
    sectors TEXT[] DEFAULT ARRAY[]::TEXT[],              -- ['government', 'finance', 'healthcare']
    country VARCHAR(10) DEFAULT 'IT',                    -- ISO country code

    -- Infrastructure exposure
    internet_exposure_pct DECIMAL(5,2) DEFAULT 0.0,      -- 0.00 to 100.00

    -- Detection capabilities
    has_siem BOOLEAN DEFAULT false,
    has_edr BOOLEAN DEFAULT false,
    has_ndr BOOLEAN DEFAULT false,
    has_waf BOOLEAN DEFAULT false,

    -- Configuration reference
    custom_config_id INTEGER,                            -- References epss_plus_config(id)

    -- Metadata
    notes TEXT,

    -- Timestamps
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_org_profiles_name ON org_profiles(org_name);
CREATE INDEX IF NOT EXISTS idx_org_profiles_country ON org_profiles(country);
CREATE INDEX IF NOT EXISTS idx_org_profiles_sectors ON org_profiles USING gin(sectors);

-- Insert default organization profile
INSERT INTO org_profiles (org_name, sectors, country, internet_exposure_pct, has_siem, has_edr)
VALUES ('Default Organization', ARRAY['government', 'finance'], 'IT', 25.0, true, true)
ON CONFLICT DO NOTHING;

-- =====================================================
-- Table: epss_plus_config
-- Purpose: Store configurable weights and thresholds for EPSS-Plus scoring
-- =====================================================
CREATE TABLE IF NOT EXISTS epss_plus_config (
    id SERIAL PRIMARY KEY,
    org_id INTEGER REFERENCES org_profiles(id) ON DELETE SET NULL,
    config_name VARCHAR(255) NOT NULL,

    -- Likelihood Ratios (Bayesian multipliers)
    weights JSONB NOT NULL DEFAULT '{
        "LR_kev": 20,
        "LR_metasploit": 5,
        "LR_public_poc": 3,
        "K_internet_exposed": 3,
        "LR_low_detection": 2,
        "beta_av_network": 0.6,
        "beta_av_adjacent": 0.3,
        "beta_av_local": 0.1,
        "beta_pr_none": 0.5,
        "beta_pr_low": 0.2,
        "beta_ui_none": 0.3,
        "beta_scope_changed": 0.2,
        "gamma": 2.0,
        "lambda": 1.0
    }'::jsonb,

    -- Priority thresholds (score buckets)
    thresholds JSONB NOT NULL DEFAULT '{
        "P1_critical": 85,
        "P2_high": 65,
        "P3_medium": 35
    }'::jsonb,

    -- Flags
    is_default BOOLEAN DEFAULT false,
    is_active BOOLEAN DEFAULT true,

    -- Timestamps
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW(),

    UNIQUE(org_id, config_name)
);

CREATE INDEX IF NOT EXISTS idx_epss_plus_config_org ON epss_plus_config(org_id);
CREATE INDEX IF NOT EXISTS idx_epss_plus_config_default ON epss_plus_config(is_default) WHERE is_default = true;

-- Insert default configuration
INSERT INTO epss_plus_config (config_name, is_default)
VALUES ('Default EPSS-Plus Config', true)
ON CONFLICT DO NOTHING;

-- =====================================================
-- Table: threat_actors_extended
-- Purpose: Extended threat actor profiles with targeting intelligence
--          (Extends existing threat_actors table with EPSS-Plus specific fields)
-- =====================================================
-- Note: We extend the existing threat_actors table instead of creating a new one
ALTER TABLE threat_actors ADD COLUMN IF NOT EXISTS origin_country VARCHAR(10);
ALTER TABLE threat_actors ADD COLUMN IF NOT EXISTS target_sectors TEXT[] DEFAULT ARRAY[]::TEXT[];
ALTER TABLE threat_actors ADD COLUMN IF NOT EXISTS target_countries TEXT[] DEFAULT ARRAY[]::TEXT[];
ALTER TABLE threat_actors ADD COLUMN IF NOT EXISTS ttps TEXT[] DEFAULT ARRAY[]::TEXT[];
ALTER TABLE threat_actors ADD COLUMN IF NOT EXISTS mitre_id VARCHAR(50);
ALTER TABLE threat_actors ADD COLUMN IF NOT EXISTS activity_trend_score DECIMAL(3,2) DEFAULT 0.5;

-- Add indexes for new columns
CREATE INDEX IF NOT EXISTS idx_threat_actors_origin_country ON threat_actors(origin_country);
CREATE INDEX IF NOT EXISTS idx_threat_actors_target_sectors ON threat_actors USING gin(target_sectors);
CREATE INDEX IF NOT EXISTS idx_threat_actors_target_countries ON threat_actors USING gin(target_countries);

-- =====================================================
-- Table: actor_cve_links
-- Purpose: Link threat actors to CVEs with evidence and confidence
-- =====================================================
CREATE TABLE IF NOT EXISTS actor_cve_links (
    id SERIAL PRIMARY KEY,
    actor_id UUID REFERENCES threat_actors(id) ON DELETE CASCADE,
    cve_id TEXT NOT NULL,

    -- Evidence type
    evidence_type VARCHAR(50) NOT NULL CHECK (evidence_type IN ('direct', 'proxy', 'inferred')),

    -- Confidence scoring
    confidence_score DECIMAL(3,2) DEFAULT 0.5 CHECK (confidence_score BETWEEN 0 AND 1),

    -- Source attribution
    source TEXT,                                         -- 'CERT-AgID', 'AlienVault OTX', 'MITRE', etc.
    reference_url TEXT,

    -- Metadata
    notes TEXT,

    -- Timestamps
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW(),

    UNIQUE(actor_id, cve_id, evidence_type)
);

CREATE INDEX IF NOT EXISTS idx_actor_cve_links_cve ON actor_cve_links(cve_id);
CREATE INDEX IF NOT EXISTS idx_actor_cve_links_actor ON actor_cve_links(actor_id);
CREATE INDEX IF NOT EXISTS idx_actor_cve_links_evidence ON actor_cve_links(evidence_type);
CREATE INDEX IF NOT EXISTS idx_actor_cve_links_confidence ON actor_cve_links(confidence_score DESC);

-- =====================================================
-- Table: cve_epss_plus_scores
-- Purpose: Store calculated EPSS-Plus scores with explainability
-- =====================================================
CREATE TABLE IF NOT EXISTS cve_epss_plus_scores (
    id SERIAL PRIMARY KEY,
    cve_id TEXT NOT NULL,
    org_id INTEGER REFERENCES org_profiles(id) ON DELETE CASCADE,

    -- Score components
    epss_score DECIMAL(5,4),                             -- Raw EPSS score (0.0000 to 1.0000)
    epss_plus_base_score INTEGER CHECK (epss_plus_base_score BETWEEN 0 AND 100),
    actor_pressure_score DECIMAL(5,4),                   -- APS (0.0000 to 1.0000)
    final_score INTEGER CHECK (final_score BETWEEN 0 AND 100),

    -- Priority bucket
    priority_bucket VARCHAR(10) CHECK (priority_bucket IN ('P1', 'P2', 'P3', 'P4')),

    -- Explainability (stores detailed breakdown)
    explainability JSONB DEFAULT '{}'::jsonb,

    -- Model version tracking
    model_version VARCHAR(50) DEFAULT '1.0',
    config_id INTEGER REFERENCES epss_plus_config(id) ON DELETE SET NULL,

    -- Timestamps
    scored_at TIMESTAMP DEFAULT NOW(),
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cve_scores_cve_org ON cve_epss_plus_scores(cve_id, org_id);
CREATE INDEX IF NOT EXISTS idx_cve_scores_final_score ON cve_epss_plus_scores(final_score DESC);
CREATE INDEX IF NOT EXISTS idx_cve_scores_priority ON cve_epss_plus_scores(priority_bucket);
CREATE INDEX IF NOT EXISTS idx_cve_scores_scored_at ON cve_epss_plus_scores(scored_at DESC);
CREATE INDEX IF NOT EXISTS idx_cve_scores_org ON cve_epss_plus_scores(org_id);

-- Partial unique index to prevent duplicate scores on same day
CREATE UNIQUE INDEX IF NOT EXISTS idx_cve_scores_unique_per_day
ON cve_epss_plus_scores(cve_id, org_id, DATE(scored_at));

-- =====================================================
-- Table: epss_history
-- Purpose: Store EPSS timeseries for trend analysis
-- =====================================================
CREATE TABLE IF NOT EXISTS epss_history (
    id SERIAL PRIMARY KEY,
    cve_id TEXT NOT NULL,

    -- EPSS data
    epss_score DECIMAL(5,4) NOT NULL CHECK (epss_score BETWEEN 0 AND 1),
    percentile DECIMAL(5,4),

    -- Date tracking
    recorded_date DATE NOT NULL,

    -- Timestamps
    created_at TIMESTAMP DEFAULT NOW(),

    UNIQUE(cve_id, recorded_date)
);

CREATE INDEX IF NOT EXISTS idx_epss_history_cve ON epss_history(cve_id);
CREATE INDEX IF NOT EXISTS idx_epss_history_date ON epss_history(recorded_date DESC);
CREATE INDEX IF NOT EXISTS idx_epss_history_cve_date ON epss_history(cve_id, recorded_date DESC);

-- =====================================================
-- Table: data_source_status
-- Purpose: Track data ingestion jobs and health
-- =====================================================
CREATE TABLE IF NOT EXISTS data_source_status (
    id SERIAL PRIMARY KEY,
    source_name VARCHAR(100) NOT NULL UNIQUE,            -- 'EPSS', 'KEV', 'MITRE', 'CERT-AgID', etc.

    -- Sync status
    last_sync_at TIMESTAMP,
    last_sync_status VARCHAR(50),                        -- 'success', 'partial', 'failed'
    records_fetched INTEGER DEFAULT 0,
    records_updated INTEGER DEFAULT 0,
    records_failed INTEGER DEFAULT 0,

    -- Error tracking
    errors_log TEXT,

    -- Scheduling
    sync_frequency VARCHAR(50),                          -- 'daily', 'weekly', 'monthly'
    next_scheduled_sync TIMESTAMP,

    -- Metadata
    last_successful_sync TIMESTAMP,
    consecutive_failures INTEGER DEFAULT 0,

    -- Timestamps
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_data_source_status_source ON data_source_status(source_name);
CREATE INDEX IF NOT EXISTS idx_data_source_status_last_sync ON data_source_status(last_sync_at DESC);

-- Insert default data sources
INSERT INTO data_source_status (source_name, sync_frequency) VALUES
    ('EPSS', 'daily'),
    ('CISA_KEV', 'daily'),
    ('MITRE_ATTACK', 'monthly'),
    ('CERT_AgID', 'weekly'),
    ('EXPLOIT_DB', 'weekly'),
    ('METASPLOIT', 'monthly'),
    ('NVD', 'daily')
ON CONFLICT (source_name) DO NOTHING;

-- =====================================================
-- Table: cve_enrichment_cache
-- Purpose: Cache enriched CVE data for fast scoring
-- =====================================================
CREATE TABLE IF NOT EXISTS cve_enrichment_cache (
    id SERIAL PRIMARY KEY,
    cve_id TEXT NOT NULL UNIQUE,

    -- Enrichment data (denormalized for performance)
    in_kev BOOLEAN DEFAULT false,
    has_metasploit BOOLEAN DEFAULT false,
    has_public_poc BOOLEAN DEFAULT false,
    has_shodan_exposure BOOLEAN DEFAULT false,

    -- CVSS parsed components
    cvss_av VARCHAR(20),                                 -- Attack Vector
    cvss_pr VARCHAR(20),                                 -- Privileges Required
    cvss_ui VARCHAR(20),                                 -- User Interaction
    cvss_scope VARCHAR(20),                              -- Scope

    -- EPSS data (cached from latest)
    current_epss_score DECIMAL(5,4),
    epss_7d_slope DECIMAL(8,6),                          -- Trend over 7 days
    epss_30d_slope DECIMAL(8,6),                         -- Trend over 30 days

    -- Threat Actor associations count
    linked_actors_count INTEGER DEFAULT 0,

    -- Cache metadata
    enriched_at TIMESTAMP DEFAULT NOW(),
    cache_valid_until TIMESTAMP DEFAULT NOW() + INTERVAL '24 hours',

    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cve_enrichment_cve ON cve_enrichment_cache(cve_id);
CREATE INDEX IF NOT EXISTS idx_cve_enrichment_kev ON cve_enrichment_cache(in_kev) WHERE in_kev = true;
CREATE INDEX IF NOT EXISTS idx_cve_enrichment_cache_valid ON cve_enrichment_cache(cache_valid_until DESC);

-- =====================================================
-- View: v_cve_prediction_ready
-- Purpose: Materialized view for fast CVE scoring queries
-- =====================================================
CREATE OR REPLACE VIEW v_cve_prediction_ready AS
SELECT
    v.cve_id,
    v.cvss_score,
    v.cvss_vector,
    v.severity,
    v.epss_score,
    v.cisa_kev AS in_kev,
    v.exploit_available,
    v.apt_groups,
    v.published_at,

    -- Enrichment cache
    e.has_metasploit,
    e.has_public_poc,
    e.cvss_av,
    e.cvss_pr,
    e.cvss_ui,
    e.cvss_scope,
    e.current_epss_score,
    e.epss_7d_slope,
    e.linked_actors_count,

    -- Latest score
    s.final_score AS latest_score,
    s.priority_bucket AS latest_priority,
    s.scored_at AS latest_scored_at

FROM vulnerabilities v
LEFT JOIN cve_enrichment_cache e ON v.cve_id = e.cve_id
LEFT JOIN LATERAL (
    SELECT final_score, priority_bucket, scored_at
    FROM cve_epss_plus_scores
    WHERE cve_id = v.cve_id
    ORDER BY scored_at DESC
    LIMIT 1
) s ON true
WHERE v.cvss_score IS NOT NULL
ORDER BY v.cvss_score DESC NULLS LAST;

-- =====================================================
-- Function: calculate_actor_relevance
-- Purpose: Calculate relevance score between an actor and organization
-- =====================================================
CREATE OR REPLACE FUNCTION calculate_actor_relevance(
    actor_target_sectors TEXT[],
    actor_target_countries TEXT[],
    org_sectors TEXT[],
    org_country VARCHAR(10)
)
RETURNS DECIMAL(3,2) AS $$
DECLARE
    sector_match_score DECIMAL(3,2) := 0.0;
    country_match_score DECIMAL(3,2) := 0.0;
    final_score DECIMAL(3,2);
BEGIN
    -- Sector match (weight 60%)
    IF actor_target_sectors && org_sectors THEN
        sector_match_score := 0.6 * (
            cardinality(actor_target_sectors & org_sectors)::DECIMAL /
            GREATEST(cardinality(org_sectors), 1)
        );
    END IF;

    -- Country match (weight 40%)
    IF org_country = ANY(actor_target_countries) THEN
        country_match_score := 0.4;
    -- Special case: EU countries
    ELSIF 'EU' = ANY(actor_target_countries) AND org_country IN ('IT', 'FR', 'DE', 'ES', 'NL', 'PL', 'BE', 'AT', 'SE', 'DK', 'FI', 'PT', 'GR', 'CZ', 'RO', 'HU', 'SK', 'BG', 'HR', 'SI', 'LT', 'LV', 'EE', 'IE', 'CY', 'LU', 'MT') THEN
        country_match_score := 0.3;
    END IF;

    final_score := sector_match_score + country_match_score;

    RETURN LEAST(final_score, 1.0);
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- =====================================================
-- Function: refresh_cve_enrichment_cache
-- Purpose: Refresh enrichment cache for a single CVE
-- =====================================================
CREATE OR REPLACE FUNCTION refresh_cve_enrichment_cache(p_cve_id TEXT)
RETURNS VOID AS $$
BEGIN
    INSERT INTO cve_enrichment_cache (
        cve_id,
        in_kev,
        current_epss_score,
        epss_7d_slope,
        epss_30d_slope,
        linked_actors_count,
        enriched_at,
        cache_valid_until
    )
    SELECT
        v.cve_id,
        v.cisa_kev,
        v.epss_score,

        -- Calculate 7-day slope
        (SELECT CASE
            WHEN COUNT(*) >= 3 THEN
                REGR_SLOPE(epss_score::NUMERIC, EXTRACT(EPOCH FROM recorded_date)::NUMERIC)
            ELSE 0
        END
        FROM epss_history
        WHERE cve_id = p_cve_id
            AND recorded_date >= CURRENT_DATE - INTERVAL '7 days'),

        -- Calculate 30-day slope
        (SELECT CASE
            WHEN COUNT(*) >= 7 THEN
                REGR_SLOPE(epss_score::NUMERIC, EXTRACT(EPOCH FROM recorded_date)::NUMERIC)
            ELSE 0
        END
        FROM epss_history
        WHERE cve_id = p_cve_id
            AND recorded_date >= CURRENT_DATE - INTERVAL '30 days'),

        -- Count linked actors
        (SELECT COUNT(DISTINCT actor_id)
         FROM actor_cve_links
         WHERE cve_id = p_cve_id),

        NOW(),
        NOW() + INTERVAL '24 hours'

    FROM vulnerabilities v
    WHERE v.cve_id = p_cve_id

    ON CONFLICT (cve_id) DO UPDATE SET
        in_kev = EXCLUDED.in_kev,
        current_epss_score = EXCLUDED.current_epss_score,
        epss_7d_slope = EXCLUDED.epss_7d_slope,
        epss_30d_slope = EXCLUDED.epss_30d_slope,
        linked_actors_count = EXCLUDED.linked_actors_count,
        enriched_at = NOW(),
        cache_valid_until = NOW() + INTERVAL '24 hours',
        updated_at = NOW();
END;
$$ LANGUAGE plpgsql;

-- =====================================================
-- Trigger: auto_update_timestamps
-- Purpose: Automatically update updated_at timestamps
-- =====================================================
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER update_org_profiles_updated_at BEFORE UPDATE ON org_profiles
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_epss_plus_config_updated_at BEFORE UPDATE ON epss_plus_config
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_actor_cve_links_updated_at BEFORE UPDATE ON actor_cve_links
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_data_source_status_updated_at BEFORE UPDATE ON data_source_status
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_cve_enrichment_cache_updated_at BEFORE UPDATE ON cve_enrichment_cache
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- =====================================================
-- Grant permissions (adjust as needed for your setup)
-- =====================================================
-- GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO cti_app;
-- GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO cti_app;

-- =====================================================
-- Migration complete
-- =====================================================
COMMENT ON TABLE org_profiles IS 'Organization profiles for contextualized CVE scoring';
COMMENT ON TABLE epss_plus_config IS 'Configurable weights and thresholds for EPSS-Plus scoring';
COMMENT ON TABLE actor_cve_links IS 'Evidence-based links between threat actors and CVEs';
COMMENT ON TABLE cve_epss_plus_scores IS 'Calculated EPSS-Plus scores with explainability';
COMMENT ON TABLE epss_history IS 'EPSS timeseries data for trend analysis';
COMMENT ON TABLE data_source_status IS 'Data ingestion job tracking and health monitoring';
COMMENT ON TABLE cve_enrichment_cache IS 'Cached enriched CVE data for fast scoring';

-- =====================================================
-- Example queries for testing
-- =====================================================
-- Get all CVEs with their latest EPSS-Plus scores
-- SELECT * FROM v_cve_prediction_ready LIMIT 10;

-- Get top threat actors relevant to an organization
-- SELECT
--     ta.name,
--     calculate_actor_relevance(
--         ta.target_sectors,
--         ta.target_countries,
--         ARRAY['government', 'finance'],
--         'IT'
--     ) AS relevance_score
-- FROM threat_actors ta
-- WHERE calculate_actor_relevance(ta.target_sectors, ta.target_countries, ARRAY['government'], 'IT') > 0.3
-- ORDER BY relevance_score DESC
-- LIMIT 10;
