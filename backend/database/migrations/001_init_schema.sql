-- CTI Platform - PostgreSQL Schema Migration
-- Version: 2.0.0
-- Date: 2025-10-09

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "postgis";
CREATE EXTENSION IF NOT EXISTS "pg_trgm"; -- For fuzzy text search

-- =====================================================
-- ENUMS
-- =====================================================

CREATE TYPE severity_level AS ENUM ('critical', 'high', 'medium', 'low', 'none', 'unknown');
CREATE TYPE ioc_type AS ENUM ('ip', 'domain', 'hash', 'url', 'email', 'cve', 'yara');
CREATE TYPE case_status AS ENUM ('draft', 'active', 'under_review', 'closed', 'false_positive');
CREATE TYPE case_priority AS ENUM ('low', 'medium', 'high', 'critical');
CREATE TYPE data_classification AS ENUM ('public', 'internal', 'confidential', 'restricted');

-- =====================================================
-- CORE TABLES
-- =====================================================

-- Scans (IOC scanning results)
CREATE TABLE scans (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_type ioc_type NOT NULL,
    indicator TEXT NOT NULL,

    -- Results
    malicious BOOLEAN DEFAULT false,
    detection_count INTEGER DEFAULT 0,
    total_engines INTEGER DEFAULT 0,

    -- Metadata
    source TEXT,
    confidence_score INTEGER CHECK (confidence_score BETWEEN 0 AND 100),

    -- Enrichment data (JSONB for flexibility)
    vendor_results JSONB DEFAULT '{}'::jsonb,
    geo_data JSONB DEFAULT '{}'::jsonb,
    whois_data JSONB DEFAULT '{}'::jsonb,

    -- Timestamps
    scanned_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),

    -- Indexing
    CONSTRAINT scans_indicator_type_unique UNIQUE(indicator, scan_type)
);

CREATE INDEX idx_scans_type ON scans(scan_type);
CREATE INDEX idx_scans_malicious ON scans(malicious);
CREATE INDEX idx_scans_scanned_at ON scans(scanned_at DESC);
CREATE INDEX idx_scans_indicator_trgm ON scans USING gin (indicator gin_trgm_ops);

-- =====================================================
-- VULNERABILITY INTELLIGENCE
-- =====================================================

-- CVEs with enrichment
CREATE TABLE vulnerabilities (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    cve_id TEXT UNIQUE NOT NULL,

    -- Basic info
    summary TEXT,
    description TEXT,

    -- Scoring
    cvss_score DECIMAL(3,1) CHECK (cvss_score BETWEEN 0 AND 10),
    cvss_vector TEXT,
    severity severity_level DEFAULT 'unknown',

    -- EPSS (Exploit Prediction Scoring System)
    epss_score DECIMAL(5,4) CHECK (epss_score BETWEEN 0 AND 1),
    epss_percentile DECIMAL(5,2),

    -- Exploitation status
    exploited_in_wild BOOLEAN DEFAULT false,
    cisa_kev BOOLEAN DEFAULT false, -- CISA Known Exploited Vulnerabilities
    exploit_available BOOLEAN DEFAULT false,
    exploit_maturity TEXT, -- 'PoC', 'Functional', 'High', 'Not Available'

    -- Priority calculation
    priority_score INTEGER CHECK (priority_score BETWEEN 0 AND 100),

    -- Affected products (array)
    vulnerable_products TEXT[],

    -- Attribution
    apt_groups TEXT[],
    malware_families TEXT[],

    -- MITRE ATT&CK
    mitre_techniques JSONB DEFAULT '[]'::jsonb,

    -- References
    "references" JSONB DEFAULT '[]'::jsonb,

    -- Vendor info
    vendor TEXT,
    product TEXT,
    patch_available BOOLEAN DEFAULT false,

    -- CWE
    cwe TEXT,

    -- Metadata
    source TEXT NOT NULL, -- 'NVD', 'CISA', 'CIRCL', etc.
    data_classification data_classification DEFAULT 'public',

    -- Timestamps
    published_at TIMESTAMP WITH TIME ZONE,
    modified_at TIMESTAMP WITH TIME ZONE,
    last_enriched_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_vulnerabilities_cve_id ON vulnerabilities(cve_id);
CREATE INDEX idx_vulnerabilities_severity ON vulnerabilities(severity);
CREATE INDEX idx_vulnerabilities_priority ON vulnerabilities(priority_score DESC NULLS LAST);
CREATE INDEX idx_vulnerabilities_epss ON vulnerabilities(epss_score DESC NULLS LAST);
CREATE INDEX idx_vulnerabilities_published ON vulnerabilities(published_at DESC);
CREATE INDEX idx_vulnerabilities_exploited ON vulnerabilities(exploited_in_wild) WHERE exploited_in_wild = true;
CREATE INDEX idx_vulnerabilities_cisa_kev ON vulnerabilities(cisa_kev) WHERE cisa_kev = true;
CREATE INDEX idx_vulnerabilities_apt_groups ON vulnerabilities USING gin(apt_groups);
CREATE INDEX idx_vulnerabilities_summary_trgm ON vulnerabilities USING gin (summary gin_trgm_ops);

-- =====================================================
-- THREAT INTELLIGENCE
-- =====================================================

-- Threat Actors (APT Groups)
CREATE TABLE threat_actors (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    external_id TEXT UNIQUE, -- OpenCTI ID or other source ID

    name TEXT NOT NULL,
    aliases TEXT[],
    description TEXT,

    -- Attribution
    country TEXT,
    motivation TEXT[],
    sophistication TEXT,
    resource_level TEXT,

    -- Goals & sectors
    goals TEXT[],
    primary_targets TEXT[], -- Industries/sectors

    -- Associated entities
    malware_families TEXT[],
    tools TEXT[],

    -- MITRE ATT&CK
    techniques JSONB DEFAULT '[]'::jsonb,

    -- Metadata
    source TEXT NOT NULL,
    confidence_score INTEGER CHECK (confidence_score BETWEEN 0 AND 100),

    -- Timestamps
    first_seen TIMESTAMP WITH TIME ZONE,
    last_seen TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_threat_actors_name ON threat_actors(name);
CREATE INDEX idx_threat_actors_country ON threat_actors(country);
CREATE INDEX idx_threat_actors_aliases ON threat_actors USING gin(aliases);

-- Malware
CREATE TABLE malware (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    external_id TEXT UNIQUE,

    name TEXT NOT NULL,
    aliases TEXT[],
    description TEXT,

    -- Classification
    malware_types TEXT[],
    is_family BOOLEAN DEFAULT false,

    -- Technical details
    platforms TEXT[],
    architecture_execution_envs TEXT[],
    implementation_languages TEXT[],
    capabilities TEXT[],

    -- Associated entities
    threat_actors TEXT[], -- APT groups using this malware

    -- Metadata
    source TEXT NOT NULL,

    -- Timestamps
    first_seen TIMESTAMP WITH TIME ZONE,
    last_seen TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_malware_name ON malware(name);
CREATE INDEX idx_malware_types ON malware USING gin(malware_types);
CREATE INDEX idx_malware_platforms ON malware USING gin(platforms);

-- Campaigns
CREATE TABLE campaigns (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    external_id TEXT UNIQUE,

    name TEXT NOT NULL,
    aliases TEXT[],
    description TEXT,

    -- Attribution
    threat_actors TEXT[],
    malware_families TEXT[],

    -- Targeting
    targeted_countries TEXT[],
    targeted_sectors TEXT[],

    -- CVEs exploited
    exploited_cves TEXT[],

    -- MITRE ATT&CK
    techniques JSONB DEFAULT '[]'::jsonb,

    -- Metadata
    source TEXT NOT NULL,
    confidence_score INTEGER CHECK (confidence_score BETWEEN 0 AND 100),

    -- Timestamps
    first_observed TIMESTAMP WITH TIME ZONE,
    last_observed TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_campaigns_name ON campaigns(name);
CREATE INDEX idx_campaigns_threat_actors ON campaigns USING gin(threat_actors);
CREATE INDEX idx_campaigns_countries ON campaigns USING gin(targeted_countries);
CREATE INDEX idx_campaigns_sectors ON campaigns USING gin(targeted_sectors);

-- =====================================================
-- GEOGRAPHIC THREAT DATA
-- =====================================================

CREATE TABLE geographic_threats (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),

    -- Location (PostGIS)
    location GEOGRAPHY(POINT, 4326),
    country_code TEXT,
    country_name TEXT,
    city TEXT,

    -- Threat details
    threat_type TEXT NOT NULL, -- 'c2', 'scanning', 'malware_distribution', 'targeted_attack'
    threat_count INTEGER DEFAULT 1,

    -- Associated entities
    malware_family TEXT,
    apt_group TEXT,
    campaign_id UUID REFERENCES campaigns(id) ON DELETE SET NULL,

    -- Metadata
    source TEXT NOT NULL,
    confidence_score INTEGER CHECK (confidence_score BETWEEN 0 AND 100),

    -- Timestamps
    observed_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_geographic_threats_location ON geographic_threats USING GIST(location);
CREATE INDEX idx_geographic_threats_country ON geographic_threats(country_code);
CREATE INDEX idx_geographic_threats_type ON geographic_threats(threat_type);
CREATE INDEX idx_geographic_threats_observed ON geographic_threats(observed_at DESC);

-- =====================================================
-- CASE MANAGEMENT
-- =====================================================

CREATE TABLE cases (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    case_number TEXT UNIQUE NOT NULL, -- e.g., 'CASE-2025-042'

    title TEXT NOT NULL,
    description TEXT,

    -- Status & Priority
    status case_status DEFAULT 'draft',
    priority case_priority DEFAULT 'medium',

    -- Assignment
    owner_id TEXT, -- User ID from auth system
    collaborators TEXT[],

    -- Categorization
    tags TEXT[],
    threat_type TEXT,

    -- Linked entities
    linked_threat_actors UUID[],
    linked_malware UUID[],
    linked_campaigns UUID[],
    linked_vulnerabilities UUID[],

    -- Playbook tracking
    playbook_template TEXT,
    playbook_steps JSONB DEFAULT '[]'::jsonb,

    -- Metadata
    data_classification data_classification DEFAULT 'internal',

    -- Timestamps
    due_date TIMESTAMP WITH TIME ZONE,
    closed_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_cases_number ON cases(case_number);
CREATE INDEX idx_cases_status ON cases(status);
CREATE INDEX idx_cases_priority ON cases(priority);
CREATE INDEX idx_cases_owner ON cases(owner_id);
CREATE INDEX idx_cases_created ON cases(created_at DESC);

-- Case IOCs (Evidence)
CREATE TABLE case_iocs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,

    ioc_type ioc_type NOT NULL,
    ioc_value TEXT NOT NULL,

    confidence_score INTEGER CHECK (confidence_score BETWEEN 0 AND 100),
    source TEXT,
    notes TEXT,

    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_case_iocs_case_id ON case_iocs(case_id);
CREATE INDEX idx_case_iocs_type ON case_iocs(ioc_type);

-- Case Artifacts (Files, PCAPs, etc.)
CREATE TABLE case_artifacts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,

    artifact_type TEXT NOT NULL, -- 'malware_sample', 'pcap', 'email', 'screenshot', 'report'
    filename TEXT NOT NULL,
    file_path TEXT, -- Local storage path or S3 URL
    file_size BIGINT,
    file_hash TEXT,

    notes TEXT,

    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_case_artifacts_case_id ON case_artifacts(case_id);
CREATE INDEX idx_case_artifacts_type ON case_artifacts(artifact_type);

-- Case Timeline
CREATE TABLE case_timeline (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,

    action TEXT NOT NULL, -- 'created', 'status_changed', 'ioc_added', 'comment_added'
    details JSONB DEFAULT '{}'::jsonb,

    user_id TEXT,
    user_email TEXT,

    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_case_timeline_case_id ON case_timeline(case_id);
CREATE INDEX idx_case_timeline_created ON case_timeline(created_at DESC);

-- Case Comments
CREATE TABLE case_comments (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,

    comment TEXT NOT NULL,
    mentions TEXT[], -- User IDs mentioned in comment

    user_id TEXT NOT NULL,
    user_email TEXT,

    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_case_comments_case_id ON case_comments(case_id);
CREATE INDEX idx_case_comments_created ON case_comments(created_at DESC);

-- =====================================================
-- DATA SOURCE TRACKING
-- =====================================================

CREATE TABLE data_sources (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),

    source_name TEXT UNIQUE NOT NULL, -- 'NVD', 'CISA_KEV', 'GreyNoise', etc.
    source_type TEXT NOT NULL, -- 'cve_feed', 'threat_intel', 'ioc_feed'

    -- Health tracking
    last_successful_fetch TIMESTAMP WITH TIME ZONE,
    last_failed_fetch TIMESTAMP WITH TIME ZONE,
    consecutive_failures INTEGER DEFAULT 0,

    -- SLA configuration
    max_age_hours INTEGER, -- Alert if data older than this
    criticality TEXT, -- 'critical', 'high', 'medium', 'low'

    -- Statistics
    total_records_fetched BIGINT DEFAULT 0,

    -- Metadata
    enabled BOOLEAN DEFAULT true,
    config JSONB DEFAULT '{}'::jsonb,

    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_data_sources_name ON data_sources(source_name);
CREATE INDEX idx_data_sources_enabled ON data_sources(enabled) WHERE enabled = true;

-- =====================================================
-- AUDIT LOGGING
-- =====================================================

CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),

    action TEXT NOT NULL,
    resource_type TEXT,
    resource_id TEXT,

    user_id TEXT,
    user_email TEXT,

    -- Request details
    ip_address INET,
    user_agent TEXT,

    -- Changes
    changes JSONB DEFAULT '{}'::jsonb,

    -- Immutability (blockchain-style)
    previous_hash TEXT,
    current_hash TEXT,

    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_audit_logs_action ON audit_logs(action);
CREATE INDEX idx_audit_logs_resource ON audit_logs(resource_type, resource_id);
CREATE INDEX idx_audit_logs_user ON audit_logs(user_id);
CREATE INDEX idx_audit_logs_created ON audit_logs(created_at DESC);

-- Make audit_logs append-only (no DELETE or UPDATE)
CREATE RULE audit_logs_no_delete AS ON DELETE TO audit_logs DO INSTEAD NOTHING;
CREATE RULE audit_logs_no_update AS ON UPDATE TO audit_logs DO INSTEAD NOTHING;

-- =====================================================
-- FUNCTIONS & TRIGGERS
-- =====================================================

-- Update updated_at timestamp automatically
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Apply to all tables with updated_at
CREATE TRIGGER update_scans_updated_at BEFORE UPDATE ON scans
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_vulnerabilities_updated_at BEFORE UPDATE ON vulnerabilities
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_threat_actors_updated_at BEFORE UPDATE ON threat_actors
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_malware_updated_at BEFORE UPDATE ON malware
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_campaigns_updated_at BEFORE UPDATE ON campaigns
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_cases_updated_at BEFORE UPDATE ON cases
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_data_sources_updated_at BEFORE UPDATE ON data_sources
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- =====================================================
-- SEED DATA (Data Sources Configuration)
-- =====================================================

INSERT INTO data_sources (source_name, source_type, max_age_hours, criticality, config) VALUES
('NVD', 'cve_feed', 6, 'high', '{"api_url": "https://services.nvd.nist.gov/rest/json/cves/2.0", "rate_limit": 30}'::jsonb),
('CISA_KEV', 'cve_feed', 1, 'critical', '{"api_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"}'::jsonb),
('EPSS', 'vulnerability_scoring', 24, 'high', '{"api_url": "https://api.first.org/data/v1/epss"}'::jsonb),
('CIRCL', 'cve_feed', 12, 'medium', '{"api_url": "https://cve.circl.lu/api"}'::jsonb),
('GreyNoise', 'threat_intel', 24, 'medium', '{"api_url": "https://api.greynoise.io/v3"}'::jsonb),
('ThreatFox', 'ioc_feed', 12, 'high', '{"api_url": "https://threatfox-api.abuse.ch/api/v1"}'::jsonb),
('URLhaus', 'ioc_feed', 12, 'high', '{"api_url": "https://urlhaus-api.abuse.ch/v1"}'::jsonb),
('OpenCTI', 'threat_intel', 24, 'high', '{"api_url": "http://localhost:8080/graphql"}'::jsonb);

-- =====================================================
-- VIEWS (Convenience queries)
-- =====================================================

-- Critical vulnerabilities view
CREATE VIEW critical_vulnerabilities AS
SELECT
    v.*,
    CASE
        WHEN v.priority_score > 85 THEN 'immediate_action'
        WHEN v.priority_score > 70 THEN 'high_priority'
        WHEN v.priority_score > 50 THEN 'medium_priority'
        ELSE 'low_priority'
    END as action_required
FROM vulnerabilities v
WHERE v.severity IN ('critical', 'high')
ORDER BY v.priority_score DESC NULLS LAST;

-- Active cases summary
CREATE VIEW active_cases_summary AS
SELECT
    c.id,
    c.case_number,
    c.title,
    c.status,
    c.priority,
    c.owner_id,
    COUNT(DISTINCT ci.id) as ioc_count,
    COUNT(DISTINCT ca.id) as artifact_count,
    COUNT(DISTINCT cc.id) as comment_count,
    c.created_at,
    c.due_date
FROM cases c
LEFT JOIN case_iocs ci ON c.id = ci.case_id
LEFT JOIN case_artifacts ca ON c.id = ca.case_id
LEFT JOIN case_comments cc ON c.id = cc.case_id
WHERE c.status IN ('active', 'under_review')
GROUP BY c.id
ORDER BY c.priority DESC, c.created_at DESC;

-- Geographic threat heatmap
CREATE VIEW geographic_threat_heatmap AS
SELECT
    country_code,
    country_name,
    threat_type,
    COUNT(*) as threat_count,
    AVG(confidence_score) as avg_confidence,
    MAX(observed_at) as last_observed
FROM geographic_threats
WHERE observed_at > NOW() - INTERVAL '30 days'
GROUP BY country_code, country_name, threat_type
ORDER BY threat_count DESC;

-- =====================================================
-- PERMISSIONS (Optional - for production)
-- =====================================================

-- Grant permissions to cti_user
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO cti_user;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO cti_user;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO cti_user;

-- Audit logs should be append-only for everyone except superuser
REVOKE UPDATE, DELETE ON audit_logs FROM cti_user;

COMMENT ON DATABASE cti_platform IS 'CTI Platform - Cyber Threat Intelligence Database v2.0';
