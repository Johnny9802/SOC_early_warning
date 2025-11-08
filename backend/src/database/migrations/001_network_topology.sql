-- Network Topology and CVE Maps Schema
-- Created for CVE Maps feature integration

-- Network devices table
CREATE TABLE IF NOT EXISTS network_devices (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    device_type VARCHAR(100) NOT NULL, -- PC, Firewall, Proxy, Server, Router, Switch, etc.
    vendor VARCHAR(255),
    product VARCHAR(255),
    version VARCHAR(100),
    os_name VARCHAR(255),
    os_version VARCHAR(100),
    ip_address VARCHAR(45), -- Supports IPv4 and IPv6
    mac_address VARCHAR(17),
    exposure_level VARCHAR(50) DEFAULT 'internal', -- internal, dmz, external, critical
    criticality_score INTEGER DEFAULT 50, -- 0-100 scale
    location VARCHAR(255),
    notes TEXT,
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name, ip_address)
);

-- Network topology relationships
CREATE TABLE IF NOT EXISTS network_topology (
    id SERIAL PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES network_devices(id) ON DELETE CASCADE,
    parent_device_id INTEGER REFERENCES network_devices(id) ON DELETE SET NULL,
    connection_type VARCHAR(100), -- ethernet, wifi, vpn, direct, etc.
    position_x FLOAT DEFAULT 0, -- For visual representation
    position_y FLOAT DEFAULT 0, -- For visual representation
    layer INTEGER DEFAULT 1, -- Network layer (1=core, 2=distribution, 3=access, etc.)
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(device_id)
);

-- Device CVE mapping with risk assessment
CREATE TABLE IF NOT EXISTS device_cve_mapping (
    id SERIAL PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES network_devices(id) ON DELETE CASCADE,
    cve_id VARCHAR(50) NOT NULL,
    cvss_score FLOAT,
    severity VARCHAR(50),
    is_kev BOOLEAN DEFAULT false, -- CISA Known Exploited Vulnerability
    risk_score FLOAT, -- Calculated risk score
    remediation_status VARCHAR(50) DEFAULT 'identified', -- identified, in_progress, mitigated, false_positive, accepted
    remediation_notes TEXT,
    detection_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    remediation_date TIMESTAMP,
    assigned_to VARCHAR(255),
    priority VARCHAR(50) DEFAULT 'medium', -- critical, high, medium, low
    defectdojo_finding_id INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(device_id, cve_id)
);

-- DefectDojo integration metadata
CREATE TABLE IF NOT EXISTS defectdojo_sync (
    id SERIAL PRIMARY KEY,
    sync_type VARCHAR(100) NOT NULL, -- findings, products, engagements
    entity_id INTEGER, -- Local entity ID
    defectdojo_id INTEGER, -- DefectDojo entity ID
    last_sync TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    sync_status VARCHAR(50) DEFAULT 'success', -- success, failed, pending
    error_message TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- CVE Maps configuration
CREATE TABLE IF NOT EXISTS cvemaps_config (
    id SERIAL PRIMARY KEY,
    key VARCHAR(255) NOT NULL UNIQUE,
    value TEXT,
    description TEXT,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Insert default configuration
INSERT INTO cvemaps_config (key, value, description) VALUES
    ('defectdojo_enabled', 'false', 'Enable DefectDojo integration'),
    ('defectdojo_url', '', 'DefectDojo instance URL'),
    ('defectdojo_sync_interval', '3600', 'Sync interval in seconds'),
    ('cvemap_enabled', 'false', 'Enable CVEMap/vulnx integration'),
    ('auto_risk_calculation', 'true', 'Automatically calculate risk scores'),
    ('kev_priority_boost', '30', 'Percentage boost for KEV vulnerabilities')
ON CONFLICT (key) DO NOTHING;

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_network_devices_type ON network_devices(device_type);
CREATE INDEX IF NOT EXISTS idx_network_devices_vendor ON network_devices(vendor);
CREATE INDEX IF NOT EXISTS idx_network_devices_active ON network_devices(is_active);
CREATE INDEX IF NOT EXISTS idx_device_cve_device_id ON device_cve_mapping(device_id);
CREATE INDEX IF NOT EXISTS idx_device_cve_cve_id ON device_cve_mapping(cve_id);
CREATE INDEX IF NOT EXISTS idx_device_cve_severity ON device_cve_mapping(severity);
CREATE INDEX IF NOT EXISTS idx_device_cve_status ON device_cve_mapping(remediation_status);
CREATE INDEX IF NOT EXISTS idx_device_cve_kev ON device_cve_mapping(is_kev);
CREATE INDEX IF NOT EXISTS idx_topology_device ON network_topology(device_id);
CREATE INDEX IF NOT EXISTS idx_topology_parent ON network_topology(parent_device_id);

-- Trigger to update updated_at timestamp
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

CREATE TRIGGER update_network_devices_updated_at BEFORE UPDATE ON network_devices
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_network_topology_updated_at BEFORE UPDATE ON network_topology
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_device_cve_mapping_updated_at BEFORE UPDATE ON device_cve_mapping
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- Sample data for testing (optional)
-- INSERT INTO network_devices (name, device_type, vendor, product, version, os_name, os_version, ip_address, exposure_level, criticality_score)
-- VALUES
--     ('DC-Server-01', 'Server', 'Microsoft', 'Windows Server', '2019', 'Windows Server', '2019', '192.168.1.10', 'critical', 95),
--     ('FW-Edge-01', 'Firewall', 'Palo Alto', 'PA-Series', '10.2.3', 'PAN-OS', '10.2.3', '192.168.1.1', 'external', 100),
--     ('Proxy-01', 'Proxy', 'Cisco', 'Web Security Appliance', '14.5', 'AsyncOS', '14.5', '192.168.1.50', 'dmz', 85);
