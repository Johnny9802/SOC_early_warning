-- Migration 006: Device Configuration System
-- Purpose: Store user-configured devices for CVE filtering
-- Date: 2025-10-14

-- Create device_configurations table
CREATE TABLE IF NOT EXISTS device_configurations (
  id SERIAL PRIMARY KEY,
  vendor VARCHAR(100) NOT NULL,
  product VARCHAR(200) NOT NULL,
  version_pattern VARCHAR(200),           -- Optional: version regex (e.g., "10\\..*", "2019|2022")
  cpe_pattern VARCHAR(500),               -- CPE 2.3 URI pattern for matching
  display_name VARCHAR(200) NOT NULL,     -- User-friendly name (e.g., "Palo Alto Firewall")
  category VARCHAR(50),                   -- Device category (firewall, proxy, email, etc.)
  priority INTEGER DEFAULT 50,            -- Priority for CVE alerts (0-100, higher = more critical)
  active BOOLEAN DEFAULT true,            -- Enable/disable device monitoring
  tags TEXT[],                            -- Tags for grouping (e.g., ['network', 'critical', 'dmz'])
  notes TEXT,                             -- User notes about this device
  created_at TIMESTAMP DEFAULT NOW(),
  updated_at TIMESTAMP DEFAULT NOW(),
  UNIQUE(vendor, product)
);

-- Create indexes for fast lookups
CREATE INDEX idx_device_config_active ON device_configurations(active, priority DESC);
CREATE INDEX idx_device_config_vendor ON device_configurations(vendor);
CREATE INDEX idx_device_config_category ON device_configurations(category);
CREATE INDEX idx_device_config_tags ON device_configurations USING GIN(tags);

-- Create function to update updated_at timestamp
CREATE OR REPLACE FUNCTION update_device_config_timestamp()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Create trigger for automatic timestamp updates
CREATE TRIGGER device_config_update_timestamp
BEFORE UPDATE ON device_configurations
FOR EACH ROW
EXECUTE FUNCTION update_device_config_timestamp();

-- Seed initial devices (your configured devices)
INSERT INTO device_configurations (vendor, product, display_name, category, priority, tags, cpe_pattern) VALUES
  -- Palo Alto devices
  ('paloaltonetworks', 'pan-os', 'Palo Alto Firewall', 'firewall', 90, ARRAY['network', 'firewall', 'critical'], 'cpe:2.3:o:paloaltonetworks:pan-os:*'),
  ('paloaltonetworks', 'cortex_xsoar', 'XSOAR Palo Alto', 'security_platform', 85, ARRAY['soar', 'automation', 'critical'], 'cpe:2.3:a:paloaltonetworks:cortex_xsoar:*'),

  -- Cisco devices
  ('cisco', 'firepower_threat_defense', 'Cisco FTD', 'firewall', 90, ARRAY['network', 'firewall', 'critical'], 'cpe:2.3:a:cisco:firepower_threat_defense:*'),
  ('cisco', 'email_security_appliance', 'Cisco ESA', 'email_security', 85, ARRAY['email', 'gateway', 'critical'], 'cpe:2.3:h:cisco:email_security_appliance:*'),
  ('cisco', 'firepower', 'Cisco Firepower', 'firewall', 90, ARRAY['network', 'firewall', 'critical'], 'cpe:2.3:a:cisco:firepower:*'),

  -- Squid Proxy
  ('squid-cache', 'squid', 'Squid Proxy', 'proxy', 70, ARRAY['network', 'proxy', 'web'], 'cpe:2.3:a:squid-cache:squid:*'),

  -- Microsoft Exchange
  ('microsoft', 'exchange_server', 'Exchange Windows', 'email_server', 95, ARRAY['email', 'server', 'critical'], 'cpe:2.3:a:microsoft:exchange_server:*')
ON CONFLICT (vendor, product) DO NOTHING;

-- Create view for active devices only
CREATE OR REPLACE VIEW active_devices AS
SELECT
  id,
  vendor,
  product,
  display_name,
  category,
  priority,
  tags,
  cpe_pattern
FROM device_configurations
WHERE active = true
ORDER BY priority DESC, display_name;

-- Grant permissions (adjust based on your database user)
-- GRANT SELECT ON device_configurations TO cti_readonly;
-- GRANT ALL ON device_configurations TO cti_admin;

COMMENT ON TABLE device_configurations IS 'Stores user-configured devices for CVE monitoring and filtering';
COMMENT ON COLUMN device_configurations.cpe_pattern IS 'CPE 2.3 URI pattern for matching CVEs (supports wildcards)';
COMMENT ON COLUMN device_configurations.priority IS 'Alert priority: 0-100 (higher = more critical for your environment)';
COMMENT ON COLUMN device_configurations.tags IS 'Tags for filtering and grouping devices (e.g., network, dmz, critical)';
