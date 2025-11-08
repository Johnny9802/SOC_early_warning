-- =====================================================
-- Migration 009: OpenCTI Connector Management
-- =====================================================
-- Description: Tables for tracking OpenCTI connector status,
--              logs, and activity for frontend integration
-- Date: 2025-10-24
-- =====================================================

-- =====================================================
-- TABLE: connector_status
-- Tracks connector execution status and statistics
-- =====================================================
CREATE TABLE IF NOT EXISTS connector_status (
    id SERIAL PRIMARY KEY,
    connector_id VARCHAR(100) UNIQUE NOT NULL,

    -- Sync timestamps
    last_sync TIMESTAMP,
    last_success TIMESTAMP,
    last_error TIMESTAMP,

    -- Statistics
    total_imports INTEGER DEFAULT 0,
    total_enrichments INTEGER DEFAULT 0,
    last_import_count INTEGER DEFAULT 0,
    error_count INTEGER DEFAULT 0,

    -- Metadata
    metadata JSONB DEFAULT '{}',

    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);

-- Index for quick lookups
CREATE INDEX IF NOT EXISTS idx_connector_status_connector_id
    ON connector_status(connector_id);

-- =====================================================
-- TABLE: connector_logs
-- Stores connector execution logs
-- =====================================================
CREATE TABLE IF NOT EXISTS connector_logs (
    id SERIAL PRIMARY KEY,
    connector_id VARCHAR(100) NOT NULL,

    -- Log details
    level VARCHAR(20) NOT NULL, -- info, warn, error
    message TEXT NOT NULL,
    details JSONB,

    created_at TIMESTAMP DEFAULT NOW()
);

-- Indexes for log queries
CREATE INDEX IF NOT EXISTS idx_connector_logs_connector_id
    ON connector_logs(connector_id);
CREATE INDEX IF NOT EXISTS idx_connector_logs_level
    ON connector_logs(level);
CREATE INDEX IF NOT EXISTS idx_connector_logs_created_at
    ON connector_logs(created_at DESC);

-- Composite index for filtered queries
CREATE INDEX IF NOT EXISTS idx_connector_logs_connector_level_time
    ON connector_logs(connector_id, level, created_at DESC);

-- =====================================================
-- TABLE: connector_activity
-- Tracks individual connector work executions
-- =====================================================
CREATE TABLE IF NOT EXISTS connector_activity (
    id SERIAL PRIMARY KEY,
    connector_id VARCHAR(100) NOT NULL,

    -- Activity details
    activity_type VARCHAR(50) NOT NULL, -- import, enrichment, sync, trigger, error, reset
    status VARCHAR(20) NOT NULL, -- running, completed, failed

    -- Activity data
    details JSONB DEFAULT '{}',

    -- Timestamps
    created_at TIMESTAMP DEFAULT NOW(),
    completed_at TIMESTAMP
);

-- Indexes for activity queries
CREATE INDEX IF NOT EXISTS idx_connector_activity_connector_id
    ON connector_activity(connector_id);
CREATE INDEX IF NOT EXISTS idx_connector_activity_created_at
    ON connector_activity(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_connector_activity_status
    ON connector_activity(status);

-- Composite index for filtered queries
CREATE INDEX IF NOT EXISTS idx_connector_activity_connector_time
    ON connector_activity(connector_id, created_at DESC);

-- =====================================================
-- FUNCTIONS
-- =====================================================

-- Function to update connector_status.updated_at timestamp
CREATE OR REPLACE FUNCTION update_connector_status_timestamp()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Trigger to auto-update updated_at
DROP TRIGGER IF EXISTS trigger_update_connector_status_timestamp ON connector_status;
CREATE TRIGGER trigger_update_connector_status_timestamp
    BEFORE UPDATE ON connector_status
    FOR EACH ROW
    EXECUTE FUNCTION update_connector_status_timestamp();

-- =====================================================
-- INITIAL DATA
-- =====================================================

-- Initialize our custom connectors
INSERT INTO connector_status (connector_id, total_imports, total_enrichments, error_count)
VALUES
    ('fleetdm-nvd', 0, 0, 0),
    ('cve-osv-enricher', 0, 0, 0)
ON CONFLICT (connector_id) DO NOTHING;

-- =====================================================
-- LOG CLEANUP FUNCTION
-- =====================================================

-- Function to cleanup old connector logs (keep last 7 days)
CREATE OR REPLACE FUNCTION cleanup_old_connector_logs()
RETURNS INTEGER AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE FROM connector_logs
    WHERE created_at < NOW() - INTERVAL '7 days';

    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    RETURN deleted_count;
END;
$$ LANGUAGE plpgsql;

-- =====================================================
-- VIEWS
-- =====================================================

-- View for connector status dashboard
CREATE OR REPLACE VIEW v_connector_status_dashboard AS
SELECT
    cs.connector_id,
    cs.last_sync,
    cs.last_success,
    cs.last_error,
    cs.total_imports,
    cs.total_enrichments,
    cs.last_import_count,
    cs.error_count,

    -- Recent activity counts (last 24h)
    (SELECT COUNT(*)
     FROM connector_activity ca
     WHERE ca.connector_id = cs.connector_id
       AND ca.created_at >= NOW() - INTERVAL '24 hours'
    ) as activities_24h,

    -- Recent error count (last 24h)
    (SELECT COUNT(*)
     FROM connector_logs cl
     WHERE cl.connector_id = cs.connector_id
       AND cl.level = 'error'
       AND cl.created_at >= NOW() - INTERVAL '24 hours'
    ) as errors_24h,

    -- Status determination
    CASE
        WHEN cs.last_error IS NOT NULL
             AND cs.last_error > COALESCE(cs.last_success, '1970-01-01'::timestamp)
             AND cs.last_error > NOW() - INTERVAL '1 hour'
        THEN 'error'
        WHEN cs.last_sync IS NOT NULL
             AND cs.last_sync > NOW() - INTERVAL '2 hours'
        THEN 'healthy'
        WHEN cs.last_sync IS NOT NULL
             AND cs.last_sync > NOW() - INTERVAL '24 hours'
        THEN 'idle'
        WHEN cs.last_sync IS NOT NULL
        THEN 'stale'
        ELSE 'unknown'
    END as status,

    cs.created_at,
    cs.updated_at
FROM connector_status cs;

-- View for recent connector activity
CREATE OR REPLACE VIEW v_connector_recent_activity AS
SELECT
    ca.connector_id,
    ca.activity_type,
    ca.status,
    ca.details,
    ca.created_at,
    ca.completed_at,
    EXTRACT(EPOCH FROM (COALESCE(ca.completed_at, NOW()) - ca.created_at)) as duration_seconds
FROM connector_activity ca
WHERE ca.created_at >= NOW() - INTERVAL '7 days'
ORDER BY ca.created_at DESC;

-- =====================================================
-- GRANTS
-- =====================================================

-- Grant permissions (adjust user as needed)
-- GRANT SELECT, INSERT, UPDATE ON connector_status TO cti_app;
-- GRANT SELECT, INSERT ON connector_logs TO cti_app;
-- GRANT SELECT, INSERT, UPDATE ON connector_activity TO cti_app;
-- GRANT USAGE ON SEQUENCE connector_status_id_seq TO cti_app;
-- GRANT USAGE ON SEQUENCE connector_logs_id_seq TO cti_app;
-- GRANT USAGE ON SEQUENCE connector_activity_id_seq TO cti_app;

-- =====================================================
-- COMMENTS
-- =====================================================

COMMENT ON TABLE connector_status IS 'Tracks OpenCTI connector execution status and statistics';
COMMENT ON TABLE connector_logs IS 'Stores connector execution logs';
COMMENT ON TABLE connector_activity IS 'Tracks individual connector work executions';

COMMENT ON COLUMN connector_status.connector_id IS 'Unique identifier for the connector';
COMMENT ON COLUMN connector_status.last_sync IS 'Timestamp of last sync attempt';
COMMENT ON COLUMN connector_status.last_success IS 'Timestamp of last successful sync';
COMMENT ON COLUMN connector_status.last_error IS 'Timestamp of last error';

COMMENT ON COLUMN connector_logs.level IS 'Log level: info, warn, error';
COMMENT ON COLUMN connector_activity.activity_type IS 'Type of activity: import, enrichment, sync, trigger, error, reset';
COMMENT ON COLUMN connector_activity.status IS 'Activity status: running, completed, failed';

-- =====================================================
-- STATISTICS
-- =====================================================

-- Analyze tables for query optimization
ANALYZE connector_status;
ANALYZE connector_logs;
ANALYZE connector_activity;

-- =====================================================
-- COMPLETION
-- =====================================================

DO $$
BEGIN
    RAISE NOTICE '✅ Migration 009: OpenCTI Connector Management completed successfully';
    RAISE NOTICE '   - Created connector_status table';
    RAISE NOTICE '   - Created connector_logs table';
    RAISE NOTICE '   - Created connector_activity table';
    RAISE NOTICE '   - Created indexes and triggers';
    RAISE NOTICE '   - Created dashboard views';
    RAISE NOTICE '   - Initialized connector records';
END $$;
