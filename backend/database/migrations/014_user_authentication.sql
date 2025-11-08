-- =====================================================
-- Migration 014: User Authentication & Authorization
-- =====================================================
-- Description: Creates users table with RBAC support,
--              authentication audit logging, and default admin user
-- Author: Security Agent
-- Date: 2025-11-02
-- Dependencies: PostgreSQL 12+
-- =====================================================

-- Enable UUID extension if not already enabled
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- =====================================================
-- USERS TABLE
-- =====================================================

CREATE TABLE IF NOT EXISTS users (
  -- Primary identification
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

  -- Authentication credentials
  username VARCHAR(50) UNIQUE NOT NULL,
  email VARCHAR(255) UNIQUE NOT NULL,
  password_hash VARCHAR(255) NOT NULL,

  -- Authorization
  role VARCHAR(50) NOT NULL DEFAULT 'viewer',
  permissions TEXT[] DEFAULT '{}',

  -- Account status
  is_active BOOLEAN DEFAULT true,

  -- Security tracking
  failed_login_attempts INTEGER DEFAULT 0,
  locked_until TIMESTAMP,
  last_login TIMESTAMP,
  last_password_change TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

  -- Audit timestamps
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  created_by VARCHAR(50),

  -- Constraints
  CONSTRAINT valid_role CHECK (role IN ('admin', 'analyst', 'viewer')),
  CONSTRAINT valid_email CHECK (email ~* '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}$'),
  CONSTRAINT valid_username CHECK (username ~* '^[a-zA-Z0-9_-]+$'),
  CONSTRAINT valid_username_length CHECK (LENGTH(username) >= 3 AND LENGTH(username) <= 50)
);

-- =====================================================
-- INDEXES FOR USERS TABLE
-- =====================================================

-- Performance indexes
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
CREATE INDEX IF NOT EXISTS idx_users_is_active ON users(is_active);
CREATE INDEX IF NOT EXISTS idx_users_created_at ON users(created_at);

-- Composite index for common queries (active users by role)
CREATE INDEX IF NOT EXISTS idx_users_active_role ON users(is_active, role) WHERE is_active = true;

-- =====================================================
-- AUTHENTICATION AUDIT LOG TABLE
-- =====================================================

CREATE TABLE IF NOT EXISTS auth_audit_log (
  -- Primary identification
  id BIGSERIAL PRIMARY KEY,

  -- User identification (nullable for failed logins with invalid username)
  user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  username VARCHAR(50),

  -- Event details
  event_type VARCHAR(50) NOT NULL,
  success BOOLEAN NOT NULL,
  failure_reason TEXT,

  -- Request metadata
  ip_address INET,
  user_agent TEXT,
  request_path TEXT,

  -- Additional context (JSON for flexibility)
  metadata JSONB,

  -- Timestamp
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

  -- Constraints
  CONSTRAINT valid_event_type CHECK (event_type IN (
    'login', 'logout', 'register', 'password_change',
    'token_refresh', 'account_locked', 'account_unlocked',
    'password_reset_requested', 'password_reset_completed',
    'role_changed', 'permissions_changed'
  ))
);

-- =====================================================
-- INDEXES FOR AUTH AUDIT LOG
-- =====================================================

CREATE INDEX IF NOT EXISTS idx_auth_audit_user_id ON auth_audit_log(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_audit_username ON auth_audit_log(username);
CREATE INDEX IF NOT EXISTS idx_auth_audit_event_type ON auth_audit_log(event_type);
CREATE INDEX IF NOT EXISTS idx_auth_audit_created_at ON auth_audit_log(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_auth_audit_success ON auth_audit_log(success);
CREATE INDEX IF NOT EXISTS idx_auth_audit_ip ON auth_audit_log(ip_address);

-- Composite index for failed login tracking
CREATE INDEX IF NOT EXISTS idx_auth_audit_failed_logins
  ON auth_audit_log(username, created_at DESC)
  WHERE success = false AND event_type = 'login';

-- =====================================================
-- TRIGGER: Update updated_at timestamp
-- =====================================================

CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = CURRENT_TIMESTAMP;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS update_users_updated_at ON users;
CREATE TRIGGER update_users_updated_at
  BEFORE UPDATE ON users
  FOR EACH ROW
  EXECUTE FUNCTION update_updated_at_column();

-- =====================================================
-- FUNCTION: Lock user account after failed attempts
-- =====================================================

CREATE OR REPLACE FUNCTION check_failed_login_attempts()
RETURNS TRIGGER AS $$
BEGIN
  -- Lock account for 15 minutes after 5 failed attempts
  IF NEW.failed_login_attempts >= 5 THEN
    NEW.locked_until = CURRENT_TIMESTAMP + INTERVAL '15 minutes';

    -- Log account locked event
    INSERT INTO auth_audit_log (
      user_id, username, event_type, success,
      failure_reason, metadata
    ) VALUES (
      NEW.id, NEW.username, 'account_locked', true,
      'Account locked due to 5 failed login attempts',
      jsonb_build_object(
        'locked_until', NEW.locked_until,
        'failed_attempts', NEW.failed_login_attempts
      )
    );
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS check_failed_login_attempts_trigger ON users;
CREATE TRIGGER check_failed_login_attempts_trigger
  BEFORE UPDATE OF failed_login_attempts ON users
  FOR EACH ROW
  WHEN (NEW.failed_login_attempts >= 5 AND OLD.failed_login_attempts < 5)
  EXECUTE FUNCTION check_failed_login_attempts();

-- =====================================================
-- FUNCTION: Get user permissions based on role
-- =====================================================

CREATE OR REPLACE FUNCTION get_role_permissions(user_role VARCHAR)
RETURNS TEXT[] AS $$
BEGIN
  RETURN CASE user_role
    WHEN 'admin' THEN ARRAY['*']::TEXT[]
    WHEN 'analyst' THEN ARRAY[
      'vulnerabilities:read',
      'vulnerabilities:write',
      'devices:read',
      'devices:write',
      'scans:read',
      'scans:create',
      'scans:execute',
      'threats:read',
      'threats:write',
      'reports:read',
      'reports:create'
    ]::TEXT[]
    WHEN 'viewer' THEN ARRAY[
      'vulnerabilities:read',
      'devices:read',
      'scans:read',
      'threats:read',
      'reports:read'
    ]::TEXT[]
    ELSE ARRAY[]::TEXT[]
  END;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- =====================================================
-- DEFAULT ADMIN USER
-- =====================================================

-- Insert default admin user
-- Password: ChangeMe123! (bcrypt hash with 12 rounds)
-- IMPORTANT: Change this password immediately after first login!

INSERT INTO users (
  username,
  email,
  password_hash,
  role,
  permissions,
  created_by
) VALUES (
  'admin',
  'admin@cti-platform.local',
  '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5GyYL3ZKG7S6K', -- ChangeMe123!
  'admin',
  get_role_permissions('admin'),
  'system'
) ON CONFLICT (username) DO NOTHING;

-- =====================================================
-- ROLE PERMISSION VIEWS (for easy querying)
-- =====================================================

CREATE OR REPLACE VIEW user_roles_summary AS
SELECT
  role,
  COUNT(*) as user_count,
  get_role_permissions(role) as default_permissions
FROM users
WHERE is_active = true
GROUP BY role;

CREATE OR REPLACE VIEW active_users AS
SELECT
  id,
  username,
  email,
  role,
  permissions,
  last_login,
  created_at
FROM users
WHERE is_active = true;

-- =====================================================
-- RECENT AUDIT EVENTS VIEW
-- =====================================================

CREATE OR REPLACE VIEW recent_auth_events AS
SELECT
  aal.id,
  aal.username,
  u.role,
  aal.event_type,
  aal.success,
  aal.failure_reason,
  aal.ip_address,
  aal.created_at
FROM auth_audit_log aal
LEFT JOIN users u ON aal.user_id = u.id
ORDER BY aal.created_at DESC
LIMIT 100;

-- =====================================================
-- FAILED LOGIN TRACKING VIEW
-- =====================================================

CREATE OR REPLACE VIEW failed_login_summary AS
SELECT
  username,
  COUNT(*) as failed_attempts,
  MAX(created_at) as last_failed_attempt,
  array_agg(DISTINCT ip_address::TEXT) as attempted_from_ips
FROM auth_audit_log
WHERE event_type = 'login'
  AND success = false
  AND created_at > CURRENT_TIMESTAMP - INTERVAL '24 hours'
GROUP BY username
HAVING COUNT(*) >= 3
ORDER BY failed_attempts DESC;

-- =====================================================
-- GRANT PERMISSIONS
-- =====================================================

-- Grant permissions to application user (if exists)
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cti_user') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON users TO cti_user;
    GRANT SELECT, INSERT ON auth_audit_log TO cti_user;
    GRANT USAGE, SELECT ON SEQUENCE auth_audit_log_id_seq TO cti_user;
    GRANT SELECT ON user_roles_summary TO cti_user;
    GRANT SELECT ON active_users TO cti_user;
    GRANT SELECT ON recent_auth_events TO cti_user;
    GRANT SELECT ON failed_login_summary TO cti_user;
  END IF;
END $$;

-- =====================================================
-- COMMENTS FOR DOCUMENTATION
-- =====================================================

COMMENT ON TABLE users IS 'Application users with role-based access control';
COMMENT ON TABLE auth_audit_log IS 'Audit log for all authentication and authorization events';

COMMENT ON COLUMN users.password_hash IS 'bcrypt hash with 12 rounds (never store plaintext passwords)';
COMMENT ON COLUMN users.failed_login_attempts IS 'Counter for failed login attempts (resets on successful login)';
COMMENT ON COLUMN users.locked_until IS 'Account locked until this timestamp (NULL if not locked)';
COMMENT ON COLUMN users.permissions IS 'Array of permission strings (overrides role defaults if not empty)';

COMMENT ON VIEW failed_login_summary IS 'Summary of failed login attempts in last 24 hours';

-- =====================================================
-- VERIFICATION QUERIES
-- =====================================================

-- Verify tables created
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'users') THEN
    RAISE EXCEPTION 'Users table not created';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'auth_audit_log') THEN
    RAISE EXCEPTION 'Auth audit log table not created';
  END IF;

  RAISE NOTICE 'Migration 014 completed successfully';
  RAISE NOTICE 'Default admin user created: username=admin, password=ChangeMe123!';
  RAISE NOTICE 'IMPORTANT: Change admin password immediately!';
END $$;

-- Display migration summary
SELECT
  'Users table' as component,
  COUNT(*) as count
FROM users
UNION ALL
SELECT
  'Auth audit log entries',
  COUNT(*)
FROM auth_audit_log
UNION ALL
SELECT
  'Active users',
  COUNT(*)
FROM users WHERE is_active = true;
