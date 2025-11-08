/**
 * User Service
 *
 * Handles user management operations including authentication,
 * password hashing, account lockout, and RBAC.
 *
 * @module services/user
 */

const bcrypt = require('bcrypt');
const { v4: uuidv4 } = require('uuid');
const pool = require('../database/postgres');
const logger = require('../utils/logger');

// Password hashing configuration
const SALT_ROUNDS = 12; // 2^12 iterations for bcrypt

// Account lockout configuration
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_DURATION_MS = 15 * 60 * 1000; // 15 minutes

/**
 * Role permission mapping
 */
const ROLE_PERMISSIONS = {
  admin: ['*'],
  analyst: [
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
  ],
  viewer: [
    'vulnerabilities:read',
    'devices:read',
    'scans:read',
    'threats:read',
    'reports:read'
  ]
};

class UserService {
  /**
   * Create a new user
   *
   * @param {Object} userData - User data
   * @param {string} userData.username - Username (3-50 alphanumeric)
   * @param {string} userData.email - Email address
   * @param {string} userData.password - Plain text password (will be hashed)
   * @param {string} [userData.role='viewer'] - User role (admin, analyst, viewer)
   * @param {string[]} [userData.permissions] - Custom permissions (overrides role defaults)
   * @param {string} [createdBy='system'] - Who created this user
   * @returns {Promise<Object>} Created user (without password_hash)
   */
  async createUser(userData, createdBy = 'system') {
    const { username, email, password, role = 'viewer', permissions } = userData;

    try {
      // Validate role
      if (!['admin', 'analyst', 'viewer'].includes(role)) {
        throw new Error(`Invalid role: ${role}`);
      }

      // Hash password
      const password_hash = await bcrypt.hash(password, SALT_ROUNDS);

      // Determine permissions (custom or role defaults)
      const userPermissions = permissions || ROLE_PERMISSIONS[role];

      // Insert user
      const result = await pool.query(
        `INSERT INTO users (
          username, email, password_hash, role, permissions, created_by
        ) VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id, username, email, role, permissions, is_active, created_at`,
        [username, email, password_hash, role, userPermissions, createdBy]
      );

      const user = result.rows[0];

      logger.info('User created', {
        userId: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
        createdBy
      });

      // Log audit event
      await this.logAuthEvent({
        userId: user.id,
        username: user.username,
        eventType: 'register',
        success: true,
        metadata: { role, createdBy }
      });

      return user;
    } catch (error) {
      if (error.code === '23505') { // Unique violation
        if (error.constraint === 'users_username_key') {
          throw new Error('Username already exists');
        }
        if (error.constraint === 'users_email_key') {
          throw new Error('Email already exists');
        }
      }

      logger.error('Error creating user', {
        error: error.message,
        username,
        email
      });

      throw error;
    }
  }

  /**
   * Find user by username
   *
   * @param {string} username - Username to search for
   * @param {boolean} [includePasswordHash=false] - Include password hash in result
   * @returns {Promise<Object|null>} User object or null if not found
   */
  async findUserByUsername(username, includePasswordHash = false) {
    try {
      const fields = includePasswordHash
        ? 'id, username, email, password_hash, role, permissions, is_active, failed_login_attempts, locked_until, last_login, created_at, updated_at'
        : 'id, username, email, role, permissions, is_active, last_login, created_at, updated_at';

      const result = await pool.query(
        `SELECT ${fields} FROM users WHERE username = $1`,
        [username]
      );

      return result.rows[0] || null;
    } catch (error) {
      logger.error('Error finding user by username', {
        error: error.message,
        username
      });
      throw error;
    }
  }

  /**
   * Find user by ID
   *
   * @param {string} userId - User UUID
   * @param {boolean} [includePasswordHash=false] - Include password hash in result
   * @returns {Promise<Object|null>} User object or null if not found
   */
  async findUserById(userId, includePasswordHash = false) {
    try {
      const fields = includePasswordHash
        ? 'id, username, email, password_hash, role, permissions, is_active, failed_login_attempts, locked_until, last_login, created_at, updated_at'
        : 'id, username, email, role, permissions, is_active, last_login, created_at, updated_at';

      const result = await pool.query(
        `SELECT ${fields} FROM users WHERE id = $1`,
        [userId]
      );

      return result.rows[0] || null;
    } catch (error) {
      logger.error('Error finding user by ID', {
        error: error.message,
        userId
      });
      throw error;
    }
  }

  /**
   * Find user by email
   *
   * @param {string} email - Email address
   * @returns {Promise<Object|null>} User object or null if not found
   */
  async findUserByEmail(email) {
    try {
      const result = await pool.query(
        `SELECT id, username, email, role, permissions, is_active, last_login, created_at
         FROM users WHERE email = $1`,
        [email]
      );

      return result.rows[0] || null;
    } catch (error) {
      logger.error('Error finding user by email', {
        error: error.message,
        email
      });
      throw error;
    }
  }

  /**
   * Validate password against hash
   *
   * @param {string} password - Plain text password
   * @param {string} hash - bcrypt hash
   * @returns {Promise<boolean>} True if password matches
   */
  async validatePassword(password, hash) {
    try {
      return await bcrypt.compare(password, hash);
    } catch (error) {
      logger.error('Error validating password', {
        error: error.message
      });
      return false;
    }
  }

  /**
   * Update user
   *
   * @param {string} userId - User UUID
   * @param {Object} updates - Fields to update
   * @returns {Promise<Object>} Updated user
   */
  async updateUser(userId, updates) {
    const allowedFields = ['email', 'role', 'permissions', 'is_active'];
    const updateFields = [];
    const values = [];
    let paramCount = 1;

    // Build dynamic UPDATE query
    for (const [key, value] of Object.entries(updates)) {
      if (allowedFields.includes(key)) {
        updateFields.push(`${key} = $${paramCount}`);
        values.push(value);
        paramCount++;
      }
    }

    if (updateFields.length === 0) {
      throw new Error('No valid fields to update');
    }

    values.push(userId); // Add userId as last parameter

    try {
      const result = await pool.query(
        `UPDATE users
         SET ${updateFields.join(', ')}
         WHERE id = $${paramCount}
         RETURNING id, username, email, role, permissions, is_active, updated_at`,
        values
      );

      if (result.rows.length === 0) {
        throw new Error('User not found');
      }

      const user = result.rows[0];

      logger.info('User updated', {
        userId: user.id,
        username: user.username,
        updatedFields: Object.keys(updates)
      });

      // Log role or permission changes
      if (updates.role || updates.permissions) {
        await this.logAuthEvent({
          userId: user.id,
          username: user.username,
          eventType: updates.role ? 'role_changed' : 'permissions_changed',
          success: true,
          metadata: updates
        });
      }

      return user;
    } catch (error) {
      logger.error('Error updating user', {
        error: error.message,
        userId,
        updates
      });
      throw error;
    }
  }

  /**
   * Change user password
   *
   * @param {string} userId - User UUID
   * @param {string} newPassword - New plain text password
   * @returns {Promise<boolean>} True if successful
   */
  async changePassword(userId, newPassword) {
    try {
      const password_hash = await bcrypt.hash(newPassword, SALT_ROUNDS);

      await pool.query(
        `UPDATE users
         SET password_hash = $1, last_password_change = CURRENT_TIMESTAMP
         WHERE id = $2`,
        [password_hash, userId]
      );

      const user = await this.findUserById(userId);

      logger.info('Password changed', {
        userId,
        username: user.username
      });

      await this.logAuthEvent({
        userId,
        username: user.username,
        eventType: 'password_change',
        success: true
      });

      return true;
    } catch (error) {
      logger.error('Error changing password', {
        error: error.message,
        userId
      });
      throw error;
    }
  }

  /**
   * Delete user (soft delete - sets is_active to false)
   *
   * @param {string} userId - User UUID
   * @returns {Promise<boolean>} True if successful
   */
  async deleteUser(userId) {
    try {
      const result = await pool.query(
        `UPDATE users SET is_active = false WHERE id = $1 RETURNING username`,
        [userId]
      );

      if (result.rows.length === 0) {
        throw new Error('User not found');
      }

      logger.info('User deleted (soft delete)', {
        userId,
        username: result.rows[0].username
      });

      return true;
    } catch (error) {
      logger.error('Error deleting user', {
        error: error.message,
        userId
      });
      throw error;
    }
  }

  /**
   * Record failed login attempt
   *
   * @param {string} username - Username
   * @param {Object} context - Request context (ip, user agent)
   * @returns {Promise<Object>} User status (locked, attempts remaining)
   */
  async recordFailedLogin(username, context = {}) {
    try {
      // Increment failed attempts
      const result = await pool.query(
        `UPDATE users
         SET failed_login_attempts = failed_login_attempts + 1
         WHERE username = $1 AND is_active = true
         RETURNING id, username, failed_login_attempts, locked_until`,
        [username]
      );

      if (result.rows.length === 0) {
        // User doesn't exist or is inactive
        await this.logAuthEvent({
          username,
          eventType: 'login',
          success: false,
          failureReason: 'Invalid username',
          ipAddress: context.ip,
          userAgent: context.userAgent
        });

        return { locked: false, attemptsRemaining: 0 };
      }

      const user = result.rows[0];

      await this.logAuthEvent({
        userId: user.id,
        username: user.username,
        eventType: 'login',
        success: false,
        failureReason: 'Invalid password',
        ipAddress: context.ip,
        userAgent: context.userAgent,
        metadata: {
          failedAttempts: user.failed_login_attempts
        }
      });

      const attemptsRemaining = Math.max(0, MAX_FAILED_ATTEMPTS - user.failed_login_attempts);
      const locked = user.locked_until && new Date(user.locked_until) > new Date();

      if (locked) {
        logger.warn('Account locked due to failed login attempts', {
          userId: user.id,
          username: user.username,
          lockedUntil: user.locked_until
        });
      }

      return {
        locked,
        lockedUntil: user.locked_until,
        attemptsRemaining
      };
    } catch (error) {
      logger.error('Error recording failed login', {
        error: error.message,
        username
      });
      throw error;
    }
  }

  /**
   * Reset failed login attempts (called on successful login)
   *
   * @param {string} userId - User UUID
   * @returns {Promise<boolean>} True if successful
   */
  async resetFailedLoginAttempts(userId) {
    try {
      await pool.query(
        `UPDATE users
         SET failed_login_attempts = 0, locked_until = NULL, last_login = CURRENT_TIMESTAMP
         WHERE id = $1`,
        [userId]
      );

      return true;
    } catch (error) {
      logger.error('Error resetting failed login attempts', {
        error: error.message,
        userId
      });
      throw error;
    }
  }

  /**
   * Check if account is locked
   *
   * @param {Object} user - User object with locked_until field
   * @returns {boolean} True if account is locked
   */
  isAccountLocked(user) {
    if (!user.locked_until) {
      return false;
    }

    const lockedUntil = new Date(user.locked_until);
    const now = new Date();

    return lockedUntil > now;
  }

  /**
   * Log authentication event to audit log
   *
   * @param {Object} event - Event data
   * @returns {Promise<void>}
   */
  async logAuthEvent(event) {
    const {
      userId = null,
      username,
      eventType,
      success,
      failureReason = null,
      ipAddress = null,
      userAgent = null,
      requestPath = null,
      metadata = null
    } = event;

    try {
      await pool.query(
        `INSERT INTO auth_audit_log
         (user_id, username, event_type, success, failure_reason, ip_address, user_agent, request_path, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [userId, username, eventType, success, failureReason, ipAddress, userAgent, requestPath, metadata ? JSON.stringify(metadata) : null]
      );
    } catch (error) {
      // Don't throw - audit log failures shouldn't break authentication
      logger.error('Error logging auth event', {
        error: error.message,
        event
      });
    }
  }

  /**
   * List all users (paginated)
   *
   * @param {Object} filters - Filter criteria
   * @param {string} [filters.role] - Filter by role
   * @param {boolean} [filters.is_active] - Filter by active status
   * @param {number} [filters.limit=50] - Number of results
   * @param {number} [filters.offset=0] - Offset for pagination
   * @returns {Promise<Object>} { users, total }
   */
  async listUsers(filters = {}) {
    const { role, is_active, limit = 50, offset = 0 } = filters;

    const whereClauses = [];
    const params = [];
    let paramCount = 1;

    if (role) {
      whereClauses.push(`role = $${paramCount}`);
      params.push(role);
      paramCount++;
    }

    if (is_active !== undefined) {
      whereClauses.push(`is_active = $${paramCount}`);
      params.push(is_active);
      paramCount++;
    }

    const whereClause = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';

    try {
      // Get total count
      const countResult = await pool.query(
        `SELECT COUNT(*) FROM users ${whereClause}`,
        params
      );

      const total = parseInt(countResult.rows[0].count);

      // Get paginated users
      params.push(limit, offset);
      const usersResult = await pool.query(
        `SELECT id, username, email, role, permissions, is_active, last_login, created_at
         FROM users
         ${whereClause}
         ORDER BY created_at DESC
         LIMIT $${paramCount} OFFSET $${paramCount + 1}`,
        params
      );

      return {
        users: usersResult.rows,
        total,
        limit,
        offset
      };
    } catch (error) {
      logger.error('Error listing users', {
        error: error.message,
        filters
      });
      throw error;
    }
  }
}

module.exports = new UserService();
