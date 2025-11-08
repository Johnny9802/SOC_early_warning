/**
 * Authentication Controller
 *
 * Handles authentication and authorization operations including
 * registration, login, logout, token refresh, and password management.
 *
 * @module controllers/auth
 */

const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const Redis = require('ioredis');
const userService = require('../services/user.service');
const logger = require('../utils/logger');

// Initialize Redis for token management
const redis = new Redis(process.env.REDIS_URL || 'redis://:cti_redis_dev@localhost:6379', {
  enableOfflineQueue: false,
  maxRetriesPerRequest: 3
});

// Token configuration
const ACCESS_TOKEN_EXPIRY = 15 * 60; // 15 minutes in seconds
const REFRESH_TOKEN_EXPIRY = 7 * 24 * 60 * 60; // 7 days in seconds

/**
 * Generate JWT access token
 */
function generateAccessToken(user) {
  const payload = {
    sub: user.id, // Subject (user ID)
    username: user.username,
    role: user.role,
    permissions: user.permissions || [],
    iat: Math.floor(Date.now() / 1000), // Issued at
    exp: Math.floor(Date.now() / 1000) + ACCESS_TOKEN_EXPIRY, // Expiration
    jti: uuidv4() // JWT ID (for blacklist tracking)
  };

  return jwt.sign(payload, process.env.JWT_SECRET);
}

/**
 * Generate refresh token (opaque token)
 */
function generateRefreshToken() {
  return uuidv4() + '-' + uuidv4(); // 72 character random string
}

/**
 * Store refresh token in Redis
 */
async function storeRefreshToken(token, userId, username) {
  const tokenData = {
    userId,
    username,
    createdAt: new Date().toISOString(),
    lastUsed: new Date().toISOString()
  };

  await redis.setex(
    `refresh:${token}`,
    REFRESH_TOKEN_EXPIRY,
    JSON.stringify(tokenData)
  );
}

/**
 * Validate and retrieve refresh token from Redis
 */
async function getRefreshToken(token) {
  try {
    const data = await redis.get(`refresh:${token}`);
    if (!data) {
      return null;
    }
    return JSON.parse(data);
  } catch (error) {
    logger.error('Error retrieving refresh token', { error: error.message });
    return null;
  }
}

/**
 * Blacklist access token
 */
async function blacklistAccessToken(token, remainingTTL) {
  try {
    await redis.setex(
      `blacklist:${token}`,
      Math.max(remainingTTL, 1),
      JSON.stringify({ revokedAt: new Date().toISOString() })
    );
  } catch (error) {
    logger.error('Error blacklisting access token', { error: error.message });
  }
}

/**
 * Delete refresh token from Redis
 */
async function deleteRefreshToken(token) {
  try {
    await redis.del(`refresh:${token}`);
  } catch (error) {
    logger.error('Error deleting refresh token', { error: error.message });
  }
}

class AuthController {
  /**
   * Register new user
   * POST /api/auth/register
   */
  async register(req, res) {
    try {
      const { username, email, password, role = 'viewer' } = req.body;

      // Create user
      const user = await userService.createUser({
        username,
        email,
        password,
        role
      });

      logger.info('User registered', {
        userId: user.id,
        username: user.username,
        role: user.role,
        ip: req.ip
      });

      res.status(201).json({
        success: true,
        data: {
          id: user.id,
          username: user.username,
          email: user.email,
          role: user.role,
          permissions: user.permissions,
          created_at: user.created_at
        }
      });
    } catch (error) {
      logger.error('Registration failed', {
        error: error.message,
        body: { username: req.body.username, email: req.body.email },
        ip: req.ip
      });

      if (error.message.includes('already exists')) {
        return res.status(409).json({
          success: false,
          error: error.message
        });
      }

      res.status(400).json({
        success: false,
        error: 'Registration failed',
        details: error.message
      });
    }
  }

  /**
   * Login user
   * POST /api/auth/login
   */
  async login(req, res) {
    try {
      const { username, password } = req.body;

      // Find user (with password hash)
      const user = await userService.findUserByUsername(username, true);

      if (!user) {
        // Record failed login attempt (user doesn't exist)
        await userService.recordFailedLogin(username, {
          ip: req.ip,
          userAgent: req.get('User-Agent')
        });

        return res.status(401).json({
          success: false,
          error: 'Invalid username or password'
        });
      }

      // Check if account is locked
      if (userService.isAccountLocked(user)) {
        logger.warn('Login attempt on locked account', {
          userId: user.id,
          username: user.username,
          lockedUntil: user.locked_until,
          ip: req.ip
        });

        return res.status(401).json({
          success: false,
          error: 'Account locked due to too many failed attempts. Try again in 15 minutes.',
          locked_until: user.locked_until
        });
      }

      // Validate password
      const isValidPassword = await userService.validatePassword(password, user.password_hash);

      if (!isValidPassword) {
        // Record failed login attempt
        const loginStatus = await userService.recordFailedLogin(username, {
          ip: req.ip,
          userAgent: req.get('User-Agent')
        });

        if (loginStatus.locked) {
          return res.status(401).json({
            success: false,
            error: 'Account locked due to too many failed attempts. Try again in 15 minutes.',
            locked_until: loginStatus.lockedUntil
          });
        }

        return res.status(401).json({
          success: false,
          error: 'Invalid username or password',
          attempts_remaining: loginStatus.attemptsRemaining
        });
      }

      // Check if account is active
      if (!user.is_active) {
        logger.warn('Login attempt on inactive account', {
          userId: user.id,
          username: user.username,
          ip: req.ip
        });

        return res.status(401).json({
          success: false,
          error: 'Account is inactive. Contact administrator.'
        });
      }

      // Successful login - reset failed attempts
      await userService.resetFailedLoginAttempts(user.id);

      // Generate tokens
      const accessToken = generateAccessToken(user);
      const refreshToken = generateRefreshToken();

      // Store refresh token in Redis
      await storeRefreshToken(refreshToken, user.id, user.username);

      // Set refresh token as HttpOnly cookie
      res.cookie('refreshToken', refreshToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: REFRESH_TOKEN_EXPIRY * 1000, // Convert to milliseconds
        path: '/api/auth'
      });

      // Log successful login
      await userService.logAuthEvent({
        userId: user.id,
        username: user.username,
        eventType: 'login',
        success: true,
        ipAddress: req.ip,
        userAgent: req.get('User-Agent'),
        requestPath: req.path
      });

      logger.info('User logged in', {
        userId: user.id,
        username: user.username,
        role: user.role,
        ip: req.ip
      });

      res.json({
        success: true,
        data: {
          accessToken,
          tokenType: 'Bearer',
          expiresIn: ACCESS_TOKEN_EXPIRY,
          user: {
            id: user.id,
            username: user.username,
            email: user.email,
            role: user.role,
            permissions: user.permissions
          }
        }
      });
    } catch (error) {
      logger.error('Login failed', {
        error: error.message,
        username: req.body.username,
        ip: req.ip
      });

      res.status(500).json({
        success: false,
        error: 'Login failed',
        details: process.env.NODE_ENV === 'development' ? error.message : undefined
      });
    }
  }

  /**
   * Refresh access token
   * POST /api/auth/refresh
   */
  async refresh(req, res) {
    try {
      const refreshToken = req.cookies.refreshToken;

      if (!refreshToken) {
        return res.status(401).json({
          success: false,
          error: 'Refresh token required'
        });
      }

      // Validate refresh token
      const tokenData = await getRefreshToken(refreshToken);

      if (!tokenData) {
        return res.status(401).json({
          success: false,
          error: 'Invalid or expired refresh token'
        });
      }

      // Get user
      const user = await userService.findUserById(tokenData.userId);

      if (!user || !user.is_active) {
        return res.status(401).json({
          success: false,
          error: 'User not found or inactive'
        });
      }

      // Token rotation: Delete old refresh token
      await deleteRefreshToken(refreshToken);

      // Generate new tokens
      const newAccessToken = generateAccessToken(user);
      const newRefreshToken = generateRefreshToken();

      // Store new refresh token
      await storeRefreshToken(newRefreshToken, user.id, user.username);

      // Set new refresh token cookie
      res.cookie('refreshToken', newRefreshToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: REFRESH_TOKEN_EXPIRY * 1000,
        path: '/api/auth'
      });

      // Log token refresh
      await userService.logAuthEvent({
        userId: user.id,
        username: user.username,
        eventType: 'token_refresh',
        success: true,
        ipAddress: req.ip,
        requestPath: req.path
      });

      logger.debug('Token refreshed', {
        userId: user.id,
        username: user.username
      });

      res.json({
        success: true,
        data: {
          accessToken: newAccessToken,
          tokenType: 'Bearer',
          expiresIn: ACCESS_TOKEN_EXPIRY
        }
      });
    } catch (error) {
      logger.error('Token refresh failed', {
        error: error.message,
        ip: req.ip
      });

      res.status(500).json({
        success: false,
        error: 'Token refresh failed'
      });
    }
  }

  /**
   * Logout user
   * POST /api/auth/logout
   */
  async logout(req, res) {
    try {
      const refreshToken = req.cookies.refreshToken;

      // Extract access token from Authorization header
      const authHeader = req.headers['authorization'];
      let accessToken = null;

      if (authHeader) {
        const parts = authHeader.split(' ');
        if (parts.length === 2 && parts[0] === 'Bearer') {
          accessToken = parts[1];
        }
      }

      // Blacklist access token (if provided)
      if (accessToken && req.user) {
        const remainingTTL = req.user.exp - Math.floor(Date.now() / 1000);
        await blacklistAccessToken(accessToken, remainingTTL);
      }

      // Delete refresh token (if provided)
      if (refreshToken) {
        await deleteRefreshToken(refreshToken);
      }

      // Clear refresh token cookie
      res.clearCookie('refreshToken', { path: '/api/auth' });

      // Log logout
      if (req.user) {
        await userService.logAuthEvent({
          userId: req.user.userId,
          username: req.user.username,
          eventType: 'logout',
          success: true,
          ipAddress: req.ip,
          requestPath: req.path
        });

        logger.info('User logged out', {
          userId: req.user.userId,
          username: req.user.username,
          ip: req.ip
        });
      }

      res.json({
        success: true,
        message: 'Logout successful'
      });
    } catch (error) {
      logger.error('Logout failed', {
        error: error.message,
        ip: req.ip
      });

      res.status(500).json({
        success: false,
        error: 'Logout failed'
      });
    }
  }

  /**
   * Get current user
   * GET /api/auth/me
   */
  async me(req, res) {
    try {
      if (!req.user) {
        return res.status(401).json({
          success: false,
          error: 'Authentication required'
        });
      }

      // Get fresh user data from database
      const user = await userService.findUserById(req.user.userId);

      if (!user || !user.is_active) {
        return res.status(401).json({
          success: false,
          error: 'User not found or inactive'
        });
      }

      res.json({
        success: true,
        data: {
          id: user.id,
          username: user.username,
          email: user.email,
          role: user.role,
          permissions: user.permissions,
          is_active: user.is_active,
          last_login: user.last_login,
          created_at: user.created_at
        }
      });
    } catch (error) {
      logger.error('Get current user failed', {
        error: error.message,
        userId: req.user?.userId
      });

      res.status(500).json({
        success: false,
        error: 'Failed to retrieve user information'
      });
    }
  }

  /**
   * Change password
   * POST /api/auth/change-password
   */
  async changePassword(req, res) {
    try {
      if (!req.user) {
        return res.status(401).json({
          success: false,
          error: 'Authentication required'
        });
      }

      const { currentPassword, newPassword } = req.body;

      // Get user with password hash
      const user = await userService.findUserById(req.user.userId, true);

      if (!user) {
        return res.status(404).json({
          success: false,
          error: 'User not found'
        });
      }

      // Validate current password
      const isValidPassword = await userService.validatePassword(currentPassword, user.password_hash);

      if (!isValidPassword) {
        logger.warn('Change password failed: incorrect current password', {
          userId: user.id,
          username: user.username,
          ip: req.ip
        });

        return res.status(401).json({
          success: false,
          error: 'Current password is incorrect'
        });
      }

      // Ensure new password is different
      const isSamePassword = await userService.validatePassword(newPassword, user.password_hash);

      if (isSamePassword) {
        return res.status(400).json({
          success: false,
          error: 'New password must be different from current password'
        });
      }

      // Change password
      await userService.changePassword(user.id, newPassword);

      logger.info('Password changed successfully', {
        userId: user.id,
        username: user.username,
        ip: req.ip
      });

      res.json({
        success: true,
        message: 'Password changed successfully'
      });
    } catch (error) {
      logger.error('Change password failed', {
        error: error.message,
        userId: req.user?.userId,
        ip: req.ip
      });

      res.status(500).json({
        success: false,
        error: 'Failed to change password'
      });
    }
  }
}

module.exports = new AuthController();
