/**
 * JWT Authentication Middleware
 *
 * Validates JWT access tokens and attaches user information to request object.
 * Implements token blacklist checking via Redis for revoked tokens.
 *
 * @module middleware/auth
 */

const jwt = require('jsonwebtoken');
const Redis = require('ioredis');
const logger = require('../utils/logger');

// Initialize Redis client for token blacklist
const redis = new Redis(process.env.REDIS_URL || 'redis://:cti_redis_dev@localhost:6379', {
  enableOfflineQueue: false,
  maxRetriesPerRequest: 3,
  retryStrategy: (times) => {
    const delay = Math.min(times * 50, 2000);
    return delay;
  }
});

// Redis connection event handlers
redis.on('connect', () => {
  logger.info('Auth middleware: Redis connected for token blacklist');
});

redis.on('error', (err) => {
  logger.error('Auth middleware: Redis error', { error: err.message });
});

/**
 * Authentication middleware
 *
 * Validates JWT access token from Authorization header and checks against
 * blacklist. Attaches decoded user information to req.user.
 *
 * @param {Object} req - Express request object
 * @param {Object} res - Express response object
 * @param {Function} next - Express next middleware function
 *
 * @modifies req.user - Attaches { userId, username, role, permissions, iat, exp, jti }
 *
 * @returns {void}
 *
 * @example
 * router.get('/api/vulnerabilities', authMiddleware, vulnerabilityController.list);
 */
const authMiddleware = async (req, res, next) => {
  try {
    // Extract token from Authorization header
    const authHeader = req.headers['authorization'];

    if (!authHeader) {
      logger.warn('Authentication failed: Missing Authorization header', {
        path: req.path,
        method: req.method,
        ip: req.ip
      });

      return res.status(401).json({
        success: false,
        error: 'Authentication required',
        code: 'AUTH_MISSING_TOKEN'
      });
    }

    // Validate Bearer token format
    const parts = authHeader.split(' ');
    if (parts.length !== 2 || parts[0] !== 'Bearer') {
      logger.warn('Authentication failed: Invalid Authorization header format', {
        path: req.path,
        method: req.method,
        ip: req.ip
      });

      return res.status(401).json({
        success: false,
        error: 'Invalid Authorization header format. Expected: Bearer <token>',
        code: 'AUTH_INVALID_FORMAT'
      });
    }

    const token = parts[1];

    // Check if token is blacklisted (logged out or revoked)
    let isBlacklisted = false;
    try {
      const blacklisted = await redis.get(`blacklist:${token}`);
      isBlacklisted = !!blacklisted;

      if (isBlacklisted) {
        logger.warn('Authentication failed: Token is blacklisted', {
          path: req.path,
          method: req.method,
          ip: req.ip
        });

        return res.status(403).json({
          success: false,
          error: 'Token has been revoked',
          code: 'AUTH_TOKEN_REVOKED'
        });
      }
    } catch (redisError) {
      // Redis unavailable - log warning but continue with JWT validation
      logger.warn('Auth middleware: Redis unavailable, skipping blacklist check', {
        error: redisError.message,
        path: req.path
      });
    }

    // Verify JWT signature and decode payload
    let decoded;
    try {
      decoded = jwt.verify(token, process.env.JWT_SECRET);
    } catch (jwtError) {
      if (jwtError.name === 'TokenExpiredError') {
        logger.warn('Authentication failed: Token expired', {
          path: req.path,
          method: req.method,
          ip: req.ip,
          expiredAt: jwtError.expiredAt
        });

        return res.status(403).json({
          success: false,
          error: 'Token has expired',
          code: 'AUTH_TOKEN_EXPIRED'
        });
      }

      if (jwtError.name === 'JsonWebTokenError') {
        logger.warn('Authentication failed: Invalid token', {
          path: req.path,
          method: req.method,
          ip: req.ip,
          error: jwtError.message
        });

        return res.status(403).json({
          success: false,
          error: 'Invalid token',
          code: 'AUTH_INVALID_TOKEN'
        });
      }

      // Other JWT errors
      logger.error('Authentication failed: JWT verification error', {
        path: req.path,
        method: req.method,
        ip: req.ip,
        error: jwtError.message
      });

      return res.status(403).json({
        success: false,
        error: 'Token validation failed',
        code: 'AUTH_VALIDATION_FAILED'
      });
    }

    // Validate JWT payload structure
    if (!decoded.sub || !decoded.username || !decoded.role) {
      logger.error('Authentication failed: Invalid token payload', {
        path: req.path,
        method: req.method,
        ip: req.ip,
        payload: decoded
      });

      return res.status(403).json({
        success: false,
        error: 'Invalid token payload',
        code: 'AUTH_INVALID_PAYLOAD'
      });
    }

    // Attach user information to request
    req.user = {
      userId: decoded.sub,
      username: decoded.username,
      role: decoded.role,
      permissions: decoded.permissions || [],
      iat: decoded.iat,
      exp: decoded.exp,
      jti: decoded.jti
    };

    // Log successful authentication
    logger.debug('Authentication successful', {
      userId: req.user.userId,
      username: req.user.username,
      role: req.user.role,
      path: req.path,
      method: req.method
    });

    next();
  } catch (error) {
    logger.error('Authentication middleware error', {
      error: error.message,
      stack: error.stack,
      path: req.path,
      method: req.method
    });

    return res.status(500).json({
      success: false,
      error: 'Authentication service unavailable',
      code: 'AUTH_SERVICE_ERROR'
    });
  }
};

/**
 * Optional authentication middleware
 *
 * Attempts to authenticate but does not block if authentication fails.
 * Useful for endpoints that provide enhanced functionality for authenticated users
 * but are also accessible anonymously.
 *
 * @param {Object} req - Express request object
 * @param {Object} res - Express response object
 * @param {Function} next - Express next middleware function
 */
const optionalAuthMiddleware = async (req, res, next) => {
  try {
    const authHeader = req.headers['authorization'];

    if (!authHeader) {
      // No token provided - continue without authentication
      return next();
    }

    // Attempt to authenticate (reuse authMiddleware logic)
    const parts = authHeader.split(' ');
    if (parts.length !== 2 || parts[0] !== 'Bearer') {
      return next();
    }

    const token = parts[1];

    // Check blacklist
    try {
      const blacklisted = await redis.get(`blacklist:${token}`);
      if (blacklisted) {
        return next();
      }
    } catch (redisError) {
      // Continue without auth
      return next();
    }

    // Verify JWT
    try {
      const decoded = jwt.verify(token, process.env.JWT_SECRET);

      if (decoded.sub && decoded.username && decoded.role) {
        req.user = {
          userId: decoded.sub,
          username: decoded.username,
          role: decoded.role,
          permissions: decoded.permissions || [],
          iat: decoded.iat,
          exp: decoded.exp,
          jti: decoded.jti
        };
      }
    } catch (jwtError) {
      // Invalid/expired token - continue without authentication
    }

    next();
  } catch (error) {
    logger.error('Optional authentication middleware error', {
      error: error.message,
      path: req.path
    });

    // Continue without authentication on error
    next();
  }
};

/**
 * Close Redis connection (for graceful shutdown)
 */
const closeRedisConnection = async () => {
  await redis.quit();
  logger.info('Auth middleware: Redis connection closed');
};

module.exports = authMiddleware;
module.exports.optionalAuth = optionalAuthMiddleware;
module.exports.closeRedis = closeRedisConnection;
