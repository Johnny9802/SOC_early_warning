/**
 * Redis-based Rate Limiting Middleware
 * Express middleware using Redis for distributed rate limiting
 */

const { getInstance } = require('../utils/redis-rate-limiter');
const logger = require('../utils/logger');

/**
 * Create rate limiting middleware
 * @param {Object} options - Options
 * @param {string} options.tier - Rate limit tier (health, analytics, general, strict, external_api)
 * @param {Function} options.keyGenerator - Function to generate identifier from request
 * @param {Function} options.skipFailedRequests - Skip failed requests from counting
 * @param {Function} options.skip - Function to skip rate limiting for certain requests
 * @returns {Function} Express middleware
 */
function createRateLimitMiddleware(options = {}) {
  const {
    tier = 'general',
    keyGenerator = (req) => req.ip || req.connection.remoteAddress,
    skipFailedRequests = false,
    skip = null,
    onLimitReached = null
  } = options;

  const rateLimiter = getInstance();

  return async (req, res, next) => {
    try {
      // Check if should skip
      if (skip && skip(req)) {
        return next();
      }

      // Generate identifier
      const identifier = keyGenerator(req);
      if (!identifier) {
        logger.warn('Rate limiter: No identifier generated, allowing request');
        return next();
      }

      // Check rate limit
      const result = await rateLimiter.consume(identifier, tier);

      // Set rate limit headers
      res.setHeader('X-RateLimit-Limit', result.limit || 100);
      res.setHeader('X-RateLimit-Remaining', result.remaining || 0);
      res.setHeader('X-RateLimit-Reset', result.resetAt ? result.resetAt.toISOString() : new Date().toISOString());

      if (!result.allowed) {
        // Set Retry-After header
        if (result.retryAfter) {
          res.setHeader('Retry-After', result.retryAfter);
        }

        // Call custom handler if provided
        if (onLimitReached) {
          onLimitReached(req, res, result);
        }

        logger.warn(`🚫 Rate limit exceeded for ${identifier} on ${req.path} (tier: ${tier})`);

        return res.status(429).json({
          success: false,
          error: 'Too many requests, please try again later.',
          retryAfter: result.retryAfter || 60,
          resetAt: result.resetAt
        });
      }

      // Track response status to skip failed requests if configured
      if (skipFailedRequests) {
        const originalSend = res.send;
        res.send = function (data) {
          // If response is error (4xx, 5xx), decrement counter
          if (res.statusCode >= 400) {
            rateLimiter.reset(identifier, tier).catch(err => {
              logger.error('Failed to reset rate limit counter:', err.message);
            });
          }
          originalSend.call(this, data);
        };
      }

      next();
    } catch (error) {
      logger.error('Rate limit middleware error:', error);
      // Fail open - allow request if rate limiter fails
      next();
    }
  };
}

// Pre-configured middleware for common use cases
const healthLimiter = createRateLimitMiddleware({
  tier: 'health',
  skipFailedRequests: true
});

const analyticsLimiter = createRateLimitMiddleware({
  tier: 'analytics'
});

const generalLimiter = createRateLimitMiddleware({
  tier: 'general'
});

const strictLimiter = createRateLimitMiddleware({
  tier: 'strict',
  onLimitReached: (req, res, result) => {
    logger.warn(`Strict rate limit reached for ${req.ip} on ${req.path}`);
  }
});

const externalApiLimiter = createRateLimitMiddleware({
  tier: 'external_api',
  keyGenerator: (req) => {
    // Use service name for external API calls
    return req.headers['x-service-name'] || req.ip;
  }
});

// Advanced: Per-user rate limiting (requires authentication middleware)
const userLimiter = (tier = 'general') => createRateLimitMiddleware({
  tier,
  keyGenerator: (req) => {
    // Use user ID if authenticated, otherwise fall back to IP
    return req.user?.id || req.user?.email || req.ip;
  }
});

module.exports = {
  createRateLimitMiddleware,
  healthLimiter,
  analyticsLimiter,
  generalLimiter,
  strictLimiter,
  externalApiLimiter,
  userLimiter
};
