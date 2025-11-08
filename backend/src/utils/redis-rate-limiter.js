/**
 * Redis-based Rate Limiter
 * Distributed rate limiting using Redis for multi-instance deployments
 *
 * Features:
 * - Sliding window rate limiting
 * - Per-IP and per-user rate limits
 * - Multiple rate limit tiers
 * - Automatic cleanup of expired keys
 * - Circuit breaker integration
 */

const Redis = require('ioredis');
const config = require('../config/config');
const logger = require('./logger');

class RedisRateLimiter {
  constructor() {
    // Initialize Redis client
    this.redis = new Redis(config.redis.url, {
      enableOfflineQueue: false,
      maxRetriesPerRequest: 3,
      retryStrategy: (times) => {
        const delay = Math.min(times * 50, 2000);
        return delay;
      },
      reconnectOnError: (err) => {
        const targetError = 'READONLY';
        if (err.message.includes(targetError)) {
          return true;
        }
        return false;
      }
    });

    this.redis.on('connect', () => {
      logger.info('✅ Redis Rate Limiter connected');
    });

    this.redis.on('error', (err) => {
      logger.error('❌ Redis Rate Limiter error:', err.message);
    });

    // Rate limit tiers
    this.tiers = {
      health: {
        points: 100,
        duration: 60, // 1 minute
        blockDuration: 0 // No blocking
      },
      analytics: {
        points: 1000,
        duration: 900, // 15 minutes
        blockDuration: 300 // Block for 5 minutes
      },
      general: {
        points: 100,
        duration: 60, // 1 minute
        blockDuration: 60 // Block for 1 minute
      },
      strict: {
        points: 10,
        duration: 60, // 1 minute
        blockDuration: 300 // Block for 5 minutes
      },
      external_api: {
        // For external API calls (NVD, VirusTotal, etc.)
        points: 50,
        duration: 30, // 30 seconds
        blockDuration: 60
      }
    };
  }

  /**
   * Generate Redis key for rate limiting
   * @param {string} identifier - IP address, user ID, or service name
   * @param {string} tier - Rate limit tier
   * @returns {string} Redis key
   */
  generateKey(identifier, tier = 'general') {
    return `ratelimit:${tier}:${identifier}`;
  }

  /**
   * Check if request should be allowed
   * @param {string} identifier - IP address, user ID, or service name
   * @param {string} tier - Rate limit tier
   * @returns {Promise<Object>} { allowed: boolean, remaining: number, resetAt: Date }
   */
  async consume(identifier, tier = 'general') {
    const tierConfig = this.tiers[tier];
    if (!tierConfig) {
      logger.warn(`Unknown rate limit tier: ${tier}, using 'general'`);
      tier = 'general';
    }

    const key = this.generateKey(identifier, tier);
    const blockKey = `${key}:block`;
    const now = Date.now();

    try {
      // Check if currently blocked
      const blocked = await this.redis.get(blockKey);
      if (blocked) {
        const blockExpiry = parseInt(blocked, 10);
        return {
          allowed: false,
          remaining: 0,
          resetAt: new Date(blockExpiry),
          blocked: true,
          retryAfter: Math.ceil((blockExpiry - now) / 1000)
        };
      }

      // Use Redis MULTI for atomic operations
      const multi = this.redis.multi();

      // Add current timestamp to sorted set
      multi.zadd(key, now, `${now}-${Math.random()}`);

      // Remove old entries outside the window
      const windowStart = now - (tierConfig.duration * 1000);
      multi.zremrangebyscore(key, '-inf', windowStart);

      // Count requests in current window
      multi.zcard(key);

      // Set expiry on the key
      multi.expire(key, tierConfig.duration);

      const results = await multi.exec();

      // Extract count from results (index 2 is zcard)
      const count = results[2][1];

      const allowed = count <= tierConfig.points;
      const remaining = Math.max(0, tierConfig.points - count);
      const resetAt = new Date(now + (tierConfig.duration * 1000));

      // If exceeded and should block, set block key
      if (!allowed && tierConfig.blockDuration > 0) {
        const blockExpiry = now + (tierConfig.blockDuration * 1000);
        await this.redis.setex(blockKey, tierConfig.blockDuration, blockExpiry.toString());

        logger.warn(`🚫 Rate limit exceeded for ${identifier} on tier ${tier}. Blocked for ${tierConfig.blockDuration}s`);

        return {
          allowed: false,
          remaining: 0,
          resetAt: new Date(blockExpiry),
          blocked: true,
          retryAfter: tierConfig.blockDuration
        };
      }

      return {
        allowed,
        remaining,
        resetAt,
        blocked: false,
        current: count,
        limit: tierConfig.points
      };
    } catch (error) {
      logger.error(`Redis rate limiter error for ${identifier}:`, error.message);
      // Fail open - allow request if Redis is down
      return {
        allowed: true,
        remaining: tierConfig.points,
        resetAt: new Date(now + (tierConfig.duration * 1000)),
        error: true
      };
    }
  }

  /**
   * Reset rate limit for an identifier
   * @param {string} identifier - IP address, user ID, or service name
   * @param {string} tier - Rate limit tier
   */
  async reset(identifier, tier = 'general') {
    const key = this.generateKey(identifier, tier);
    const blockKey = `${key}:block`;

    try {
      await this.redis.del(key, blockKey);
      logger.info(`♻️  Rate limit reset for ${identifier} on tier ${tier}`);
    } catch (error) {
      logger.error(`Failed to reset rate limit for ${identifier}:`, error.message);
    }
  }

  /**
   * Get current rate limit status
   * @param {string} identifier - IP address, user ID, or service name
   * @param {string} tier - Rate limit tier
   * @returns {Promise<Object>} Current status
   */
  async getStatus(identifier, tier = 'general') {
    const tierConfig = this.tiers[tier];
    const key = this.generateKey(identifier, tier);
    const blockKey = `${key}:block`;
    const now = Date.now();

    try {
      const blocked = await this.redis.get(blockKey);
      if (blocked) {
        const blockExpiry = parseInt(blocked, 10);
        return {
          blocked: true,
          resetAt: new Date(blockExpiry),
          retryAfter: Math.ceil((blockExpiry - now) / 1000)
        };
      }

      const windowStart = now - (tierConfig.duration * 1000);
      const count = await this.redis.zcount(key, windowStart, '+inf');

      return {
        blocked: false,
        current: count,
        limit: tierConfig.points,
        remaining: Math.max(0, tierConfig.points - count),
        resetAt: new Date(now + (tierConfig.duration * 1000))
      };
    } catch (error) {
      logger.error(`Failed to get rate limit status for ${identifier}:`, error.message);
      return null;
    }
  }

  /**
   * Clean up expired keys (run periodically)
   */
  async cleanup() {
    try {
      let cursor = '0';
      let keysDeleted = 0;

      do {
        const [newCursor, keys] = await this.redis.scan(
          cursor,
          'MATCH',
          'ratelimit:*',
          'COUNT',
          100
        );

        cursor = newCursor;

        for (const key of keys) {
          const ttl = await this.redis.ttl(key);
          if (ttl === -1) {
            // Key has no expiry, set one
            await this.redis.expire(key, 3600); // 1 hour
            keysDeleted++;
          }
        }
      } while (cursor !== '0');

      if (keysDeleted > 0) {
        logger.info(`🧹 Cleaned up ${keysDeleted} rate limit keys`);
      }
    } catch (error) {
      logger.error('Rate limit cleanup error:', error.message);
    }
  }

  /**
   * Get statistics for all rate limiters
   */
  async getStats() {
    try {
      const stats = {};

      for (const [tierName, tierConfig] of Object.entries(this.tiers)) {
        const pattern = `ratelimit:${tierName}:*`;
        let cursor = '0';
        let totalKeys = 0;
        let totalRequests = 0;

        do {
          const [newCursor, keys] = await this.redis.scan(
            cursor,
            'MATCH',
            pattern,
            'COUNT',
            100
          );

          cursor = newCursor;
          totalKeys += keys.length;

          for (const key of keys) {
            if (!key.includes(':block')) {
              const count = await this.redis.zcard(key);
              totalRequests += count;
            }
          }
        } while (cursor !== '0');

        stats[tierName] = {
          activeIdentifiers: totalKeys,
          totalRequests,
          limit: tierConfig.points,
          duration: tierConfig.duration
        };
      }

      return stats;
    } catch (error) {
      logger.error('Failed to get rate limit stats:', error.message);
      return null;
    }
  }

  /**
   * Close Redis connection
   */
  async close() {
    await this.redis.quit();
    logger.info('🔌 Redis Rate Limiter disconnected');
  }
}

// Singleton instance
let instance = null;

module.exports = {
  /**
   * Get or create singleton instance
   */
  getInstance: () => {
    if (!instance) {
      instance = new RedisRateLimiter();
    }
    return instance;
  },

  RedisRateLimiter
};
