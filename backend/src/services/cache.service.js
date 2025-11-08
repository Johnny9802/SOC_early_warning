/**
 * Cache Service
 *
 * Production-ready Redis caching service with comprehensive monitoring,
 * graceful degradation, and performance metrics.
 *
 * Day 3 Performance Optimization:
 * - Cache-aside pattern implementation
 * - Automatic TTL management
 * - Cache metrics tracking
 * - Graceful degradation when Redis is unavailable
 * - Namespace support for key organization
 * - Bulk operations support
 *
 * @module services/cache
 */

const Redis = require('ioredis');
const logger = require('../utils/logger');

class CacheService {
  constructor() {
    this.redis = null;
    this.isConnected = false;
    this.namespace = 'cti';

    // Cache metrics
    this.metrics = {
      hits: 0,
      misses: 0,
      sets: 0,
      deletes: 0,
      errors: 0,
      lastError: null,
      lastErrorTime: null
    };

    // Initialize Redis connection
    this.connect();
  }

  /**
   * Connect to Redis
   */
  connect() {
    const redisUrl = process.env.REDIS_URL || 'redis://:cti_redis_dev@localhost:6379';

    try {
      this.redis = new Redis(redisUrl, {
        enableOfflineQueue: false,
        maxRetriesPerRequest: 3,
        retryStrategy: (times) => {
          const delay = Math.min(times * 50, 2000);
          logger.warn(`Redis connection attempt ${times}, retrying in ${delay}ms`);
          return delay;
        },
        reconnectOnError: (err) => {
          const targetErrors = ['READONLY', 'ETIMEDOUT'];
          if (targetErrors.some(targetError => err.message.includes(targetError))) {
            logger.warn('Reconnecting to Redis due to error', { error: err.message });
            return true; // Reconnect
          }
          return false;
        }
      });

      // Event: Connected
      this.redis.on('connect', () => {
        this.isConnected = true;
        logger.info('CacheService: Redis connected successfully');
      });

      // Event: Ready
      this.redis.on('ready', () => {
        this.isConnected = true;
        logger.info('CacheService: Redis ready to accept commands');
      });

      // Event: Error
      this.redis.on('error', (err) => {
        this.metrics.errors++;
        this.metrics.lastError = err.message;
        this.metrics.lastErrorTime = new Date();
        logger.error('CacheService: Redis error', { error: err.message });
      });

      // Event: Disconnected
      this.redis.on('close', () => {
        this.isConnected = false;
        logger.warn('CacheService: Redis connection closed');
      });

      // Event: Reconnecting
      this.redis.on('reconnecting', () => {
        logger.info('CacheService: Redis reconnecting...');
      });

    } catch (error) {
      logger.error('CacheService: Failed to initialize Redis', { error: error.message });
      this.isConnected = false;
    }
  }

  /**
   * Build namespaced cache key
   * @param {string} key - Cache key
   * @returns {string} Namespaced key
   */
  buildKey(key) {
    return `${this.namespace}:${key}`;
  }

  /**
   * Get value from cache
   * @param {string} key - Cache key
   * @returns {Promise<any|null>} Cached value or null
   */
  async get(key) {
    if (!this.isConnected) {
      logger.debug('CacheService: Redis not connected, cache miss', { key });
      this.metrics.misses++;
      return null;
    }

    try {
      const fullKey = this.buildKey(key);
      const value = await this.redis.get(fullKey);

      if (value === null) {
        this.metrics.misses++;
        logger.debug('CacheService: Cache miss', { key });
        return null;
      }

      this.metrics.hits++;
      logger.debug('CacheService: Cache hit', { key });

      // Try to parse JSON, return raw string if not JSON
      try {
        return JSON.parse(value);
      } catch (parseError) {
        return value;
      }
    } catch (error) {
      this.metrics.errors++;
      this.metrics.lastError = error.message;
      this.metrics.lastErrorTime = new Date();
      logger.error('CacheService: Get error', { key, error: error.message });
      return null;
    }
  }

  /**
   * Set value in cache
   * @param {string} key - Cache key
   * @param {any} value - Value to cache
   * @param {number} ttl - Time to live in seconds
   * @returns {Promise<boolean>} Success status
   */
  async set(key, value, ttl = 3600) {
    if (!this.isConnected) {
      logger.debug('CacheService: Redis not connected, skipping cache set', { key });
      return false;
    }

    try {
      const fullKey = this.buildKey(key);
      const serializedValue = typeof value === 'string' ? value : JSON.stringify(value);

      await this.redis.setex(fullKey, ttl, serializedValue);

      this.metrics.sets++;
      logger.debug('CacheService: Cache set', { key, ttl });
      return true;
    } catch (error) {
      this.metrics.errors++;
      this.metrics.lastError = error.message;
      this.metrics.lastErrorTime = new Date();
      logger.error('CacheService: Set error', { key, error: error.message });
      return false;
    }
  }

  /**
   * Delete value from cache
   * @param {string} key - Cache key
   * @returns {Promise<boolean>} Success status
   */
  async del(key) {
    if (!this.isConnected) {
      logger.debug('CacheService: Redis not connected, skipping cache delete', { key });
      return false;
    }

    try {
      const fullKey = this.buildKey(key);
      await this.redis.del(fullKey);

      this.metrics.deletes++;
      logger.debug('CacheService: Cache delete', { key });
      return true;
    } catch (error) {
      this.metrics.errors++;
      this.metrics.lastError = error.message;
      this.metrics.lastErrorTime = new Date();
      logger.error('CacheService: Delete error', { key, error: error.message });
      return false;
    }
  }

  /**
   * Cache-aside pattern wrapper
   * Attempts to get from cache, executes callback if miss, then caches result
   *
   * @param {string} key - Cache key
   * @param {Function} callback - Function to execute on cache miss
   * @param {number} ttl - Time to live in seconds
   * @returns {Promise<any>} Cached or fresh value
   */
  async wrap(key, callback, ttl = 3600) {
    // Try to get from cache
    const cached = await this.get(key);
    if (cached !== null) {
      return cached;
    }

    // Cache miss - execute callback
    try {
      logger.debug('CacheService: Executing callback for cache miss', { key });
      const result = await callback();

      // Cache the result
      await this.set(key, result, ttl);

      return result;
    } catch (error) {
      logger.error('CacheService: Wrap callback error', { key, error: error.message });
      throw error;
    }
  }

  /**
   * Delete all keys matching a pattern
   * @param {string} pattern - Key pattern (e.g., "users:*")
   * @returns {Promise<number>} Number of keys deleted
   */
  async invalidate(pattern) {
    if (!this.isConnected) {
      logger.debug('CacheService: Redis not connected, skipping invalidation');
      return 0;
    }

    try {
      const fullPattern = this.buildKey(pattern);
      const keys = await this.redis.keys(fullPattern);

      if (keys.length === 0) {
        logger.debug('CacheService: No keys found for pattern', { pattern });
        return 0;
      }

      const result = await this.redis.del(...keys);
      this.metrics.deletes += result;

      logger.info('CacheService: Invalidated keys', { pattern, count: result });
      return result;
    } catch (error) {
      this.metrics.errors++;
      this.metrics.lastError = error.message;
      this.metrics.lastErrorTime = new Date();
      logger.error('CacheService: Invalidate error', { pattern, error: error.message });
      return 0;
    }
  }

  /**
   * Get multiple values from cache
   * @param {string[]} keys - Array of cache keys
   * @returns {Promise<Object>} Object with key-value pairs
   */
  async mget(keys) {
    if (!this.isConnected || keys.length === 0) {
      return {};
    }

    try {
      const fullKeys = keys.map(key => this.buildKey(key));
      const values = await this.redis.mget(...fullKeys);

      const result = {};
      keys.forEach((key, index) => {
        const value = values[index];
        if (value !== null) {
          this.metrics.hits++;
          try {
            result[key] = JSON.parse(value);
          } catch (parseError) {
            result[key] = value;
          }
        } else {
          this.metrics.misses++;
        }
      });

      logger.debug('CacheService: Multi-get', { keysRequested: keys.length, keysFound: Object.keys(result).length });
      return result;
    } catch (error) {
      this.metrics.errors++;
      logger.error('CacheService: Multi-get error', { error: error.message });
      return {};
    }
  }

  /**
   * Set multiple values in cache
   * @param {Object} keyValuePairs - Object with key-value pairs
   * @param {number} ttl - Time to live in seconds
   * @returns {Promise<boolean>} Success status
   */
  async mset(keyValuePairs, ttl = 3600) {
    if (!this.isConnected) {
      return false;
    }

    try {
      const pipeline = this.redis.pipeline();

      Object.entries(keyValuePairs).forEach(([key, value]) => {
        const fullKey = this.buildKey(key);
        const serializedValue = typeof value === 'string' ? value : JSON.stringify(value);
        pipeline.setex(fullKey, ttl, serializedValue);
      });

      await pipeline.exec();

      this.metrics.sets += Object.keys(keyValuePairs).length;
      logger.debug('CacheService: Multi-set', { count: Object.keys(keyValuePairs).length });
      return true;
    } catch (error) {
      this.metrics.errors++;
      logger.error('CacheService: Multi-set error', { error: error.message });
      return false;
    }
  }

  /**
   * Check if key exists in cache
   * @param {string} key - Cache key
   * @returns {Promise<boolean>} True if exists
   */
  async exists(key) {
    if (!this.isConnected) {
      return false;
    }

    try {
      const fullKey = this.buildKey(key);
      const result = await this.redis.exists(fullKey);
      return result === 1;
    } catch (error) {
      logger.error('CacheService: Exists error', { key, error: error.message });
      return false;
    }
  }

  /**
   * Get remaining TTL for a key
   * @param {string} key - Cache key
   * @returns {Promise<number>} TTL in seconds, -1 if no expiry, -2 if key doesn't exist
   */
  async ttl(key) {
    if (!this.isConnected) {
      return -2;
    }

    try {
      const fullKey = this.buildKey(key);
      return await this.redis.ttl(fullKey);
    } catch (error) {
      logger.error('CacheService: TTL error', { key, error: error.message });
      return -2;
    }
  }

  /**
   * Get cache metrics
   * @returns {Object} Cache metrics
   */
  getMetrics() {
    const total = this.metrics.hits + this.metrics.misses;
    const hitRatio = total > 0 ? (this.metrics.hits / total * 100).toFixed(2) : '0.00';

    return {
      connected: this.isConnected,
      hits: this.metrics.hits,
      misses: this.metrics.misses,
      sets: this.metrics.sets,
      deletes: this.metrics.deletes,
      errors: this.metrics.errors,
      hitRatio: `${hitRatio}%`,
      totalRequests: total,
      lastError: this.metrics.lastError,
      lastErrorTime: this.metrics.lastErrorTime
    };
  }

  /**
   * Reset cache metrics
   */
  resetMetrics() {
    this.metrics = {
      hits: 0,
      misses: 0,
      sets: 0,
      deletes: 0,
      errors: 0,
      lastError: null,
      lastErrorTime: null
    };
    logger.info('CacheService: Metrics reset');
  }

  /**
   * Close Redis connection
   */
  async close() {
    if (this.redis) {
      logger.info('CacheService: Closing Redis connection...');
      await this.redis.quit();
      this.isConnected = false;
      logger.info('CacheService: Redis connection closed');
    }
  }

  /**
   * Health check
   * @returns {Promise<Object>} Health status
   */
  async health() {
    if (!this.redis) {
      return {
        status: 'unhealthy',
        connected: false,
        error: 'Redis client not initialized'
      };
    }

    try {
      await this.redis.ping();
      const metrics = this.getMetrics();

      return {
        status: 'healthy',
        connected: this.isConnected,
        metrics: {
          hitRatio: metrics.hitRatio,
          totalRequests: metrics.totalRequests,
          errors: metrics.errors
        }
      };
    } catch (error) {
      return {
        status: 'unhealthy',
        connected: false,
        error: error.message
      };
    }
  }
}

// Create singleton instance
const cacheService = new CacheService();

// Graceful shutdown
process.on('SIGTERM', async () => {
  logger.info('SIGTERM received, closing cache service...');
  await cacheService.close();
});

process.on('SIGINT', async () => {
  logger.info('SIGINT received, closing cache service...');
  await cacheService.close();
});

module.exports = cacheService;
