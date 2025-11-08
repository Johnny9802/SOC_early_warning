/**
 * CVE Storage Service with FIFO capability
 * Stores CVEs in Redis with automatic pruning to maintain configured limits
 */

const Redis = require('ioredis');
const config = require('../config/config');
const logger = require('../utils/logger');


/**
 * Parse Redis connection details from environment
 */
function getRedisConfig() {
  // Check if REDIS_URL is provided (connection string format)
  const redisUrl = process.env.REDIS_URL;

  if (redisUrl) {
    // Parse redis://[:password@]host[:port]
    try {
      const url = new URL(redisUrl);
      return {
        host: url.hostname || 'redis',
        port: parseInt(url.port || '6379', 10),
        password: url.password || undefined,
        retryStrategy: (times) => {
          const delay = Math.min(times * 50, 2000);
          return delay;
        },
        maxRetriesPerRequest: 3
      };
    } catch (error) {
      logger.error('Failed to parse REDIS_URL:', error.message);
    }
  }

  // Fallback to individual environment variables
  return {
    host: process.env.REDIS_HOST || 'redis',
    port: parseInt(process.env.REDIS_PORT || '6379', 10),
    password: process.env.REDIS_PASSWORD || undefined,
    retryStrategy: (times) => {
      const delay = Math.min(times * 50, 2000);
      return delay;
    },
    maxRetriesPerRequest: 3
  };
}

class CVEStore {
  constructor() {
    // Use parsed Redis configuration
    this.redis = new Redis(getRedisConfig());

    this.keyPrefix = 'cves:';
    this.maxPerCountry = parseInt(process.env.CVE_MAX_PER_COUNTRY || '200', 10);
    this.maxGlobal = parseInt(process.env.CVE_MAX_GLOBAL || '1000', 10);

    // Error handling
    this.redis.on('error', (err) => {
      logger.error('Redis CVE Store Error:', err.message);
    });

    this.redis.on('connect', () => {
      logger.info('CVE Store connected to Redis');
    });
  }

  static instance = null;

  /**
   * Singleton pattern
   */
  static getInstance() {
    if (!CVEStore.instance) {
      CVEStore.instance = new CVEStore();
    }
    return CVEStore.instance;
  }

  /**
   * Generate Redis key for country or global storage
   * @param {string} country - ISO country code (optional)
   */
  getKey(country) {
    return this.keyPrefix + (country?.toUpperCase() || 'GLOBAL');
  }

  /**
   * Push a new CVE to storage (FIFO: keeps most recent N entries)
   * @param {string} country - ISO country code (optional)
   * @param {object} payload - CVE data
   * @returns {Promise<boolean>}
   */
  async push(country, payload) {
    try {
      const key = this.getKey(country);
      const timestamp = Date.now();

      // Enrich payload with metadata
      const enrichedPayload = {
        ...payload,
        stored_at: new Date().toISOString(),
        timestamp,
        country: country?.toUpperCase() || 'GLOBAL'
      };

      // RPUSH adds to the end (newest)
      await this.redis.rpush(key, JSON.stringify(enrichedPayload));

      // LTRIM keeps only the last N entries (FIFO: removes oldest)
      const maxLimit = country ? this.maxPerCountry : this.maxGlobal;
      await this.redis.ltrim(key, -maxLimit, -1);

      // Update metadata
      await this.updateMetadata(country, 'push');

      logger.info(`CVE stored: ${key} (limit: ${maxLimit})`);
      return true;
    } catch (error) {
      logger.error('CVE Store push error:', error.message);
      return false;
    }
  }

  /**
   * Get recent CVEs for a specific country or global
   * @param {string} country - ISO country code (optional)
   * @param {number} limit - Max number to retrieve
   * @returns {Promise<Array>}
   */
  async getRecent(country, limit = 50) {
    try {
      const key = this.getKey(country);
      const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 50, 1), 500);

      // LRANGE 0 -1 gets all, or limit from the end (most recent)
      const rows = await this.redis.lrange(key, -sanitizedLimit, -1);

      // Parse and reverse (newest first)
      const parsed = rows.map(r => {
        try {
          return JSON.parse(r);
        } catch (e) {
          logger.warn('Failed to parse CVE entry:', e.message);
          return null;
        }
      }).filter(Boolean).reverse();

      return parsed;
    } catch (error) {
      logger.error('CVE Store getRecent error:', error.message);
      return [];
    }
  }

  /**
   * Get all CVEs for a country (paginated)
   * @param {string} country - ISO country code (optional)
   * @param {number} offset - Pagination offset
   * @param {number} limit - Pagination limit
   */
  async getAll(country, offset = 0, limit = 50) {
    try {
      const key = this.getKey(country);
      const start = parseInt(offset, 10) || 0;
      const end = start + (parseInt(limit, 10) || 50) - 1;

      const rows = await this.redis.lrange(key, start, end);
      const parsed = rows.map(r => JSON.parse(r)).reverse();

      return parsed;
    } catch (error) {
      logger.error('CVE Store getAll error:', error.message);
      return [];
    }
  }

  /**
   * Get count of stored CVEs
   * @param {string} country - ISO country code (optional)
   */
  async count(country) {
    try {
      const key = this.getKey(country);
      return await this.redis.llen(key);
    } catch (error) {
      logger.error('CVE Store count error:', error.message);
      return 0;
    }
  }

  /**
   * Search CVEs by CVE ID
   * @param {string} cveId - CVE identifier (e.g., CVE-2024-1234)
   * @param {string} country - ISO country code (optional)
   */
  async searchByCVE(cveId, country) {
    try {
      const entries = await this.getRecent(country, 500);
      return entries.filter(entry =>
        entry.cve_id === cveId ||
        entry.id === cveId ||
        (entry.cve && entry.cve.id === cveId)
      );
    } catch (error) {
      logger.error('CVE Store searchByCVE error:', error.message);
      return [];
    }
  }

  /**
   * Get all stored countries
   */
  async getCountries() {
    try {
      const pattern = this.keyPrefix + '*';
      const keys = await this.redis.keys(pattern);

      return keys.map(key => {
        const country = key.replace(this.keyPrefix, '');
        return country === 'GLOBAL' ? null : country;
      }).filter(Boolean);
    } catch (error) {
      logger.error('CVE Store getCountries error:', error.message);
      return [];
    }
  }

  /**
   * Update metadata for analytics
   */
  async updateMetadata(country, operation) {
    try {
      const metaKey = 'cve:metadata:' + (country?.toUpperCase() || 'GLOBAL');
      const timestamp = new Date().toISOString();

      await this.redis.hset(metaKey, {
        last_operation: operation,
        last_updated: timestamp,
        country: country?.toUpperCase() || 'GLOBAL'
      });

      // Increment operation counter
      await this.redis.hincrby(metaKey, `${operation}_count`, 1);
    } catch (error) {
      logger.warn('Failed to update metadata:', error.message);
    }
  }

  /**
   * Get metadata for a country
   */
  async getMetadata(country) {
    try {
      const metaKey = 'cve:metadata:' + (country?.toUpperCase() || 'GLOBAL');
      return await this.redis.hgetall(metaKey);
    } catch (error) {
      logger.error('CVE Store getMetadata error:', error.message);
      return {};
    }
  }

  /**
   * Get statistics across all countries
   */
  async getStats() {
    try {
      const countries = await this.getCountries();
      const globalCount = await this.count(null);

      const countryStats = await Promise.all(
        countries.map(async (country) => ({
          country,
          count: await this.count(country),
          metadata: await this.getMetadata(country)
        }))
      );

      return {
        global: {
          count: globalCount,
          metadata: await this.getMetadata(null)
        },
        countries: countryStats,
        total_countries: countries.length,
        max_per_country: this.maxPerCountry,
        max_global: this.maxGlobal
      };
    } catch (error) {
      logger.error('CVE Store getStats error:', error.message);
      return { global: { count: 0 }, countries: [], total_countries: 0 };
    }
  }

  /**
   * Clear all CVEs for a country or globally
   * @param {string} country - ISO country code (optional)
   */
  async clear(country) {
    try {
      const key = this.getKey(country);
      await this.redis.del(key);
      logger.info(`CVE Store cleared: ${key}`);
      return true;
    } catch (error) {
      logger.error('CVE Store clear error:', error.message);
      return false;
    }
  }

  /**
   * Bulk push CVEs (useful for initial imports)
   * @param {string} country - ISO country code (optional)
   * @param {Array} payloads - Array of CVE data
   */
  async bulkPush(country, payloads) {
    try {
      const results = await Promise.allSettled(
        payloads.map(payload => this.push(country, payload))
      );

      const succeeded = results.filter(r => r.status === 'fulfilled' && r.value === true).length;
      const failed = results.length - succeeded;

      logger.info(`Bulk CVE push: ${succeeded} succeeded, ${failed} failed`);
      return { succeeded, failed, total: results.length };
    } catch (error) {
      logger.error('CVE Store bulkPush error:', error.message);
      return { succeeded: 0, failed: payloads.length, total: payloads.length };
    }
  }

  /**
   * Health check
   */
  async healthCheck() {
    try {
      await this.redis.ping();
      return {
        status: 'healthy',
        connected: true,
        max_per_country: this.maxPerCountry,
        max_global: this.maxGlobal
      };
    } catch (error) {
      return {
        status: 'unhealthy',
        connected: false,
        error: error.message
      };
    }
  }

  /**
   * Close connection (for graceful shutdown)
   */
  async close() {
    try {
      await this.redis.quit();
      logger.info('CVE Store connection closed');
    } catch (error) {
      logger.error('Error closing CVE Store:', error.message);
    }
  }
}

module.exports = CVEStore;
