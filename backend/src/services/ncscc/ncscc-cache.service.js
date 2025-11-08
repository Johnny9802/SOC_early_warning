const logger = require('../../utils/logger');

/**
 * NCSCC Cache Service
 *
 * Manages in-memory caching for NCSCC data with TTL support.
 * Provides methods for cache validation, storage, and retrieval.
 *
 * @class NCSCCCacheService
 */
class NCSCCCacheService {
  /**
   * Creates an instance of NCSCCCacheService
   * @param {Object} options - Cache configuration
   * @param {number} options.ttl - Time to live in milliseconds (default: 2 minutes)
   */
  constructor(options = {}) {
    this.ttl = options.ttl || 2 * 60 * 1000; // Default: 2 minutes
    this.cache = {
      activeAttacks: null,
      aptGroups: null,
      attackPatterns: null,
      campaigns: null,
      threats: null,
      lastUpdate: null,
      ttl: this.ttl
    };

    logger.info(`[NCSCC-Cache] Initialized with TTL: ${this.ttl}ms`);
  }

  /**
   * Check if cache is still valid
   * @returns {boolean} True if cache is valid
   */
  isValid() {
    if (!this.cache.lastUpdate) {
      return false;
    }

    const age = Date.now() - this.cache.lastUpdate;
    const isValid = age < this.cache.ttl;

    if (!isValid) {
      logger.debug(`[NCSCC-Cache] Cache expired (age: ${age}ms, ttl: ${this.cache.ttl}ms)`);
    }

    return isValid;
  }

  /**
   * Get cached active attacks
   * @returns {Object|null} Cached data or null
   */
  getActiveAttacks() {
    if (this.isValid() && this.cache.activeAttacks) {
      logger.debug('[NCSCC-Cache] Cache hit: activeAttacks');
      return this.cache.activeAttacks;
    }
    return null;
  }

  /**
   * Set cached active attacks
   * @param {Object} data - Attack data to cache
   */
  setActiveAttacks(data) {
    this.cache.activeAttacks = data;
    this.cache.lastUpdate = Date.now();
    logger.debug(`[NCSCC-Cache] Cached activeAttacks (${data.totalCount} items)`);
  }

  /**
   * Get cached APT groups
   * @returns {Object|null} Cached data or null
   */
  getAPTGroups() {
    if (this.isValid() && this.cache.aptGroups) {
      logger.debug('[NCSCC-Cache] Cache hit: aptGroups');
      return this.cache.aptGroups;
    }
    return null;
  }

  /**
   * Set cached APT groups
   * @param {Object} data - APT group data to cache
   */
  setAPTGroups(data) {
    this.cache.aptGroups = data;
    this.cache.lastUpdate = Date.now();
    logger.debug(`[NCSCC-Cache] Cached aptGroups (${data.totalCount} items)`);
  }

  /**
   * Get cached attack patterns
   * @returns {Object|null} Cached data or null
   */
  getAttackPatterns() {
    if (this.isValid() && this.cache.attackPatterns) {
      logger.debug('[NCSCC-Cache] Cache hit: attackPatterns');
      return this.cache.attackPatterns;
    }
    return null;
  }

  /**
   * Set cached attack patterns
   * @param {Object} data - Attack pattern data to cache
   */
  setAttackPatterns(data) {
    this.cache.attackPatterns = data;
    this.cache.lastUpdate = Date.now();
    logger.debug(`[NCSCC-Cache] Cached attackPatterns (${data.totalCount} items)`);
  }

  /**
   * Clear all cached data
   */
  clear() {
    this.cache.activeAttacks = null;
    this.cache.aptGroups = null;
    this.cache.attackPatterns = null;
    this.cache.campaigns = null;
    this.cache.threats = null;
    this.cache.lastUpdate = null;
    logger.info('[NCSCC-Cache] Cache cleared');
  }

  /**
   * Get cache statistics
   * @returns {Object} Cache statistics
   */
  getStats() {
    const age = this.cache.lastUpdate ? Date.now() - this.cache.lastUpdate : null;

    return {
      isValid: this.isValid(),
      lastUpdate: this.cache.lastUpdate
        ? new Date(this.cache.lastUpdate).toISOString()
        : null,
      age: age ? `${Math.floor(age / 1000)}s` : 'N/A',
      ttl: `${Math.floor(this.cache.ttl / 1000)}s`,
      cachedItems: {
        activeAttacks: !!this.cache.activeAttacks,
        aptGroups: !!this.cache.aptGroups,
        attackPatterns: !!this.cache.attackPatterns
      }
    };
  }
}

module.exports = NCSCCCacheService;
