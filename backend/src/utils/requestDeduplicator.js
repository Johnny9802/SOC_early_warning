const logger = require('./logger');

/**
 * Request Deduplication Utility
 * ✅ Prevents duplicate API calls when multiple clients request the same data simultaneously
 *
 * How it works:
 * - When a request comes in, check if an identical request is already pending
 * - If yes, wait for that request to complete and return its result
 * - If no, execute the request and share the result with all waiting clients
 *
 * Benefits:
 * - Reduces API rate limit consumption
 * - Improves performance
 * - Reduces server load
 */

class RequestDeduplicator {
  constructor(options = {}) {
    this.pending = new Map(); // key -> Promise
    this.ttl = options.ttl || 5000; // Time to keep result cached (5 seconds default)
    this.cache = new Map(); // key -> { data, timestamp }
    this.maxCacheSize = options.maxCacheSize || 1000;
  }

  /**
   * Deduplicate a request
   * @param {string} key - Unique identifier for the request (e.g., "cve:CVE-2024-1234:nvd")
   * @param {Function} fn - Async function that performs the actual request
   * @param {Object} options - Additional options
   * @returns {Promise} The request result
   */
  async deduplicate(key, fn, options = {}) {
    const useCache = options.useCache !== false;
    const ttl = options.ttl || this.ttl;

    // Check cache first
    if (useCache) {
      const cached = this.cache.get(key);
      if (cached && Date.now() - cached.timestamp < ttl) {
        logger.info(`📦 [Deduplicator] Cache hit for: ${key}`);
        return cached.data;
      }
    }

    // Check if request is already pending
    if (this.pending.has(key)) {
      logger.info(`⏳ [Deduplicator] Waiting for pending request: ${key}`);
      return this.pending.get(key);
    }

    // Execute new request
    logger.info(`🚀 [Deduplicator] Executing new request: ${key}`);
    const promise = this._executeRequest(key, fn, { useCache, ttl });
    this.pending.set(key, promise);

    return promise;
  }

  /**
   * Internal method to execute request with error handling
   */
  async _executeRequest(key, fn, options) {
    try {
      const result = await fn();

      // Cache successful result
      if (options.useCache) {
        this._cacheResult(key, result);
      }

      return result;
    } catch (error) {
      logger.error(`❌ [Deduplicator] Request failed for ${key}:`, error.message);
      throw error;
    } finally {
      // Always remove from pending, regardless of success/failure
      this.pending.delete(key);
    }
  }

  /**
   * Cache a result with TTL
   */
  _cacheResult(key, data) {
    // Implement simple LRU eviction if cache is full
    if (this.cache.size >= this.maxCacheSize) {
      const firstKey = this.cache.keys().next().value;
      this.cache.delete(firstKey);
    }

    this.cache.set(key, {
      data,
      timestamp: Date.now()
    });
  }

  /**
   * Manually invalidate cache for a specific key
   */
  invalidate(key) {
    this.cache.delete(key);
    logger.info(`🗑️  [Deduplicator] Invalidated cache for: ${key}`);
  }

  /**
   * Invalidate cache by pattern (e.g., "cve:*")
   */
  invalidatePattern(pattern) {
    const regex = new RegExp(pattern.replace('*', '.*'));
    let count = 0;

    for (const key of this.cache.keys()) {
      if (regex.test(key)) {
        this.cache.delete(key);
        count++;
      }
    }

    logger.info(`🗑️  [Deduplicator] Invalidated ${count} cache entries matching: ${pattern}`);
  }

  /**
   * Clear all cache
   */
  clearCache() {
    const size = this.cache.size;
    this.cache.clear();
    logger.info(`🗑️  [Deduplicator] Cleared entire cache (${size} entries)`);
  }

  /**
   * Get cache statistics
   */
  getStats() {
    return {
      pendingRequests: this.pending.size,
      cachedResults: this.cache.size,
      cacheKeys: Array.from(this.cache.keys())
    };
  }
}

// Singleton instance for global use
let globalInstance = null;

/**
 * Get or create global deduplicator instance
 */
function getDeduplicator(options) {
  if (!globalInstance) {
    globalInstance = new RequestDeduplicator(options);
  }
  return globalInstance;
}

/**
 * Helper function to create cache key for CVE requests
 */
function createCVEKey(cveId, provider = 'nvd') {
  return `cve:${cveId.toUpperCase()}:${provider.toLowerCase()}`;
}

/**
 * Helper function to create cache key for search requests
 */
function createSearchKey(keyword, provider, filters = {}) {
  const filterStr = Object.keys(filters)
    .sort()
    .map(k => `${k}=${filters[k]}`)
    .join('&');
  return `search:${keyword}:${provider}:${filterStr}`;
}

module.exports = {
  RequestDeduplicator,
  getDeduplicator,
  createCVEKey,
  createSearchKey
};
