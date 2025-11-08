const { cveRateLimitOps } = require('../../database/db');
const logger = require('../../utils/logger');

/**
 * CVEFeedCacheService
 *
 * Responsible for all caching operations including:
 * - In-memory caching with TTL
 * - Provider cooldown management
 * - Rate limit tracking
 * - CIRCL-specific caching
 */
class CVEFeedCacheService {
  constructor(config = {}) {
    this.cacheTTL = config.cacheTTL || 5 * 60 * 1000; // 5 minutes default
    this.maxRequestsPerHour = config.maxRequestsPerHour || 50;

    // In-memory cache with TTL
    this.memoryCache = new Map();

    // Provider cooldown tracking
    this.providerCooldowns = {};

    // CIRCL-specific caches
    this.circlCache = { data: null, timestamp: 0 };
    this.circlLatestCache = { data: null, timestamp: 0 };
  }

  /**
   * Get cached data by key
   * @param {string} key - Cache key
   * @returns {*|null} Cached data or null if expired/not found
   */
  getCached(key) {
    const cached = this.memoryCache.get(key);
    if (!cached) return null;

    const isExpired = Date.now() - cached.timestamp > this.cacheTTL;
    if (isExpired) {
      this.memoryCache.delete(key);
      return null;
    }

    logger.info(`📦 [Cache] Cache hit for key: ${key.substring(0, 50)}...`);
    return cached.data;
  }

  /**
   * Set data in cache
   * @param {string} key - Cache key
   * @param {*} data - Data to cache
   */
  setCached(key, data) {
    this.memoryCache.set(key, {
      data,
      timestamp: Date.now()
    });
    logger.info(`💾 [Cache] Cached data for key: ${key.substring(0, 50)}...`);
  }

  /**
   * Get CIRCL latest cache
   * @param {number} maxAge - Maximum age in milliseconds
   * @returns {Array|null} Cached data or null if expired
   */
  getCirclLatestCache(maxAge = 5 * 60 * 1000) {
    const now = Date.now();
    if (this.circlLatestCache.data && now - this.circlLatestCache.timestamp < maxAge) {
      logger.info(`📦 [CIRCL Cache] Using cached latest CVEs (${this.circlLatestCache.data.length} records)`);
      return this.circlLatestCache.data;
    }
    return null;
  }

  /**
   * Set CIRCL latest cache
   * @param {Array} data - CVE data to cache
   */
  setCirclLatestCache(data) {
    this.circlLatestCache = { data, timestamp: Date.now() };
    logger.info(`💾 [CIRCL Cache] Cached ${data.length} latest CVE records`);
  }

  /**
   * Build search cache key
   * @param {string} provider - Provider name
   * @param {string} keyword - Search keyword
   * @param {number} limit - Result limit
   * @param {string|null} year - Year filter
   * @returns {string} Cache key
   */
  buildSearchCacheKey(provider, keyword, limit, year = null) {
    const yearPart = year ? `::year${year}` : '';
    return `SEARCH::${provider}::${keyword.trim().toLowerCase()}::${limit}${yearPart}`;
  }

  /**
   * Check if provider is on cooldown
   * @param {string} provider - Provider name
   * @returns {boolean} True if on cooldown
   */
  isProviderOnCooldown(provider) {
    const until = this.providerCooldowns[provider];
    return until ? until > Date.now() : false;
  }

  /**
   * Set provider cooldown
   * @param {string} provider - Provider name
   * @param {number} durationMs - Cooldown duration in milliseconds
   */
  setProviderCooldown(provider, durationMs = 55 * 60 * 1000) {
    this.providerCooldowns[provider] = Date.now() + durationMs;
    logger.warn(`⏱️ [${provider.toUpperCase()}] Provider rate-limited until ${new Date(this.providerCooldowns[provider]).toISOString()}`);
  }

  /**
   * Clear provider cooldown
   * @param {string} provider - Provider name
   */
  clearProviderCooldown(provider) {
    if (this.providerCooldowns[provider]) {
      delete this.providerCooldowns[provider];
      logger.info(`✅ [${provider.toUpperCase()}] Cooldown cleared`);
    }
  }

  /**
   * Check rate limit for NVD
   * @param {string} provider - Provider name
   * @returns {Object} Rate limit status
   */
  checkRateLimit(provider = 'nvd') {
    if (this.isProviderOnCooldown(provider)) {
      return {
        allowed: false,
        remaining: 0,
        limit: this.maxRequestsPerHour
      };
    }

    if (provider !== 'nvd') {
      return {
        allowed: true,
        remaining: Infinity,
        limit: Infinity
      };
    }

    // Clean old requests first
    cveRateLimitOps.cleanOldRequests();

    // Check current count
    const currentCount = cveRateLimitOps.getRequestCount();

    if (currentCount >= this.maxRequestsPerHour) {
      this.setProviderCooldown('nvd');
      throw new Error(`CVE API rate limit exceeded. Maximum ${this.maxRequestsPerHour} requests per hour allowed.`);
    }

    return {
      allowed: true,
      remaining: this.maxRequestsPerHour - currentCount,
      limit: this.maxRequestsPerHour
    };
  }

  /**
   * Record API request for rate limiting
   * @param {string} provider - Provider name
   */
  recordRequest(provider = 'nvd') {
    if (provider !== 'nvd') return;
    cveRateLimitOps.addRequest();
    logger.info(`📊 [Rate Limit] Recorded NVD request`);
  }

  /**
   * Get rate limit status
   * @returns {Object} Current rate limit status
   */
  getRateLimitStatus() {
    cveRateLimitOps.cleanOldRequests();
    const result = cveRateLimitOps.getRequestCount();

    return {
      used: result,
      remaining: this.maxRequestsPerHour - result,
      limit: this.maxRequestsPerHour,
      resetTime: new Date(Date.now() + 60 * 60 * 1000).toISOString()
    };
  }

  /**
   * Clear all caches (useful for testing/debugging)
   */
  clearAllCaches() {
    this.memoryCache.clear();
    this.circlCache = { data: null, timestamp: 0 };
    this.circlLatestCache = { data: null, timestamp: 0 };
    logger.info(`🗑️ [Cache] Cleared all caches`);
  }
}

module.exports = CVEFeedCacheService;
