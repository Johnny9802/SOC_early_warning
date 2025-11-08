const axios = require('axios');
const logger = require('../utils/logger');

/**
 * GreyNoise Attack Service
 *
 * Monitors internet scanning and reconnaissance activity
 * Uses GreyNoise Community API for mass scanning detection
 * Docs: https://docs.greynoise.io
 */
class GreyNoiseAttackService {
  constructor() {
    this.apiKey = process.env.GREYNOISE_API_KEY;
    this.baseURL = 'https://api.greynoise.io';
    this.cache = new Map();
    this.cacheTTL = 5 * 60 * 1000; // 5 minuti

    if (!this.apiKey) {
      logger.warn('[GreyNoise] API Key not configured - service disabled');
    }
  }

  /**
   * Get active scanning and reconnaissance activity
   * @param {Object} filters - Filter options
   * @param {number} filters.limit - Max results (default: 100)
   * @param {string} filters.country - Filter by source country
   * @param {boolean} filters.useCache - Use cached data (default: true)
   * @returns {Promise<Array>} Array of attack objects
   */
  async getScanningActivity(filters = {}) {
    if (!this.apiKey) {
      logger.warn('[GreyNoise] Skipping - no API key');
      return [];
    }

    try {
      const { limit = 100, country, useCache = true } = filters;

      // Check cache
      const cacheKey = `scanning_${country}_${limit}`;
      if (useCache && this.cache.has(cacheKey)) {
        const cached = this.cache.get(cacheKey);
        if (Date.now() - cached.timestamp < this.cacheTTL) {
          logger.info(`[GreyNoise] Returning cached data (${cached.data.length} IPs)`);
          return cached.data;
        }
      }

      logger.info(`[GreyNoise] Fetching malicious IPs: limit=${limit}`);

      // Query: malicious IPs seen in last 24h
      let query = 'classification:malicious last_seen:1d';
      if (country) {
        query += ` metadata.country_code:${country}`;
      }

      const response = await axios.get(`${this.baseURL}/v3/community/gnql`, {
        headers: { 'key': this.apiKey },
        params: {
          query,
          size: limit
        },
        timeout: 10000
      });

      const ips = response.data.data || [];

      logger.info(`[GreyNoise] Received ${ips.length} malicious IPs`);

      // Transform to attack format
      const attacks = ips.map(ip => this.transformIPToAttack(ip));

      // Cache results
      this.cache.set(cacheKey, {
        data: attacks,
        timestamp: Date.now()
      });

      return attacks;

    } catch (error) {
      logger.error('[GreyNoise] Error fetching scanning activity:', error.message);

      // Return cached data if available
      const cacheKey = `scanning_${filters.country}_${filters.limit}`;
      if (this.cache.has(cacheKey)) {
        logger.warn('[GreyNoise] Returning stale cached data due to API error');
        return this.cache.get(cacheKey).data;
      }

      return [];
    }
  }

  /**
   * Transform GreyNoise IP to standardized attack object
   */
  transformIPToAttack(ip) {
    return {
      id: `greynoise-${ip.ip.replace(/\./g, '-')}`,
      name: `Mass Scanning from ${ip.ip}`,
      description: `Malicious scanning activity detected from ${ip.ip}`,
      attack_type: this.detectAttackType(ip),
      severity: this.calculateSeverity(ip),
      source_country: 'UNKNOWN', // GreyNoise Community doesn't provide country
      target_country: 'GLOBAL',
      source_ip: ip.ip,
      classification: ip.classification,
      noise: ip.noise,
      riot: ip.riot, // RIOT = common business service (false positive)
      last_seen: ip.last_seen,
      first_seen: null,
      confidence: ip.riot ? 50 : 85, // Lower confidence if RIOT
      indicators: 1,
      indicator_types: ['IPv4'],
      source: {
        name: 'GreyNoise',
        url: `https://viz.greynoise.io/ip/${ip.ip}`,
        confidence: 85
      },
      raw_data: {
        ip: ip.ip,
        classification: ip.classification,
        noise: ip.noise,
        riot: ip.riot,
        name: ip.name,
        link: ip.link
      }
    };
  }

  /**
   * Detect attack type from GreyNoise data
   */
  detectAttackType(ip) {
    const name = (ip.name || '').toLowerCase();

    if (name.includes('scan')) return 'reconnaissance';
    if (name.includes('brute')) return 'intrusion';
    if (name.includes('exploit')) return 'vulnerability_exploitation';
    if (name.includes('bot')) return 'malware';
    if (name.includes('ddos')) return 'ddos';

    // Default for unknown malicious activity
    return 'reconnaissance';
  }

  /**
   * Calculate severity
   */
  calculateSeverity(ip) {
    // RIOT IPs are common business services (lower severity)
    if (ip.riot) return 'low';

    // Malicious classification
    if (ip.classification === 'malicious') {
      // Check if name suggests critical activity
      const name = (ip.name || '').toLowerCase();
      if (name.includes('exploit') || name.includes('ransomware')) return 'critical';
      if (name.includes('brute') || name.includes('attack')) return 'high';
      return 'medium';
    }

    return 'low';
  }

  /**
   * Get noise context for specific IP
   * @param {string} ip - IP address
   * @returns {Promise<Object>} IP context data
   */
  async getIPContext(ip) {
    if (!this.apiKey) {
      throw new Error('GreyNoise API key not configured');
    }

    try {
      const response = await axios.get(`${this.baseURL}/v3/community/${ip}`, {
        headers: { 'key': this.apiKey },
        timeout: 5000
      });

      return response.data;
    } catch (error) {
      logger.error(`[GreyNoise] Error fetching IP context for ${ip}:`, error.message);
      throw error;
    }
  }

  /**
   * Check service health
   */
  async checkHealth() {
    if (!this.apiKey) {
      return { status: 'disabled', message: 'No API key configured' };
    }

    try {
      // Test with a known IP
      await axios.get(`${this.baseURL}/v3/community/8.8.8.8`, {
        headers: { 'key': this.apiKey },
        timeout: 5000
      });

      return { status: 'operational', message: 'API key valid' };
    } catch (error) {
      if (error.response && error.response.status === 429) {
        return { status: 'rate_limited', message: 'Rate limit exceeded' };
      }
      return { status: 'error', message: error.message };
    }
  }

  /**
   * Clear cache
   */
  clearCache() {
    this.cache.clear();
    logger.info('[GreyNoise] Cache cleared');
  }
}

module.exports = GreyNoiseAttackService;
