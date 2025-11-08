const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


/**
 * GreyNoise Service - Internet Scanner Data
 * Provides context about IPs: benign scanners vs malicious actors
 */
class GreyNoiseService {
  constructor() {
    this.apiKey = config.greynoiseKey;
    this.baseUrl = 'https://api.greynoise.io/v3';
    this.enabled = !!this.apiKey;

    // Rate limiting for Community plan: 25 requests per week
    this.weeklyLimit = 25;
    this.requestCount = 0;
    this.resetDate = this.getNextMonday();

    logger.info(`[GREYNOISE] Initialized with weekly limit: ${this.weeklyLimit} (resets ${this.resetDate.toISOString()})`);
  }

  getNextMonday() {
    const now = new Date();
    const dayOfWeek = now.getDay();
    const daysUntilMonday = (8 - dayOfWeek) % 7 || 7;
    const nextMonday = new Date(now);
    nextMonday.setDate(now.getDate() + daysUntilMonday);
    nextMonday.setHours(0, 0, 0, 0);
    return nextMonday;
  }

  checkQuota() {
    // Reset counter if we passed Monday
    if (new Date() >= this.resetDate) {
      logger.info('[GREYNOISE] Weekly quota reset');
      this.requestCount = 0;
      this.resetDate = this.getNextMonday();
    }

    if (this.requestCount >= this.weeklyLimit) {
      logger.warn(`[GREYNOISE] ⚠️  Weekly quota exhausted (${this.requestCount}/${this.weeklyLimit}). Resets: ${this.resetDate.toLocaleDateString()}`);
      return false;
    }

    return true;
  }

  incrementQuota() {
    this.requestCount++;
    const remaining = this.weeklyLimit - this.requestCount;
    logger.info(`[GREYNOISE] 📊 Quota used: ${this.requestCount}/${this.weeklyLimit} (${remaining} remaining)`);
  }

  /**
   * Quick check if IP is in GreyNoise dataset
   */
  async quickCheck(ip) {
    if (!this.enabled) {
      logger.warn('⚠️  [GREYNOISE] API key not configured');
      return null;
    }

    // Check quota before making request
    if (!this.checkQuota()) {
      logger.warn(`⚠️  [GREYNOISE] Skipping ${ip} - quota exhausted`);
      return null;
    }

    try {
      logger.info(`🔍 [GREYNOISE] Quick check for ${ip}`);

      const response = await axios.get(`${this.baseUrl}/community/${ip}`, {
        headers: {
          'key': this.apiKey,
          'User-Agent': 'CTI-Platform/1.0'
        },
        timeout: 10000
      });

      // Increment quota counter on successful request
      this.incrementQuota();

      logger.info(`✅ [GREYNOISE] ${ip}: ${response.data.classification || 'unknown'}`);

      return {
        ip,
        noise: response.data.noise || false,
        riot: response.data.riot || false,
        classification: response.data.classification || 'unknown',
        name: response.data.name || null,
        last_seen: response.data.last_seen || null,
        link: response.data.link || `https://viz.greynoise.io/ip/${ip}`,
        message: response.data.message || null
      };
    } catch (error) {
      if (error.response?.status === 404) {
        logger.info(`ℹ️  [GREYNOISE] ${ip} not found in dataset`);
        return { ip, noise: false, classification: 'unknown', message: 'Not in GreyNoise dataset' };
      }

      logger.error(`❌ [GREYNOISE] Error:`, error.message);
      return null;
    }
  }

  /**
   * Full IP context with detailed metadata
   */
  async getContext(ip) {
    if (!this.enabled) {
      logger.warn('⚠️  [GREYNOISE] API key not configured');
      return null;
    }

    // Check quota before making request
    if (!this.checkQuota()) {
      logger.warn(`⚠️  [GREYNOISE] Skipping ${ip} - quota exhausted`);
      return null;
    }

    try {
      logger.info(`🔍 [GREYNOISE] Full context for ${ip}`);

      const response = await axios.get(`${this.baseUrl}/noise/context/${ip}`, {
        headers: {
          'key': this.apiKey,
          'User-Agent': 'CTI-Platform/1.0'
        },
        timeout: 15000
      });

      const data = response.data;

      // Increment quota counter on successful request
      this.incrementQuota();

      return {
        ip,
        seen: data.seen || false,
        classification: data.classification || 'unknown',
        first_seen: data.first_seen || null,
        last_seen: data.last_seen || null,
        actor: data.actor || 'unknown',
        tags: data.tags || [],
        metadata: {
          asn: data.metadata?.asn || null,
          city: data.metadata?.city || null,
          country: data.metadata?.country || null,
          country_code: data.metadata?.country_code || null,
          organization: data.metadata?.organization || null,
          rdns: data.metadata?.rdns || null,
          tor: data.metadata?.tor || false,
          vpn: data.metadata?.vpn || false,
          vpn_service: data.metadata?.vpn_service || null
        },
        raw_data: data.raw_data || {},
        link: `https://viz.greynoise.io/ip/${ip}`
      };
    } catch (error) {
      if (error.response?.status === 404) {
        logger.info(`ℹ️  [GREYNOISE] ${ip} not found in noise dataset`);
        return { ip, seen: false, classification: 'unknown' };
      }

      logger.error(`❌ [GREYNOISE] Error:`, error.message);
      return null;
    }
  }

  /**
   * RIOT (Rule It Out) - Check if IP is from known benign service
   */
  async checkRIOT(ip) {
    if (!this.enabled) return null;

    try {
      const response = await axios.get(`${this.baseUrl}/riot/${ip}`, {
        headers: {
          'key': this.apiKey,
          'User-Agent': 'CTI-Platform/1.0'
        },
        timeout: 10000
      });

      return {
        ip,
        riot: response.data.riot || false,
        category: response.data.category || null,
        name: response.data.name || null,
        description: response.data.description || null,
        explanation: response.data.explanation || null,
        last_updated: response.data.last_updated || null,
        reference: response.data.reference || null,
        trust_level: response.data.trust_level || 1
      };
    } catch (error) {
      if (error.response?.status === 404) {
        return { ip, riot: false };
      }
      logger.error(`❌ [GREYNOISE] RIOT check failed:`, error.message);
      return null;
    }
  }

  /**
   * Get service status
   */
  getStatus() {
    return {
      service: 'GreyNoise',
      enabled: this.enabled,
      configured: !!this.apiKey,
      endpoints: {
        community: `${this.baseUrl}/community`,
        context: `${this.baseUrl}/noise/context`,
        riot: `${this.baseUrl}/riot`
      }
    };
  }
}

module.exports = new GreyNoiseService();
