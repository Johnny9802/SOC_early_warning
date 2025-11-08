/**
 * CVEFeed.io API Service
 *
 * Official API integration for CVEFeed.io
 * Documentation: https://cvefeed.io/api/docs/
 *
 * Features:
 * - Product search by vendor/product name
 * - CVE search with filters (severity, date range)
 * - Rate limiting respect (30 requests/hour for free tier)
 */

const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


class CVEFeedAPIService {
  constructor() {
    this.baseURL = 'https://cvefeed.io/api';
    this.token = process.env.CVEFEED_API_KEY || config.cvefeed?.apiKey;

    if (!this.token) {
      logger.warn('⚠️ [CVEFeed] API token not configured. Set CVEFEED_API_KEY in .env');
    }

    this.client = axios.create({
      baseURL: this.baseURL,
      headers: {
        'Authorization': `Token ${this.token}`,
        'Content-Type': 'application/json'
      },
      timeout: 30000
    });

    // Rate limiting (30 requests/hour)
    this.requestCount = 0;
    this.requestWindow = Date.now();
    this.maxRequestsPerHour = 30;
  }

  /**
   * Check rate limit before making request
   */
  checkRateLimit() {
    const now = Date.now();
    const oneHour = 60 * 60 * 1000;

    // Reset counter if hour passed
    if (now - this.requestWindow > oneHour) {
      this.requestCount = 0;
      this.requestWindow = now;
    }

    if (this.requestCount >= this.maxRequestsPerHour) {
      const waitTime = oneHour - (now - this.requestWindow);
      throw new Error(`CVEFeed rate limit reached. Wait ${Math.ceil(waitTime / 60000)} minutes`);
    }

    this.requestCount++;
  }

  /**
   * Search products by keyword
   * @param {string} keyword - Search term (e.g., "firepower", "pan-os")
   * @returns {Promise<Object>} - Products and vendors matching search
   */
  async searchProducts(keyword) {
    this.checkRateLimit();

    try {
      const response = await this.client.get('/vulnerability/quick-search', {
        params: { q: keyword }
      });

      return {
        success: true,
        products: response.data.results[0]?.products || [],
        vendors: response.data.results[1]?.vendors || []
      };
    } catch (error) {
      logger.error(`[CVEFeed] Product search error for "${keyword}":`, error.message);
      return { success: false, error: error.message, products: [], vendors: [] };
    }
  }

  /**
   * Search CVEs with filters
   * @param {Object} options - Search options
   * @param {string} options.search - Keyword search
   * @param {string} options.publishedAfter - Date filter (ISO format)
   * @param {number} options.limit - Max results (default: 50)
   * @param {number} options.page - Page number
   * @returns {Promise<Object>} - CVE results
   */
  async searchCVEs(options = {}) {
    this.checkRateLimit();

    const {
      search,
      publishedAfter,
      limit = 50,
      page = 1
    } = options;

    try {
      const params = {};
      if (search) params.search = search;
      if (publishedAfter) params.published_after = publishedAfter;
      if (limit) params.limit = limit;
      if (page > 1) params.page = page;

      const response = await this.client.get('/vulnerability/', { params });

      return {
        success: true,
        count: response.data.count,
        next: response.data.next,
        previous: response.data.previous,
        results: response.data.results.map(cve => this.normalizeCVE(cve))
      };
    } catch (error) {
      logger.error('[CVEFeed] CVE search error:', error.message);
      return { success: false, error: error.message, results: [] };
    }
  }

  /**
   * Search CVEs for specific product keywords
   * Optimized for device monitoring
   */
  async searchCVEsForDevice(device, options = {}) {
    const { days = 90, limit = 50 } = options;

    // Calculate date filter
    const publishedAfter = new Date();
    publishedAfter.setDate(publishedAfter.getDate() - days);

    // Get search keywords for device
    const keywords = this.getDeviceKeywords(device);
    const primaryKeyword = keywords[0];

    logger.info(`[CVEFeed] Searching CVEs for ${device.display_name} (keyword: "${primaryKeyword}", last ${days} days)`);

    try {
      const result = await this.searchCVEs({
        search: primaryKeyword,
        publishedAfter: publishedAfter.toISOString().split('T')[0],
        limit
      });

      if (!result.success) {
        return { success: false, error: result.error, cves: [] };
      }

      // Filter results to only include relevant CVEs
      const relevantCVEs = result.results.filter(cve => {
        const text = `${cve.title} ${cve.description}`.toLowerCase();
        return keywords.some(keyword => text.includes(keyword.toLowerCase()));
      });

      logger.info(`[CVEFeed] Found ${relevantCVEs.length} relevant CVEs for ${device.display_name}`);

      return {
        success: true,
        device: device.display_name,
        keyword: primaryKeyword,
        total: result.count,
        filtered: relevantCVEs.length,
        cves: relevantCVEs
      };

    } catch (error) {
      logger.error(`[CVEFeed] Error searching for ${device.display_name}:`, error.message);
      return { success: false, error: error.message, cves: [] };
    }
  }

  /**
   * Get device-specific keywords for search
   */
  getDeviceKeywords(device) {
    const keywordMap = {
      // Palo Alto
      'pan-os': ['palo alto', 'pan-os', 'paloalto'],
      'cortex_xsoar': ['cortex xsoar', 'xsoar', 'demisto'],

      // Cisco
      'firepower_threat_defense': ['cisco firepower threat defense', 'cisco ftd', 'ftd'],
      'email_security_appliance': ['cisco email security appliance', 'cisco esa'],
      'firepower': ['cisco firepower'],

      // Microsoft
      'exchange_server': ['microsoft exchange', 'exchange server'],

      // Squid
      'squid': ['squid proxy', 'squid cache', 'squid']
    };

    const mapped = keywordMap[device.product.toLowerCase()];
    if (mapped) {
      return mapped;
    }

    // Fallback
    return [device.display_name, device.vendor, device.product];
  }

  /**
   * Normalize CVE from CVEFeed format to our database schema
   */
  normalizeCVE(cvefeedCVE) {
    return {
      cve_id: cvefeedCVE.id,
      summary: cvefeedCVE.title || '',
      description: cvefeedCVE.description || '',
      cvss_score: cvefeedCVE.cvss_score,
      cvss_vector: cvefeedCVE.cvss_vector || null,
      severity: (cvefeedCVE.severity || 'unknown').toLowerCase(),
      published_at: cvefeedCVE.published,
      modified_at: cvefeedCVE.last_modified,
      source: 'CVEFeed',
      source_identifier: cvefeedCVE.source_identifier,
      references: [{
        url: cvefeedCVE.url,
        source: 'cvefeed.io'
      }],
      // CISA KEV data if available
      cisa_kev: cvefeedCVE.cisa_kev_detail && cvefeedCVE.cisa_kev_detail.length > 0,
      exploited_in_wild: cvefeedCVE.cisa_kev_detail && cvefeedCVE.cisa_kev_detail.length > 0,
      vulnerable_products: [] // CVEFeed doesn't provide in search results
    };
  }

  /**
   * Get user alerts from CVEFeed.io
   * @param {Object} options - Alert filters
   * @param {boolean} options.unread - Filter by unread status (default: undefined - all alerts)
   * @param {string} options.timestamp_after - Filter alerts after this timestamp (ISO 8601)
   * @param {string} options.timestamp_before - Filter alerts before this timestamp (ISO 8601)
   * @param {Array<string>} options.order_by - Sort order (e.g., ['-timestamp', 'unread'])
   * @param {number} options.page - Page number
   * @returns {Promise<Object>} - User alerts
   */
  async getAlerts(options = {}) {
    this.checkRateLimit();

    const {
      unread,
      timestamp_after,
      timestamp_before,
      order_by = ['-timestamp'],
      page = 1
    } = options;

    try {
      const params = {};
      if (typeof unread === 'boolean') params.unread = unread;
      if (timestamp_after) params.timestamp_after = timestamp_after;
      if (timestamp_before) params.timestamp_before = timestamp_before;
      if (order_by && order_by.length > 0) params.order_by = order_by;
      if (page > 1) params.page = page;

      const response = await this.client.get('/alert/', { params });

      return {
        success: true,
        count: response.data.count,
        next: response.data.next,
        previous: response.data.previous,
        alerts: response.data.results.map(alert => ({
          id: alert.id,
          cve_id: alert.cve?.id || null,
          cve_title: alert.cve?.title || null,
          severity: alert.cve?.severity || null,
          timestamp: alert.timestamp,
          unread: alert.unread,
          message: alert.message || null,
          raw: alert // keep original for reference
        }))
      };
    } catch (error) {
      logger.error('[CVEFeed] Alert fetch error:', error.message);
      return { success: false, error: error.message, alerts: [] };
    }
  }

  /**
   * Get CVE IDs from user alerts (useful for filtering)
   * @param {Object} options - Same as getAlerts options
   * @returns {Promise<Array<string>>} - Array of CVE IDs from alerts
   */
  async getCVEsFromAlerts(options = {}) {
    const alertsResult = await this.getAlerts(options);

    if (!alertsResult.success) {
      logger.error('[CVEFeed] Failed to fetch alerts:', alertsResult.error);
      return [];
    }

    // Extract unique CVE IDs
    const cveIds = alertsResult.alerts
      .map(alert => alert.cve_id)
      .filter(id => id !== null);

    return [...new Set(cveIds)];
  }

  /**
   * Get API usage stats
   */
  getUsageStats() {
    const now = Date.now();
    const oneHour = 60 * 60 * 1000;
    const timeRemaining = Math.max(0, oneHour - (now - this.requestWindow));

    return {
      requestsMade: this.requestCount,
      requestsRemaining: Math.max(0, this.maxRequestsPerHour - this.requestCount),
      resetIn: Math.ceil(timeRemaining / 60000), // minutes
      resetAt: new Date(this.requestWindow + oneHour).toISOString()
    };
  }
}

// Export singleton
module.exports = new CVEFeedAPIService();
