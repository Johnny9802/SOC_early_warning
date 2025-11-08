const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


/**
 * Shodan Service - Internet-Connected Device Search
 */
class ShodanService {
  constructor() {
    this.apiKey = config.shodanKey;
    this.baseUrl = 'https://api.shodan.io';

    // Enable Shodan if API key is configured
    this.enabled = !!this.apiKey;

    if (this.apiKey) {
      logger.info('✅ [SHODAN] Service enabled with API key');
    } else {
      logger.warn('⚠️  [SHODAN] API key not configured - service disabled');
    }
  }

  /**
   * Get host information
   */
  async getHost(ip) {
    if (!this.enabled) {
      logger.warn('⚠️  [SHODAN] API key not configured');
      return null;
    }

    try {
      logger.info(`🔍 [SHODAN] Looking up ${ip}`);

      const response = await axios.get(`${this.baseUrl}/shodan/host/${ip}`, {
        params: { key: this.apiKey },
        timeout: 15000
      });

      const data = response.data;

      logger.info(`✅ [SHODAN] Found ${data.ports?.length || 0} open ports on ${ip}`);

      return {
        ip,
        hostnames: data.hostnames || [],
        domains: data.domains || [],
        country_code: data.country_code || null,
        country_name: data.country_name || null,
        city: data.city || null,
        region_code: data.region_code || null,
        postal_code: data.postal_code || null,
        latitude: data.latitude || null,
        longitude: data.longitude || null,
        asn: data.asn || null,
        isp: data.isp || null,
        org: data.org || null,
        os: data.os || null,
        ports: data.ports || [],
        vulns: data.vulns || [],
        tags: data.tags || [],
        last_update: data.last_update || null,
        services: (data.data || []).map(service => ({
          port: service.port,
          transport: service.transport,
          product: service.product || null,
          version: service.version || null,
          banner: service.data ? service.data.substring(0, 200) : null,
          timestamp: service.timestamp
        })),
        link: `https://www.shodan.io/host/${ip}`
      };
    } catch (error) {
      if (error.response?.status === 404) {
        logger.info(`ℹ️  [SHODAN] ${ip} not found`);
        return { ip, ports: [], message: 'No information available' };
      }

      logger.error(`❌ [SHODAN] Error:`, error.message);
      return null;
    }
  }

  /**
   * Search Shodan
   */
  async search(query, limit = 10) {
    if (!this.enabled) return null;

    try {
      logger.info(`🔍 [SHODAN] Searching: ${query}`);

      const response = await axios.get(`${this.baseUrl}/shodan/host/search`, {
        params: {
          key: this.apiKey,
          query,
          limit
        },
        timeout: 15000
      });

      const results = (response.data.matches || []).map(match => ({
        ip: match.ip_str,
        port: match.port,
        org: match.org,
        isp: match.isp,
        asn: match.asn,
        product: match.product,
        version: match.version,
        country: match.location?.country_name || null,
        city: match.location?.city || null
      }));

      logger.info(`✅ [SHODAN] Found ${results.length} results`);

      return {
        total: response.data.total || 0,
        results
      };
    } catch (error) {
      logger.error(`❌ [SHODAN] Search error:`, error.message);
      return null;
    }
  }

  /**
   * Get account info
   */
  async getAccountInfo() {
    if (!this.enabled) return null;

    try {
      const response = await axios.get(`${this.baseUrl}/api-info`, {
        params: { key: this.apiKey },
        timeout: 10000
      });

      return {
        query_credits: response.data.query_credits || 0,
        scan_credits: response.data.scan_credits || 0,
        plan: response.data.plan || 'free'
      };
    } catch (error) {
      logger.error(`❌ [SHODAN] Account info error:`, error.message);
      return null;
    }
  }

  getStatus() {
    return {
      service: 'Shodan',
      enabled: this.enabled,
      configured: !!this.apiKey
    };
  }
}

module.exports = new ShodanService();
