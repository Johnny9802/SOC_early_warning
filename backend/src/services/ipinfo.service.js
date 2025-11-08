const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


/**
 * IPInfo Service - IP Geolocation and ASN Data
 */
class IPInfoService {
  constructor() {
    this.apiKey = config.ipinfoKey;
    this.baseUrl = 'https://ipinfo.io';
    this.enabled = !!this.apiKey;
  }

  /**
   * Get IP information
   */
  async lookup(ip) {
    if (!this.enabled) {
      logger.warn('⚠️  [IPINFO] API key not configured');
      return null;
    }

    try {
      logger.info(`🔍 [IPINFO] Looking up ${ip}`);

      const response = await axios.get(`${this.baseUrl}/${ip}`, {
        params: { token: this.apiKey },
        timeout: 10000
      });

      const data = response.data;

      // Parse location
      const [lat, lon] = (data.loc || '0,0').split(',').map(parseFloat);

      logger.info(`✅ [IPINFO] ${ip} → ${data.city}, ${data.country}`);

      return {
        ip,
        hostname: data.hostname || null,
        city: data.city || null,
        region: data.region || null,
        country: data.country || null,
        country_name: data.country_name || null,
        location: {
          latitude: lat,
          longitude: lon
        },
        postal: data.postal || null,
        timezone: data.timezone || null,
        asn: {
          asn: data.asn?.asn || null,
          name: data.asn?.name || null,
          domain: data.asn?.domain || null,
          route: data.asn?.route || null,
          type: data.asn?.type || null
        },
        company: {
          name: data.company?.name || null,
          domain: data.company?.domain || null,
          type: data.company?.type || null
        },
        privacy: {
          vpn: data.privacy?.vpn || false,
          proxy: data.privacy?.proxy || false,
          tor: data.privacy?.tor || false,
          relay: data.privacy?.relay || false,
          hosting: data.privacy?.hosting || false,
          service: data.privacy?.service || null
        },
        abuse: {
          address: data.abuse?.address || null,
          country: data.abuse?.country || null,
          email: data.abuse?.email || null,
          name: data.abuse?.name || null,
          network: data.abuse?.network || null,
          phone: data.abuse?.phone || null
        },
        domains: {
          total: data.domains?.total || 0,
          domains: data.domains?.domains || []
        }
      };
    } catch (error) {
      logger.error(`❌ [IPINFO] Error:`, error.message);
      return null;
    }
  }

  /**
   * Batch lookup multiple IPs
   */
  async batchLookup(ips) {
    if (!this.enabled) return [];

    try {
      logger.info(`🔍 [IPINFO] Batch lookup for ${ips.length} IPs`);

      const response = await axios.post(`${this.baseUrl}/batch`, ips, {
        params: { token: this.apiKey },
        timeout: 20000,
        headers: {
          'Content-Type': 'application/json'
        }
      });

      return Object.entries(response.data).map(([ip, data]) => ({
        ip,
        city: data.city,
        country: data.country,
        org: data.org,
        loc: data.loc
      }));
    } catch (error) {
      logger.error(`❌ [IPINFO] Batch lookup error:`, error.message);
      return [];
    }
  }

  /**
   * Get ASN information
   */
  async getASN(asn) {
    if (!this.enabled) return null;

    try {
      const response = await axios.get(`${this.baseUrl}/${asn}`, {
        params: { token: this.apiKey },
        timeout: 10000
      });

      return response.data;
    } catch (error) {
      logger.error(`❌ [IPINFO] ASN lookup error:`, error.message);
      return null;
    }
  }

  getStatus() {
    return {
      service: 'IPInfo',
      enabled: this.enabled,
      configured: !!this.apiKey
    };
  }
}

module.exports = new IPInfoService();
