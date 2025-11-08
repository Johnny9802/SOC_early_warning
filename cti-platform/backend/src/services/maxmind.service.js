/**
 * MaxMind GeoIP2 Service
 * Provides IP geolocation data using MaxMind's GeoLite2 or GeoIP2 Precision API
 *
 * Features:
 * - City-level geolocation
 * - Country, region, postal code data
 * - ISP and organization information
 * - Latitude/longitude coordinates
 * - Time zone information
 *
 * API Documentation: https://dev.maxmind.com/geoip/docs/web-services
 */

const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


class MaxMindService {
  constructor() {
    // MaxMind API key from environment variables
    this.apiKey = config.apis?.maxmind?.apiKey || process.env.MAXMIND_API_KEY;
    this.accountId = config.apis?.maxmind?.accountId || process.env.MAXMIND_ACCOUNT_ID;
    this.baseUrl = 'https://geoip.maxmind.com/geoip/v2.1';
    this.service = 'city'; // Can be 'country', 'city', or 'insights'

    if (!this.apiKey) {
      logger.warn('⚠️  MaxMind API key not configured - geolocation will be unavailable');
    }

    if (!this.accountId && this.apiKey) {
      logger.warn('⚠️  MaxMind Account ID not configured - using API key as both username and password');
      // Some MaxMind plans use the API key as both username and password
      this.accountId = this.apiKey;
    }

    // Create axios instance with auth
    this.client = axios.create({
      baseURL: this.baseUrl,
      timeout: 10000,
      auth: {
        username: this.accountId || '',
        password: this.apiKey || ''
      },
      headers: {
        'Accept': 'application/json'
      }
    });
  }

  isConfigured() {
    return Boolean(this.apiKey);
  }

  /**
   * Get geolocation data for an IP address
   * @param {string} ip - IPv4 or IPv6 address
   * @returns {Promise<Object>} Geolocation data
   */
  async geolocateIP(ip) {
    if (!ip || typeof ip !== 'string') {
      throw new Error('Valid IP address required');
    }

    // Try MaxMind first if configured properly
    if (this.isConfigured() && this.accountId && this.accountId !== this.apiKey) {
      try {
        const response = await this.client.get(`/${this.service}/${ip}`);

        if (response.status === 200 && response.data) {
          return this.normalizeResponse(response.data);
        }
      } catch (error) {
        if (error.response?.status === 401) {
          logger.warn('MaxMind: Invalid API credentials, falling back to free service');
        } else if (error.response?.status === 402) {
          logger.warn('MaxMind: Quota exceeded, falling back to free service');
        } else {
          logger.warn('MaxMind API error:', error.message);
        }
        // Continue to fallback
      }
    }

    // Fallback to free ip-api.com service
    return await this.geolocateIPFallback(ip);
  }

  /**
   * Fallback geolocation using free ip-api.com service
   * @param {string} ip - IPv4 or IPv6 address
   * @returns {Promise<Object>} Geolocation data
   */
  async geolocateIPFallback(ip) {
    try {
      const response = await axios.get(`http://ip-api.com/json/${ip}?fields=status,message,continent,continentCode,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,proxy,hosting,query`, {
        timeout: 5000
      });

      if (response.data.status === 'success') {
        return this.normalizeFallbackResponse(response.data);
      }

      logger.warn(`ip-api.com: ${response.data.message || 'Failed to geolocate IP'}`);
      return null;
    } catch (error) {
      logger.error('Fallback geolocation failed:', error.message);
      return null;
    }
  }

  /**
   * Normalize ip-api.com response to MaxMind format
   * @param {Object} data - ip-api.com response
   * @returns {Object} Normalized geolocation data
   */
  normalizeFallbackResponse(data) {
    // Parse ASN from 'as' field (e.g., "AS15169 Google LLC")
    const asnMatch = data.as ? data.as.match(/AS(\d+)\s*(.*)/) : null;
    const asn = asnMatch ? parseInt(asnMatch[1], 10) : null;
    const asnOrg = asnMatch ? asnMatch[2].trim() : null;

    return {
      // Location details
      city: data.city || null,
      country: data.country || null,
      countryCode: data.countryCode || null,
      continent: data.continent || null,
      continentCode: data.continentCode || null,
      region: data.regionName || null,
      regionCode: data.region || null,
      postalCode: data.zip || null,

      // Coordinates
      latitude: data.lat || null,
      longitude: data.lon || null,
      accuracyRadius: 50, // Estimated for ip-api.com

      // Time zone
      timeZone: data.timezone || null,

      // Network information
      isp: data.isp || null,
      organization: data.org || null,
      asn: asn,
      asnOrganization: asnOrg,

      // IP characteristics (from ip-api.com)
      isAnonymous: data.proxy || false,
      isAnonymousProxy: data.proxy || false,
      isAnonymousVpn: false, // Not provided by ip-api.com
      isHostingProvider: data.hosting || false,
      isPublicProxy: data.proxy || false,
      isResidentialProxy: false,
      isTorExitNode: false, // Not provided by ip-api.com

      // Additional metadata
      domain: null,
      connectionType: null,
      userType: null,

      // Source
      source: 'ip-api.com (Free Geolocation Service)',
      timestamp: new Date().toISOString()
    };
  }

  /**
   * Normalize MaxMind API response to consistent format
   * @param {Object} data - Raw MaxMind API response
   * @returns {Object} Normalized geolocation data
   */
  normalizeResponse(data) {
    const city = data.city?.names?.en || null;
    const country = data.country?.names?.en || null;
    const countryCode = data.country?.iso_code || null;
    const continent = data.continent?.names?.en || null;
    const continentCode = data.continent?.code || null;

    const subdivisions = data.subdivisions || [];
    const region = subdivisions.length > 0 ? subdivisions[0].names?.en : null;
    const regionCode = subdivisions.length > 0 ? subdivisions[0].iso_code : null;

    const location = data.location || {};
    const postal = data.postal?.code || null;
    const traits = data.traits || {};

    return {
      // Location details
      city,
      country,
      countryCode,
      continent,
      continentCode,
      region,
      regionCode,
      postalCode: postal,

      // Coordinates
      latitude: location.latitude || null,
      longitude: location.longitude || null,
      accuracyRadius: location.accuracy_radius || null,

      // Time zone
      timeZone: location.time_zone || null,

      // Network information
      isp: traits.isp || null,
      organization: traits.organization || null,
      asn: traits.autonomous_system_number || null,
      asnOrganization: traits.autonomous_system_organization || null,

      // IP characteristics
      isAnonymous: traits.is_anonymous || false,
      isAnonymousProxy: traits.is_anonymous_proxy || false,
      isAnonymousVpn: traits.is_anonymous_vpn || false,
      isHostingProvider: traits.is_hosting_provider || false,
      isPublicProxy: traits.is_public_proxy || false,
      isResidentialProxy: traits.is_residential_proxy || false,
      isTorExitNode: traits.is_tor_exit_node || false,

      // Additional metadata
      domain: traits.domain || null,
      connectionType: traits.connection_type || null,
      userType: traits.user_type || null,

      // Source
      source: 'MaxMind GeoIP2',
      timestamp: new Date().toISOString()
    };
  }

  /**
   * Get simplified location string for display
   * @param {Object} geoData - Normalized geolocation data
   * @returns {string} Location string (e.g., "Rome, Italy" or "United States")
   */
  static getLocationString(geoData) {
    if (!geoData) return 'Unknown';

    const parts = [];
    if (geoData.city) parts.push(geoData.city);
    if (geoData.region && !geoData.city) parts.push(geoData.region);
    if (geoData.country) parts.push(geoData.country);

    return parts.length > 0 ? parts.join(', ') : 'Unknown';
  }

  /**
   * Check if IP appears to be risky based on MaxMind traits
   * @param {Object} geoData - Normalized geolocation data
   * @returns {Object} Risk assessment
   */
  static assessRisk(geoData) {
    if (!geoData) {
      return {
        risk: 'unknown',
        score: 0,
        flags: []
      };
    }

    const flags = [];
    let score = 0;

    // High-risk indicators
    if (geoData.isTorExitNode) {
      flags.push('Tor Exit Node');
      score += 40;
    }

    if (geoData.isAnonymousProxy || geoData.isAnonymousVpn) {
      flags.push('Anonymous Proxy/VPN');
      score += 30;
    }

    if (geoData.isPublicProxy) {
      flags.push('Public Proxy');
      score += 25;
    }

    if (geoData.isResidentialProxy) {
      flags.push('Residential Proxy');
      score += 20;
    }

    if (geoData.isHostingProvider) {
      flags.push('Hosting Provider');
      score += 15;
    }

    if (geoData.isAnonymous) {
      flags.push('Anonymous IP');
      score += 20;
    }

    // Determine risk level
    let risk = 'low';
    if (score >= 50) risk = 'high';
    else if (score >= 25) risk = 'medium';

    return {
      risk,
      score: Math.min(100, score),
      flags,
      message: flags.length > 0
        ? `This IP exhibits ${flags.length} suspicious characteristic(s): ${flags.join(', ')}`
        : 'No suspicious characteristics detected'
    };
  }

  /**
   * Batch geolocate multiple IPs (rate-limited)
   * @param {Array<string>} ips - Array of IP addresses
   * @returns {Promise<Object>} Map of IP to geolocation data
   */
  async geolocateBatch(ips) {
    if (!Array.isArray(ips) || ips.length === 0) {
      return {};
    }

    const results = {};
    const delay = (ms) => new Promise(resolve => setTimeout(resolve, ms));

    for (const ip of ips) {
      try {
        results[ip] = await this.geolocateIP(ip);
        // Rate limiting: wait 100ms between requests
        await delay(100);
      } catch (error) {
        logger.error(`Failed to geolocate ${ip}:`, error.message);
        results[ip] = null;
      }
    }

    return results;
  }
}

// Export singleton instance
module.exports = new MaxMindService();