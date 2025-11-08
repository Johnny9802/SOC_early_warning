/**
 * MISP (Malware Information Sharing Platform) Service
 *
 * Threat intelligence sharing platform integration
 * Provides access to IOCs, threat events, and collaborative threat data
 *
 * MISP API Documentation: https://www.misp-project.org/openapi/
 *
 * Setup Options:
 * 1. Self-hosted MISP (via Docker) - Full control, requires resources
 * 2. Public MISP instances (CIRCL, etc.) - Requires API key
 * 3. Commercial MISP cloud instances
 */

const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


class MISPService {
  constructor() {
    // MISP configuration from environment
    this.baseUrl = process.env.MISP_URL || process.env.MISP_BASE_URL || 'http://localhost:8081';
    this.apiKey = process.env.MISP_API_KEY || process.env.MISP_AUTH_KEY;
    this.verifySsl = process.env.MISP_VERIFY_SSL !== 'false'; // Default: verify SSL

    // Rate limiting
    this.requestCount = 0;
    this.resetTime = Date.now() + 3600000;
    this.maxRequestsPerHour = 100;

    // Cache
    this.cache = new Map();
    this.cacheTTL = 15 * 60 * 1000; // 15 minutes

    logger.info(`[MISP] Initialized: ${this.isConfigured() ? 'ENABLED' : 'DISABLED'}`);
    if (this.isConfigured()) {
      logger.info(`[MISP] URL: ${this.baseUrl}`);
      logger.info(`[MISP] API Key: ${this.apiKey?.substring(0, 10)}...`);
    }
  }

  /**
   * Check if service is configured
   */
  isConfigured() {
    return !!(this.baseUrl && this.apiKey && this.apiKey.length > 10);
  }

  /**
   * Get service status
   */
  getStatus() {
    return {
      enabled: this.isConfigured(),
      baseUrl: this.baseUrl,
      apiKey: this.apiKey ? `${this.apiKey.substring(0, 10)}...` : null,
      rateLimit: {
        maxRequestsPerHour: this.maxRequestsPerHour,
        currentCount: this.requestCount,
        resetTime: new Date(this.resetTime).toISOString()
      }
    };
  }

  /**
   * Reset rate limit
   */
  resetRateLimitIfNeeded() {
    if (Date.now() >= this.resetTime) {
      logger.info('[MISP] Rate limit reset');
      this.requestCount = 0;
      this.resetTime = Date.now() + 3600000;
    }
  }

  /**
   * Make API request
   */
  async makeRequest(endpoint, method = 'GET', data = null) {
    if (!this.isConfigured()) {
      throw new Error('MISP not configured. Set MISP_URL and MISP_API_KEY in environment');
    }

    this.resetRateLimitIfNeeded();

    if (this.requestCount >= this.maxRequestsPerHour) {
      const minutesUntilReset = Math.ceil((this.resetTime - Date.now()) / 60000);
      throw new Error(`MISP rate limit exceeded. Resets in ${minutesUntilReset} minutes`);
    }

    // Check cache for GET requests
    if (method === 'GET') {
      const cacheKey = endpoint;
      const cached = this.cache.get(cacheKey);
      if (cached && (Date.now() - cached.timestamp) < this.cacheTTL) {
        logger.info(`[MISP] Cache hit: ${endpoint}`);
        return cached.data;
      }
    }

    try {
      this.requestCount++;
      logger.info(`[MISP] ${method} ${endpoint} (${this.requestCount}/${this.maxRequestsPerHour})`);

      const response = await axios({
        method,
        url: `${this.baseUrl}${endpoint}`,
        headers: {
          'Authorization': this.apiKey,
          'Accept': 'application/json',
          'Content-Type': 'application/json'
        },
        data,
        timeout: 15000,
        httpsAgent: this.verifySsl ? undefined : { rejectUnauthorized: false }
      });

      // Cache successful GET responses
      if (method === 'GET') {
        this.cache.set(endpoint, {
          data: response.data,
          timestamp: Date.now()
        });
      }

      return response.data;
    } catch (error) {
      logger.error(`[MISP] Request error:`, error.response?.data || error.message);
      throw error;
    }
  }

  /**
   * Get recent events (threat intelligence reports)
   * @param {Object} options - { limit, days, tags }
   * @returns {Promise<Array>} MISP events
   */
  async getRecentEvents(options = {}) {
    const { limit = 50, days = 7, tags = null } = options;

    try {
      // Calculate timestamp for "last N days"
      const timestamp = Math.floor((Date.now() - (days * 24 * 60 * 60 * 1000)) / 1000);

      const searchBody = {
        returnFormat: 'json',
        limit,
        timestamp,
        published: 1, // Only published events
        enforceWarninglist: true
      };

      if (tags) {
        searchBody.tags = Array.isArray(tags) ? tags : [tags];
      }

      const response = await this.makeRequest('/events/restSearch', 'POST', searchBody);

      const events = (response.response || []).map(item => this.enrichEvent(item.Event));

      logger.info(`[MISP] Loaded ${events.length} recent events`);
      return events;
    } catch (error) {
      logger.error('[MISP] Failed to fetch recent events:', error.message);
      return [];
    }
  }

  /**
   * Get attributes (IOCs) from MISP
   * @param {Object} options - { type, limit, days }
   * @returns {Promise<Array>} Attributes/IOCs
   */
  async getAttributes(options = {}) {
    const { type = null, limit = 100, days = 30 } = options;

    try {
      const timestamp = Math.floor((Date.now() - (days * 24 * 60 * 60 * 1000)) / 1000);

      const searchBody = {
        returnFormat: 'json',
        limit,
        timestamp,
        published: 1,
        enforceWarninglist: true
      };

      if (type) {
        searchBody.type = type; // e.g., 'ip-src', 'md5', 'domain', 'url'
      }

      const response = await this.makeRequest('/attributes/restSearch', 'POST', searchBody);

      const attributes = (response.response?.Attribute || []).map(attr => this.enrichAttribute(attr));

      logger.info(`[MISP] Loaded ${attributes.length} attributes (IOCs)`);
      return attributes;
    } catch (error) {
      logger.error('[MISP] Failed to fetch attributes:', error.message);
      return [];
    }
  }

  /**
   * Search for IOCs by value
   * @param {string} value - IOC value (IP, hash, domain, etc.)
   * @returns {Promise<Array>} Matching attributes
   */
  async searchIOC(value) {
    try {
      const response = await this.makeRequest('/attributes/restSearch', 'POST', {
        returnFormat: 'json',
        value,
        enforceWarninglist: true
      });

      const matches = (response.response?.Attribute || []).map(attr => this.enrichAttribute(attr));

      logger.info(`[MISP] Found ${matches.length} matches for IOC: ${value}`);
      return matches;
    } catch (error) {
      logger.error(`[MISP] Failed to search IOC ${value}:`, error.message);
      return [];
    }
  }

  /**
   * Get threat actors/organizations from MISP
   * @param {number} limit - Max results
   * @returns {Promise<Array>} Organizations
   */
  async getOrganizations(limit = 50) {
    try {
      const response = await this.makeRequest('/organisations');

      const orgs = (response || [])
        .slice(0, limit)
        .map(org => ({
          id: org.Organisation.id,
          uuid: org.Organisation.uuid,
          name: org.Organisation.name,
          description: org.Organisation.description,
          type: org.Organisation.type,
          nationality: org.Organisation.nationality,
          sector: org.Organisation.sector,
          created: org.Organisation.date_created,
          modified: org.Organisation.date_modified,
          source: 'MISP'
        }));

      logger.info(`[MISP] Loaded ${orgs.length} organizations`);
      return orgs;
    } catch (error) {
      logger.error('[MISP] Failed to fetch organizations:', error.message);
      return [];
    }
  }

  /**
   * Get tags (threat categories)
   * @returns {Promise<Array>} Tags
   */
  async getTags() {
    try {
      const response = await this.makeRequest('/tags');

      const tags = (response.Tag || []).map(tag => ({
        id: tag.id,
        name: tag.name,
        color: tag.colour,
        exportable: tag.exportable,
        count: tag.count || 0
      }));

      logger.info(`[MISP] Loaded ${tags.length} tags`);
      return tags;
    } catch (error) {
      logger.error('[MISP] Failed to fetch tags:', error.message);
      return [];
    }
  }

  /**
   * Enrich MISP event data
   * @private
   */
  enrichEvent(event) {
    return {
      id: event.id,
      uuid: event.uuid,
      info: event.info, // Event title/description
      date: event.date,
      published: event.published,
      threat_level_id: event.threat_level_id,
      analysis: event.analysis,

      // Attributes (IOCs)
      attributes: (event.Attribute || []).map(attr => this.enrichAttribute(attr)),
      attribute_count: event.attribute_count,

      // Related orgs
      org_name: event.Org?.name,
      orgc_name: event.Orgc?.name, // Creator organization

      // Tags
      tags: (event.Tag || []).map(tag => ({
        name: tag.name,
        color: tag.colour
      })),

      // Timestamps
      timestamp: event.timestamp,
      publish_timestamp: event.publish_timestamp,

      // Source
      source: 'MISP',
      misp_url: `${this.baseUrl}/events/view/${event.id}`
    };
  }

  /**
   * Enrich MISP attribute (IOC)
   * @private
   */
  enrichAttribute(attr) {
    return {
      id: attr.id,
      uuid: attr.uuid,
      event_id: attr.event_id,
      type: attr.type, // ip-src, md5, domain, url, etc.
      category: attr.category,
      value: attr.value,
      comment: attr.comment,
      to_ids: attr.to_ids, // Detection flag
      timestamp: attr.timestamp,
      distribution: attr.distribution,

      // Source
      source: 'MISP',
      misp_url: `${this.baseUrl}/events/view/${attr.event_id}`
    };
  }

  /**
   * Get statistics
   * @returns {Promise<Object>} Statistics
   */
  async getStatistics() {
    try {
      const [events, attributes] = await Promise.all([
        this.getRecentEvents({ limit: 100, days: 30 }),
        this.getAttributes({ limit: 1000, days: 30 })
      ]);

      // Count IOC types
      const iocTypes = {};
      attributes.forEach(attr => {
        const type = attr.type;
        iocTypes[type] = (iocTypes[type] || 0) + 1;
      });

      return {
        events_30_days: events.length,
        attributes_30_days: attributes.length,
        ioc_breakdown: iocTypes,
        top_event: events[0]?.info || 'N/A'
      };
    } catch (error) {
      logger.error('[MISP] Failed to get statistics:', error.message);
      return {};
    }
  }

  /**
   * Transform MISP event to attack format for NCSCC
   * @param {Object} event - MISP event
   * @param {string} country - Target country
   * @returns {Object} Attack record
   */
  transformEventToAttack(event, country = 'Multiple') {
    try {
      // Determine severity from threat level
      const severityMap = {
        1: 'critical', // High threat
        2: 'medium',   // Medium threat
        3: 'low',      // Low threat
        4: 'low'       // Undefined
      };

      const severity = severityMap[event.threat_level_id] || 'medium';

      // Determine attack type from tags and categories
      let attackType = 'malware';
      const tagNames = event.tags?.map(t => t.name.toLowerCase()).join(' ') || '';

      if (tagNames.includes('apt') || tagNames.includes('campaign')) {
        attackType = 'apt_campaign';
      } else if (tagNames.includes('ransomware')) {
        attackType = 'ransomware';
      } else if (tagNames.includes('phishing')) {
        attackType = 'phishing';
      } else if (tagNames.includes('ddos')) {
        attackType = 'ddos';
      }

      return {
        id: `misp-${event.id}`,
        attackId: event.uuid,
        name: event.info,
        sourceIP: 'Multiple sources (MISP)',
        sourceCountry: 'Multiple',
        sourceLocation: event.org_name || 'MISP Community',
        destinationIP: `${country} networks`,
        destinationCountry: country,
        destinationRegion: 'Multiple',
        attackType,
        severity,
        timestamp: new Date(event.timestamp * 1000).toISOString(),
        detectedAt: new Date(event.publish_timestamp * 1000).toISOString(),
        status: event.published ? 'active' : 'monitoring',
        description: event.info,

        // MISP-specific
        mispEventId: event.id,
        threatLevel: event.threat_level_id,
        analysis: event.analysis,
        organization: event.orgc_name,
        tags: event.tags,
        iocCount: event.attribute_count,

        confidence: event.published ? 80 : 60,
        source: 'MISP',
        sources: [
          {
            name: 'MISP',
            url: event.misp_url,
            timestamp: new Date(event.timestamp * 1000).toISOString(),
            type: 'Threat Intelligence Platform',
            confidence: 85
          }
        ],

        indicators: event.attributes?.slice(0, 10).map(attr => ({
          type: attr.type,
          value: attr.value,
          to_ids: attr.to_ids
        })) || []
      };
    } catch (error) {
      logger.warn('[MISP] Failed to transform event to attack:', error.message);
      return null;
    }
  }
}

module.exports = MISPService;
