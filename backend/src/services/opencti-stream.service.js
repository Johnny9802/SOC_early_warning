/**
 * OpenCTI Stream Service
 *
 * Consumes real-time threat intelligence streams from OpenCTI
 * Provides live updates for:
 * - Threat Actors
 * - Malware
 * - Indicators of Compromise (IoC)
 * - Attack Patterns
 * - Vulnerabilities
 *
 * OpenCTI Stream Documentation: https://docs.opencti.io/latest/deployment/stream/
 */

const axios = require('axios');
const logger = require('../utils/logger');

class OpenCTIStreamService {
  constructor() {
    this.baseUrl = process.env.OPENCTI_URL || 'http://localhost:8080';
    this.token = process.env.OPENCTI_TOKEN;
    this.streamId = process.env.OPENCTI_STREAM_ID || '5870e09d-1f93-4a59-9831-033b148e48a6';

    // Cache for stream events
    this.cache = {
      threatActors: [],
      malware: [],
      indicators: [],
      attackPatterns: [],
      vulnerabilities: [],
      lastUpdate: null
    };

    // Cache TTL: 5 minutes
    this.cacheTTL = 5 * 60 * 1000;

    logger.info(`[OpenCTI Stream] Initialized with stream ID: ${this.streamId}`);
  }

  /**
   * Check if service is configured
   */
  isConfigured() {
    return !!(this.baseUrl && this.token && this.streamId);
  }

  /**
   * Get GraphQL endpoint
   */
  getGraphQLUrl() {
    return `${this.baseUrl}/graphql`;
  }

  /**
   * Execute GraphQL query
   */
  async executeGraphQL(query, variables = {}) {
    if (!this.isConfigured()) {
      throw new Error('OpenCTI Stream not configured. Set OPENCTI_URL, OPENCTI_TOKEN, and OPENCTI_STREAM_ID');
    }

    try {
      const response = await axios.post(
        this.getGraphQLUrl(),
        {
          query,
          variables
        },
        {
          headers: {
            'Authorization': `Bearer ${this.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      if (response.data.errors) {
        logger.error('[OpenCTI Stream] GraphQL errors:', response.data.errors);
        throw new Error(`GraphQL errors: ${JSON.stringify(response.data.errors)}`);
      }

      return response.data.data;
    } catch (error) {
      logger.error('[OpenCTI Stream] GraphQL request failed:', error.message);
      throw error;
    }
  }

  /**
   * Get recent threat actors from stream
   */
  async getRecentThreatActors(limit = 20) {
    const query = `
      query GetThreatActors($first: Int!) {
        threatActors(first: $first, orderBy: modified, orderMode: desc) {
          edges {
            node {
              id
              name
              description
              aliases
              sophistication
              resource_level
              primary_motivation
              secondary_motivations
              goals
              created
              modified
              x_opencti_score
            }
          }
        }
      }
    `;

    try {
      const data = await this.executeGraphQL(query, { first: limit });
      const threatActors = data.threatActors.edges.map(edge => edge.node);

      logger.info(`[OpenCTI Stream] Fetched ${threatActors.length} threat actors`);
      return threatActors;
    } catch (error) {
      logger.error('[OpenCTI Stream] Failed to fetch threat actors:', error.message);
      return [];
    }
  }

  /**
   * Get recent malware from stream
   */
  async getRecentMalware(limit = 20) {
    const query = `
      query GetMalware($first: Int!) {
        malwares(first: $first, orderBy: modified, orderMode: desc) {
          edges {
            node {
              id
              name
              description
              aliases
              malware_types
              is_family
              created
              modified
              x_opencti_score
            }
          }
        }
      }
    `;

    try {
      const data = await this.executeGraphQL(query, { first: limit });
      const malware = data.malwares.edges.map(edge => edge.node);

      logger.info(`[OpenCTI Stream] Fetched ${malware.length} malware entries`);
      return malware;
    } catch (error) {
      logger.error('[OpenCTI Stream] Failed to fetch malware:', error.message);
      return [];
    }
  }

  /**
   * Get recent indicators (IoCs) from stream
   */
  async getRecentIndicators(limit = 50) {
    const query = `
      query GetIndicators($first: Int!) {
        indicators(first: $first, orderBy: modified, orderMode: desc) {
          edges {
            node {
              id
              name
              description
              pattern
              pattern_type
              valid_from
              valid_until
              indicator_types
              created
              modified
              x_opencti_score
            }
          }
        }
      }
    `;

    try {
      const data = await this.executeGraphQL(query, { first: limit });
      const indicators = data.indicators.edges.map(edge => edge.node);

      logger.info(`[OpenCTI Stream] Fetched ${indicators.length} indicators`);
      return indicators;
    } catch (error) {
      logger.error('[OpenCTI Stream] Failed to fetch indicators:', error.message);
      return [];
    }
  }

  /**
   * Get recent attack patterns from stream
   */
  async getRecentAttackPatterns(limit = 20) {
    const query = `
      query GetAttackPatterns($first: Int!) {
        attackPatterns(first: $first, orderBy: modified, orderMode: desc) {
          edges {
            node {
              id
              name
              description
              aliases
              x_mitre_id
              created
              modified
              x_opencti_score
            }
          }
        }
      }
    `;

    try {
      const data = await this.executeGraphQL(query, { first: limit });
      const patterns = data.attackPatterns.edges.map(edge => edge.node);

      logger.info(`[OpenCTI Stream] Fetched ${patterns.length} attack patterns`);
      return patterns;
    } catch (error) {
      logger.error('[OpenCTI Stream] Failed to fetch attack patterns:', error.message);
      return [];
    }
  }

  /**
   * Get comprehensive threat intelligence feed
   * Aggregates all entity types
   */
  async getThreatIntelligenceFeed() {
    // Check cache
    if (this.cache.lastUpdate && (Date.now() - this.cache.lastUpdate) < this.cacheTTL) {
      logger.info('[OpenCTI Stream] Returning cached threat intelligence feed');
      return {
        success: true,
        cached: true,
        lastUpdate: new Date(this.cache.lastUpdate).toISOString(),
        data: {
          threatActors: this.cache.threatActors,
          malware: this.cache.malware,
          indicators: this.cache.indicators,
          attackPatterns: this.cache.attackPatterns
        },
        stats: {
          threatActors: this.cache.threatActors.length,
          malware: this.cache.malware.length,
          indicators: this.cache.indicators.length,
          attackPatterns: this.cache.attackPatterns.length,
          total: this.cache.threatActors.length + this.cache.malware.length +
                 this.cache.indicators.length + this.cache.attackPatterns.length
        }
      };
    }

    try {
      logger.info('[OpenCTI Stream] Fetching fresh threat intelligence feed...');

      // Fetch all entity types in parallel
      const [threatActors, malware, indicators, attackPatterns] = await Promise.all([
        this.getRecentThreatActors(20),
        this.getRecentMalware(20),
        this.getRecentIndicators(50),
        this.getRecentAttackPatterns(20)
      ]);

      // Update cache
      this.cache = {
        threatActors,
        malware,
        indicators,
        attackPatterns,
        lastUpdate: Date.now()
      };

      const result = {
        success: true,
        cached: false,
        lastUpdate: new Date().toISOString(),
        data: {
          threatActors,
          malware,
          indicators,
          attackPatterns
        },
        stats: {
          threatActors: threatActors.length,
          malware: malware.length,
          indicators: indicators.length,
          attackPatterns: attackPatterns.length,
          total: threatActors.length + malware.length + indicators.length + attackPatterns.length
        }
      };

      logger.info(`[OpenCTI Stream] Fetched ${result.stats.total} total threat intelligence entities`);
      return result;
    } catch (error) {
      logger.error('[OpenCTI Stream] Failed to fetch threat intelligence feed:', error.message);
      return {
        success: false,
        error: error.message,
        data: null,
        stats: null
      };
    }
  }

  /**
   * Get stream statistics
   */
  async getStreamStats() {
    try {
      const feed = await this.getThreatIntelligenceFeed();

      if (!feed.success) {
        return {
          success: false,
          error: feed.error
        };
      }

      return {
        success: true,
        streamId: this.streamId,
        configured: this.isConfigured(),
        lastUpdate: feed.lastUpdate,
        cached: feed.cached,
        stats: feed.stats,
        cacheStatus: {
          enabled: true,
          ttl: this.cacheTTL / 1000, // seconds
          nextRefresh: this.cache.lastUpdate ?
            new Date(this.cache.lastUpdate + this.cacheTTL).toISOString() :
            null
        }
      };
    } catch (error) {
      logger.error('[OpenCTI Stream] Failed to get stream stats:', error.message);
      return {
        success: false,
        error: error.message
      };
    }
  }

  /**
   * Clear cache (force refresh)
   */
  clearCache() {
    this.cache = {
      threatActors: [],
      malware: [],
      indicators: [],
      attackPatterns: [],
      vulnerabilities: [],
      lastUpdate: null
    };
    logger.info('[OpenCTI Stream] Cache cleared');
  }
}

module.exports = new OpenCTIStreamService();
