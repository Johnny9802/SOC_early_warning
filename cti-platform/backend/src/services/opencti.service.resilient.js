/**
 * OpenCTI Service with Resilience
 * Enhanced version with retry logic, circuit breaker, and caching
 */

const axios = require('axios');
const config = require('../config/config');
const { ResilientHTTPClient, TTLCache } = require('../utils/resilience');
const logger = require('../utils/logger');


class OpenCTIServiceResilient {
  constructor() {
    this.baseUrl = config.apis.openCTI?.url || process.env.OPENCTI_URL || 'http://opencti:8080';
    this.token = config.apis.openCTI?.token || process.env.OPENCTI_TOKEN || '';

    // Create resilient HTTP client with circuit breaker
    this.client = new ResilientHTTPClient('OpenCTI', {
      timeout: 15000,
      retries: 3,
      circuitBreaker: true,
      circuitOptions: {
        timeout: 20000,
        errorThresholdPercentage: 60,
        resetTimeout: 60000, // 1 minute
        name: 'opencti-circuit'
      }
    });

    // Cache for frequently accessed data
    this.cache = new TTLCache(300000); // 5 minutes default TTL

    // Set fallback for when circuit is open
    this.client.setFallback(() => {
      logger.warn('⚠️ OpenCTI circuit breaker is OPEN - using cached/mock data');
      return null;
    });

    logger.info(`🔧 OpenCTI Resilient Service initialized: ${this.baseUrl}`);
  }

  /**
   * Check if OpenCTI is configured
   */
  isConfigured() {
    return !!(this.baseUrl && this.token && this.token !== 'your_opencti_token_here');
  }

  /**
   * Make a resilient GraphQL call to OpenCTI
   * @param {string} query - GraphQL query
   * @param {object} variables - Query variables
   * @param {string} cacheKey - Optional cache key
   * @param {number} cacheTTL - Cache TTL in ms
   */
  async graphqlQuery(query, variables = {}, cacheKey = null, cacheTTL = 300000) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ OpenCTI not configured');
      return null;
    }

    // Check cache first
    if (cacheKey && this.cache.has(cacheKey)) {
      logger.info(`✅ Cache HIT: ${cacheKey}`);
      return this.cache.get(cacheKey);
    }

    try {
      const requestFn = async () => {
        const response = await axios.post(
          `${this.baseUrl}/graphql`,
          { query, variables },
          {
            headers: {
              'Authorization': `Bearer ${this.token}`,
              'Content-Type': 'application/json'
            },
            timeout: 15000
          }
        );

        if (response.data.errors) {
          const errorMsg = response.data.errors.map(e => e.message).join(', ');
          throw new Error(`GraphQL errors: ${errorMsg}`);
        }

        return response.data.data;
      };

      const result = await this.client.execute(requestFn);

      // Cache successful result
      if (result && cacheKey) {
        this.cache.set(cacheKey, result, cacheTTL);
      }

      return result;
    } catch (error) {
      logger.error('OpenCTI GraphQL error:', error.message);
      return null;
    }
  }

  /**
   * Get threat actors (intrusion sets) with resilience
   * @param {number} limit - Max number to retrieve
   */
  async getThreatActors(limit = 50) {
    const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 50, 1), 200);
    const cacheKey = `threat-actors:${sanitizedLimit}`;

    const query = `
      query GetIntrusionSets($limit: Int!) {
        intrusionSets(first: $limit, orderBy: created, orderMode: desc) {
          edges {
            node {
              id
              standard_id
              name
              description
              aliases
              first_seen
              last_seen
              goals
              resource_level
              primary_motivation
              secondary_motivations
              created
              modified
              createdBy {
                name
              }
              objectLabel {
                edges {
                  node {
                    value
                  }
                }
              }
            }
          }
        }
      }
    `;

    const data = await this.graphqlQuery(query, { limit: sanitizedLimit }, cacheKey);

    if (!data?.intrusionSets?.edges) {
      logger.warn('⚠️ OpenCTI returned no threat actors - returning empty array');
      return [];
    }

    const actors = data.intrusionSets.edges.map(edge => ({
      id: edge.node.id,
      standard_id: edge.node.standard_id,
      name: edge.node.name,
      description: edge.node.description || 'No description available',
      aliases: edge.node.aliases || [],
      sophistication: 'unknown',
      resource_level: edge.node.resource_level || 'unknown',
      primary_motivation: edge.node.primary_motivation || 'unknown',
      secondary_motivations: edge.node.secondary_motivations || [],
      goals: edge.node.goals || [],
      first_seen: edge.node.first_seen,
      last_seen: edge.node.last_seen,
      created: edge.node.created,
      modified: edge.node.modified,
      source: edge.node.createdBy?.name || 'OpenCTI',
      labels: edge.node.objectLabel?.edges?.map(e => e.node.value) || [],
      country: null
    }));

    logger.info(`✅ OpenCTI: Loaded ${actors.length} threat actors`);
    return actors;
  }

  /**
   * Get malware families with resilience
   * @param {number} limit - Max number to retrieve
   */
  async getMalware(limit = 50) {
    const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 50, 1), 200);
    const cacheKey = `malware:${sanitizedLimit}`;

    const query = `
      query GetMalware($limit: Int!) {
        malwares(first: $limit, orderBy: created, orderMode: desc) {
          edges {
            node {
              id
              standard_id
              name
              description
              aliases
              malware_types
              is_family
              first_seen
              last_seen
              architecture_execution_envs
              implementation_languages
              capabilities
              created
              modified
            }
          }
        }
      }
    `;

    const data = await this.graphqlQuery(query, { limit: sanitizedLimit }, cacheKey);

    if (!data?.malwares?.edges) {
      logger.warn('⚠️ OpenCTI returned no malware - returning empty array');
      return [];
    }

    const malware = data.malwares.edges.map(edge => ({
      ...edge.node,
      aliases: edge.node.aliases || []
    }));

    logger.info(`✅ OpenCTI: Loaded ${malware.length} malware families`);
    return malware;
  }

  /**
   * Get countries with threat data
   */
  async getCountriesWithThreats() {
    const cacheKey = 'countries-threats';

    const query = `
      query GetCountries {
        locations(types: ["Country"], first: 200) {
          edges {
            node {
              id
              name
              x_opencti_aliases
              latitude
              longitude
            }
          }
        }
      }
    `;

    const data = await this.graphqlQuery(query, {}, cacheKey, 600000); // 10 min cache

    if (!data?.locations?.edges) {
      return [];
    }

    return data.locations.edges.map(edge => ({
      id: edge.node.id,
      name: edge.node.name,
      aliases: edge.node.x_opencti_aliases || [],
      latitude: edge.node.latitude,
      longitude: edge.node.longitude,
      country_code: edge.node.name // Use name as country_code for Country entities
    }));
  }

  /**
   * Get observables by country
   * @param {string} countryCode - ISO country code
   */
  async getObservablesByCountry(countryCode) {
    const cacheKey = `observables:${countryCode}`;

    const query = `
      query GetObservables($countryCode: String!) {
        stixCyberObservables(
          filters: {
            mode: and
            filters: [{key: "country", values: [$countryCode]}]
            filterGroups: []
          }
          first: 100
        ) {
          edges {
            node {
              id
              entity_type
              observable_value
              created_at
            }
          }
        }
      }
    `;

    const data = await this.graphqlQuery(query, { countryCode }, cacheKey);

    if (!data?.stixCyberObservables?.edges) {
      return [];
    }

    return data.stixCyberObservables.edges.map(edge => edge.node);
  }

  /**
   * Get circuit breaker status
   */
  getStatus() {
    return {
      configured: this.isConfigured(),
      baseUrl: this.baseUrl,
      ...this.client.getStatus(),
      cache: this.cache.stats()
    };
  }

  /**
   * Clear cache
   */
  clearCache() {
    this.cache.clear();
    logger.info('🗑️  OpenCTI cache cleared');
  }

  /**
   * Reset circuit breaker
   */
  resetCircuit() {
    this.client.reset();
  }

  /**
   * Health check
   */
  async healthCheck() {
    try {
      const requestFn = async () => {
        const response = await axios.get(`${this.baseUrl}/health`, {
          timeout: 5000
        });
        return response.data;
      };

      await this.client.execute(requestFn);

      return {
        status: 'healthy',
        configured: this.isConfigured(),
        ...this.client.getStatus()
      };
    } catch (error) {
      return {
        status: 'unhealthy',
        error: error.message,
        configured: this.isConfigured(),
        ...this.client.getStatus()
      };
    }
  }

  /**
   * Alias for compatibility
   */
  async getMalwareFamilies(limit = 50) {
    return this.getMalware(limit);
  }
}

module.exports = OpenCTIServiceResilient;
