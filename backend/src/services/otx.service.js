const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


/**
 * AlienVault OTX Service - Open Threat Exchange
 * Provides threat intelligence pulses, indicators, and adversary data
 */
class OTXService {
  constructor() {
    this.apiKey = config.otxKey;
    this.baseUrl = 'https://otx.alienvault.com/api/v1';
    this.enabled = !!this.apiKey;
  }

  /**
   * Get threat actor groups (adversaries)
   */
  async getThreatActors(limit = 50) {
    if (!this.enabled) {
      logger.warn('⚠️  [OTX] API key not configured');
      return [];
    }

    try {
      logger.info(`🔍 [OTX] Fetching threat actors...`);

      const response = await axios.get(`${this.baseUrl}/pulses/subscribed`, {
        headers: {
          'X-OTX-API-KEY': this.apiKey
        },
        params: {
          limit,
          modified_since: new Date(Date.now() - 90 * 24 * 60 * 60 * 1000).toISOString() // Last 90 days
        },
        timeout: 20000
      });

      const pulses = response.data.results || [];

      // Extract unique adversary/threat actor info from pulses
      const actors = new Map();

      pulses.forEach(pulse => {
        const tags = pulse.tags || [];
        const adversaryTags = tags.filter(tag =>
          tag.toLowerCase().includes('apt') ||
          tag.toLowerCase().includes('group') ||
          tag.toLowerCase().includes('actor')
        );

        adversaryTags.forEach(tag => {
          if (!actors.has(tag)) {
            actors.set(tag, {
              id: tag.toLowerCase().replace(/[^a-z0-9]/g, '-'),
              name: tag,
              aliases: [tag],
              first_seen: pulse.created,
              last_seen: pulse.modified,
              pulses: [],
              tags: new Set(),
              targeted_countries: new Set(),
              malware_families: new Set()
            });
          }

          const actor = actors.get(tag);
          actor.pulses.push({
            id: pulse.id,
            name: pulse.name,
            description: pulse.description,
            created: pulse.created,
            modified: pulse.modified,
            tlp: pulse.TLP || 'white',
            references: pulse.references || []
          });

          // Add all tags
          tags.forEach(t => actor.tags.add(t));

          // Extract targeted countries from description
          const countryMatch = pulse.description?.match(/\b[A-Z]{2}\b/g);
          if (countryMatch) {
            countryMatch.forEach(c => actor.targeted_countries.add(c));
          }
        });
      });

      const result = Array.from(actors.values()).map(actor => ({
        ...actor,
        tags: Array.from(actor.tags),
        targeted_countries: Array.from(actor.targeted_countries),
        malware_families: Array.from(actor.malware_families),
        pulse_count: actor.pulses.length,
        sophistication: actor.pulses.length > 10 ? 'high' : actor.pulses.length > 5 ? 'medium' : 'low',
        source: 'AlienVault OTX'
      }));

      logger.info(`✅ [OTX] Found ${result.length} threat actors from ${pulses.length} pulses`);

      return result;
    } catch (error) {
      logger.error(`❌ [OTX] Error fetching threat actors:`, error.message);
      return [];
    }
  }

  /**
   * Get recent pulses (threat intelligence feeds)
   */
  async getRecentPulses(limit = 20) {
    if (!this.enabled) return [];

    try {
      logger.info(`🔍 [OTX] Fetching recent pulses...`);

      const response = await axios.get(`${this.baseUrl}/pulses/subscribed`, {
        headers: {
          'X-OTX-API-KEY': this.apiKey
        },
        params: { limit },
        timeout: 15000
      });

      const pulses = (response.data.results || []).map(pulse => ({
        id: pulse.id,
        name: pulse.name,
        description: pulse.description,
        author: pulse.author_name,
        created: pulse.created,
        modified: pulse.modified,
        tags: pulse.tags || [],
        references: pulse.references || [],
        tlp: pulse.TLP || 'white',
        adversary: pulse.adversary || null,
        targeted_countries: pulse.targeted_countries || [],
        malware_families: pulse.malware_families || [],
        attack_ids: pulse.attack_ids || [],
        industries: pulse.industries || [],
        indicator_count: pulse.indicator_count || 0,
        indicators: (pulse.indicators || []).slice(0, 10).map(ind => ({
          type: ind.type,
          value: ind.indicator,
          created: ind.created
        }))
      }));

      logger.info(`✅ [OTX] Fetched ${pulses.length} pulses`);

      return pulses;
    } catch (error) {
      logger.error(`❌ [OTX] Error fetching pulses:`, error.message);
      return [];
    }
  }

  /**
   * Get indicators for specific IP/domain/hash
   */
  async getIndicators(ioc, type = 'IPv4') {
    if (!this.enabled) return null;

    try {
      logger.info(`🔍 [OTX] Getting indicators for ${ioc} (${type})`);

      const endpoint = type === 'IPv4' ? 'IPv4' :
                       type === 'domain' ? 'domain' :
                       type === 'file' ? 'file' : 'url';

      const response = await axios.get(`${this.baseUrl}/indicators/${endpoint}/${ioc}/general`, {
        headers: {
          'X-OTX-API-KEY': this.apiKey
        },
        timeout: 15000
      });

      return {
        ioc,
        type,
        pulse_count: response.data.pulse_info?.count || 0,
        pulses: (response.data.pulse_info?.pulses || []).slice(0, 10),
        validation: response.data.validation || [],
        reputation: response.data.reputation || 0,
        whois: response.data.whois || null
      };
    } catch (error) {
      logger.error(`❌ [OTX] Error getting indicators:`, error.message);
      return null;
    }
  }

  /**
   * Search pulses
   */
  async searchPulses(query) {
    if (!this.enabled) return [];

    try {
      const response = await axios.get(`${this.baseUrl}/search/pulses`, {
        headers: {
          'X-OTX-API-KEY': this.apiKey
        },
        params: { q: query },
        timeout: 15000
      });

      return (response.data.results || []).map(pulse => ({
        id: pulse.id,
        name: pulse.name,
        description: pulse.description,
        created: pulse.created,
        modified: pulse.modified,
        tags: pulse.tags
      }));
    } catch (error) {
      logger.error(`❌ [OTX] Search error:`, error.message);
      return [];
    }
  }

  getStatus() {
    return {
      service: 'AlienVault OTX',
      enabled: this.enabled,
      configured: !!this.apiKey
    };
  }
}

module.exports = new OTXService();
