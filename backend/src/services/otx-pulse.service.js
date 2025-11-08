const axios = require('axios');
const logger = require('../utils/logger');

/**
 * AlienVault OTX (Open Threat Exchange) Pulse Service
 *
 * Integrazione con API gratuite AlienVault OTX per threat intelligence real-time
 * Docs: https://otx.alienvault.com/api
 */
class OTXPulseService {
  constructor() {
    this.apiKey = process.env.OTX_API_KEY;
    this.baseURL = 'https://otx.alienvault.com/api/v1';
    this.cache = new Map();
    this.cacheTTL = 5 * 60 * 1000; // 5 minuti

    if (!this.apiKey) {
      logger.warn('[OTX] API Key not configured - service disabled');
    }
  }

  /**
   * Get active threat pulses (attacks) from OTX
   * @param {Object} filters - Filter options
   * @param {string} filters.country - Target country code (IT, US, etc.)
   * @param {number} filters.limit - Max results (default: 50)
   * @param {string} filters.modifiedSince - ISO timestamp (default: 24h ago)
   * @param {boolean} filters.useCache - Use cached data (default: true)
   * @returns {Promise<Array>} Array of attack objects
   */
  async getActivePulses(filters = {}) {
    if (!this.apiKey) {
      logger.warn('[OTX] Skipping - no API key');
      return [];
    }

    try {
      const { country, limit = 50, modifiedSince, useCache = true } = filters;

      // Check cache
      const cacheKey = `pulses_${country}_${limit}_${modifiedSince}`;
      if (useCache && this.cache.has(cacheKey)) {
        const cached = this.cache.get(cacheKey);
        if (Date.now() - cached.timestamp < this.cacheTTL) {
          logger.info(`[OTX] Returning cached data (${cached.data.length} pulses)`);
          return cached.data;
        }
      }

      // Default: last 24 hours
      const since = modifiedSince || new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

      logger.info(`[OTX] Fetching pulses: limit=${limit}, since=${since}`);

      const response = await axios.get(`${this.baseURL}/pulses/subscribed`, {
        headers: { 'X-OTX-API-KEY': this.apiKey },
        params: {
          limit,
          modified_since: since,
          page: 1
        },
        timeout: 10000 // 10s timeout
      });

      const pulses = response.data.results || [];

      logger.info(`[OTX] Received ${pulses.length} pulses from API`);

      // Transform to attack format
      const attacks = pulses.map(pulse => this.transformPulseToAttack(pulse, country));

      // Filter by country if specified
      const filtered = country
        ? attacks.filter(a => a.target_country === country || a.target_country === 'GLOBAL')
        : attacks;

      // Cache results
      this.cache.set(cacheKey, {
        data: filtered,
        timestamp: Date.now()
      });

      return filtered;

    } catch (error) {
      logger.error('[OTX] Error fetching pulses:', error.message);

      // Return cached data if available, even if stale
      const cacheKey = `pulses_${filters.country}_${filters.limit}_${filters.modifiedSince}`;
      if (this.cache.has(cacheKey)) {
        logger.warn('[OTX] Returning stale cached data due to API error');
        return this.cache.get(cacheKey).data;
      }

      return [];
    }
  }

  /**
   * Transform OTX Pulse to standardized attack object
   */
  transformPulseToAttack(pulse, targetCountry) {
    return {
      id: `otx-${pulse.id}`,
      name: pulse.name,
      description: pulse.description || 'No description available',
      attack_type: this.detectAttackType(pulse.tags, pulse.name),
      severity: this.calculateSeverity(pulse.TLP, pulse.tags),
      source_country: this.extractSourceCountry(pulse),
      target_country: targetCountry || this.extractTargetCountry(pulse) || 'GLOBAL',
      indicators: pulse.indicator_count || 0,
      indicator_types: this.extractIndicatorTypes(pulse.indicators || []),
      first_seen: pulse.created,
      last_seen: pulse.modified,
      confidence: this.calculateConfidence(pulse),
      threat_actors: this.extractThreatActors(pulse.tags),
      mitre_techniques: this.extractMITRETechniques(pulse.references || []),
      source: {
        name: 'AlienVault OTX',
        url: `https://otx.alienvault.com/pulse/${pulse.id}`,
        confidence: 90
      },
      raw_data: {
        pulse_id: pulse.id,
        tlp: pulse.TLP,
        tags: pulse.tags,
        references: pulse.references
      }
    };
  }

  /**
   * Detect attack type from tags and pulse name
   */
  detectAttackType(tags, pulseName) {
    const allText = [...tags, pulseName].join(' ').toLowerCase();

    if (allText.includes('ransomware')) return 'ransomware';
    if (allText.includes('phish')) return 'phishing';
    if (allText.includes('apt') || allText.includes('campaign')) return 'apt_campaign';
    if (allText.includes('ddos')) return 'ddos';
    if (allText.includes('exploit') || allText.includes('vulnerability')) return 'vulnerability_exploitation';
    if (allText.includes('trojan') || allText.includes('backdoor')) return 'malware';
    if (allText.includes('scan') || allText.includes('recon')) return 'reconnaissance';
    if (allText.includes('intrusion')) return 'intrusion';

    return 'malware'; // default
  }

  /**
   * Calculate severity based on TLP and tags
   */
  calculateSeverity(tlp, tags) {
    const tagStr = tags.join(' ').toLowerCase();

    // Tag-based overrides (highest priority)
    if (tagStr.includes('critical') || tagStr.includes('ransomware')) return 'critical';
    if (tagStr.includes('high') || tagStr.includes('exploit')) return 'high';
    if (tagStr.includes('medium')) return 'medium';

    // TLP-based
    if (tlp === 'red') return 'critical';
    if (tlp === 'amber') return 'high';
    if (tlp === 'green') return 'medium';

    return 'low';
  }

  /**
   * Extract source country from indicators
   */
  extractSourceCountry(pulse) {
    // OTX doesn't provide direct source country
    // Could enhance with IP geolocation in future
    return null;
  }

  /**
   * Extract target country from tags
   */
  extractTargetCountry(pulse) {
    const tags = pulse.tags.join(' ').toLowerCase();

    // Country keyword matching
    const countryMap = {
      'italy': 'IT',
      'italia': 'IT',
      'italian': 'IT',
      'united states': 'US',
      'usa': 'US',
      'america': 'US',
      'uk': 'UK',
      'united kingdom': 'UK',
      'britain': 'UK',
      'germany': 'DE',
      'deutschland': 'DE',
      'german': 'DE',
      'france': 'FR',
      'french': 'FR',
      'spain': 'ES',
      'canada': 'CA',
      'china': 'CN',
      'russia': 'RU',
      'japan': 'JP',
      'korea': 'KR'
    };

    for (const [keyword, code] of Object.entries(countryMap)) {
      if (tags.includes(keyword)) return code;
    }

    return 'GLOBAL';
  }

  /**
   * Extract indicator types (IP, domain, hash, etc.)
   */
  extractIndicatorTypes(indicators) {
    const types = new Set();

    indicators.forEach(ind => {
      types.add(ind.type);
    });

    return Array.from(types);
  }

  /**
   * Calculate confidence score (0-100)
   */
  calculateConfidence(pulse) {
    let score = 50; // base

    // Boost for verified submitter
    if (pulse.author_name && pulse.author_name !== 'Anonymous') score += 15;

    // Boost for indicator count
    if (pulse.indicator_count > 50) score += 10;
    else if (pulse.indicator_count > 10) score += 5;

    // Boost for references
    if (pulse.references && pulse.references.length > 0) score += 10;

    // Boost for subscriber count (popular pulses)
    if (pulse.subscriber_count > 100) score += 10;
    else if (pulse.subscriber_count > 10) score += 5;

    return Math.min(score, 100);
  }

  /**
   * Extract threat actor names from tags
   */
  extractThreatActors(tags) {
    const aptPattern = /apt[\d]+/gi;
    const actors = [];

    tags.forEach(tag => {
      const matches = tag.match(aptPattern);
      if (matches) {
        actors.push(...matches.map(m => m.toUpperCase()));
      }

      // Known actor names
      const knownActors = ['lazarus', 'fancy bear', 'cozy bear', 'sandworm', 'turla', 'equation group'];
      const lowerTag = tag.toLowerCase();
      knownActors.forEach(actor => {
        if (lowerTag.includes(actor)) {
          actors.push(actor.split(' ').map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(' '));
        }
      });
    });

    return actors.length > 0 ? [...new Set(actors)] : undefined;
  }

  /**
   * Extract MITRE ATT&CK techniques from references
   */
  extractMITRETechniques(references) {
    const techniques = [];
    const mitrePattern = /T\d{4}(?:\.\d{3})?/g;

    references.forEach(ref => {
      const matches = ref.match(mitrePattern);
      if (matches) {
        techniques.push(...matches);
      }
    });

    return techniques.length > 0 ? [...new Set(techniques)] : undefined;
  }

  /**
   * Check service health
   */
  async checkHealth() {
    if (!this.apiKey) {
      return { status: 'disabled', message: 'No API key configured' };
    }

    try {
      await axios.get(`${this.baseURL}/user/me`, {
        headers: { 'X-OTX-API-KEY': this.apiKey },
        timeout: 5000
      });

      return { status: 'operational', message: 'API key valid' };
    } catch (error) {
      return { status: 'error', message: error.message };
    }
  }

  /**
   * Clear cache
   */
  clearCache() {
    this.cache.clear();
    logger.info('[OTX] Cache cleared');
  }
}

module.exports = OTXPulseService;
