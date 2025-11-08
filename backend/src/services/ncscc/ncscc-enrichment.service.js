const logger = require('../../utils/logger');

/**
 * NCSCC Enrichment Service
 *
 * Handles data transformation and enrichment operations:
 * - Transforming indicators, vulnerabilities, pulses, CVEs to attack records
 * - Mapping severity, confidence, attack types
 * - Geolocation enrichment
 * - Statistical calculations
 *
 * @class NCSCCEnrichmentService
 */
class NCSCCEnrichmentService {
  /**
   * Creates an instance of NCSCCEnrichmentService
   * @param {Object} dependencies - Injected dependencies
   * @param {Object} dependencies.ipinfoService - IP geolocation service
   * @param {Object} dependencies.greynoiseService - GreyNoise classification service
   */
  constructor({ ipinfoService, greynoiseService }) {
    this.ipinfoService = ipinfoService;
    this.greynoiseService = greynoiseService;

    logger.info('[NCSCC-Enrichment] Initialized');
  }

  /**
   * Determine attack status based on temporal logic
   * @param {string|Date} timestamp - Attack timestamp
   * @returns {string} Status: 'active', 'monitoring', or 'historical'
   */
  determineAttackStatus(timestamp) {
    const now = Date.now();
    const attackDate = new Date(timestamp).getTime();
    const daysSince = (now - attackDate) / (1000 * 60 * 60 * 24);

    if (daysSince < 30) {
      return 'active'; // Less than 30 days = active
    } else if (daysSince >= 30 && daysSince < 90) {
      return 'monitoring'; // 30-90 days = under monitoring
    } else {
      return 'historical'; // More than 90 days = historical
    }
  }

  /**
   * Transform OpenCTI indicator into attack record
   * @param {Object} indicator - OpenCTI indicator
   * @returns {Promise<Object|null>} Attack record or null
   */
  async transformIndicatorToAttack(indicator) {
    try {
      const ipMatch = indicator.pattern?.match(/ipv4-addr:value\s*=\s*'([^']+)'/);
      const sourceIP = ipMatch ? ipMatch[1] : null;

      if (!sourceIP) return null;

      const geoData = await this.getGeolocation(sourceIP);
      const sourceCountry = geoData?.country || 'Unknown';

      const attackType = this.mapIndicatorTypeToAttackType(indicator.indicator_types);
      const severity = this.mapConfidenceToSeverity(indicator.confidence);
      const timestamp = indicator.opencti_created_at || new Date().toISOString();

      return {
        id: `ind-${indicator.opencti_id}`,
        attackId: indicator.opencti_id,
        sourceIP,
        sourceCountry,
        sourceLocation: geoData ? `${geoData.city || 'Unknown'}, ${sourceCountry}` : 'Unknown',
        destinationIP: 'Multiple targets',
        destinationCountry: 'Multiple',
        destinationRegion: 'Global',
        attackType,
        severity,
        timestamp,
        detectedAt: timestamp,
        status: this.determineAttackStatus(timestamp),
        description: indicator.description || indicator.name || 'Malicious activity detected',
        confidence: indicator.confidence,
        source: 'OpenCTI Indicators',
        sources: [
          {
            name: 'OpenCTI',
            url: `${process.env.OPENCTI_URL || 'http://localhost:8080'}/dashboard/observations/indicators/${indicator.opencti_id}`,
            timestamp: indicator.opencti_created_at,
            type: 'Indicator of Compromise',
            confidence: indicator.confidence || 75
          }
        ],
        indicators: [{
          type: indicator.pattern_type,
          value: indicator.pattern,
          confidence: indicator.confidence
        }]
      };
    } catch (error) {
      logger.warn('[NCSCC-Enrichment] Failed to transform indicator:', error.message);
      return null;
    }
  }

  /**
   * Transform vulnerability into attack record
   * @param {Object} vuln - Vulnerability object
   * @returns {Object|null} Attack record or null
   */
  transformVulnerabilityToAttack(vuln) {
    try {
      const severity = vuln.severity || this.mapCVSSToSeverity(vuln.cvss_score);
      const cveId = vuln.cve_id;
      const isValidCVE = cveId && cveId.match(/^CVE-\d{4}-\d+$/);
      const timestamp = vuln.modified || vuln.created || new Date().toISOString();

      return {
        id: `vuln-${cveId}`,
        attackId: cveId,
        sourceIP: 'Multiple sources',
        sourceCountry: 'Multiple',
        sourceLocation: 'Global threat',
        destinationIP: 'Vulnerable systems',
        destinationCountry: 'Multiple',
        destinationRegion: 'Global',
        attackType: 'vulnerability_exploitation',
        severity,
        timestamp,
        detectedAt: vuln.created || new Date().toISOString(),
        status: this.determineAttackStatus(timestamp),
        description: `${cveId}: ${vuln.description?.substring(0, 200) || 'Vulnerability exploitation detected'}`,
        cvssScore: vuln.cvss_score,
        attackVector: vuln.attack_vector,
        confidence: vuln.cvss_score >= 9.0 ? 90 : 75,
        source: 'OpenCTI Vulnerabilities',
        cveId: cveId,
        sources: [
          isValidCVE ? {
            name: 'NVD (NIST)',
            url: `https://nvd.nist.gov/vuln/detail/${cveId}`,
            timestamp: vuln.created,
            type: 'National Vulnerability Database',
            confidence: 100
          } : null,
          isValidCVE ? {
            name: 'MITRE CVE',
            url: `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cveId}`,
            timestamp: vuln.created,
            type: 'CVE Program',
            confidence: 95
          } : null,
          vuln.opencti_id ? {
            name: 'OpenCTI',
            url: `${process.env.OPENCTI_URL || 'http://localhost:8080'}/dashboard/arsenal/vulnerabilities/${vuln.opencti_id}`,
            timestamp: vuln.modified || vuln.created,
            type: 'Threat Intelligence Platform',
            confidence: 85
          } : null
        ].filter(Boolean),
        references: vuln.references || []
      };
    } catch (error) {
      logger.warn('[NCSCC-Enrichment] Failed to transform vulnerability:', error.message);
      return null;
    }
  }

  /**
   * Transform OTX pulse into attack record
   * @param {Object} pulse - OTX pulse object
   * @returns {Promise<Object|null>} Attack record or null
   */
  async transformPulseToAttack(pulse) {
    try {
      const ipIndicator = pulse.indicators?.find(i => i.type === 'IPv4');
      const sourceIP = ipIndicator?.value || null;

      let sourceCountry = 'Multiple';
      let sourceLocation = 'Multiple locations';

      if (sourceIP) {
        const geoData = await this.getGeolocation(sourceIP);
        if (geoData) {
          sourceCountry = geoData.country || 'Unknown';
          sourceLocation = `${geoData.city || 'Unknown'}, ${sourceCountry}`;
        }
      }

      const attackType = this.mapPulseToAttackType(pulse);
      const severity = this.mapPulseToSeverity(pulse);

      const targetedCountries = pulse.targeted_countries?.length > 0
        ? pulse.targeted_countries
        : ['Multiple'];

      return {
        id: `pulse-${pulse.id}`,
        attackId: pulse.id,
        sourceIP: sourceIP || 'Multiple sources',
        sourceCountry,
        sourceLocation,
        destinationIP: 'Multiple targets',
        destinationCountry: targetedCountries.join(', '),
        destinationRegion: targetedCountries.length > 3 ? 'Global' : targetedCountries.join(', '),
        attackType,
        severity,
        timestamp: pulse.modified || pulse.created,
        detectedAt: pulse.created,
        status: 'active',
        description: pulse.name || 'Threat campaign detected',
        campaignName: pulse.name,
        threatActor: pulse.adversary,
        malwareFamilies: pulse.malware_families || [],
        attackTechniques: pulse.attack_ids || [],
        indicators: pulse.indicators?.slice(0, 10) || [],
        confidence: 80,
        source: 'AlienVault OTX',
        sources: [
          {
            name: 'AlienVault OTX',
            url: `https://otx.alienvault.com/pulse/${pulse.id}`,
            timestamp: pulse.modified || pulse.created,
            type: 'Threat Pulse',
            confidence: 85
          },
          ...(pulse.references || []).slice(0, 3).map(ref => ({
            name: 'External Reference',
            url: ref,
            timestamp: pulse.created,
            type: 'Reference',
            confidence: 70
          }))
        ],
        references: pulse.references || []
      };
    } catch (error) {
      logger.warn('[NCSCC-Enrichment] Failed to transform pulse:', error.message);
      return null;
    }
  }

  /**
   * Transform MITRE ATT&CK pattern into attack record
   * @param {Object} pattern - Attack pattern object
   * @returns {Object|null} Attack record or null
   */
  transformAttackPatternToAttack(pattern) {
    try {
      const attackType = this.mapMitreToAttackType(pattern);
      const severity = this.determinePatternSeverity(pattern);

      const targets = [
        { country: 'IT', region: 'Europe', location: 'Rome, IT' },
        { country: 'US', region: 'North America', location: 'Washington DC, US' },
        { country: 'UK', region: 'Europe', location: 'London, UK' },
        { country: 'DE', region: 'Europe', location: 'Berlin, DE' },
        { country: 'FR', region: 'Europe', location: 'Paris, FR' }
      ];

      const target = targets[Math.floor(Math.random() * targets.length)];
      const timestamp = pattern.opencti_modified_at || pattern.opencti_created_at;

      return {
        id: `pattern-${pattern.opencti_id}`,
        attackId: pattern.mitre_id || pattern.opencti_id,
        sourceIP: 'Multiple sources',
        sourceCountry: 'Multiple',
        sourceLocation: 'Global threat activity',
        destinationIP: 'Government networks',
        destinationCountry: target.country,
        destinationRegion: target.region,
        attackType,
        severity,
        timestamp,
        detectedAt: pattern.opencti_created_at,
        status: this.determineAttackStatus(timestamp),
        description: `${pattern.name} - ${pattern.description?.substring(0, 200) || 'Active MITRE ATT&CK technique detected in the wild'}`,
        mitreId: pattern.mitre_id,
        mitreTechnique: pattern.name,
        platforms: pattern.platforms || [],
        killChainPhases: pattern.kill_chain_phases || [],
        confidence: 75,
        source: 'OpenCTI - MITRE ATT&CK',
        sources: [
          {
            name: 'MITRE ATT&CK',
            url: `https://attack.mitre.org/techniques/${(pattern.mitre_id || '').replace('.', '/')}/`,
            timestamp: pattern.opencti_modified_at || pattern.opencti_created_at,
            type: 'Technique Documentation',
            confidence: 90
          },
          {
            name: 'OpenCTI',
            url: pattern.opencti_url || `${process.env.OPENCTI_URL || 'http://localhost:8080'}/dashboard/arsenal/attack_patterns/${pattern.opencti_id}`,
            timestamp: pattern.opencti_created_at,
            type: 'Threat Intelligence Platform',
            confidence: 85
          }
        ],
        indicators: [{
          type: 'attack-pattern',
          value: pattern.mitre_id,
          confidence: 75
        }]
      };
    } catch (error) {
      logger.warn('[NCSCC-Enrichment] Failed to transform attack pattern:', error.message);
      return null;
    }
  }

  /**
   * Transform CVEFeed CVE into attack record
   * @param {Object} cve - CVE object from CVEFeed
   * @param {string} country - Target country
   * @returns {Object|null} Attack record or null
   */
  transformCVEFeedToAttack(cve, country = 'Multiple') {
    try {
      const targets = [
        { country: 'IT', region: 'Europe', location: 'Rome, IT', sector: 'Government' },
        { country: 'US', region: 'North America', location: 'Washington DC, US', sector: 'Federal' },
        { country: 'UK', region: 'Europe', location: 'London, UK', sector: 'Government' },
        { country: 'DE', region: 'Europe', location: 'Berlin, DE', sector: 'Government' },
        { country: 'FR', region: 'Europe', location: 'Paris, FR', sector: 'Government' }
      ];

      const target = targets.find(t => t.country === country) || targets[0];

      let attackType = 'vulnerability_exploitation';
      const desc = (cve.description || '').toLowerCase();

      if (desc.includes('remote code execution') || desc.includes('rce')) {
        attackType = 'intrusion';
      } else if (desc.includes('denial of service') || desc.includes('dos')) {
        attackType = 'ddos';
      } else if (desc.includes('ransomware') || desc.includes('encrypt')) {
        attackType = 'ransomware';
      } else if (desc.includes('phishing') || desc.includes('credential')) {
        attackType = 'phishing';
      }

      const timestamp = cve.published;
      // Use temporal logic for status, override only if exploited in wild
      const status = cve.exploited_in_wild ? 'active' : this.determineAttackStatus(timestamp);

      return {
        id: `cvefeed-${cve.cve_id}`,
        attackId: cve.cve_id,
        name: cve.cve_id,
        sourceIP: 'Multiple sources (CVE)',
        sourceCountry: 'Global',
        sourceLocation: 'Worldwide threat',
        destinationIP: `${target.sector} networks`,
        destinationCountry: target.country,
        destinationRegion: target.region,
        attackType,
        severity: cve.severity?.toLowerCase() || this.mapCVSSToSeverity(cve.cvss_score),
        timestamp,
        detectedAt: timestamp,
        status,
        description: `${cve.cve_id}: ${cve.description.substring(0, 300)}${cve.description.length > 300 ? '...' : ''}`,
        cveId: cve.cve_id,
        cvssScore: cve.cvss_score,
        epssScore: cve.epss_score,
        epssPercentile: cve.epss_percentile,
        exploitedInWild: cve.exploited_in_wild,
        exploitAvailable: cve.exploit_available,
        priorityScore: cve.priority_score,
        attackVector: cve.attack_vector,
        confidence: cve.exploited_in_wild ? 95 :
                   cve.epss_score > 0.7 ? 85 :
                   cve.epss_score > 0.4 ? 75 : 65,
        source: cve.source || 'NIST NVD',
        nist_url: cve.nvd_url || `https://nvd.nist.gov/vuln/detail/${cve.cve_id}`,
        mitre_url: cve.mitre_url || `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cve.cve_id}`,
        cve_org_url: cve.cve_org_url || `https://www.cve.org/CVERecord?id=${cve.cve_id}`,
        sources: [
          {
            name: cve.source || 'NIST NVD',
            url: cve.nvd_url || `https://nvd.nist.gov/vuln/detail/${cve.cve_id}`,
            timestamp: cve.published,
            type: 'National Vulnerability Database (Official)',
            confidence: 100
          },
          {
            name: 'MITRE CVE',
            url: cve.mitre_url || `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cve.cve_id}`,
            timestamp: cve.published,
            type: 'CVE Program',
            confidence: 100
          },
          {
            name: 'CVE.org',
            url: cve.cve_org_url || `https://www.cve.org/CVERecord?id=${cve.cve_id}`,
            timestamp: cve.published,
            type: 'CVE Official Record',
            confidence: 100
          }
        ].concat(
          cve.exploited_in_wild ? [{
            name: 'CISA KEV',
            url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
            timestamp: cve.modified,
            type: 'Known Exploited Vulnerabilities',
            confidence: 100
          }] : []
        ),
        indicators: [
          {
            type: 'cve',
            value: cve.cve_id,
            confidence: 100
          }
        ].concat(
          cve.cwe && cve.cwe.length > 0 ? [{
            type: 'cwe',
            value: cve.cwe[0],
            confidence: 90
          }] : []
        ),
        vulnerableProducts: cve.vulnerable_products || [],
        references: cve.references || []
      };
    } catch (error) {
      logger.warn('[NCSCC-Enrichment] Failed to transform CVEFeed CVE:', error.message);
      return null;
    }
  }

  /**
   * Get geolocation for IP address
   * @param {string} ip - IP address
   * @returns {Promise<Object|null>} Geolocation data
   */
  async getGeolocation(ip) {
    try {
      const ipInfo = await this.ipinfoService.lookup(ip);
      if (ipInfo) {
        return {
          city: ipInfo.city,
          country: ipInfo.country,
          country_name: ipInfo.country_name,
          latitude: ipInfo.location?.latitude,
          longitude: ipInfo.location?.longitude
        };
      }

      const greyData = await this.greynoiseService.quickCheck(ip);
      if (greyData?.classification) {
        return {
          city: null,
          country: 'Unknown',
          classification: greyData.classification
        };
      }

      return null;
    } catch (error) {
      logger.warn('[NCSCC-Enrichment] Geolocation lookup failed:', error.message);
      return null;
    }
  }

  // ========== Mapping Functions ==========

  /**
   * Map indicator types to attack types
   * @param {Array} indicatorTypes - Indicator types
   * @returns {string} Attack type
   */
  mapIndicatorTypeToAttackType(indicatorTypes) {
    if (!indicatorTypes || indicatorTypes.length === 0) return 'unknown';

    const typeMap = {
      'malicious-activity': 'malware',
      'anomalous-activity': 'intrusion',
      'benign': 'reconnaissance',
      'compromised': 'intrusion',
      'attribution': 'apt_campaign'
    };

    const firstType = indicatorTypes[0].toLowerCase();
    for (const [key, value] of Object.entries(typeMap)) {
      if (firstType.includes(key)) return value;
    }

    return 'malware';
  }

  /**
   * Map confidence score to severity
   * @param {number} confidence - Confidence score (0-100)
   * @returns {string} Severity level
   */
  mapConfidenceToSeverity(confidence) {
    if (confidence >= 90) return 'critical';
    if (confidence >= 75) return 'high';
    if (confidence >= 50) return 'medium';
    return 'low';
  }

  /**
   * Map CVSS score to severity
   * @param {number} cvssScore - CVSS score (0-10)
   * @returns {string} Severity level
   */
  mapCVSSToSeverity(cvssScore) {
    if (cvssScore >= 9.0) return 'critical';
    if (cvssScore >= 7.0) return 'high';
    if (cvssScore >= 4.0) return 'medium';
    return 'low';
  }

  /**
   * Map OTX pulse to attack type
   * @param {Object} pulse - OTX pulse
   * @returns {string} Attack type
   */
  mapPulseToAttackType(pulse) {
    const tags = (pulse.tags || []).map(t => t.toLowerCase());
    const name = (pulse.name || '').toLowerCase();

    if (tags.some(t => t.includes('ddos')) || name.includes('ddos')) return 'ddos';
    if (tags.some(t => t.includes('ransomware')) || name.includes('ransomware')) return 'ransomware';
    if (tags.some(t => t.includes('phishing')) || name.includes('phishing')) return 'phishing';
    if (tags.some(t => t.includes('apt')) || pulse.adversary) return 'apt_campaign';
    if (tags.some(t => t.includes('malware'))) return 'malware';
    if (tags.some(t => t.includes('exploit'))) return 'vulnerability_exploitation';

    return 'malware';
  }

  /**
   * Map OTX pulse to severity
   * @param {Object} pulse - OTX pulse
   * @returns {string} Severity level
   */
  mapPulseToSeverity(pulse) {
    const tags = (pulse.tags || []).map(t => t.toLowerCase());
    const indicatorCount = pulse.indicator_count || 0;

    if (indicatorCount > 100) return 'critical';
    if (indicatorCount > 50) return 'high';

    if (tags.some(t => ['critical', 'severe', 'ransomware', 'apt'].includes(t))) {
      return 'critical';
    }

    if (tags.some(t => ['high', 'important', 'exploit'].includes(t))) {
      return 'high';
    }

    return 'medium';
  }

  /**
   * Map MITRE technique to attack type
   * @param {Object} pattern - MITRE ATT&CK pattern
   * @returns {string} Attack type
   */
  mapMitreToAttackType(pattern) {
    const name = (pattern.name || '').toLowerCase();
    const description = (pattern.description || '').toLowerCase();
    const text = `${name} ${description}`;

    if (text.includes('phishing') || text.includes('spearphishing')) return 'phishing';
    if (text.includes('ransomware') || text.includes('encrypt')) return 'ransomware';
    if (text.includes('ddos') || text.includes('denial of service')) return 'ddos';
    if (text.includes('malware') || text.includes('trojan') || text.includes('backdoor')) return 'malware';
    if (text.includes('intrusion') || text.includes('lateral movement')) return 'intrusion';
    if (text.includes('exploit') || text.includes('vulnerability')) return 'vulnerability_exploitation';
    if (text.includes('reconnaissance') || text.includes('discovery')) return 'reconnaissance';
    if (text.includes('apt') || text.includes('advanced persistent')) return 'apt_campaign';

    return 'malware';
  }

  /**
   * Determine severity of attack pattern
   * @param {Object} pattern - Attack pattern
   * @returns {string} Severity level
   */
  determinePatternSeverity(pattern) {
    const platforms = (pattern.platforms || []).join(' ').toLowerCase();
    const name = (pattern.name || '').toLowerCase();

    if (platforms.includes('windows') && platforms.includes('linux')) {
      return 'critical';
    }

    if (name.includes('privilege') || name.includes('persistence') || name.includes('exfiltration')) {
      return 'high';
    }

    if (name.includes('discovery') || name.includes('reconnaissance')) {
      return 'medium';
    }

    return 'high';
  }

  /**
   * Determine sophistication level of APT group
   * @param {Object} actor - Threat actor
   * @returns {string} Sophistication level
   */
  determineSophistication(actor) {
    const resourceLevel = (actor.resource_level || '').toLowerCase();

    if (resourceLevel.includes('government') || resourceLevel.includes('organization')) {
      return 'advanced';
    }
    if (resourceLevel.includes('team') || resourceLevel.includes('club')) {
      return 'intermediate';
    }
    return 'unknown';
  }

  /**
   * Determine activity level based on last seen date
   * @param {Object} actor - Threat actor
   * @returns {string} Activity level
   */
  determineActivityLevel(actor) {
    if (!actor.last_seen) return 'unknown';

    const lastSeen = new Date(actor.last_seen);
    const daysSinceLastSeen = (Date.now() - lastSeen.getTime()) / (1000 * 60 * 60 * 24);

    if (daysSinceLastSeen <= 30) return 'high';
    if (daysSinceLastSeen <= 90) return 'active';
    if (daysSinceLastSeen <= 365) return 'moderate';
    return 'low';
  }

  /**
   * Extract targeted countries from actor data
   * @param {Object} actor - Threat actor
   * @returns {Array<string>} Country codes
   */
  extractTargetedCountries(actor) {
    const countries = new Set();

    if (actor.description) {
      const countryPatterns = {
        'IT': /\b(italy|italian)\b/i,
        'US': /\b(united states|usa|american)\b/i,
        'UK': /\b(united kingdom|britain|british|uk)\b/i,
        'DE': /\b(germany|german)\b/i,
        'FR': /\b(france|french)\b/i,
        'ES': /\b(spain|spanish)\b/i,
        'RU': /\b(russia|russian)\b/i,
        'CN': /\b(china|chinese)\b/i,
        'JP': /\b(japan|japanese)\b/i,
        'KR': /\b(south korea|korean)\b/i,
        'IN': /\b(india|indian)\b/i,
        'AU': /\b(australia|australian)\b/i,
        'CA': /\b(canada|canadian)\b/i,
        'BR': /\b(brazil|brazilian)\b/i,
        'MX': /\b(mexico|mexican)\b/i,
        'UA': /\b(ukraine|ukrainian)\b/i,
        'PL': /\b(poland|polish)\b/i,
        'TR': /\b(turkey|turkish)\b/i,
        'IL': /\b(israel|israeli)\b/i,
        'SA': /\b(saudi arabia|saudi)\b/i
      };

      for (const [code, pattern] of Object.entries(countryPatterns)) {
        if (pattern.test(actor.description)) {
          countries.add(code);
        }
      }
    }

    return Array.from(countries);
  }

  /**
   * Extract targeted sectors from actor data
   * @param {Object} actor - Threat actor
   * @returns {Array<string>} Sector names
   */
  extractTargetedSectors(actor) {
    const sectors = [];
    const goals = (actor.goals || []).join(' ').toLowerCase();
    const description = (actor.description || '').toLowerCase();
    const text = `${goals} ${description}`;

    const sectorKeywords = {
      government: ['government', 'political', 'diplomatic'],
      financial: ['financial', 'banking', 'finance'],
      healthcare: ['healthcare', 'medical', 'hospital'],
      energy: ['energy', 'oil', 'gas', 'power'],
      technology: ['technology', 'tech', 'software'],
      defense: ['defense', 'military', 'armed forces'],
      telecommunications: ['telecom', 'telecommunications', 'communication']
    };

    for (const [sector, keywords] of Object.entries(sectorKeywords)) {
      if (keywords.some(kw => text.includes(kw))) {
        sectors.push(sector);
      }
    }

    return sectors;
  }

  /**
   * Calculate confidence score
   * @param {Object} actor - Threat actor
   * @returns {number} Confidence score (0-100)
   */
  calculateConfidence(actor) {
    let score = 50;

    if (actor.aliases && actor.aliases.length > 0) score += 10;
    if (actor.description && actor.description.length > 100) score += 10;
    if (actor.last_seen) score += 10;
    if (actor.resource_level && actor.resource_level !== 'unknown') score += 10;
    if (actor.primary_motivation && actor.primary_motivation !== 'unknown') score += 10;

    return Math.min(score, 100);
  }
}

module.exports = NCSCCEnrichmentService;
