const logger = require('../../utils/logger');

/**
 * NCSCC Aggregator Service
 *
 * Handles multi-source data aggregation from threat intelligence platforms:
 * - OpenCTI (indicators, vulnerabilities, attack patterns, threat actors)
 * - NIST NVD (CVE data)
 * - MISP (events)
 * - AlienVault OTX (pulses)
 * - GreyNoise (scanning activity)
 * - CISA KEV (known exploited vulnerabilities)
 *
 * @class NCSCCAggregatorService
 */
class NCSCCAggregatorService {
  /**
   * Creates an instance of NCSCCAggregatorService
   * @param {Object} dependencies - Injected dependencies
   * @param {Object} dependencies.openCTIService - OpenCTI service
   * @param {Object} dependencies.nvdService - NIST NVD service
   * @param {Object} dependencies.mispService - MISP service
   * @param {Object} dependencies.otxService - AlienVault OTX service
   * @param {Object} dependencies.otxPulseService - OTX Pulse service
   * @param {Object} dependencies.greynoiseAttackService - GreyNoise attack service
   * @param {Object} dependencies.cisaKEVAttacks - CISA KEV service
   * @param {Object} dependencies.enrichmentService - Enrichment service for data transformation
   */
  constructor({
    openCTIService,
    nvdService,
    mispService,
    otxService,
    otxPulseService,
    greynoiseAttackService,
    cisaKEVAttacks,
    enrichmentService
  }) {
    this.openCTIService = openCTIService;
    this.nvdService = nvdService;
    this.mispService = mispService;
    this.otxService = otxService;
    this.otxPulseService = otxPulseService;
    this.greynoiseAttackService = greynoiseAttackService;
    this.cisaKEVAttacks = cisaKEVAttacks;
    this.enrichmentService = enrichmentService;

    logger.info('[NCSCC-Aggregator] Initialized with data sources:');
    logger.info(`  - OpenCTI: ${this.openCTIService.isConfigured() ? 'ENABLED' : 'DISABLED'}`);
    logger.info(`  - NVD (NIST): ENABLED`);
    logger.info(`  - MISP: ${this.mispService.isConfigured() ? 'ENABLED' : 'DISABLED'}`);
    logger.info(`  - OTX: ENABLED`);
    logger.info(`  - AlienVault OTX Pulses: ENABLED`);
    logger.info(`  - GreyNoise: ENABLED`);
    logger.info(`  - CISA KEV: ENABLED`);
  }

  /**
   * Fetch all threat intelligence sources in parallel
   * @param {Object} options - Fetch options
   * @param {string} options.country - Target country filter
   * @param {string} options.timeRange - Time range filter
   * @param {boolean} options.useCache - Use cached data if available
   * @returns {Promise<Object>} Aggregated raw data from all sources
   */
  async fetchAllSources(options = {}) {
    const { country, timeRange = 'all', useCache = true } = options;
    const startTime = Date.now();

    logger.info('[NCSCC-Aggregator] Fetching data from all sources...');

    try {
      const [
        indicators,
        threatActors,
        vulnerabilities,
        attackPatterns,
        otxPulses,
        cveFeedData,
        mispEvents,
        otxPulseAttacks,
        greynoiseAttacks,
        kevAttacks
      ] = await Promise.all([
        this.openCTIService.getIndicators(100).catch(err => {
          logger.warn('[NCSCC-Aggregator] OpenCTI indicators failed:', err.message);
          return [];
        }),
        this.openCTIService.getThreatActors(50).catch(err => {
          logger.warn('[NCSCC-Aggregator] OpenCTI threat actors failed:', err.message);
          return [];
        }),
        this.openCTIService.getVulnerabilities(50).catch(err => {
          logger.warn('[NCSCC-Aggregator] OpenCTI vulnerabilities failed:', err.message);
          return [];
        }),
        this.openCTIService.getAttackPatterns(100).catch(err => {
          logger.warn('[NCSCC-Aggregator] OpenCTI attack patterns failed:', err.message);
          return [];
        }),
        this.otxService.getRecentPulses(30).catch(err => {
          logger.warn('[NCSCC-Aggregator] OTX pulses failed:', err.message);
          return [];
        }),
        this.nvdService.getRecentCVEs(7, 100).catch(err => {
          logger.warn('[NCSCC-Aggregator] NVD failed:', err.message);
          return [];
        }),
        this.mispService.isConfigured()
          ? this.mispService.getRecentEvents({ limit: 30, days: 30 }).catch(err => {
              logger.warn('[NCSCC-Aggregator] MISP failed:', err.message);
              return [];
            })
          : Promise.resolve([]),
        this.otxPulseService.getActivePulses({ limit: 100, country, useCache }).catch(err => {
          logger.warn('[NCSCC-Aggregator] OTX Pulse attacks failed:', err.message);
          return [];
        }),
        this.greynoiseAttackService.getScanningActivity({ limit: 50, country, useCache }).catch(err => {
          logger.warn('[NCSCC-Aggregator] GreyNoise attacks failed:', err.message);
          return [];
        }),
        this.cisaKEVAttacks.getActiveExploitation({ limit: 50, days: 30, useCache }).catch(err => {
          logger.warn('[NCSCC-Aggregator] CISA KEV attacks failed:', err.message);
          return [];
        })
      ]);

      const duration = Date.now() - startTime;

      logger.info(
        `[NCSCC-Aggregator] Fetched data in ${duration}ms: ` +
        `${indicators.length} indicators, ` +
        `${threatActors.length} actors, ` +
        `${vulnerabilities.length} vulns, ` +
        `${attackPatterns.length} patterns, ` +
        `${otxPulses.length} OTX pulses, ` +
        `${cveFeedData.length} NVD CVEs, ` +
        `${mispEvents.length} MISP events, ` +
        `${otxPulseAttacks.length} OTX attacks, ` +
        `${greynoiseAttacks.length} GreyNoise attacks, ` +
        `${kevAttacks.length} KEV exploits`
      );

      return {
        indicators,
        threatActors,
        vulnerabilities,
        attackPatterns,
        otxPulses,
        cveFeedData,
        mispEvents,
        otxPulseAttacks,
        greynoiseAttacks,
        kevAttacks,
        metadata: {
          fetchDuration: duration,
          fetchedAt: new Date().toISOString()
        }
      };
    } catch (error) {
      logger.error('[NCSCC-Aggregator] Error fetching sources:', error);
      throw new Error(`Failed to fetch threat intelligence sources: ${error.message}`);
    }
  }

  /**
   * Aggregate and transform data into attack records
   * @param {Object} rawData - Raw data from fetchAllSources()
   * @param {Object} options - Transformation options
   * @param {string} options.country - Target country filter
   * @param {string} options.timeRange - Time range filter
   * @returns {Promise<Array>} Array of attack records
   */
  async aggregateAttacks(rawData, options = {}) {
    const { country, timeRange = 'all' } = options;
    const attacks = [];
    const cutoffDate = this.getTimeRangeCutoff(timeRange);

    logger.info(`[NCSCC-Aggregator] Aggregating attacks with timeRange: ${timeRange} (cutoff: ${cutoffDate.toISOString()})`);

    // 1. Process OpenCTI Indicators
    for (const indicator of rawData.indicators) {
      const indicatorDate = new Date(indicator.opencti_created_at || indicator.created_at || indicator.modified);

      if (indicatorDate >= cutoffDate && (indicator.confidence || 50) >= 40) {
        const attack = await this.enrichmentService.transformIndicatorToAttack(indicator);
        if (attack) attacks.push(attack);
      }
    }

    // 2. Process vulnerabilities
    for (const vuln of rawData.vulnerabilities) {
      const vulnDate = new Date(vuln.modified || vuln.created || new Date());

      if (vulnDate >= cutoffDate && vuln.cvss_score >= 7.0) {
        const attack = this.enrichmentService.transformVulnerabilityToAttack(vuln);
        if (attack) attacks.push(attack);
      }
    }

    // 3. Process OTX pulses
    for (const pulse of rawData.otxPulses) {
      const pulseDate = new Date(pulse.modified);

      if (pulseDate >= cutoffDate && pulse.indicator_count > 0) {
        const attack = await this.enrichmentService.transformPulseToAttack(pulse);
        if (attack) attacks.push(attack);
      }
    }

    // 4. Process NVD CVEs
    for (const cve of rawData.cveFeedData) {
      const cveDate = new Date(cve.published);

      if (cveDate >= cutoffDate) {
        const attack = this.enrichmentService.transformCVEFeedToAttack(cve, country || 'Multiple');
        if (attack) attacks.push(attack);
      }
    }

    // 5. Process MISP events
    for (const event of rawData.mispEvents) {
      const eventDate = new Date(event.timestamp * 1000);

      if (eventDate >= cutoffDate) {
        const attack = this.mispService.transformEventToAttack(event, country || 'Multiple');
        if (attack) attacks.push(attack);
      }
    }

    // 6. Process AlienVault OTX Pulse Attacks
    for (const otxAttack of rawData.otxPulseAttacks) {
      const attackDate = new Date(otxAttack.last_seen || otxAttack.first_seen);

      if (attackDate >= cutoffDate) {
        attacks.push(otxAttack);
      }
    }

    // 7. Process GreyNoise Scanning Attacks
    for (const greynoiseAttack of rawData.greynoiseAttacks) {
      const attackDate = new Date(greynoiseAttack.last_seen);

      if (attackDate >= cutoffDate) {
        attacks.push(greynoiseAttack);
      }
    }

    // 8. Process CISA KEV Exploitation Attacks
    for (const kevAttack of rawData.kevAttacks) {
      const attackDate = new Date(kevAttack.first_seen || kevAttack.date_added);

      if (attackDate >= cutoffDate) {
        attacks.push(kevAttack);
      }
    }

    // 9. FALLBACK: Generate from attack patterns if no attacks found
    if (attacks.length === 0 && rawData.attackPatterns.length > 0) {
      logger.info('[NCSCC-Aggregator] No attacks found, generating from MITRE ATT&CK patterns...');

      for (const pattern of rawData.attackPatterns) {
        const patternDate = new Date(pattern.opencti_modified_at || pattern.opencti_created_at);

        if (patternDate >= cutoffDate) {
          const attack = this.enrichmentService.transformAttackPatternToAttack(pattern);
          if (attack) attacks.push(attack);
        }
      }

      logger.info(`[NCSCC-Aggregator] Generated ${attacks.length} attacks from patterns`);
    }

    // Sort by severity and timestamp
    attacks.sort((a, b) => {
      const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
      const severityDiff = severityOrder[a.severity] - severityOrder[b.severity];
      if (severityDiff !== 0) return severityDiff;
      return new Date(b.timestamp) - new Date(a.timestamp);
    });

    logger.info(`[NCSCC-Aggregator] Aggregated ${attacks.length} attacks`);

    return attacks;
  }

  /**
   * Fetch APT groups from OpenCTI
   * @param {number} limit - Maximum number of results
   * @returns {Promise<Array>} Array of APT groups
   */
  async fetchAPTGroups(limit = 100) {
    try {
      const intrusionSets = await this.openCTIService.getThreatActors(limit);

      const attackPatterns = await this.openCTIService.getAttackPatterns(100).catch(err => {
        logger.warn('[NCSCC-Aggregator] Attack patterns fetch failed:', err.message);
        return [];
      });

      const aptGroups = intrusionSets.map(actor => {
        const sophistication = this.enrichmentService.determineSophistication(actor);
        const activity = this.enrichmentService.determineActivityLevel(actor);

        return {
          id: actor.id,
          name: actor.name,
          aliases: actor.aliases || [],
          description: actor.description,
          sophistication,
          activity,
          resource_level: actor.resource_level || 'unknown',
          primary_motivation: actor.primary_motivation || 'unknown',
          goals: actor.goals || [],
          first_seen: actor.first_seen,
          last_seen: actor.last_seen,
          targeted_countries: this.enrichmentService.extractTargetedCountries(actor),
          targeted_sectors: this.enrichmentService.extractTargetedSectors(actor),
          known_tools: [],
          known_malware: [],
          attack_patterns: [],
          campaigns_count: 0,
          confidence: this.enrichmentService.calculateConfidence(actor),
          source: 'OpenCTI',
          created: actor.created,
          modified: actor.modified
        };
      });

      logger.info(`[NCSCC-Aggregator] Fetched ${aptGroups.length} APT groups`);

      return aptGroups;
    } catch (error) {
      logger.error('[NCSCC-Aggregator] Error fetching APT groups:', error);
      throw error;
    }
  }

  /**
   * Fetch attack patterns from OpenCTI
   * @param {number} limit - Maximum number of results
   * @returns {Promise<Array>} Array of attack patterns
   */
  async fetchAttackPatterns(limit = 100) {
    try {
      const [attackPatterns, indicators, reports] = await Promise.all([
        this.openCTIService.getAttackPatterns(limit).catch(err => {
          logger.warn('[NCSCC-Aggregator] Attack patterns failed:', err.message);
          return [];
        }),
        this.openCTIService.getIndicators(100).catch(err => {
          logger.warn('[NCSCC-Aggregator] Indicators failed:', err.message);
          return [];
        }),
        this.openCTIService.getReports(50).catch(err => {
          logger.warn('[NCSCC-Aggregator] Reports failed:', err.message);
          return [];
        })
      ]);

      const attacks = [];

      // Process MITRE ATT&CK patterns
      for (const pattern of attackPatterns) {
        attacks.push({
          id: pattern.opencti_id,
          attack_id: pattern.mitre_id || pattern.opencti_id,
          name: pattern.name,
          description: pattern.description,
          type: 'attack_pattern',
          mitre_id: pattern.mitre_id,
          platforms: pattern.platforms || [],
          detection_methods: pattern.detection_methods,
          kill_chain_phases: pattern.kill_chain_phases || [],
          severity: this.enrichmentService.determinePatternSeverity(pattern),
          status: 'active',
          first_observed: pattern.opencti_created_at,
          last_observed: pattern.opencti_modified_at,
          source: 'OpenCTI - MITRE ATT&CK',
          confidence: 80
        });
      }

      // Process threat indicators
      for (const indicator of indicators.slice(0, 30)) {
        if (indicator.detection_enabled && indicator.confidence >= 60) {
          attacks.push({
            id: indicator.opencti_id,
            attack_id: indicator.standard_id,
            name: indicator.name || 'Detected threat activity',
            description: indicator.description || 'Malicious indicator detected',
            type: 'indicator',
            indicator_types: indicator.indicator_types,
            pattern: indicator.pattern,
            pattern_type: indicator.pattern_type,
            severity: this.enrichmentService.mapConfidenceToSeverity(indicator.confidence),
            status: indicator.valid_until && new Date(indicator.valid_until) < new Date() ? 'expired' : 'active',
            first_observed: indicator.valid_from || indicator.opencti_created_at,
            last_observed: indicator.valid_until || indicator.opencti_modified_at,
            source: 'OpenCTI - Indicators',
            confidence: indicator.confidence
          });
        }
      }

      // Process reports as campaigns
      for (const report of reports.slice(0, 20)) {
        attacks.push({
          id: report.opencti_id,
          attack_id: report.standard_id,
          name: report.name,
          description: report.description,
          type: 'campaign',
          report_types: report.report_types,
          severity: this.enrichmentService.mapConfidenceToSeverity(report.confidence),
          status: 'active',
          first_observed: report.published || report.opencti_created_at,
          last_observed: report.opencti_modified_at,
          source: 'OpenCTI - Reports',
          confidence: report.confidence
        });
      }

      attacks.sort((a, b) => {
        const dateA = new Date(a.last_observed);
        const dateB = new Date(b.last_observed);
        return dateB - dateA;
      });

      logger.info(`[NCSCC-Aggregator] Fetched ${attacks.length} attack patterns`);

      return attacks;
    } catch (error) {
      logger.error('[NCSCC-Aggregator] Error fetching attack patterns:', error);
      throw error;
    }
  }

  /**
   * Get time cutoff date based on range
   * @param {string} timeRange - Time range (1h, 24h, 7d, 30d, 90d, 1y, all)
   * @returns {Date} Cutoff date
   */
  getTimeRangeCutoff(timeRange) {
    const now = Date.now();

    switch (timeRange) {
      case '1h':
        return new Date(now - 1 * 60 * 60 * 1000);
      case '24h':
        return new Date(now - 24 * 60 * 60 * 1000);
      case '7d':
        return new Date(now - 7 * 24 * 60 * 60 * 1000);
      case '30d':
        return new Date(now - 30 * 24 * 60 * 60 * 1000);
      case '90d':
        return new Date(now - 90 * 24 * 60 * 60 * 1000);
      case '1y':
        return new Date(now - 365 * 24 * 60 * 60 * 1000);
      case 'all':
        return new Date('2000-01-01');
      default:
        logger.warn(`[NCSCC-Aggregator] Invalid timeRange '${timeRange}', defaulting to 7d`);
        return new Date(now - 7 * 24 * 60 * 60 * 1000);
    }
  }

  /**
   * Get service health status
   * @returns {Object} Health status of all data sources
   */
  getHealthStatus() {
    return {
      openCTI: this.openCTIService.isConfigured(),
      nvd: true,
      misp: this.mispService.isConfigured()
    };
  }
}

module.exports = NCSCCAggregatorService;
