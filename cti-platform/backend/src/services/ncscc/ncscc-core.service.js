const logger = require('../../utils/logger');

/**
 * NCSCC Core Service (Orchestrator)
 *
 * Main orchestrator for National Cyber Security Command Center operations.
 * Coordinates between aggregator, enrichment, and cache services.
 * Provides high-level API for threat intelligence queries.
 *
 * @class NCSCCCoreService
 */
class NCSCCCoreService {
  /**
   * Creates an instance of NCSCCCoreService with dependency injection
   * @param {Object} dependencies - Injected dependencies
   * @param {Object} dependencies.aggregatorService - Data aggregation service
   * @param {Object} dependencies.enrichmentService - Data enrichment service
   * @param {Object} dependencies.cacheService - Cache management service
   * @param {Object} dependencies.openCTIService - OpenCTI service (for direct queries)
   */
  constructor({ aggregatorService, enrichmentService, cacheService, openCTIService }) {
    this.aggregatorService = aggregatorService;
    this.enrichmentService = enrichmentService;
    this.cacheService = cacheService;
    this.openCTIService = openCTIService;

    logger.info('[NCSCC-Core] Orchestrator initialized');
  }

  /**
   * Get active cyber attacks
   * @param {Object} options - Query options
   * @param {string} options.severity - Filter by severity (critical, high, medium, low)
   * @param {string} options.attackType - Filter by type (ddos, malware, intrusion, etc.)
   * @param {string} options.country - Filter by destination country (ISO 2-letter code)
   * @param {number} options.limit - Maximum number of results (default: 50)
   * @param {boolean} options.useCache - Use cached data if available (default: true)
   * @param {string} options.timeRange - Time range filter: 1h, 24h, 7d, 30d, 90d, 1y, all (default: all)
   * @returns {Promise<Object>} Active attacks data
   */
  async getActiveAttacks(options = {}) {
    const {
      severity = null,
      attackType = null,
      country = null,
      limit = 50,
      useCache = true,
      timeRange = 'all'
    } = options;

    // Check cache
    if (useCache) {
      const cached = this.cacheService.getActiveAttacks();
      if (cached) {
        logger.info(`[NCSCC-Core] Returning cached active attacks (timeRange: ${timeRange})`);
        return this.filterAndLimitAttacks(cached, { severity, attackType, country, limit, timeRange });
      }
    }

    logger.info(`[NCSCC-Core] Fetching fresh active attack data (timeRange: ${timeRange})...`);
    const startTime = Date.now();

    try {
      // Fetch all sources via aggregator
      const rawData = await this.aggregatorService.fetchAllSources({ country, timeRange, useCache });

      // Aggregate and transform into attack records
      const attacks = await this.aggregatorService.aggregateAttacks(rawData, { country, timeRange });

      // Cache the results
      const cacheData = {
        attacks,
        totalCount: attacks.length,
        lastUpdate: new Date().toISOString()
      };
      this.cacheService.setActiveAttacks(cacheData);

      const duration = Date.now() - startTime;
      logger.info(`[NCSCC-Core] Fetched ${attacks.length} active attacks in ${duration}ms (timeRange: ${timeRange})`);

      // Return filtered results
      return this.filterAndLimitAttacks(cacheData, { severity, attackType, country, limit, timeRange });

    } catch (error) {
      logger.error('[NCSCC-Core] Error fetching active attacks:', error);
      throw new Error(`Failed to fetch active attacks: ${error.message}`);
    }
  }

  /**
   * Get APT (Advanced Persistent Threat) groups
   * @param {Object} options - Query options
   * @param {number} options.limit - Maximum results (default: 50)
   * @param {string} options.country - Filter by target country
   * @param {string} options.sector - Filter by target sector
   * @param {boolean} options.useCache - Use cached data (default: true)
   * @returns {Promise<Object>} APT groups data
   */
  async getAPTGroups(options = {}) {
    const {
      limit = 50,
      country = null,
      sector = null,
      useCache = true
    } = options;

    // Check cache
    if (useCache) {
      const cached = this.cacheService.getAPTGroups();
      if (cached) {
        logger.info('[NCSCC-Core] Returning cached APT groups');
        return this.filterAPTGroups(cached, { country, sector, limit });
      }
    }

    logger.info('[NCSCC-Core] Fetching fresh APT groups data...');
    const startTime = Date.now();

    try {
      const aptGroups = await this.aggregatorService.fetchAPTGroups(100);

      // Cache the results
      const cacheData = {
        groups: aptGroups,
        totalCount: aptGroups.length,
        lastUpdate: new Date().toISOString()
      };
      this.cacheService.setAPTGroups(cacheData);

      const duration = Date.now() - startTime;
      logger.info(`[NCSCC-Core] Fetched ${aptGroups.length} APT groups in ${duration}ms`);

      return this.filterAPTGroups(cacheData, { country, sector, limit });

    } catch (error) {
      logger.error('[NCSCC-Core] Error fetching APT groups:', error);
      throw new Error(`Failed to fetch APT groups: ${error.message}`);
    }
  }

  /**
   * Get attack patterns and campaigns
   * @param {Object} options - Query options
   * @param {number} options.limit - Maximum results (default: 50)
   * @param {string} options.type - Filter by attack type
   * @param {string} options.country - Filter by target country
   * @param {boolean} options.useCache - Use cached data (default: true)
   * @returns {Promise<Object>} Attack patterns data
   */
  async getAttacks(options = {}) {
    const {
      limit = 50,
      type = null,
      country = null,
      useCache = true
    } = options;

    // Check cache
    if (useCache) {
      const cached = this.cacheService.getAttackPatterns();
      if (cached) {
        logger.info('[NCSCC-Core] Returning cached attack patterns');
        return this.filterAttacks(cached, { type, country, limit });
      }
    }

    logger.info('[NCSCC-Core] Fetching fresh attack patterns data...');
    const startTime = Date.now();

    try {
      const attacks = await this.aggregatorService.fetchAttackPatterns(100);

      // Cache the results
      const cacheData = {
        attacks,
        totalCount: attacks.length,
        lastUpdate: new Date().toISOString()
      };
      this.cacheService.setAttackPatterns(cacheData);

      const duration = Date.now() - startTime;
      logger.info(`[NCSCC-Core] Fetched ${attacks.length} attack patterns in ${duration}ms`);

      return this.filterAttacks(cacheData, { type, country, limit });

    } catch (error) {
      logger.error('[NCSCC-Core] Error fetching attacks:', error);
      throw new Error(`Failed to fetch attacks: ${error.message}`);
    }
  }

  /**
   * Get combined threat intelligence view (APT groups + attacks)
   * @param {Object} options - Query options
   * @returns {Promise<Object>} Combined threat data
   */
  async getThreats(options = {}) {
    const { limit = 50, useCache = true } = options;

    try {
      logger.info('[NCSCC-Core] Fetching combined threat intelligence...');
      const startTime = Date.now();

      const [aptData, attacksData] = await Promise.all([
        this.getAPTGroups({ limit: 30, useCache }),
        this.getAttacks({ limit: 50, useCache })
      ]);

      const threats = {
        apt_groups: aptData.groups,
        attacks: attacksData.attacks,
        summary: {
          total_apt_groups: aptData.totalCount,
          active_apt_groups: aptData.groups.filter(g => g.activity === 'active' || g.activity === 'high').length,
          total_attacks: attacksData.totalCount,
          recent_attacks: attacksData.attacks.filter(a => {
            const lastSeen = new Date(a.last_observed);
            const daysSinceLastSeen = (Date.now() - lastSeen.getTime()) / (1000 * 60 * 60 * 24);
            return daysSinceLastSeen <= 30;
          }).length,
          severity_breakdown: this.calculateSeverityBreakdown(attacksData.attacks),
          top_targeted_countries: this.calculateTopTargets(aptData.groups),
          top_attack_types: this.calculateTopAttackTypes(attacksData.attacks)
        },
        lastUpdate: new Date().toISOString()
      };

      const duration = Date.now() - startTime;
      logger.info(`[NCSCC-Core] Combined threat intelligence fetched in ${duration}ms`);

      return {
        success: true,
        data: threats,
        metadata: {
          responseTime: `${duration}ms`,
          timestamp: new Date().toISOString()
        }
      };

    } catch (error) {
      logger.error('[NCSCC-Core] Error fetching combined threats:', error);
      throw new Error(`Failed to fetch threat intelligence: ${error.message}`);
    }
  }

  /**
   * Clear cache
   */
  clearCache() {
    this.cacheService.clear();
  }

  /**
   * Get service health status
   * @returns {Promise<Object>} Health status
   */
  async getHealthStatus() {
    const shodanService = require('../../shodan.service');
    const greynoiseService = require('../../greynoise.service');
    const otxService = require('../../otx.service');
    const ipinfoService = require('../../ipinfo.service');

    const services = {
      openCTI: this.openCTIService.isConfigured(),
      nvd: true,
      misp: this.aggregatorService.getHealthStatus().misp,
      shodan: shodanService.getStatus().enabled,
      greynoise: greynoiseService.getStatus().enabled,
      otx: otxService.getStatus().enabled,
      ipinfo: ipinfoService.getStatus().enabled
    };

    const healthyServices = Object.values(services).filter(Boolean).length;
    const totalServices = Object.keys(services).length;

    return {
      status: healthyServices > 0 ? 'operational' : 'degraded',
      services,
      healthyServices,
      totalServices,
      cache: this.cacheService.getStats()
    };
  }

  // ========== Filtering and Statistics Methods ==========

  /**
   * Filter and limit attacks based on query parameters
   * @private
   */
  filterAndLimitAttacks(data, filters) {
    let attacks = [...data.attacks];

    if (filters.timeRange && filters.timeRange !== 'all') {
      const cutoffDate = this.aggregatorService.getTimeRangeCutoff(filters.timeRange);
      attacks = attacks.filter(attack => {
        const attackDate = new Date(attack.timestamp);
        return attackDate >= cutoffDate;
      });
    }

    if (filters.severity) {
      const severities = filters.severity.toLowerCase().split(',').map(s => s.trim());
      attacks = attacks.filter(a => severities.includes(a.severity));
    }

    if (filters.attackType) {
      const types = filters.attackType.toLowerCase().split(',').map(t => t.trim());
      attacks = attacks.filter(a => types.includes(a.attackType));
    }

    if (filters.country) {
      const countries = filters.country.toUpperCase().split(',').map(c => c.trim());
      attacks = attacks.filter(a =>
        countries.some(c => a.destinationCountry.includes(c))
      );
    }

    const limitedAttacks = attacks.slice(0, filters.limit);
    const stats = this.calculateStatistics(attacks);

    return {
      attacks: limitedAttacks,
      totalCount: attacks.length,
      displayedCount: limitedAttacks.length,
      statistics: stats,
      filters: {
        severity: filters.severity || 'all',
        attackType: filters.attackType || 'all',
        country: filters.country || 'all',
        timeRange: filters.timeRange || 'all',
        limit: filters.limit
      },
      lastUpdate: data.lastUpdate
    };
  }

  /**
   * Filter APT groups
   * @private
   */
  filterAPTGroups(data, filters) {
    let groups = [...data.groups];

    if (filters.country) {
      const countries = filters.country.toUpperCase().split(',').map(c => c.trim());
      groups = groups.filter(g =>
        g.targeted_countries.some(c => countries.includes(c))
      );
    }

    if (filters.sector) {
      const sectors = filters.sector.toLowerCase().split(',').map(s => s.trim());
      groups = groups.filter(g =>
        g.targeted_sectors.some(s => sectors.includes(s))
      );
    }

    const limitedGroups = groups.slice(0, filters.limit);

    const stats = {
      total: groups.length,
      by_sophistication: this.countBy(groups, 'sophistication'),
      by_activity: this.countBy(groups, 'activity'),
      by_motivation: this.countBy(groups, 'primary_motivation'),
      top_targeted_countries: this.calculateTopTargets(groups)
    };

    return {
      groups: limitedGroups,
      totalCount: groups.length,
      displayedCount: limitedGroups.length,
      statistics: stats,
      filters,
      lastUpdate: data.lastUpdate
    };
  }

  /**
   * Filter attacks
   * @private
   */
  filterAttacks(data, filters) {
    let attacks = [...data.attacks];

    if (filters.type) {
      const types = filters.type.toLowerCase().split(',').map(t => t.trim());
      attacks = attacks.filter(a => types.includes(a.type));
    }

    const limitedAttacks = attacks.slice(0, filters.limit);

    const stats = {
      total: attacks.length,
      by_type: this.countBy(attacks, 'type'),
      by_severity: this.countBy(attacks, 'severity'),
      by_status: this.countBy(attacks, 'status')
    };

    return {
      attacks: limitedAttacks,
      totalCount: attacks.length,
      displayedCount: limitedAttacks.length,
      statistics: stats,
      filters,
      lastUpdate: data.lastUpdate
    };
  }

  /**
   * Calculate attack statistics
   * @private
   */
  calculateStatistics(attacks) {
    const stats = {
      total: attacks.length,
      bySeverity: {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0
      },
      byType: {},
      byCountry: {},
      topSources: [],
      topTargets: []
    };

    attacks.forEach(attack => {
      stats.bySeverity[attack.severity] = (stats.bySeverity[attack.severity] || 0) + 1;
      stats.byType[attack.attackType] = (stats.byType[attack.attackType] || 0) + 1;

      if (attack.destinationCountry !== 'Multiple') {
        stats.byCountry[attack.destinationCountry] = (stats.byCountry[attack.destinationCountry] || 0) + 1;
      }
    });

    stats.byType = Object.entries(stats.byType)
      .map(([type, count]) => ({ type, count }))
      .sort((a, b) => b.count - a.count);

    stats.byCountry = Object.entries(stats.byCountry)
      .map(([country, count]) => ({ country, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

    return stats;
  }

  /**
   * Count items by field
   * @private
   */
  countBy(items, field) {
    const counts = {};
    items.forEach(item => {
      const value = item[field] || 'unknown';
      counts[value] = (counts[value] || 0) + 1;
    });
    return counts;
  }

  /**
   * Calculate severity breakdown
   * @private
   */
  calculateSeverityBreakdown(attacks) {
    const breakdown = { critical: 0, high: 0, medium: 0, low: 0 };
    attacks.forEach(attack => {
      const severity = attack.severity || 'medium';
      breakdown[severity] = (breakdown[severity] || 0) + 1;
    });
    return breakdown;
  }

  /**
   * Calculate top targeted countries
   * @private
   */
  calculateTopTargets(groups) {
    const countryCount = {};
    groups.forEach(group => {
      (group.targeted_countries || []).forEach(country => {
        countryCount[country] = (countryCount[country] || 0) + 1;
      });
    });

    return Object.entries(countryCount)
      .map(([country, count]) => ({ country, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);
  }

  /**
   * Calculate top attack types
   * @private
   */
  calculateTopAttackTypes(attacks) {
    const typeCount = this.countBy(attacks, 'type');
    return Object.entries(typeCount)
      .map(([type, count]) => ({ type, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);
  }
}

module.exports = NCSCCCoreService;
