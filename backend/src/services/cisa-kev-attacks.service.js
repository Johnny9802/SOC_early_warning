const logger = require('../utils/logger');
const cisaKEVService = require('./cisa-kev.service');

/**
 * CISA KEV Attacks Service
 *
 * Transforms CISA Known Exploited Vulnerabilities into active attack events
 * Recent KEV additions indicate active exploitation in the wild
 */
class CISAKEVAttackService {
  constructor() {
    this.cache = new Map();
    this.cacheTTL = 10 * 60 * 1000; // 10 minuti (KEV updates once daily)
  }

  /**
   * Get active exploitation attacks from CISA KEV catalog
   * Recent KEV additions (last 7-30 days) indicate active exploitation
   *
   * @param {Object} filters - Filter options
   * @param {number} filters.limit - Max results (default: 50)
   * @param {number} filters.days - Days to look back (default: 30)
   * @param {string} filters.country - Target country (always GLOBAL for KEV)
   * @param {boolean} filters.useCache - Use cached data (default: true)
   * @returns {Promise<Array>} Array of attack objects
   */
  async getActiveExploitation(filters = {}) {
    try {
      const { limit = 50, days = 30, useCache = true } = filters;

      // Check cache
      const cacheKey = `kev_attacks_${days}_${limit}`;
      if (useCache && this.cache.has(cacheKey)) {
        const cached = this.cache.get(cacheKey);
        if (Date.now() - cached.timestamp < this.cacheTTL) {
          logger.info(`[CISA KEV Attacks] Returning cached data (${cached.data.length} exploits)`);
          return cached.data;
        }
      }

      logger.info(`[CISA KEV Attacks] Fetching recent KEV additions: days=${days}, limit=${limit}`);

      // Fetch full KEV catalog
      const kevResult = await cisaKEVService.getKEVCatalog({
        limit: 1000,
        sortBy: 'date_added',
        order: 'desc'
      });

      if (!kevResult.success) {
        logger.error('[CISA KEV Attacks] Failed to fetch KEV catalog');
        return [];
      }

      const allVulns = kevResult.vulnerabilities || [];

      // Filter recent additions (active exploitation)
      const cutoffDate = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
      const recentVulns = allVulns.filter(vuln => {
        const addedDate = new Date(vuln.date_added);
        return addedDate > cutoffDate;
      });

      logger.info(`[CISA KEV Attacks] Found ${recentVulns.length} recent KEV additions (last ${days} days)`);

      // Transform to attack format
      const attacks = recentVulns
        .slice(0, limit)
        .map(vuln => this.transformKEVToAttack(vuln));

      // Cache results
      this.cache.set(cacheKey, {
        data: attacks,
        timestamp: Date.now()
      });

      return attacks;

    } catch (error) {
      logger.error('[CISA KEV Attacks] Error fetching active exploitation:', error.message);

      // Return cached data if available
      const cacheKey = `kev_attacks_${filters.days || 30}_${filters.limit || 50}`;
      if (this.cache.has(cacheKey)) {
        logger.warn('[CISA KEV Attacks] Returning stale cached data due to error');
        return this.cache.get(cacheKey).data;
      }

      return [];
    }
  }

  /**
   * Transform KEV entry to standardized attack object
   */
  transformKEVToAttack(vuln) {
    return {
      id: `kev-${vuln.cve_id}`,
      name: `Active exploitation of ${vuln.cve_id}`,
      description: `${vuln.vulnerability_name} - ${vuln.short_description || 'Known exploited vulnerability'}`,
      attack_type: 'vulnerability_exploitation',
      severity: this.calculateSeverity(vuln),
      source_country: 'UNKNOWN',
      target_country: 'GLOBAL', // KEV is global
      cve_id: vuln.cve_id,
      vendor: vuln.vendor_project,
      product: vuln.product,
      date_added: vuln.date_added,
      due_date: vuln.due_date,
      ransomware: vuln.known_ransomware_campaign_use === 'Known',
      required_action: vuln.required_action,
      first_seen: vuln.date_added,
      last_seen: new Date().toISOString(),
      confidence: 100, // CISA KEV = confirmed exploitation
      indicators: 0,
      indicator_types: [],
      source: {
        name: 'CISA KEV',
        url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog`,
        confidence: 100
      },
      raw_data: {
        cve_id: vuln.cve_id,
        vendor: vuln.vendor_project,
        product: vuln.product,
        vulnerability_name: vuln.vulnerability_name,
        date_added: vuln.date_added,
        due_date: vuln.due_date,
        ransomware: vuln.known_ransomware_campaign_use,
        notes: vuln.notes
      }
    };
  }

  /**
   * Calculate severity for KEV entry
   */
  calculateSeverity(vuln) {
    // Ransomware = always critical
    if (vuln.known_ransomware_campaign_use === 'Known') {
      return 'critical';
    }

    // Check due date urgency
    const dueDate = new Date(vuln.due_date);
    const now = new Date();
    const daysUntilDue = Math.floor((dueDate - now) / (24 * 60 * 60 * 1000));

    if (daysUntilDue < 0) {
      // Overdue
      return 'critical';
    } else if (daysUntilDue < 7) {
      // Due in less than 7 days
      return 'critical';
    } else if (daysUntilDue < 30) {
      // Due in less than 30 days
      return 'high';
    }

    // Default: all KEV entries are at least high severity
    return 'high';
  }

  /**
   * Get ransomware-related active exploitation only
   * @param {number} limit - Max results
   * @returns {Promise<Array>} Ransomware exploitation attacks
   */
  async getRansomwareExploitation(limit = 20) {
    try {
      const allAttacks = await this.getActiveExploitation({ limit: 200 });

      // Filter for ransomware
      const ransomwareAttacks = allAttacks.filter(attack => attack.ransomware);

      logger.info(`[CISA KEV Attacks] Found ${ransomwareAttacks.length} ransomware exploits`);

      return ransomwareAttacks.slice(0, limit);
    } catch (error) {
      logger.error('[CISA KEV Attacks] Error fetching ransomware exploitation:', error.message);
      return [];
    }
  }

  /**
   * Get overdue KEV vulnerabilities (critical priority)
   * @param {number} limit - Max results
   * @returns {Promise<Array>} Overdue exploitation attacks
   */
  async getOverdueExploitation(limit = 20) {
    try {
      const allAttacks = await this.getActiveExploitation({ limit: 200 });

      const now = new Date();

      // Filter for overdue
      const overdueAttacks = allAttacks.filter(attack => {
        const dueDate = new Date(attack.due_date);
        return dueDate < now;
      });

      logger.info(`[CISA KEV Attacks] Found ${overdueAttacks.length} overdue KEV vulnerabilities`);

      return overdueAttacks.slice(0, limit);
    } catch (error) {
      logger.error('[CISA KEV Attacks] Error fetching overdue exploitation:', error.message);
      return [];
    }
  }

  /**
   * Check service health
   */
  async checkHealth() {
    try {
      const result = await cisaKEVService.getKEVCatalog({ limit: 1 });

      if (result.success) {
        return { status: 'operational', message: 'CISA KEV service available' };
      } else {
        return { status: 'error', message: 'CISA KEV service unavailable' };
      }
    } catch (error) {
      return { status: 'error', message: error.message };
    }
  }

  /**
   * Clear cache
   */
  clearCache() {
    this.cache.clear();
    logger.info('[CISA KEV Attacks] Cache cleared');
  }
}

module.exports = new CISAKEVAttackService();
