const axios = require('axios');
const logger = require('../../utils/logger');


/**
 * Cisco Email Security Appliance (ESA) CVE Service
 * Fetches security advisories from Cisco Security Advisory API
 */
class CiscoESAService {
  constructor() {
    this.baseUrl = 'https://sec.cloudapps.cisco.com/security/center/publicationService.x';
    this.apiKey = process.env.CISCO_API_KEY; // Optional
    this.productKeyword = 'Email Security';
  }

  /**
   * Fetch CVEs affecting Cisco ESA
   */
  async fetchCVEs(options = {}) {
    const { limit = 50, severity = null } = options;

    logger.info(`[Cisco ESA] Fetching CVEs (limit: ${limit}, severity: ${severity || 'all'})...`);

    try {
      const response = await axios.get(this.baseUrl, {
        params: {
          publicationTypeIDs: '1', // Security Advisories
          product: this.productKeyword,
          pageIndex: 0,
          pageSize: limit
        },
        headers: this.apiKey ? { 'X-API-Key': this.apiKey } : {},
        timeout: 15000
      });

      const cves = this.parseCiscoResponse(response.data, severity);
      logger.info(`[Cisco ESA] Found ${cves.length} CVEs`);

      return cves;
    } catch (error) {
      logger.error(`[Cisco ESA] Fetch failed:`, error.message);
      return [];
    }
  }

  /**
   * Parse Cisco API response format
   */
  parseCiscoResponse(data, severityFilter = null) {
    if (!data || !data.publications) return [];

    return data.publications
      .filter(advisory => {
        if (!advisory.cveId) return false;
        if (severityFilter && advisory.sir !== severityFilter.toUpperCase()) return false;
        return true;
      })
      .map(advisory => ({
        cve_id: advisory.cveId,
        summary: advisory.title || advisory.summary,
        description: advisory.summary || advisory.title,
        cvss_score: parseFloat(advisory.cvssBaseScore) || 0,
        cvss_vector: advisory.cvssVectorString || 'N/A',
        severity: this.mapSeverity(advisory.sir),
        vendor: 'Cisco',
        product: 'Email Security Appliance (ESA)',
        affected_products: [advisory.productNames || 'Cisco ESA'],
        references: [
          advisory.publicationUrl,
          `https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/${advisory.advisoryId}`
        ].filter(Boolean),
        published_at: advisory.firstPublished,
        modified_at: advisory.lastUpdated || advisory.firstPublished,
        patch_available: advisory.workarounds && advisory.workarounds.length > 0,
        cisco_advisory_id: advisory.advisoryId,
        cisco_bug_ids: advisory.bugIDs || [],
        source: 'Cisco Security Advisory'
      }));
  }

  /**
   * Map Cisco severity (SIR) to standard severity
   */
  mapSeverity(sir) {
    const map = {
      'CRITICAL': 'critical',
      'HIGH': 'high',
      'MEDIUM': 'medium',
      'LOW': 'low',
      'INFORMATIONAL': 'low'
    };
    return map[sir?.toUpperCase()] || 'unknown';
  }
}

module.exports = CiscoESAService;
