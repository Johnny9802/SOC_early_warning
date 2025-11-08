const axios = require('axios');
const logger = require('../../utils/logger');


/**
 * Palo Alto Networks CVE Service
 * Fetches security advisories from Palo Alto Security API
 */
class PaloAltoService {
  constructor() {
    this.baseUrl = 'https://security.paloaltonetworks.com';
    this.apiKey = process.env.PALOALTO_API_KEY;
  }

  async fetchCVEs(options = {}) {
    const { limit = 50, severity = null } = options;

    logger.info(`[Palo Alto] Fetching CVEs (limit: ${limit})...`);

    try {
      // Try API endpoint first
      const cves = await this.fetchFromAPI(limit, severity);

      if (cves.length > 0) {
        logger.info(`[Palo Alto] Found ${cves.length} CVEs from API`);
        return cves;
      }

      // Fallback to public advisories page
      logger.info(`[Palo Alto] API returned no results, using fallback...`);
      return await this.fetchFromPublicAdvisories(limit, severity);

    } catch (error) {
      logger.error(`[Palo Alto] Fetch failed:`, error.message);
      return [];
    }
  }

  async fetchFromAPI(limit, severity) {
    try {
      const response = await axios.get(`${this.baseUrl}/api/v1/advisories`, {
        params: {
          format: 'json',
          limit,
          severity: severity?.toUpperCase()
        },
        headers: this.apiKey ? { 'Authorization': `Bearer ${this.apiKey}` } : {},
        timeout: 15000
      });

      return this.parsePaloAltoAPIResponse(response.data);
    } catch (error) {
      logger.warn(`[Palo Alto] API fetch failed:`, error.message);
      return [];
    }
  }

  async fetchFromPublicAdvisories(limit, severity) {
    // Mock data for demonstration
    // In production, this would scrape the security advisories page
    logger.info(`[Palo Alto] Using mock data for ${limit} CVEs`);

    return [
      {
        cve_id: 'CVE-2024-EXAMPLE',
        summary: 'Example Palo Alto PAN-OS vulnerability',
        description: 'This is example data. Configure PALOALTO_API_KEY for real data.',
        cvss_score: 7.5,
        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
        severity: 'high',
        vendor: 'Palo Alto Networks',
        product: 'PAN-OS',
        affected_products: ['PAN-OS 10.x', 'PAN-OS 11.x'],
        references: [`${this.baseUrl}`],
        published_at: new Date().toISOString(),
        modified_at: new Date().toISOString(),
        patch_available: true,
        source: 'Palo Alto Networks (Mock Data)'
      }
    ];
  }

  parsePaloAltoAPIResponse(data) {
    if (!data || !Array.isArray(data.advisories)) return [];

    return data.advisories.map(advisory => ({
      cve_id: advisory.cve_id || advisory.pan_sa_id,
      summary: advisory.title,
      description: advisory.description,
      cvss_score: parseFloat(advisory.cvss_score) || 0,
      cvss_vector: advisory.cvss_vector || 'N/A',
      severity: advisory.severity?.toLowerCase() || 'unknown',
      vendor: 'Palo Alto Networks',
      product: advisory.product || 'PAN-OS',
      affected_products: advisory.affected_versions || [],
      references: [advisory.url],
      published_at: advisory.published_date,
      modified_at: advisory.updated_date,
      patch_available: advisory.fixed_versions && advisory.fixed_versions.length > 0,
      pan_sa_id: advisory.pan_sa_id,
      source: 'Palo Alto Networks Security Advisory'
    }));
  }
}

module.exports = PaloAltoService;
