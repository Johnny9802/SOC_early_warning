/**
 * NVD (National Vulnerability Database) Service
 *
 * Official NIST CVE data source - FREE, NO API KEY REQUIRED
 * API Documentation: https://nvd.nist.gov/developers/vulnerabilities
 *
 * Rate Limits: 50 requests per 30 seconds (without API key)
 * Data Sources:
 * - NIST National Vulnerability Database
 * - CVE Program (MITRE)
 * - CVSS scores
 * - CWE mappings
 * - CPE (Common Platform Enumeration)
 */

const axios = require('axios');
const logger = require('../utils/logger');


class NVDService {
  constructor() {
    this.baseUrl = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
    this.maxRequestsPer30Sec = 50;

    // Rate limiting
    this.requests = [];
    this.cleanupInterval = setInterval(() => this.cleanOldRequests(), 5000);

    // Cache
    this.cache = new Map();
    this.cacheTTL = 30 * 60 * 1000; // 30 minutes

    logger.info('[NVD] Initialized (NIST official API, no auth required)');
  }

  /**
   * Clean old requests for rate limiting
   */
  cleanOldRequests() {
    const thirtySecondsAgo = Date.now() - 30000;
    this.requests = this.requests.filter(timestamp => timestamp > thirtySecondsAgo);
  }

  /**
   * Check if we can make a request
   */
  canMakeRequest() {
    this.cleanOldRequests();
    return this.requests.length < this.maxRequestsPer30Sec;
  }

  /**
   * Wait for rate limit
   */
  async waitForRateLimit() {
    if (!this.canMakeRequest()) {
      const oldestRequest = Math.min(...this.requests);
      const waitTime = 30000 - (Date.now() - oldestRequest) + 1000;
      logger.info(`[NVD] Rate limit, waiting ${Math.ceil(waitTime/1000)}s`);
      await new Promise(resolve => setTimeout(resolve, waitTime));
    }
  }

  /**
   * Make API request with rate limiting and caching
   */
  async makeRequest(params) {
    const cacheKey = JSON.stringify(params);

    // Check cache
    const cached = this.cache.get(cacheKey);
    if (cached && (Date.now() - cached.timestamp) < this.cacheTTL) {
      logger.info('[NVD] Cache hit');
      return cached.data;
    }

    // Wait for rate limit
    await this.waitForRateLimit();

    try {
      this.requests.push(Date.now());
      logger.info(`[NVD] Request ${this.requests.length}/${this.maxRequestsPer30Sec} (30s window)`);

      const response = await axios.get(this.baseUrl, {
        params,
        timeout: 20000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0 (Security Research)'
        }
      });

      // Cache response
      this.cache.set(cacheKey, {
        data: response.data,
        timestamp: Date.now()
      });

      // Limit cache size
      if (this.cache.size > 100) {
        const firstKey = this.cache.keys().next().value;
        this.cache.delete(firstKey);
      }

      return response.data;
    } catch (error) {
      logger.error('[NVD] API error:', error.message);
      throw error;
    }
  }

  /**
   * Get recent CVEs
   * @param {Object} options - { daysBack, resultsPerPage }
   * @returns {Promise<Array>} CVEs
   */
  async getRecentCVEs(daysBack = 7, resultsPerPage = 100) {
    try {
      const endDate = new Date();
      const startDate = new Date(endDate.getTime() - (daysBack * 24 * 60 * 60 * 1000));

      const params = {
        pubStartDate: startDate.toISOString(),
        pubEndDate: endDate.toISOString(),
        resultsPerPage: Math.min(resultsPerPage, 2000)
      };

      const data = await this.makeRequest(params);
      const cves = data.vulnerabilities || [];

      logger.info(`[NVD] Fetched ${cves.length} recent CVEs (last ${daysBack} days)`);
      return cves.map(item => this.enrichCVE(item.cve));
    } catch (error) {
      logger.error('[NVD] Failed to fetch recent CVEs:', error.message);
      return [];
    }
  }

  /**
   * Get CVE by ID
   * @param {string} cveId - CVE-YYYY-NNNNN
   * @returns {Promise<Object|null>} CVE details
   */
  async getCVEById(cveId) {
    try {
      const params = { cveId };
      const data = await this.makeRequest(params);

      if (data.vulnerabilities && data.vulnerabilities.length > 0) {
        return this.enrichCVE(data.vulnerabilities[0].cve);
      }

      return null;
    } catch (error) {
      logger.error(`[NVD] Failed to fetch CVE ${cveId}:`, error.message);
      return null;
    }
  }

  /**
   * Search CVEs by keyword
   * @param {string} keyword - Search term
   * @param {number} limit - Max results
   * @returns {Promise<Array>} Matching CVEs
   */
  async searchCVEs(keyword, limit = 50) {
    try {
      const params = {
        keywordSearch: keyword,
        resultsPerPage: Math.min(limit, 2000)
      };

      const data = await this.makeRequest(params);
      const cves = data.vulnerabilities || [];

      logger.info(`[NVD] Found ${cves.length} CVEs matching "${keyword}"`);
      return cves.map(item => this.enrichCVE(item.cve));
    } catch (error) {
      logger.error('[NVD] Search failed:', error.message);
      return [];
    }
  }

  /**
   * Get CVEs by year
   * @param {number} year - 2024, 2023, etc.
   * @param {number} limit - Max results
   * @returns {Promise<Array>} CVEs from year
   */
  async getCVEsByYear(year, limit = 100) {
    try {
      // CRITICAL FIX: For current/recent years, use a more flexible date range
      // NVD API returns 404 if no CVEs exist in the exact year range
      const currentYear = new Date().getFullYear();

      let startDate, endDate;

      if (year >= currentYear) {
        // For current year or future years, use "last 365 days" approach
        logger.info(`[NVD] Year ${year} is current/future - using last 365 days instead`);
        endDate = new Date();
        startDate = new Date(endDate.getTime() - (365 * 24 * 60 * 60 * 1000));
      } else {
        // For past years, use exact year range
        startDate = new Date(`${year}-01-01T00:00:00.000Z`);
        endDate = new Date(`${year}-12-31T23:59:59.999Z`);
      }

      const params = {
        pubStartDate: startDate.toISOString(),
        pubEndDate: endDate.toISOString(),
        resultsPerPage: Math.min(limit, 2000)
      };

      const data = await this.makeRequest(params);
      const cves = data.vulnerabilities || [];

      logger.info(`[NVD] Fetched ${cves.length} CVEs from year ${year}`);
      return cves.map(item => this.enrichCVE(item.cve));
    } catch (error) {
      logger.error(`[NVD] Failed to fetch CVEs for year ${year}:`, error.message);

      // FALLBACK: If year-based fetch fails, try recent CVEs instead
      if (error.response?.status === 404 || error.message.includes('404')) {
        logger.info(`[NVD] Year ${year} returned 404 - falling back to recent CVEs`);
        return await this.getRecentCVEs(365, Math.min(limit, 100));
      }

      return [];
    }
  }

  /**
   * Get high severity CVEs (CVSS >= 7.0)
   * @param {number} daysBack - Days to look back
   * @param {number} limit - Max results
   * @returns {Promise<Array>} High severity CVEs
   */
  async getHighSeverityCVEs(daysBack = 30, limit = 100) {
    try {
      const endDate = new Date();
      const startDate = new Date(endDate.getTime() - (daysBack * 24 * 60 * 60 * 1000));

      const params = {
        pubStartDate: startDate.toISOString(),
        pubEndDate: endDate.toISOString(),
        cvssV3Severity: 'HIGH,CRITICAL', // CVSS >= 7.0
        resultsPerPage: Math.min(limit, 2000)
      };

      const data = await this.makeRequest(params);
      const cves = data.vulnerabilities || [];

      logger.info(`[NVD] Fetched ${cves.length} high severity CVEs (last ${daysBack} days)`);
      return cves.map(item => this.enrichCVE(item.cve));
    } catch (error) {
      logger.error('[NVD] Failed to fetch high severity CVEs:', error.message);
      return [];
    }
  }

  /**
   * NEW: Get CVEs by date range with optional keyword filter
   * @param {string} startDate - ISO date string (e.g., '2024-10-01')
   * @param {string} endDate - ISO date string (e.g., '2024-10-14')
   * @param {string} keyword - Optional keyword to filter CVEs
   * @param {number} limit - Max results
   * @returns {Promise<Array>} CVEs matching date range and keyword
   */
  async getCVEsByDateRange(startDate, endDate, keyword = null, limit = 100) {
    try {
      logger.info(`[NVD] Fetching CVEs from ${startDate} to ${endDate}${keyword ? ` with keyword "${keyword}"` : ''}`);

      // CRITICAL FIX: NVD API ignores date range when keywordSearch is present
      // Always fetch by date range first, then filter by keyword client-side
      const params = {
        pubStartDate: new Date(startDate).toISOString(),
        pubEndDate: new Date(endDate).toISOString(),
        resultsPerPage: Math.min(limit * 3, 2000)  // Fetch more for client-side filtering
      };

      // ❌ REMOVED: params.keywordSearch - causes NVD to ignore date range

      const data = await this.makeRequest(params);
      let cves = data.vulnerabilities || [];

      logger.info(`[NVD] Fetched ${cves.length} CVEs in date range ${startDate} to ${endDate}`);

      // Enrich all CVEs first
      let enrichedCVEs = cves.map(item => this.enrichCVE(item.cve)).filter(Boolean);

      // STEP 2: Filter by keyword CLIENT-SIDE (if keyword provided AND meaningful)
      // Skip filter for very short keywords (a, b, c) to allow broad searches
      if (keyword && keyword.trim() && keyword.trim().length > 2) {
        const searchTerm = keyword.toLowerCase().trim();
        const beforeFilter = enrichedCVEs.length;

        enrichedCVEs = enrichedCVEs.filter(cve => {
          return (
            cve.cve_id?.toLowerCase().includes(searchTerm) ||
            cve.description?.toLowerCase().includes(searchTerm) ||
            cve.vulnerable_products?.some(p => p.toLowerCase().includes(searchTerm))
          );
        });

        logger.info(`[NVD] Client-side keyword filter: ${enrichedCVEs.length}/${beforeFilter} CVEs match "${keyword}"`);

        // If filter removed everything, log warning
        if (enrichedCVEs.length === 0 && beforeFilter > 0) {
          logger.info(`⚠️ [NVD] Keyword "${keyword}" filtered out all ${beforeFilter} CVEs from date range. Consider using broader keyword.`);
        }
      } else if (keyword && keyword.trim().length <= 2) {
        logger.info(`[NVD] Skipping keyword filter for broad search term "${keyword}" - returning all ${enrichedCVEs.length} CVEs from date range`);
      }

      // STEP 3: Sort by published date (newest first) and limit
      enrichedCVEs.sort((a, b) => {
        const dateA = new Date(a.published || 0);
        const dateB = new Date(b.published || 0);
        return dateB - dateA;  // Newest first
      });

      const results = enrichedCVEs.slice(0, limit);

      logger.info(`[NVD] Returning ${results.length} recent CVEs (sorted by date)`);

      return results;
    } catch (error) {
      logger.error('[NVD] Failed to fetch CVEs by date range:', error.message);
      return [];
    }
  }

  /**
   * Enrich CVE data from NVD format
   * @private
   */
  enrichCVE(cve) {
    try {
      // Extract CVSS scores (prefer v3.1, fallback to v3.0, then v2.0)
      const cvssV31 = cve.metrics?.cvssMetricV31?.[0]?.cvssData;
      const cvssV30 = cve.metrics?.cvssMetricV30?.[0]?.cvssData;
      const cvssV2 = cve.metrics?.cvssMetricV2?.[0]?.cvssData;

      const cvss = cvssV31 || cvssV30 || cvssV2 || {};
      const cvssScore = cvss.baseScore || 0;

      // Map CVSS to severity
      const severity = this.mapCVSSToSeverity(cvssScore);

      // Extract description
      const descriptions = cve.descriptions || [];
      const enDescription = descriptions.find(d => d.lang === 'en');
      const description = enDescription?.value || 'No description available';

      // Extract CWE
      const weaknesses = cve.weaknesses || [];
      const cweList = weaknesses
        .flatMap(w => w.description || [])
        .filter(d => d.lang === 'en' && d.value.startsWith('CWE-'))
        .map(d => d.value);

      // Extract references
      const references = (cve.references || []).map(ref => ({
        url: ref.url,
        source: ref.source,
        tags: ref.tags || []
      }));

      // Extract CPE (affected products)
      const configurations = cve.configurations || [];
      const cpeMatches = configurations.flatMap(config =>
        config.nodes?.flatMap(node => node.cpeMatch || []) || []
      );

      const affectedProducts = cpeMatches
        .filter(match => match.vulnerable)
        .map(match => match.criteria)
        .slice(0, 10); // Limit to 10

      return {
        id: cve.id,
        cve_id: cve.id,
        name: cve.id,

        // Description
        description,

        // CVSS Scoring
        cvss_score: cvssScore,
        cvss_vector: cvss.vectorString || null,
        cvss_version: cvssV31 ? '3.1' : cvssV30 ? '3.0' : cvssV2 ? '2.0' : null,
        severity,

        // Impact metrics
        attack_vector: cvss.attackVector || 'UNKNOWN',
        attack_complexity: cvss.attackComplexity || 'UNKNOWN',
        privileges_required: cvss.privilegesRequired || 'NONE',
        user_interaction: cvss.userInteraction || 'NONE',
        confidentiality_impact: cvss.confidentialityImpact || 'NONE',
        integrity_impact: cvss.integrityImpact || 'NONE',
        availability_impact: cvss.availabilityImpact || 'NONE',

        // Weakness
        cwe: cweList,

        // Dates
        published: cve.published,
        modified: cve.lastModified,

        // References
        references: references.slice(0, 5), // Limit to 5

        // Affected products
        vulnerable_products: affectedProducts,

        // Exploitability (conservative estimate without EPSS)
        exploited_in_wild: false, // NVD doesn't provide this directly
        exploit_available: references.some(ref =>
          ref.tags?.includes('Exploit') ||
          ref.tags?.includes('Third Party Advisory')
        ),

        // Priority score (based only on CVSS without EPSS)
        priority_score: this.calculatePriorityScore(cvssScore, references),

        // URLs
        nvd_url: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
        mitre_url: `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cve.id}`,

        // Source
        source: 'NIST NVD',
        data_source: 'National Vulnerability Database (Official)'
      };
    } catch (error) {
      logger.error('[NVD] Failed to enrich CVE:', error.message);
      return null;
    }
  }

  /**
   * Map CVSS score to severity
   * @private
   */
  mapCVSSToSeverity(score) {
    if (score >= 9.0) return 'CRITICAL';
    if (score >= 7.0) return 'HIGH';
    if (score >= 4.0) return 'MEDIUM';
    if (score > 0) return 'LOW';
    return 'NONE';
  }

  /**
   * Calculate priority score
   * @private
   */
  calculatePriorityScore(cvssScore, references) {
    let score = 0;

    // CVSS contribution (0-70 points)
    score += (cvssScore / 10) * 70;

    // Exploit available (20 points)
    const hasExploit = references.some(ref =>
      ref.tags?.includes('Exploit') ||
      ref.tags?.includes('Patch')
    );
    if (hasExploit) score += 20;

    // Third party advisory (10 points - indicates real-world concern)
    const hasAdvisory = references.some(ref =>
      ref.tags?.includes('Third Party Advisory')
    );
    if (hasAdvisory) score += 10;

    return Math.min(Math.round(score), 100);
  }

  /**
   * Get statistics
   * @returns {Promise<Object>} Stats
   */
  async getStatistics() {
    try {
      const [recent, highSeverity] = await Promise.all([
        this.getRecentCVEs(30, 200),
        this.getHighSeverityCVEs(30, 100)
      ]);

      return {
        recent_30_days: recent.length,
        high_severity_30_days: highSeverity.length,
        severity_breakdown: {
          critical: recent.filter(c => c.severity === 'CRITICAL').length,
          high: recent.filter(c => c.severity === 'HIGH').length,
          medium: recent.filter(c => c.severity === 'MEDIUM').length,
          low: recent.filter(c => c.severity === 'LOW').length
        },
        avg_cvss: recent.length > 0
          ? (recent.reduce((sum, c) => sum + c.cvss_score, 0) / recent.length).toFixed(2)
          : 0
      };
    } catch (error) {
      logger.error('[NVD] Failed to get statistics:', error.message);
      return {};
    }
  }

  /**
   * Cleanup on shutdown
   */
  destroy() {
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
    }
  }
}

module.exports = NVDService;
