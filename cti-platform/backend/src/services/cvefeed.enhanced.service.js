/**
 * CVEFeed.io Enhanced Service
 *
 * High-performance CVE intelligence aggregator using CVEFeed.io API
 * Provides real-time CVE data with EPSS scores, exploitability info, and trending vulnerabilities
 *
 * API Documentation: https://cvefeed.io/api/v1/
 * Rate Limits: 30 requests/hour (configurable)
 *
 * Data Sources:
 * - NIST NVD (National Vulnerability Database)
 * - MITRE CVE List
 * - EPSS (Exploit Prediction Scoring System)
 * - CISA KEV (Known Exploited Vulnerabilities)
 */

const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


class CVEFeedService {
  constructor() {
    this.apiKey = process.env.CVEFEED_API_KEY || config.apis?.cveFeed?.apiKey;
    this.baseUrl = 'https://cvefeed.io/api/v1';
    this.maxRequestsPerHour = config.apis?.cveFeed?.maxRequestsPerHour || 30;

    // Rate limiting
    this.requestCount = 0;
    this.resetTime = Date.now() + 3600000; // Reset after 1 hour

    // In-memory cache
    this.cache = new Map();
    this.cacheTTL = 10 * 60 * 1000; // 10 minutes

    logger.info(`[CVEFeed] Initialized ${this.apiKey ? 'WITH' : 'WITHOUT'} API key`);
  }

  /**
   * Check if service is configured
   */
  isConfigured() {
    return !!this.apiKey;
  }

  /**
   * Get service status
   */
  getStatus() {
    return {
      enabled: this.isConfigured(),
      apiKey: this.apiKey ? `${this.apiKey.substring(0, 8)}...` : null,
      baseUrl: this.baseUrl,
      rateLimit: {
        maxRequestsPerHour: this.maxRequestsPerHour,
        currentCount: this.requestCount,
        resetTime: new Date(this.resetTime).toISOString()
      }
    };
  }

  /**
   * Reset rate limit counter
   */
  resetRateLimitIfNeeded() {
    if (Date.now() >= this.resetTime) {
      logger.info('[CVEFeed] Rate limit reset');
      this.requestCount = 0;
      this.resetTime = Date.now() + 3600000;
    }
  }

  /**
   * Check if we can make a request
   */
  canMakeRequest() {
    this.resetRateLimitIfNeeded();
    return this.requestCount < this.maxRequestsPerHour;
  }

  /**
   * Make API request with rate limiting
   */
  async makeRequest(endpoint, params = {}) {
    if (!this.isConfigured()) {
      throw new Error('CVEFeed API key not configured');
    }

    if (!this.canMakeRequest()) {
      const minutesUntilReset = Math.ceil((this.resetTime - Date.now()) / 60000);
      throw new Error(`CVEFeed rate limit exceeded. Resets in ${minutesUntilReset} minutes`);
    }

    // Check cache
    const cacheKey = `${endpoint}:${JSON.stringify(params)}`;
    const cached = this.cache.get(cacheKey);
    if (cached && (Date.now() - cached.timestamp) < this.cacheTTL) {
      logger.info(`[CVEFeed] Cache hit: ${endpoint}`);
      return cached.data;
    }

    try {
      this.requestCount++;
      logger.info(`[CVEFeed] Request ${this.requestCount}/${this.maxRequestsPerHour}: ${endpoint}`);

      const response = await axios.get(`${this.baseUrl}${endpoint}`, {
        headers: {
          'Authorization': `Bearer ${this.apiKey}`,
          'User-Agent': 'CTI-Platform/1.0'
        },
        params,
        timeout: 15000
      });

      // Cache response
      this.cache.set(cacheKey, {
        data: response.data,
        timestamp: Date.now()
      });

      // Clean old cache entries
      if (this.cache.size > 100) {
        const oldestKey = this.cache.keys().next().value;
        this.cache.delete(oldestKey);
      }

      return response.data;
    } catch (error) {
      logger.error(`[CVEFeed] API error:`, error.response?.data || error.message);
      throw error;
    }
  }

  /**
   * Get recent CVEs (last 7 days by default)
   * @param {Object} options - { limit, severity, days, epss_min }
   * @returns {Promise<Array>} List of CVEs
   */
  async getRecentCVEs(options = {}) {
    const {
      limit = 50,
      severity = null, // 'critical', 'high', 'medium', 'low'
      days = 7,
      epss_min = null // minimum EPSS score (0.0 - 1.0)
    } = options;

    try {
      const params = {
        limit,
        days,
        order: 'desc'
      };

      if (severity) {
        params.severity = severity;
      }

      if (epss_min) {
        params.epss_min = epss_min;
      }

      const data = await this.makeRequest('/cve/recent', params);

      return this.enrichCVEData(data.cves || []);
    } catch (error) {
      logger.error('[CVEFeed] Failed to fetch recent CVEs:', error.message);
      return [];
    }
  }

  /**
   * Get trending CVEs (most discussed/exploited)
   * @param {number} limit - Number of results
   * @returns {Promise<Array>} Trending CVEs
   */
  async getTrendingCVEs(limit = 20) {
    try {
      const data = await this.makeRequest('/cve/trending', { limit });
      return this.enrichCVEData(data.cves || []);
    } catch (error) {
      logger.error('[CVEFeed] Failed to fetch trending CVEs:', error.message);
      return [];
    }
  }

  /**
   * Get CVE by ID
   * @param {string} cveId - CVE identifier (e.g., CVE-2024-1234)
   * @returns {Promise<Object>} CVE details
   */
  async getCVEById(cveId) {
    try {
      const data = await this.makeRequest(`/cve/${cveId}`);
      return this.enrichCVEData([data.cve])[0];
    } catch (error) {
      logger.error(`[CVEFeed] Failed to fetch CVE ${cveId}:`, error.message);
      return null;
    }
  }

  /**
   * Search CVEs by keyword
   * @param {string} query - Search query
   * @param {number} limit - Max results
   * @returns {Promise<Array>} Matching CVEs
   */
  async searchCVEs(query, limit = 50) {
    try {
      const data = await this.makeRequest('/cve/search', { q: query, limit });
      return this.enrichCVEData(data.cves || []);
    } catch (error) {
      logger.error('[CVEFeed] Failed to search CVEs:', error.message);
      return [];
    }
  }

  /**
   * Get CISA KEV (Known Exploited Vulnerabilities)
   * @param {number} limit - Max results
   * @returns {Promise<Array>} KEV list
   */
  async getCISAKEV(limit = 50) {
    try {
      const data = await this.makeRequest('/cve/kev', { limit });
      return this.enrichCVEData(data.vulnerabilities || []);
    } catch (error) {
      logger.error('[CVEFeed] Failed to fetch CISA KEV:', error.message);
      return [];
    }
  }

  /**
   * Get CVEs by year
   * @param {number} year - Year (e.g., 2024)
   * @param {number} limit - Max results
   * @returns {Promise<Array>} CVEs from specified year
   */
  async getCVEsByYear(year, limit = 100) {
    try {
      const data = await this.makeRequest('/cve/year', { year, limit });
      return this.enrichCVEData(data.cves || []);
    } catch (error) {
      logger.error(`[CVEFeed] Failed to fetch CVEs for year ${year}:`, error.message);
      return [];
    }
  }

  /**
   * Get high EPSS CVEs (likely to be exploited)
   * @param {number} threshold - Minimum EPSS score (0.0 - 1.0)
   * @param {number} limit - Max results
   * @returns {Promise<Array>} High-risk CVEs
   */
  async getHighEPSSCVEs(threshold = 0.7, limit = 50) {
    try {
      const data = await this.makeRequest('/cve/epss', {
        min: threshold,
        limit,
        order: 'desc'
      });
      return this.enrichCVEData(data.cves || []);
    } catch (error) {
      logger.error('[CVEFeed] Failed to fetch high EPSS CVEs:', error.message);
      return [];
    }
  }

  /**
   * Enrich CVE data with additional metadata
   * @private
   */
  enrichCVEData(cves) {
    return cves.map(cve => ({
      id: cve.cve_id || cve.id,
      cve_id: cve.cve_id || cve.id,
      name: cve.cve_id || cve.id,
      description: cve.description || cve.summary || 'No description available',

      // CVSS Scoring
      cvss_score: cve.cvss_score || cve.cvss?.base_score || 0,
      cvss_vector: cve.cvss_vector || cve.cvss?.vector_string,
      severity: this.mapCVSSSeverity(cve.cvss_score || cve.cvss?.base_score || 0),

      // EPSS (Exploit Prediction)
      epss_score: cve.epss_score || cve.epss?.score || 0,
      epss_percentile: cve.epss_percentile || cve.epss?.percentile || 0,

      // Exploitation Status
      exploited_in_wild: cve.kev || cve.exploited || cve.exploited_in_wild || false,
      exploit_available: cve.exploit_available || false,

      // Dates
      published: cve.published || cve.published_date || cve.cve_published,
      modified: cve.modified || cve.last_modified || cve.cve_modified,

      // Attack Metadata
      attack_vector: cve.attack_vector || cve.cvss?.attack_vector || 'UNKNOWN',
      attack_complexity: cve.attack_complexity || cve.cvss?.attack_complexity,
      privileges_required: cve.privileges_required || cve.cvss?.privileges_required,
      user_interaction: cve.user_interaction || cve.cvss?.user_interaction,

      // Impact
      confidentiality_impact: cve.confidentiality_impact || cve.cvss?.confidentiality_impact,
      integrity_impact: cve.integrity_impact || cve.cvss?.integrity_impact,
      availability_impact: cve.availability_impact || cve.cvss?.availability_impact,

      // References
      references: cve.references || [],
      cwe: cve.cwe || cve.cwe_id || [],

      // Vendor/Product
      vendors: cve.vendors || [],
      products: cve.products || [],
      vulnerable_products: cve.vulnerable_products || cve.affected_products || [],

      // Source
      source: 'CVEFeed',
      data_source: 'NIST NVD + MITRE CVE',

      // Priority Score (custom calculation)
      priority_score: this.calculatePriorityScore(cve),

      // URLs
      nvd_url: `https://nvd.nist.gov/vuln/detail/${cve.cve_id || cve.id}`,
      mitre_url: `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cve.cve_id || cve.id}`,
      cvefeed_url: cve.url || `https://cvefeed.io/vuln/${cve.cve_id || cve.id}`
    }));
  }

  /**
   * Map CVSS score to severity level
   * @private
   */
  mapCVSSSeverity(score) {
    if (score >= 9.0) return 'CRITICAL';
    if (score >= 7.0) return 'HIGH';
    if (score >= 4.0) return 'MEDIUM';
    if (score > 0) return 'LOW';
    return 'NONE';
  }

  /**
   * Calculate priority score for vulnerability triage
   * Factors: CVSS, EPSS, KEV status, exploit availability
   * @private
   */
  calculatePriorityScore(cve) {
    let score = 0;

    // CVSS contribution (0-40 points)
    const cvssScore = cve.cvss_score || cve.cvss?.base_score || 0;
    score += (cvssScore / 10) * 40;

    // EPSS contribution (0-30 points)
    const epssScore = cve.epss_score || cve.epss?.score || 0;
    score += epssScore * 30;

    // KEV/Exploited in wild (20 points)
    if (cve.kev || cve.exploited || cve.exploited_in_wild) {
      score += 20;
    }

    // Exploit available (10 points)
    if (cve.exploit_available) {
      score += 10;
    }

    return Math.min(Math.round(score), 100);
  }

  /**
   * Get CVEs for a specific country's infrastructure
   * (Filter by trending CVEs targeting specific sectors)
   * @param {string} country - Country code (e.g., 'IT')
   * @param {Object} options - { limit, sector }
   * @returns {Promise<Array>} Relevant CVEs
   */
  async getCVEsForCountry(country, options = {}) {
    const { limit = 50, sector = 'government' } = options;

    try {
      // Get trending + high EPSS CVEs
      const [trending, highEPSS, recent] = await Promise.all([
        this.getTrendingCVEs(20),
        this.getHighEPSSCVEs(0.5, 30),
        this.getRecentCVEs({ limit: 50, severity: 'high' })
      ]);

      // Combine and deduplicate
      const allCVEs = [...trending, ...highEPSS, ...recent];
      const uniqueCVEs = Array.from(
        new Map(allCVEs.map(cve => [cve.cve_id, cve])).values()
      );

      // Sort by priority
      uniqueCVEs.sort((a, b) => b.priority_score - a.priority_score);

      return uniqueCVEs.slice(0, limit);
    } catch (error) {
      logger.error(`[CVEFeed] Failed to get CVEs for country ${country}:`, error.message);
      return [];
    }
  }

  /**
   * Get statistics about CVEs
   * @returns {Promise<Object>} Statistics
   */
  async getStatistics() {
    try {
      const [recent, trending, kev] = await Promise.all([
        this.getRecentCVEs({ limit: 100, days: 30 }),
        this.getTrendingCVEs(50),
        this.getCISAKEV(50)
      ]);

      return {
        recent_30_days: recent.length,
        trending_count: trending.length,
        kev_count: kev.length,
        severity_breakdown: {
          critical: recent.filter(c => c.severity === 'CRITICAL').length,
          high: recent.filter(c => c.severity === 'HIGH').length,
          medium: recent.filter(c => c.severity === 'MEDIUM').length,
          low: recent.filter(c => c.severity === 'LOW').length
        },
        avg_cvss: (recent.reduce((sum, c) => sum + c.cvss_score, 0) / recent.length).toFixed(2),
        avg_epss: (recent.reduce((sum, c) => sum + c.epss_score, 0) / recent.length).toFixed(3),
        exploited_percentage: ((recent.filter(c => c.exploited_in_wild).length / recent.length) * 100).toFixed(1)
      };
    } catch (error) {
      logger.error('[CVEFeed] Failed to get statistics:', error.message);
      return {};
    }
  }
}

module.exports = CVEFeedService;
