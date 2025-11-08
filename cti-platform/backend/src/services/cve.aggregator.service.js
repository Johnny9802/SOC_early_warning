const CVEFeedService = require('./cvefeed.service');
const OpenCTIService = require('./opencti.service');
const { pool } = require('../database/db');
const logger = require('../utils/logger');


/**
 * CVE Aggregator Service
 *
 * Unified interface for searching CVEs across multiple data sources:
 * - Local PostgreSQL database (fastest, no rate limits)
 * - NVD API (rate limited: 30 requests/hour)
 * - CVE.org API (fallback)
 * - CIRCL API (fallback)
 * - OpenCTI (threat intelligence enrichment)
 *
 * Strategy:
 * 1. Always try database first (instant, no API calls)
 * 2. Fallback to APIs only if database is empty or forceRealTime=true
 * 3. Intelligent provider selection based on availability and rate limits
 */
class CVEAggregatorService {
  constructor() {
    this.cveFeed = new CVEFeedService();
    this.openCTI = new OpenCTIService();
  }

  /**
   * UNIFIED SEARCH: Search across all data sources with intelligent fallback
   * @param {Object} filters - Search filters
   * @param {string} filters.keyword - Search keyword (CVE ID, product, vendor)
   * @param {string} filters.year - Year filter ('all', '2025', '2024', etc.)
   * @param {Array<string>} filters.severity - Severity filter (['critical', 'high'])
   * @param {string} filters.source - Data source ('auto', 'database', 'nvd', 'opencti', 'vendor')
   * @param {number} filters.limit - Maximum results (default: 50)
   * @param {boolean} filters.forceRealTime - Skip database, force API call
   * @returns {Promise<Object>} Search results with metadata
   */
  async searchCVEs(filters) {
    const {
      keyword = '',
      year = 'all',
      severity = [],
      source = 'auto',
      limit = 50,
      forceRealTime = false
    } = filters;

    logger.info(`🔍 [CVE Aggregator] Search: keyword="${keyword}", year=${year}, source=${source}, forceRealTime=${forceRealTime}`);

    // STRATEGY 1: Auto mode - Try database first, fallback to APIs
    if (source === 'auto' && !forceRealTime) {
      const dbResults = await this.searchDatabase({ keyword, year, severity, limit });

      if (dbResults.data && dbResults.data.length > 0) {
        logger.info(`✅ [CVE Aggregator] Found ${dbResults.data.length} results in database (no API calls)`);
        return {
          ...dbResults,
          strategy: 'database-first',
          apiCallsMade: 0
        };
      }

      logger.info(`⚠️ [CVE Aggregator] Database returned no results, trying APIs...`);
    }

    // STRATEGY 2: Specific source requested or database empty
    switch (source) {
      case 'database':
        return this.searchDatabase({ keyword, year, severity, limit });

      case 'nvd':
        return this.searchNVD({ keyword, year, limit });

      case 'opencti':
        return this.searchOpenCTI({ keyword, limit });

      case 'vendor':
        // Vendor sources handled separately via vendor routes
        return {
          success: false,
          error: 'Vendor sources should be accessed via /api/vendor endpoints',
          data: []
        };

      default:
        // Auto fallback chain: DB → NVD → CIRCL → OpenCTI
        return this.autoFallbackSearch({ keyword, year, severity, limit });
    }
  }

  /**
   * Search in local PostgreSQL database
   * @param {Object} params - Search parameters
   * @returns {Promise<Object>} Database search results
   */
  async searchDatabase({ keyword, year, severity, limit }) {
    try {
      logger.info(`🗄️  [CVE Aggregator] Searching database: keyword="${keyword}", year=${year}, severity=${JSON.stringify(severity)}`);

      let query = `
        SELECT
          cve_id,
          summary,
          description,
          published_at,
          modified_at,
          cvss_score,
          severity,
          vulnerable_products,
          references,
          source,
          apt_groups,
          cisa_kev,
          exploited_in_wild,
          stored_at
        FROM vulnerabilities
        WHERE 1=1
      `;
      const params = [];
      let paramIndex = 1;

      // Keyword filter (CVE ID, summary, or vulnerable products)
      if (keyword && keyword.trim()) {
        query += ` AND (
          cve_id ILIKE $${paramIndex} OR
          summary ILIKE $${paramIndex} OR
          description ILIKE $${paramIndex} OR
          EXISTS (
            SELECT 1 FROM unnest(vulnerable_products) AS product
            WHERE product ILIKE $${paramIndex}
          )
        )`;
        params.push(`%${keyword.trim()}%`);
        paramIndex++;
      }

      // Year filter
      if (year && year !== 'all') {
        query += ` AND EXTRACT(YEAR FROM published_at) = $${paramIndex}`;
        params.push(parseInt(year));
        paramIndex++;
      }

      // Severity filter (array of severities)
      if (severity && severity.length > 0) {
        query += ` AND severity = ANY($${paramIndex})`;
        params.push(severity.map(s => s.toLowerCase()));
        paramIndex++;
      }

      // Order by published date (newest first)
      query += ` ORDER BY published_at DESC LIMIT $${paramIndex}`;
      params.push(limit);

      logger.info(`📊 [CVE Aggregator] Executing query with ${params.length} parameters`);
      const result = await pool.query(query, params);

      logger.info(`✅ [CVE Aggregator] Database returned ${result.rows.length} CVEs`);

      return {
        success: true,
        data: result.rows.map(row => this.normalizeDbResult(row)),
        source: 'database',
        cached: true,
        count: result.rows.length,
        filters: { keyword, year, severity, limit }
      };
    } catch (error) {
      logger.error(`❌ [CVE Aggregator] Database search failed:`, error.message);
      return {
        success: false,
        error: `Database search failed: ${error.message}`,
        data: [],
        count: 0
      };
    }
  }

  /**
   * Search NVD API (rate limited: 30 req/hour)
   * @param {Object} params - Search parameters
   * @returns {Promise<Object>} NVD search results
   */
  async searchNVD({ keyword, year, limit }) {
    try {
      logger.info(`📡 [CVE Aggregator] Searching NVD: keyword="${keyword}", year=${year}`);

      // Check rate limit before making request
      const rateStatus = this.cveFeed.checkRateLimit('nvd');
      if (!rateStatus.allowed) {
        throw new Error(`NVD rate limit exceeded. ${rateStatus.remaining}/${rateStatus.limit} requests remaining. Resets in 1 hour.`);
      }

      // Search via CVE Feed Service
      const results = await this.cveFeed.searchCVEsByKeyword(keyword, limit, 'nvd', year);

      logger.info(`✅ [CVE Aggregator] NVD returned ${results.length} CVEs`);

      return {
        success: true,
        data: results,
        source: 'nvd',
        cached: false,
        count: results.length,
        rateLimit: rateStatus,
        filters: { keyword, year, limit }
      };
    } catch (error) {
      logger.error(`❌ [CVE Aggregator] NVD search failed:`, error.message);
      return {
        success: false,
        error: error.message,
        data: [],
        count: 0
      };
    }
  }

  /**
   * Search OpenCTI (threat intelligence enrichment)
   * @param {Object} params - Search parameters
   * @returns {Promise<Object>} OpenCTI search results
   */
  async searchOpenCTI({ keyword, limit }) {
    try {
      if (!this.openCTI.isConfigured()) {
        throw new Error('OpenCTI not configured. Please set OPENCTI_URL and OPENCTI_TOKEN in .env');
      }

      logger.info(`🔗 [CVE Aggregator] Searching OpenCTI: keyword="${keyword}"`);

      // Get vulnerabilities from OpenCTI
      const cves = await this.openCTI.getVulnerabilities(limit);

      // Filter by keyword if provided
      let filtered = cves;
      if (keyword && keyword.trim()) {
        const term = keyword.toLowerCase();
        filtered = cves.filter(cve =>
          cve.name?.toLowerCase().includes(term) ||
          cve.description?.toLowerCase().includes(term) ||
          cve.cve_id?.toLowerCase().includes(term)
        );
      }

      logger.info(`✅ [CVE Aggregator] OpenCTI returned ${filtered.length} CVEs (filtered from ${cves.length})`);

      return {
        success: true,
        data: filtered,
        source: 'opencti',
        cached: false,
        count: filtered.length,
        filters: { keyword, limit }
      };
    } catch (error) {
      logger.error(`❌ [CVE Aggregator] OpenCTI search failed:`, error.message);
      return {
        success: false,
        error: error.message,
        data: [],
        count: 0
      };
    }
  }

  /**
   * Auto fallback search: Try multiple providers until success
   * @param {Object} params - Search parameters
   * @returns {Promise<Object>} First successful result
   */
  async autoFallbackSearch({ keyword, year, severity, limit }) {
    logger.info(`🔄 [CVE Aggregator] Starting auto-fallback search...`);

    const providers = [
      { name: 'database', fn: () => this.searchDatabase({ keyword, year, severity, limit }) },
      { name: 'nvd', fn: () => this.searchNVD({ keyword, year, limit }) },
      { name: 'circl', fn: () => this.searchCIRCL({ keyword, limit }) },
      { name: 'opencti', fn: () => this.searchOpenCTI({ keyword, limit }) }
    ];

    const errors = [];

    for (const provider of providers) {
      try {
        logger.info(`🔄 [CVE Aggregator] Trying ${provider.name}...`);
        const results = await provider.fn();

        if (results.success && results.data && results.data.length > 0) {
          logger.info(`✅ [CVE Aggregator] Success with ${provider.name}: ${results.data.length} results`);
          return {
            ...results,
            strategy: 'auto-fallback',
            attemptedProviders: providers.slice(0, providers.indexOf(provider) + 1).map(p => p.name)
          };
        }

        logger.info(`⚠️ [CVE Aggregator] ${provider.name} returned no results, trying next...`);
      } catch (error) {
        logger.warn(`⚠️ [CVE Aggregator] ${provider.name} failed: ${error.message}`);
        errors.push({ provider: provider.name, error: error.message });
        continue;
      }
    }

    // All providers failed
    logger.error(`❌ [CVE Aggregator] All providers failed`);
    return {
      success: false,
      error: 'All providers failed or returned no results',
      data: [],
      count: 0,
      errors,
      strategy: 'auto-fallback'
    };
  }

  /**
   * Search CIRCL API (fallback provider)
   * @param {Object} params - Search parameters
   * @returns {Promise<Object>} CIRCL search results
   */
  async searchCIRCL({ keyword, limit }) {
    try {
      logger.info(`📡 [CVE Aggregator] Searching CIRCL: keyword="${keyword}"`);

      const results = await this.cveFeed.searchCVEsByKeyword(keyword, limit, 'circl');

      logger.info(`✅ [CVE Aggregator] CIRCL returned ${results.length} CVEs`);

      return {
        success: true,
        data: results,
        source: 'circl',
        cached: false,
        count: results.length,
        filters: { keyword, limit }
      };
    } catch (error) {
      logger.error(`❌ [CVE Aggregator] CIRCL search failed:`, error.message);
      return {
        success: false,
        error: error.message,
        data: [],
        count: 0
      };
    }
  }

  /**
   * Get CVE by ID with smart fallback
   * @param {string} cveId - CVE identifier (e.g., CVE-2024-1234)
   * @returns {Promise<Object>} CVE details
   */
  async getCVEById(cveId) {
    logger.info(`🔍 [CVE Aggregator] Fetching CVE by ID: ${cveId}`);

    try {
      // STRATEGY 1: Try database first (instant, no API calls)
      const dbResult = await pool.query(
        'SELECT * FROM vulnerabilities WHERE cve_id = $1',
        [cveId]
      );

      if (dbResult.rows.length > 0) {
        logger.info(`✅ [CVE Aggregator] Found ${cveId} in database`);
        return {
          success: true,
          data: this.normalizeDbResult(dbResult.rows[0]),
          source: 'database',
          cached: true
        };
      }

      logger.info(`⚠️ [CVE Aggregator] ${cveId} not in database, trying APIs...`);

      // STRATEGY 2: Try NVD API
      try {
        const rateStatus = this.cveFeed.checkRateLimit('nvd');
        if (rateStatus.allowed) {
          const nvdData = await this.cveFeed.getCVEDetails(cveId, 'nvd');
          if (nvdData) {
            logger.info(`✅ [CVE Aggregator] Found ${cveId} in NVD`);
            return {
              success: true,
              data: nvdData,
              source: 'nvd',
              cached: false
            };
          }
        }
      } catch (nvdError) {
        logger.warn(`⚠️ [CVE Aggregator] NVD failed for ${cveId}: ${nvdError.message}`);
      }

      // STRATEGY 3: Try OpenCTI as last resort
      if (this.openCTI.isConfigured()) {
        try {
          const openctiData = await this.openCTI.getCVEById(cveId);
          if (openctiData) {
            logger.info(`✅ [CVE Aggregator] Found ${cveId} in OpenCTI`);
            return {
              success: true,
              data: openctiData,
              source: 'opencti',
              cached: false
            };
          }
        } catch (openctiError) {
          logger.warn(`⚠️ [CVE Aggregator] OpenCTI failed for ${cveId}: ${openctiError.message}`);
        }
      }

      // STRATEGY 4: Try CIRCL
      try {
        const circlData = await this.cveFeed.getCVEDetails(cveId, 'circl');
        if (circlData) {
          logger.info(`✅ [CVE Aggregator] Found ${cveId} in CIRCL`);
          return {
            success: true,
            data: circlData,
            source: 'circl',
            cached: false
          };
        }
      } catch (circlError) {
        logger.warn(`⚠️ [CVE Aggregator] CIRCL failed for ${cveId}: ${circlError.message}`);
      }

      // All providers failed
      throw new Error(`CVE ${cveId} not found in any data source (database, NVD, OpenCTI, CIRCL)`);
    } catch (error) {
      logger.error(`❌ [CVE Aggregator] Failed to fetch ${cveId}:`, error.message);
      return {
        success: false,
        error: error.message,
        data: null
      };
    }
  }

  /**
   * Get database statistics
   * @returns {Promise<Object>} Database statistics
   */
  async getDatabaseStats() {
    try {
      const totalQuery = await pool.query('SELECT COUNT(*) as total FROM vulnerabilities');
      const severityQuery = await pool.query(`
        SELECT
          severity,
          COUNT(*) as count
        FROM vulnerabilities
        GROUP BY severity
      `);
      const yearQuery = await pool.query(`
        SELECT
          EXTRACT(YEAR FROM published_at) as year,
          COUNT(*) as count
        FROM vulnerabilities
        WHERE published_at IS NOT NULL
        GROUP BY year
        ORDER BY year DESC
      `);

      return {
        success: true,
        data: {
          total: parseInt(totalQuery.rows[0].total),
          bySeverity: severityQuery.rows.reduce((acc, row) => {
            acc[row.severity] = parseInt(row.count);
            return acc;
          }, {}),
          byYear: yearQuery.rows.reduce((acc, row) => {
            acc[row.year] = parseInt(row.count);
            return acc;
          }, {})
        }
      };
    } catch (error) {
      logger.error(`❌ [CVE Aggregator] Failed to get database stats:`, error.message);
      return {
        success: false,
        error: error.message,
        data: null
      };
    }
  }

  /**
   * Normalize database result to standard format
   * @param {Object} row - Database row
   * @returns {Object} Normalized CVE object
   */
  normalizeDbResult(row) {
    return {
      id: row.cve_id,
      cve_id: row.cve_id,
      summary: row.summary || row.description || 'No description available',
      description: row.description || row.summary || 'No description available',
      published: row.published_at,
      published_at: row.published_at,
      modified: row.modified_at,
      modified_at: row.modified_at,
      cvss: parseFloat(row.cvss_score) || 0,
      cvss_score: parseFloat(row.cvss_score) || 0,
      severity: row.severity?.toLowerCase() || 'unknown',
      vulnerable_products: row.vulnerable_products || [],
      references: row.references || [],
      source: row.source || 'Database',
      apt_groups: row.apt_groups || [],
      cisa_kev: row.cisa_kev || false,
      exploited_in_wild: row.exploited_in_wild || false,
      stored_at: row.stored_at
    };
  }
}

module.exports = CVEAggregatorService;
