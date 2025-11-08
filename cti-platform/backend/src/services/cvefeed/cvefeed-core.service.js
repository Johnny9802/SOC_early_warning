const logger = require('../../utils/logger');
const CVEFeedCacheService = require('./cvefeed-cache.service');
const CVEFeedApiService = require('./cvefeed-api.service');
const CVEFeedFormatterService = require('./cvefeed-formatter.service');

/**
 * CVEFeedCoreService
 *
 * Main orchestrator for CVE Feed operations
 * Coordinates between cache, API, and formatter services
 * Implements search strategies, fallback mechanisms, and provider management
 */
class CVEFeedCoreService {
  constructor(config = {}) {
    this.baseUrl = config.apis?.cveFeed?.baseUrl || 'https://cve.circl.lu/api';
    this.maxRequestsPerHour = config.apis?.cveFeed?.maxRequestsPerHour || 50;

    // Initialize service dependencies
    this.cache = new CVEFeedCacheService({
      cacheTTL: 5 * 60 * 1000,
      maxRequestsPerHour: this.maxRequestsPerHour
    });

    this.api = new CVEFeedApiService({
      baseUrl: this.baseUrl,
      nvdBaseUrl: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
      cveOrgBaseUrl: 'https://cveawg.mitre.org/api/cve',
      circlBaseUrl: this.baseUrl
    });

    this.formatter = new CVEFeedFormatterService();
  }

  /**
   * Get Windows CVEs
   * @param {number} limit - Maximum results
   * @param {string} provider - Provider name
   * @returns {Promise<Array>} CVE results
   */
  async getWindowsCVEs(limit = 20, provider = 'nvd') {
    const normalizedProvider = this.normalizeProvider(provider);
    const cacheKey = this.cache.buildSearchCacheKey(normalizedProvider, 'Windows', limit);
    const cached = this.cache.getCached(cacheKey);
    if (cached) {
      return cached;
    }

    if (this.cache.isProviderOnCooldown(normalizedProvider)) {
      logger.warn(`⚠️ [CVE] Provider "${normalizedProvider}" is on cooldown, trying fallback...`);
      if (normalizedProvider === 'nvd') {
        try {
          const results = await this.searchCVEsByKeyword('Windows', limit, 'circl');
          if (results && results.length > 0) {
            this.cache.setCached(cacheKey, results);
            return results;
          }
        } catch (fallbackError) {
          logger.error(`❌ Fallback provider also failed:`, fallbackError.message);
        }
      }
      throw new Error(`Provider ${normalizedProvider} is on cooldown and no fallback available`);
    }

    try {
      const results = await this.searchCVEsByKeyword('Windows', limit, normalizedProvider);
      if (results && results.length > 0) {
        if (normalizedProvider === 'nvd') {
          this.cache.clearProviderCooldown('nvd');
        }
        this.cache.setCached(cacheKey, results);
        return results;
      }

      // Try fallback provider
      if (normalizedProvider !== 'nvd') {
        logger.warn(`[CVE] Provider "${normalizedProvider}" returned no results. Falling back to NVD.`);
        const fallback = await this.searchCVEsByKeyword('Windows', limit, 'nvd');
        if (fallback && fallback.length > 0) {
          this.cache.setCached(cacheKey, fallback);
          return fallback;
        }
      } else if (normalizedProvider !== 'circl') {
        logger.warn(`[CVE] NVD returned no results. Falling back to CIRCL.`);
        const fallback = await this.searchCVEsByKeyword('Windows', limit, 'circl');
        if (fallback && fallback.length > 0) {
          this.cache.setCached(cacheKey, fallback);
          return fallback;
        }
      }

      logger.warn(`⚠️ No CVEs found from any provider`);
      return [];
    } catch (error) {
      if (normalizedProvider === 'nvd' && /rate limit/i.test(error.message || '')) {
        this.cache.setProviderCooldown('nvd');
      }
      logger.error(`❌ Windows CVE search failed via ${normalizedProvider}:`, error.message);

      if (normalizedProvider !== 'circl') {
        try {
          logger.info(`Trying CIRCL as fallback...`);
          const fallback = await this.searchCVEsByKeyword('Windows', limit, 'circl');
          if (fallback && fallback.length > 0) {
            this.cache.setCached(cacheKey, fallback);
            return fallback;
          }
        } catch (fallbackError) {
          logger.error(`❌ Fallback also failed:`, fallbackError.message);
        }
      }

      throw error;
    }
  }

  /**
   * Search CVEs by keyword
   * @param {string} keyword - Search keyword
   * @param {number} limit - Maximum results
   * @param {string} provider - Provider name
   * @param {string|null} year - Year filter
   * @param {Object} options - Search options
   * @returns {Promise<Array>} CVE results
   */
  async searchCVEsByKeyword(keyword, limit = 20, provider = 'nvd', year = null, options = {}) {
    if (!keyword || keyword.trim().length < 2) {
      return [];
    }

    const {
      preferDatabase = true,
      fallbackToApi = true,
      forceRealTime = false
    } = options;

    const normalizedProvider = this.normalizeProvider(provider);

    // STRATEGY 1: Try database first
    if (preferDatabase && !forceRealTime) {
      try {
        const dbResults = await this.searchInDatabase(keyword, limit, year);
        if (dbResults.length > 0) {
          logger.info(`✅ [CVE Feed] Found ${dbResults.length} results in database (no API call needed)`);
          return dbResults;
        }
        logger.info(`⚠️ [CVE Feed] Database returned no results, falling back to API...`);
      } catch (dbError) {
        logger.warn(`⚠️ [CVE Feed] Database search failed: ${dbError.message}`);
      }
    }

    // STRATEGY 2: Check cache
    const cacheKey = this.cache.buildSearchCacheKey(normalizedProvider, keyword, limit, year);
    const cached = this.cache.getCached(cacheKey);
    if (cached && !forceRealTime) {
      logger.info(`📦 [CVE Feed] Using cached results for "${keyword}"`);
      return cached;
    }

    // STRATEGY 3: Fallback to API
    if (!fallbackToApi && !forceRealTime) {
      logger.warn(`⚠️ [CVE Feed] API fallback disabled, returning empty results`);
      return [];
    }

    // Check if keyword is a CVE ID
    const possibleCveId = keyword.trim().toUpperCase();
    if (/^CVE-\d{4}-\d{4,}$/i.test(possibleCveId)) {
      try {
        const detail = await this.getCVEDetails(possibleCveId, normalizedProvider);
        if (detail) {
          const normalizedDetail = this.formatter.normalizeDetailForList(detail);
          if (normalizedDetail) {
            const payload = [normalizedDetail];
            this.cache.setCached(cacheKey, payload);
            return payload;
          }
        }
      } catch (detailError) {
        logger.warn(`⚠️ Unable to fetch detail for ${possibleCveId}: ${detailError.message}`);
      }
    }

    try {
      let results = [];

      switch (normalizedProvider) {
        case 'cve_org':
          results = await this.searchFromCVEOrg(keyword, limit);
          break;
        case 'circl':
          results = await this.searchFromCIRCL(keyword, limit);
          break;
        case 'nvd':
        default:
          results = await this.searchFromNVD(keyword, limit, year);
          break;
      }

      if (results.length > 0) {
        this.cache.setCached(cacheKey, results);
      }

      return results;
    } catch (error) {
      logger.error(`❌ CVE search failed for "${keyword}" via ${normalizedProvider}:`, error.message);

      // Handle provider-specific errors
      if (error.isRateLimit) {
        this.cache.setProviderCooldown(normalizedProvider, 55 * 60 * 1000);
      }

      // Check cache one more time
      const fallback = this.cache.getCached(cacheKey);
      if (fallback) {
        logger.info(`Using cached data from previous successful request`);
        return fallback;
      }

      // Try alternative provider as last resort
      if (normalizedProvider !== 'circl') {
        try {
          logger.info(`Attempting CIRCL as final fallback...`);
          const altResults = await this.searchFromCIRCL(keyword, limit);
          if (altResults.length > 0) {
            this.cache.setCached(cacheKey, altResults);
            return altResults;
          }
        } catch (fallbackError) {
          logger.warn(`⚠️ CIRCL fallback failed for "${keyword}": ${fallbackError.message}`);
        }
      }

      logger.warn(`⚠️ All providers failed for "${keyword}". Returning empty results.`);
      return [];
    }
  }

  /**
   * Search CVEs from NVD
   * @param {string} keyword - Search keyword
   * @param {number} limit - Maximum results
   * @param {string|null} year - Year filter
   * @returns {Promise<Array>} Formatted CVE results
   */
  async searchFromNVD(keyword, limit = 20, year = null) {
    const rateStatus = this.cache.checkRateLimit('nvd');
    if (!rateStatus.allowed || this.cache.isProviderOnCooldown('nvd')) {
      throw new Error('NVD rate limit exceeded or on cooldown');
    }

    this.cache.recordRequest('nvd');

    const response = await this.api.searchNVD(keyword, limit, year);

    if (!response.vulnerabilities || response.vulnerabilities.length === 0) {
      return [];
    }

    const formatted = response.vulnerabilities
      .map(item => this.formatter.formatNvdCVE(item.cve))
      .filter(Boolean);

    if (formatted.length > 0) {
      this.cache.clearProviderCooldown('nvd');
      logger.info(`✅ [NVD] Successfully formatted ${formatted.length} real CVE records`);
      return formatted;
    }

    logger.warn(`⚠️ [NVD] Formatting failed for all results`);
    return [];
  }

  /**
   * Search CVEs from CVE.org
   * @param {string} keyword - Search keyword
   * @param {number} limit - Maximum results
   * @returns {Promise<Array>} Formatted CVE results
   */
  async searchFromCVEOrg(keyword, limit = 20) {
    if (this.cache.isProviderOnCooldown('cve_org')) {
      logger.warn(`⚠️ [CVE.ORG] Provider on cooldown, falling back to CIRCL`);
      const results = await this.searchFromCIRCL(keyword, limit);
      if (results.length > 0) {
        return results;
      }
      throw new Error('CVE.ORG on cooldown and CIRCL returned no results');
    }

    const cveList = await this.api.searchCVEOrg(keyword, limit);

    const formatted = cveList
      .map(record => this.formatter.formatCveOrgRecord(record))
      .filter(Boolean);

    logger.info(`✅ [CVE.ORG] Formatted ${formatted.length} CVE records`);

    const normalizedTerm = keyword.trim().toLowerCase();
    const filtered = this.formatter.filterResultsByKeyword(formatted, normalizedTerm)
      .map(item => ({ ...item, source: 'CVE.ORG' }))
      .slice(0, limit);

    if (filtered.length > 0) {
      logger.info(`✅ [CVE.ORG] Found ${filtered.length} matching CVEs for "${keyword}"`);
      return filtered;
    }

    // Try loose matching
    const looseFiltered = this.formatter.filterResultsByKeyword(formatted, normalizedTerm, true)
      .map(item => ({ ...item, source: 'CVE.ORG' }))
      .slice(0, limit);

    if (looseFiltered.length > 0) {
      logger.info(`✅ [CVE.ORG] Found ${looseFiltered.length} loose matching CVEs for "${keyword}"`);
      return looseFiltered;
    }

    logger.warn(`⚠️ [CVE.ORG] No matches found for keyword "${keyword}"`);

    // Return most recent as fallback
    if (formatted.length > 0) {
      logger.info(`📋 [CVE.ORG] Returning ${Math.min(limit, formatted.length)} most recent CVEs as fallback`);
      return formatted.slice(0, limit).map(item => ({ ...item, source: 'CVE.ORG (recent)' }));
    }

    return [];
  }

  /**
   * Search CVEs from CIRCL
   * @param {string} keyword - Search keyword
   * @param {number} limit - Maximum results
   * @returns {Promise<Array>} Formatted CVE results
   */
  async searchFromCIRCL(keyword, limit = 20) {
    if (this.cache.isProviderOnCooldown('circl')) {
      throw new Error('CIRCL provider on cooldown');
    }

    logger.info(`🔍 [CIRCL] Searching for CVEs matching "${keyword}"...`);

    const normalizedTerm = keyword.trim().toLowerCase();
    const results = [];

    // Strategy 1: Try vendor/product search
    const variants = this.buildCirclSearchVariants(keyword);
    if (variants.length > 0) {
      logger.info(`🔍 [CIRCL] Trying vendor/product search with ${variants.length} variants...`);

      for (const variant of variants) {
        try {
          const entries = await this.api.fetchCirclByVendorProduct(variant.vendor, variant.product);
          if (entries.length > 0) {
            const formatted = entries
              .map(entry => this.formatter.formatCirclRecord(entry))
              .filter(Boolean)
              .map(item => ({ ...item, source: 'CIRCL' }));

            logger.info(`✅ [CIRCL] Found ${formatted.length} CVEs for ${variant.vendor}/${variant.product}`);
            results.push(...formatted);
          }
        } catch (error) {
          logger.warn(`⚠️ [CIRCL] Vendor/product search failed for ${variant.vendor}/${variant.product}: ${error.message}`);
        }

        if (results.length >= limit) break;
      }
    }

    // Strategy 2: Fetch latest and filter
    if (results.length < limit) {
      logger.info(`🔍 [CIRCL] Fetching latest CVEs to filter by keyword (current results: ${results.length}/${limit})...`);

      try {
        const latest = await this.fetchLatestFromCircl(Math.max(limit * 3, 150));
        const filtered = this.formatter.filterResultsByKeyword(latest, normalizedTerm)
          .map(item => ({ ...item, source: 'CIRCL' }));

        logger.info(`✅ [CIRCL] Filtered to ${filtered.length} matching CVEs`);
        results.push(...filtered);
      } catch (error) {
        logger.error(`❌ [CIRCL] Failed to fetch latest CVEs: ${error.message}`);

        if (results.length === 0) {
          throw error;
        }
      }
    }

    if (results.length > 0) {
      const unique = this.formatter.mergeUniqueResults(results, limit);
      logger.info(`✅ [CIRCL] Returning ${unique.length} unique real CVE records`);
      return unique;
    }

    logger.warn(`⚠️ [CIRCL] No results found for "${keyword}"`);
    return [];
  }

  /**
   * Fetch latest CVEs from CIRCL
   * @param {number} count - Number of CVEs
   * @returns {Promise<Array>} Formatted CVE results
   */
  async fetchLatestFromCircl(count = 100) {
    const cached = this.cache.getCirclLatestCache();
    if (cached) {
      return cached;
    }

    const rawData = await this.api.fetchLatestFromCircl(count);

    const formatted = [];
    const formatErrors = [];

    for (let i = 0; i < rawData.length; i++) {
      try {
        const entry = rawData[i];
        const formattedEntry = this.formatter.formatCirclRecord(entry);

        if (formattedEntry) {
          formatted.push(formattedEntry);
        } else {
          formatErrors.push({
            index: i,
            reason: 'Formatting returned null',
            cveId: entry?.id || entry?.cve_id || 'unknown'
          });
        }
      } catch (formatError) {
        formatErrors.push({
          index: i,
          reason: formatError.message,
          cveId: rawData[i]?.id || rawData[i]?.cve_id || 'unknown'
        });
      }
    }

    logger.info(`✅ [CIRCL] Successfully formatted ${formatted.length}/${rawData.length} CVE records`);

    if (formatErrors.length > 0) {
      logger.warn(`⚠️ [CIRCL] ${formatErrors.length} records failed formatting`);
    }

    if (formatted.length === 0 && rawData.length > 0) {
      throw new Error(`All ${rawData.length} CIRCL records failed formatting validation`);
    }

    this.cache.setCirclLatestCache(formatted);
    return formatted;
  }

  /**
   * Build CIRCL search variants for vendor/product
   * @param {string} keyword - Search keyword
   * @returns {Array} Array of {vendor, product} objects
   */
  buildCirclSearchVariants(keyword) {
    const variants = [];
    const normalized = keyword.trim().toLowerCase();

    const vendorMappings = [
      { match: ['windows', 'microsoft'], vendor: 'microsoft' },
      { match: ['palo alto', 'pan-os'], vendor: 'paloalto' },
      { match: ['fortinet', 'fortigate'], vendor: 'fortinet' },
      { match: ['cisco'], vendor: 'cisco' },
      { match: ['vmware'], vendor: 'vmware' },
      { match: ['apache'], vendor: 'apache' },
      { match: ['nginx'], vendor: 'nginx' }
    ];

    const mapping = vendorMappings.find(entry => entry.match.some(term => normalized.includes(term)));
    if (mapping) {
      const product = normalized
        .replace(mapping.vendor, '')
        .replace(/microsoft|palo alto|fortinet|cisco|vmware|apache|nginx/g, '')
        .trim()
        .replace(/\s+/g, '_') || mapping.vendor;
      if (product) {
        variants.push({ vendor: mapping.vendor, product });
      }
    }

    const parts = normalized.split(/\s+/);
    if (parts.length === 2) {
      const [first, second] = parts;
      variants.push({ vendor: first, product: second });
      variants.push({ vendor: second, product: first });
    }

    return variants.filter(variant => variant.vendor && variant.product).slice(0, 4);
  }

  /**
   * Get CVE details
   * @param {string} cveId - CVE ID
   * @param {string|null} preferredProvider - Preferred provider
   * @returns {Promise<Object>} CVE details
   */
  async getCVEDetails(cveId, preferredProvider = null) {
    logger.info(`📋 Getting CVE details for ${cveId}`);

    const cached = this.cache.getCached(cveId);
    if (cached) {
      logger.info(`📦 Using cached data for ${cveId}`);
      return cached;
    }

    const providers = ['nvd', 'cve_org', 'circl'];
    const normalizedPreferred = preferredProvider ? this.normalizeProvider(preferredProvider) : null;

    if (normalizedPreferred && providers.includes(normalizedPreferred)) {
      providers.splice(providers.indexOf(normalizedPreferred), 1);
      providers.unshift(normalizedPreferred);
    }

    for (const provider of providers) {
      let data = null;

      if (provider === 'nvd') {
        const vuln = await this.api.getCVEFromNVD(cveId);
        if (vuln) {
          const cvssData = vuln.metrics?.cvssMetricV31?.[0]?.cvssData || vuln.metrics?.cvssMetricV30?.[0]?.cvssData;
          const products = this.formatter.extractProductsFromConfigurations(vuln);

          data = {
            id: vuln.id,
            description: vuln.descriptions?.find(d => d.lang === 'en')?.value || 'No description available',
            published: vuln.published,
            modified: vuln.lastModified,
            cvss: cvssData?.baseScore || 0,
            cvss_v3_vector: cvssData?.vectorString || 'N/A',
            severity: vuln.metrics?.cvssMetricV31?.[0]?.baseSeverity || 'UNKNOWN',
            cwe: vuln.weaknesses?.[0]?.description?.[0]?.value || 'Unknown',
            references: vuln.references?.map(r => r.url) || [],
            source: 'NVD',
            vulnerable_products: products,
            patch_available: vuln.references?.some(r => r.tags?.includes('Patch')) || false
          };
        }
      } else if (provider === 'cve_org') {
        const record = await this.api.getCVEFromCVEOrg(cveId);
        if (record) {
          const formatted = this.formatter.formatCveOrgRecord(record);
          if (formatted) {
            const cna = record.containers?.cna || {};
            const description = (cna.descriptions || []).find(d => d.lang === 'en')?.value || formatted.summary;
            const metrics = (cna.metrics || []).find(metric => metric.cvssV3_1 || metric.cvssV3 || metric.cvssV30 || metric.cvssV31) || {};
            const cvssData = metrics.cvssV3_1 || metrics.cvssV31 || metrics.cvssV3 || metrics.cvssV30 || {};
            const references = (cna.references || []).map(ref => ref.url).filter(Boolean);
            const patches = references.filter(ref => /patch|advisory|update/i.test(ref));

            data = {
              ...formatted,
              description,
              cvss_v3_vector: cvssData.vectorString || cvssData.vectorString?.toUpperCase(),
              severity: cvssData.baseSeverity?.toLowerCase() || formatted.severity,
              references,
              patch_available: patches.length > 0,
              source: 'CVE.ORG'
            };
          }
        }
      } else if (provider === 'circl') {
        const entry = await this.api.getCVEFromCIRCL(cveId);
        if (entry) {
          const base = this.formatter.formatCirclRecord(entry);
          if (base) {
            const references = Array.isArray(entry.references) ? entry.references : [];
            const patches = references.filter(ref => /patch|advisory|update/i.test(ref));

            data = {
              ...base,
              description: entry.summary || entry.description || base.summary,
              cvss_v3_vector: entry.cvss3_vector || entry.cvss_vector,
              patch_available: patches.length > 0,
              vendor: entry.vendor,
              product: entry.product,
              source: 'CIRCL'
            };
          }
        }
      }

      if (data) {
        logger.info(`✅ Using ${provider.toUpperCase()} data for ${cveId}`);
        this.cache.setCached(cveId, data);
        return data;
      }
    }

    logger.error(`❌ CVE ${cveId} not found in any provider (NVD, CVE.ORG, CIRCL)`);
    throw new Error(`CVE ${cveId} not found in any provider`);
  }

  /**
   * Normalize provider name
   * @param {string} provider - Provider name
   * @returns {string} Normalized provider name
   */
  normalizeProvider(provider) {
    const value = (provider || 'nvd').toString().toLowerCase();
    if (['cve_org', 'cve', 'cve.org', 'official'].includes(value)) {
      return 'cve_org';
    }
    if (['circl', 'cvefeed', 'cve_feed', 'cvefeed.io'].includes(value)) {
      return 'circl';
    }
    return 'nvd';
  }

  /**
   * Get rate limit status
   * @returns {Object} Rate limit status
   */
  getRateLimitStatus() {
    return this.cache.getRateLimitStatus();
  }

  /**
   * Search in database
   * @param {string} keyword - Search keyword
   * @param {number} limit - Maximum results
   * @param {string|null} year - Year filter
   * @returns {Promise<Array>} Database results
   */
  async searchInDatabase(keyword, limit = 20, year = null) {
    try {
      const { pool } = require('../../database/db');

      let query = `
        SELECT
          cve_id as id,
          summary,
          description,
          published_at as published,
          modified_at as modified,
          cvss_score as cvss,
          severity,
          vulnerable_products,
          "references",
          source,
          apt_groups
        FROM vulnerabilities
        WHERE
          cve_id ILIKE $1 OR
          summary ILIKE $1 OR
          description ILIKE $1 OR
          EXISTS (
            SELECT 1 FROM unnest(vulnerable_products) AS product
            WHERE product ILIKE $1
          )
      `;

      const params = [`%${keyword}%`];
      let paramIndex = 2;

      if (year && year !== 'all') {
        query += ` AND EXTRACT(YEAR FROM published_at) = $${paramIndex}`;
        params.push(parseInt(year));
        paramIndex++;
      }

      query += ` ORDER BY published_at DESC LIMIT $${paramIndex}`;
      params.push(limit);

      const result = await pool.query(query, params);

      return result.rows.map(row => ({
        id: row.id,
        summary: row.summary || row.description || 'No description',
        published: row.published,
        modified: row.modified,
        cvss: parseFloat(row.cvss) || 0,
        severity: row.severity?.toLowerCase() || 'unknown',
        vulnerable_products: row.vulnerable_products || [],
        references: row.references || [],
        source: 'Database (cached)',
        apt_groups: row.apt_groups || []
      }));
    } catch (error) {
      logger.error(`❌ [CVE Feed] Database search error:`, error.message);
      throw error;
    }
  }
}

module.exports = CVEFeedCoreService;
