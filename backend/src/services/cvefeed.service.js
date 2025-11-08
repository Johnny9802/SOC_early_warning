const axios = require('axios');
const config = require('../config/config');
const { cveRateLimitOps } = require('../database/db');
const logger = require('../utils/logger');


class CVEFeedService {
  constructor() {
    this.baseUrl = config.apis.cveFeed.baseUrl;
    this.maxRequestsPerHour = config.apis.cveFeed.maxRequestsPerHour;
    this.nvdBaseUrl = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
    // CVE.org API v1 endpoint - official CVE API
    this.cveOrgBaseUrl = 'https://cveawg.mitre.org/api/cve';
    this.circlBaseUrl = this.baseUrl;
    this.circlCache = { data: null, timestamp: 0 };
    this.circlLatestCache = { data: null, timestamp: 0 };
    this.providerCooldowns = {};

    // In-memory cache with TTL (5 minutes default)
    this.memoryCache = new Map();
    this.cacheTTL = 5 * 60 * 1000; // 5 minutes
  }

  // Helper methods for in-memory caching
  getCached(key) {
    const cached = this.memoryCache.get(key);
    if (!cached) return null;

    const isExpired = Date.now() - cached.timestamp > this.cacheTTL;
    if (isExpired) {
      this.memoryCache.delete(key);
      return null;
    }

    return cached.data;
  }

  setCached(key, data) {
    this.memoryCache.set(key, {
      data,
      timestamp: Date.now()
    });
  }

  checkRateLimit(provider = 'nvd') {
    if (this.isProviderOnCooldown(provider)) {
      return {
        allowed: false,
        remaining: 0,
        limit: this.maxRequestsPerHour
      };
    }

    if (provider !== 'nvd') {
      return {
        allowed: true,
        remaining: Infinity,
        limit: Infinity
      };
    }

    // Clean old requests first
    cveRateLimitOps.cleanOldRequests();

    // Check current count
    const currentCount = cveRateLimitOps.getRequestCount();

    if (currentCount >= this.maxRequestsPerHour) {
      this.setProviderCooldown('nvd');
      throw new Error(`CVE API rate limit exceeded. Maximum ${this.maxRequestsPerHour} requests per hour allowed.`);
    }

    return {
      allowed: true,
      remaining: this.maxRequestsPerHour - currentCount,
      limit: this.maxRequestsPerHour
    };
  }

  recordRequest(provider = 'nvd') {
    if (provider !== 'nvd') return;
    cveRateLimitOps.addRequest();
  }

  async getWindowsCVEs(limit = 20, provider = 'nvd') {
    const normalizedProvider = this.normalizeProvider(provider);
    const cacheKey = this.buildSearchCacheKey(normalizedProvider, 'Windows', limit);
    const cached = this.getCached(cacheKey);
    if (cached) {
      return cached;
    }

    if (this.isProviderOnCooldown(normalizedProvider)) {
      logger.warn(`⚠️ [CVE] Provider "${normalizedProvider}" is on cooldown, trying fallback...`);
      // Try other providers instead of returning mock data
      if (normalizedProvider === 'nvd') {
        try {
          const results = await this.searchCVEsByKeyword('Windows', limit, 'circl');
          if (results && results.length > 0) {
            this.setCached(cacheKey, results);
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
          this.clearProviderCooldown('nvd');
        }
        this.setCached(cacheKey, results);
        return results;
      }

      // Try fallback provider
      if (normalizedProvider !== 'nvd') {
        logger.warn(`[CVE] Provider "${normalizedProvider}" returned no results. Falling back to NVD.`);
        const fallback = await this.searchCVEsByKeyword('Windows', limit, 'nvd');
        if (fallback && fallback.length > 0) {
          this.setCached(cacheKey, fallback);
          return fallback;
        }
      } else if (normalizedProvider !== 'circl') {
        logger.warn(`[CVE] NVD returned no results. Falling back to CIRCL.`);
        const fallback = await this.searchCVEsByKeyword('Windows', limit, 'circl');
        if (fallback && fallback.length > 0) {
          this.setCached(cacheKey, fallback);
          return fallback;
        }
      }

      logger.warn(`⚠️ No CVEs found from any provider`);
      return [];
    } catch (error) {
      if (normalizedProvider === 'nvd' && /rate limit/i.test(error.message || '')) {
        this.setProviderCooldown('nvd');
      }
      logger.error(`❌ Windows CVE search failed via ${normalizedProvider}:`, error.message);

      // Try fallback provider on error
      if (normalizedProvider !== 'circl') {
        try {
          logger.info(`Trying CIRCL as fallback...`);
          const fallback = await this.searchCVEsByKeyword('Windows', limit, 'circl');
          if (fallback && fallback.length > 0) {
            this.setCached(cacheKey, fallback);
            return fallback;
          }
        } catch (fallbackError) {
          logger.error(`❌ Fallback also failed:`, fallbackError.message);
        }
      }

      throw error;
    }
  }

  async searchCVEsByKeyword(keyword, limit = 20, provider = 'nvd', year = null, options = {}) {
    if (!keyword || keyword.trim().length < 2) {
      return [];
    }

    const {
      preferDatabase = true,    // NEW: Try database first (avoids API calls)
      fallbackToApi = true,      // NEW: Fallback to API if database empty
      forceRealTime = false      // NEW: Skip database, force API call
    } = options;

    const normalizedProvider = this.normalizeProvider(provider);

    // STRATEGY 1: Try database first (unless forceRealTime)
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

    // STRATEGY 2: Check cache (5 min TTL)
    const cacheKey = this.buildSearchCacheKey(normalizedProvider, keyword, limit, year);
    const cached = this.getCached(cacheKey);
    if (cached && !forceRealTime) {
      logger.info(`📦 [CVE Feed] Using cached results for "${keyword}"`);
      return cached;
    }

    // STRATEGY 3: Fallback to API (only if allowed and not rate limited)
    if (!fallbackToApi && !forceRealTime) {
      logger.warn(`⚠️ [CVE Feed] API fallback disabled, returning empty results`);
      return [];
    }

    const possibleCveId = keyword.trim().toUpperCase();
    if (/^CVE-\d{4}-\d{4,}$/i.test(possibleCveId)) {
      try {
        const detail = await this.getCVEDetails(possibleCveId, normalizedProvider);
        if (detail) {
          const normalizedDetail = this.normalizeDetailForList(detail);
          if (normalizedDetail) {
            const payload = [normalizedDetail];
            this.setCached(cacheKey, payload);
            return payload;
          }
        }
      } catch (detailError) {
        logger.warn(`⚠️ Unable to fetch detail for ${possibleCveId}: ${detailError.message}`);
      }
    }

    try {
      switch (normalizedProvider) {
        case 'cve_org':
          {
            if (this.isProviderOnCooldown('cve_org')) {
              logger.warn(`⚠️ CVE.ORG provider is on cooldown, falling back to CIRCL`);
              const results = await this.searchCVEsFromCIRCL(keyword, limit);
              if (results.length > 0) {
                this.setCached(cacheKey, results);
                return results;
              }
              throw new Error('CVE.ORG on cooldown and CIRCL returned no results');
            }
            const results = await this.searchCVEsFromCVEOrg(keyword, limit);
            if (results.length > 0) {
              this.setCached(cacheKey, results);
            }
            return results;
          }
        case 'circl':
          {
            if (this.isProviderOnCooldown('circl')) {
              logger.warn(`⚠️ CIRCL provider is on cooldown, falling back to NVD`);
              try {
                const results = await this.searchCVEsFromNVD(keyword, limit, year);
                if (results.length > 0) {
                  this.setCached(cacheKey, results);
                  return results;
                }
              } catch (nvdError) {
                logger.error(`❌ NVD fallback also failed: ${nvdError.message}`);
              }
              throw new Error('CIRCL on cooldown and NVD failed');
            }
            const results = await this.searchCVEsFromCIRCL(keyword, limit);
            if (results.length > 0) {
              this.setCached(cacheKey, results);
            }
            return results;
          }
        case 'nvd':
        default:
          {
            const results = await this.searchCVEsFromNVD(keyword, limit, year);
            if (results.length > 0) {
              this.setCached(cacheKey, results);
            }
            return results;
          }
      }
    } catch (error) {
      logger.error(`❌ CVE search failed for "${keyword}" via ${normalizedProvider}:`, error.message);
      if (normalizedProvider === 'nvd' && /rate limit/i.test(error.message || '')) {
        this.setProviderCooldown('nvd');
      }
      if (normalizedProvider === 'cve_org') {
        this.setProviderCooldown('cve_org', 30 * 60 * 1000);
      }
      if (normalizedProvider === 'circl') {
        this.setProviderCooldown('circl', 10 * 60 * 1000);
      }

      // Check cache one more time
      const fallback = this.getCached(cacheKey);
      if (fallback) {
        logger.info(`Using cached data from previous successful request`);
        return fallback;
      }

      // Try alternative provider as last resort
      if (normalizedProvider !== 'circl') {
        try {
          logger.info(`Attempting CIRCL as final fallback...`);
          const altResults = await this.searchCVEsFromCIRCL(keyword, limit);
          if (altResults.length > 0) {
            this.setCached(cacheKey, altResults);
            return altResults;
          }
        } catch (fallbackError) {
          logger.warn(`⚠️ CIRCL fallback failed for "${keyword}": ${fallbackError.message}`);
        }
      }

      // No mock data - return empty array
      logger.warn(`⚠️ All providers failed for "${keyword}". Returning empty results.`);
      return [];
    }
  }

  async searchCVEsFromNVD(keyword, limit = 20, year = null) {
    const rateStatus = this.checkRateLimit('nvd');
    if (!rateStatus.allowed || this.isProviderOnCooldown('nvd')) {
      throw new Error('NVD rate limit exceeded or on cooldown');
    }

    this.recordRequest('nvd');
    if (year) {
      logger.info(`🔍 [NVD] Searching for CVEs matching "${keyword}" (year: ${year})...`);
    } else {
      logger.info(`🔍 [NVD] Searching for CVEs matching "${keyword}"...`);
    }

    try {
      const params = {
        keywordSearch: keyword,
        resultsPerPage: limit,
        keywordExactMatch: false
      };

      // Add date range for specific year
      if (year && year !== 'all') {
        const yearNum = parseInt(year, 10);
        params.pubStartDate = `${yearNum}-01-01T00:00:00.000`;
        params.pubEndDate = `${yearNum}-12-31T23:59:59.999`;
        logger.info(`📅 [NVD] Date range: ${params.pubStartDate} to ${params.pubEndDate}`);
      }

      const response = await axios.get(`${this.nvdBaseUrl}`, {
        params,
        timeout: 12000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0'
        }
      });

      if (!response.data?.vulnerabilities?.length) {
        logger.warn(`⚠️ [NVD] No results found for "${keyword}"${year ? ` in year ${year}` : ''}`);
        return [];
      }

      logger.info(`✅ [NVD] Found ${response.data.vulnerabilities.length} CVEs for "${keyword}"${year ? ` in year ${year}` : ''}`);

      const formatted = response.data.vulnerabilities
        .map(item => this.formatNvdCVE(item.cve))
        .filter(Boolean);

      if (formatted.length > 0) {
        this.clearProviderCooldown('nvd');
        logger.info(`✅ [NVD] Successfully formatted ${formatted.length} real CVE records`);
        return formatted;
      }

      logger.warn(`⚠️ [NVD] Formatting failed for all results`);
      return [];
    } catch (error) {
      if (/rate limit/i.test(error.message || '') && !this.isProviderOnCooldown('nvd')) {
        this.setProviderCooldown('nvd');
      }
      logger.error(`❌ [NVD] Search failed for "${keyword}": ${error.message}`);
      throw error; // Re-throw to trigger fallback chain
    }
  }

  /**
   * FIXED: Now uses the actual CVE.org API instead of falling back to CIRCL
   *
   * CVE.org API Documentation: https://cveawg.mitre.org/api/
   * The API supports searching CVEs by keyword, but the official API is limited.
   * For keyword search, we fetch recent CVEs and filter them locally.
   */
  async searchCVEsFromCVEOrg(keyword, limit = 20) {
    if (this.isProviderOnCooldown('cve_org')) {
      logger.warn(`⚠️ [CVE.ORG] Provider on cooldown`);
      throw new Error('CVE.ORG provider on cooldown');
    }

    logger.info(`🔍 [CVE.ORG] Searching for CVEs matching "${keyword}"...`);

    try {
      // CVE.org doesn't have a direct keyword search endpoint
      // We need to use their search by fetching recent CVEs
      // Alternative: Use the CVE List endpoint with filtering
      const searchUrl = `${this.cveOrgBaseUrl}-list`;

      logger.info(`📡 [CVE.ORG] Fetching from: ${searchUrl}`);

      const response = await axios.get(searchUrl, {
        params: {
          // CVE.org API parameters
          state: 'PUBLISHED',
          // Fetch more than needed to allow for filtering
          pageSize: Math.max(limit * 3, 100)
        },
        timeout: 15000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0',
          'Accept': 'application/json'
        }
      });

      logger.info(`📥 [CVE.ORG] Response status: ${response.status}`);

      // Check response structure
      if (!response.data) {
        logger.warn(`⚠️ [CVE.ORG] Empty response data`);
        throw new Error('CVE.ORG returned empty response');
      }

      // Handle different possible response structures
      let cveList = [];
      if (Array.isArray(response.data)) {
        cveList = response.data;
      } else if (response.data.cveRecords && Array.isArray(response.data.cveRecords)) {
        cveList = response.data.cveRecords;
      } else if (response.data.vulnerabilities && Array.isArray(response.data.vulnerabilities)) {
        cveList = response.data.vulnerabilities;
      } else {
        logger.warn(`⚠️ [CVE.ORG] Unexpected response structure:`, Object.keys(response.data));
        throw new Error('CVE.ORG returned unexpected data structure');
      }

      if (cveList.length === 0) {
        logger.warn(`⚠️ [CVE.ORG] No CVE records in response`);
        return [];
      }

      logger.info(`📋 [CVE.ORG] Retrieved ${cveList.length} CVE records, filtering by keyword "${keyword}"...`);

      // Format all CVEs
      const formatted = cveList
        .map(record => this.formatCveOrgRecord(record))
        .filter(Boolean);

      logger.info(`✅ [CVE.ORG] Formatted ${formatted.length} CVE records`);

      // Filter by keyword
      const normalizedTerm = keyword.trim().toLowerCase();
      const filtered = this.filterResultsByKeyword(formatted, normalizedTerm)
        .map(item => ({ ...item, source: 'CVE.ORG' }))
        .slice(0, limit);

      if (filtered.length > 0) {
        logger.info(`✅ [CVE.ORG] Found ${filtered.length} matching CVEs for "${keyword}"`);
        return filtered;
      }

      // If no exact matches, try loose matching
      const looseFiltered = this.filterResultsByKeyword(formatted, normalizedTerm, true)
        .map(item => ({ ...item, source: 'CVE.ORG' }))
        .slice(0, limit);

      if (looseFiltered.length > 0) {
        logger.info(`✅ [CVE.ORG] Found ${looseFiltered.length} loose matching CVEs for "${keyword}"`);
        return looseFiltered;
      }

      logger.warn(`⚠️ [CVE.ORG] No matches found for keyword "${keyword}" in ${formatted.length} records`);

      // Return most recent CVEs as fallback
      if (formatted.length > 0) {
        logger.info(`📋 [CVE.ORG] Returning ${Math.min(limit, formatted.length)} most recent CVEs as fallback`);
        return formatted.slice(0, limit).map(item => ({ ...item, source: 'CVE.ORG (recent)' }));
      }

      return [];

    } catch (error) {
      logger.error(`❌ [CVE.ORG] Search failed:`, {
        message: error.message,
        response: error.response?.status,
        data: error.response?.data ? JSON.stringify(error.response.data).substring(0, 200) : 'N/A'
      });

      // Set cooldown on repeated failures
      if (error.response?.status === 429 || error.response?.status >= 500) {
        this.setProviderCooldown('cve_org', 30 * 60 * 1000);
      }

      throw error; // Re-throw to trigger fallback chain
    }
  }

  /**
   * FIXED: CIRCL returns ARRAY directly, not object with results key
   *
   * CIRCL API Documentation: https://cve.circl.lu/api/
   * Endpoints:
   * - /api/last/{count} - Get last N CVEs - RETURNS ARRAY DIRECTLY
   * - /api/search/{vendor}/{product} - Search by vendor/product
   * - /api/cve/{cve_id} - Get specific CVE
   *
   * ENHANCED ERROR HANDLING:
   * - Distinguishes empty results from errors
   * - Handles invalid JSON responses
   * - Provides detailed error context
   * - Implements fallback strategies
   */
  async searchCVEsFromCIRCL(keyword, limit = 20) {
    if (this.isProviderOnCooldown('circl')) {
      const cooldownError = new Error('CIRCL provider on cooldown');
      cooldownError.code = 'PROVIDER_COOLDOWN';
      cooldownError.provider = 'circl';
      cooldownError.details = { keyword, limit };
      logger.warn(`⚠️ [CIRCL] Provider on cooldown, cannot search for "${keyword}"`);
      throw cooldownError;
    }

    logger.info(`🔍 [CIRCL] Searching for CVEs matching "${keyword}"...`);

    const normalizedTerm = keyword.trim().toLowerCase();
    const results = [];
    const errors = [];

    // Strategy 1: Try vendor/product search first (more precise)
    const variants = this.buildCirclSearchVariants(keyword);
    if (variants.length > 0) {
      logger.info(`🔍 [CIRCL] Trying vendor/product search with ${variants.length} variants...`);

      for (const variant of variants) {
        try {
          const entries = await this.fetchCirclByVendorProduct(variant.vendor, variant.product);
          if (entries.length > 0) {
            logger.info(`✅ [CIRCL] Found ${entries.length} CVEs for ${variant.vendor}/${variant.product}`);
            entries.forEach(entry => results.push({ ...entry, source: 'CIRCL' }));
          } else {
            logger.info(`ℹ️ [CIRCL] No results for ${variant.vendor}/${variant.product} (empty, not an error)`);
          }
        } catch (error) {
          const errorContext = {
            variant: `${variant.vendor}/${variant.product}`,
            errorType: error.code || error.name || 'UNKNOWN',
            message: error.message
          };
          errors.push(errorContext);

          if (error.code === 'NETWORK_TIMEOUT') {
            logger.error(`❌ [CIRCL] Network timeout for ${variant.vendor}/${variant.product} - API not responding`);
          } else if (error.code === 'INVALID_JSON') {
            logger.error(`❌ [CIRCL] Invalid JSON response for ${variant.vendor}/${variant.product} - API returned malformed data`);
          } else if (error.code === 'MISSING_FIELD') {
            logger.error(`❌ [CIRCL] Missing expected field for ${variant.vendor}/${variant.product}: ${error.field}`);
          } else {
            logger.warn(`⚠️ [CIRCL] Vendor/product search failed for ${variant.vendor}/${variant.product}: ${error.message}`);
          }
        }

        // Break early if we have enough results
        if (results.length >= limit) break;
      }
    }

    // Strategy 2: If vendor/product search didn't yield enough, fetch latest and filter
    if (results.length < limit) {
      logger.info(`🔍 [CIRCL] Fetching latest CVEs to filter by keyword (current results: ${results.length}/${limit})...`);

      try {
        const latest = await this.fetchLatestFromCircl(Math.max(limit * 3, 150));

        if (latest.length === 0) {
          logger.warn(`⚠️ [CIRCL] No latest CVEs retrieved (empty response, not an error)`);
        } else {
          logger.info(`📋 [CIRCL] Retrieved ${latest.length} latest CVEs, filtering...`);

          const filtered = this.filterResultsByKeyword(latest, normalizedTerm)
            .map(item => ({ ...item, source: 'CIRCL' }));

          logger.info(`✅ [CIRCL] Filtered to ${filtered.length} matching CVEs`);
          results.push(...filtered);
        }
      } catch (error) {
        const errorContext = {
          strategy: 'fetch_latest',
          errorType: error.code || error.name || 'UNKNOWN',
          message: error.message
        };
        errors.push(errorContext);

        if (error.code === 'NETWORK_TIMEOUT') {
          logger.error(`❌ [CIRCL] Network timeout fetching latest CVEs - API not responding within timeout period`);
        } else if (error.code === 'INVALID_JSON') {
          logger.error(`❌ [CIRCL] Invalid JSON response when fetching latest CVEs - API returned malformed data`);
        } else if (error.code === 'RESPONSE_FORMAT_ERROR') {
          logger.error(`❌ [CIRCL] Unexpected response format: ${error.details}`);
        } else {
          logger.error(`❌ [CIRCL] Failed to fetch latest CVEs: ${error.message}`);
        }

        // If both strategies failed completely, throw comprehensive error
        if (results.length === 0) {
          const comprehensiveError = new Error(`CIRCL search failed for "${keyword}"`);
          comprehensiveError.code = 'CIRCL_SEARCH_FAILED';
          comprehensiveError.keyword = keyword;
          comprehensiveError.errors = errors;
          comprehensiveError.details = {
            variantsAttempted: variants.length,
            totalErrors: errors.length,
            lastError: error.message
          };
          throw comprehensiveError;
        }
      }
    }

    // Remove duplicates and limit results
    if (results.length > 0) {
      const unique = this.mergeUniqueResults(results, limit);
      logger.info(`✅ [CIRCL] Returning ${unique.length} unique real CVE records`);

      if (errors.length > 0) {
        logger.info(`ℹ️ [CIRCL] Successfully retrieved results despite ${errors.length} partial failures`);
      }

      return unique;
    }

    // No results found - distinguish from error
    logger.warn(`⚠️ [CIRCL] No results found for "${keyword}" (searched but found nothing)`);

    if (errors.length > 0) {
      logger.warn(`⚠️ [CIRCL] Search encountered ${errors.length} errors:`, errors);
    }

    return [];
  }

  async searchCVEFromNVD(cveId) {
    try {
      logger.info(`🔍 [NVD] Searching for ${cveId}...`);
      this.checkRateLimit('nvd');
      this.recordRequest('nvd');

      const response = await axios.get(`${this.nvdBaseUrl}`, {
        params: {
          cveId: cveId
        },
        timeout: 10000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0'
        }
      });

      if (response.data && response.data.vulnerabilities && response.data.vulnerabilities.length > 0) {
        const vuln = response.data.vulnerabilities[0].cve;
        logger.info(`✅ [NVD] Found ${cveId}`);

        const cvssData = vuln.metrics?.cvssMetricV31?.[0]?.cvssData || vuln.metrics?.cvssMetricV30?.[0]?.cvssData;
        const products = this.extractProductsFromConfigurations(vuln);

        return {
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

      return null;
    } catch (error) {
      logger.error(`❌ [NVD] Lookup failed for ${cveId}:`, error.message);
      return null;
    }
  }

  async searchCVEFromCVEOrg(cveId) {
    try {
      logger.info(`🔍 [CVE.ORG] Searching for ${cveId}...`);
      const response = await axios.get(`${this.cveOrgBaseUrl}/${encodeURIComponent(cveId)}`, {
        timeout: 15000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0',
          'Accept': 'application/json'
        }
      });

      const record = response.data?.cveRecord || response.data;
      if (!record) {
        logger.warn(`⚠️ [CVE.ORG] No record found for ${cveId}`);
        return null;
      }

      const formatted = this.formatCveOrgRecord(record);
      if (!formatted) {
        logger.warn(`⚠️ [CVE.ORG] Failed to format record for ${cveId}`);
        return null;
      }

      const cna = record.containers?.cna || {};
      const description = (cna.descriptions || []).find(d => d.lang === 'en')?.value || formatted.summary;
      const metrics = (cna.metrics || []).find(metric => metric.cvssV3_1 || metric.cvssV3 || metric.cvssV30 || metric.cvssV31) || {};
      const cvssData = metrics.cvssV3_1 || metrics.cvssV31 || metrics.cvssV3 || metrics.cvssV30 || {};
      const references = (cna.references || []).map(ref => ref.url).filter(Boolean);
      const patches = references.filter(ref => /patch|advisory|update/i.test(ref));

      logger.info(`✅ [CVE.ORG] Successfully retrieved ${cveId}`);

      return {
        ...formatted,
        description,
        cvss_v3_vector: cvssData.vectorString || cvssData.vectorString?.toUpperCase(),
        severity: cvssData.baseSeverity?.toLowerCase() || formatted.severity,
        references,
        patch_available: patches.length > 0,
        source: 'CVE.ORG'
      };
    } catch (error) {
      logger.error(`❌ [CVE.ORG] Lookup failed for ${cveId}:`, error.message);
      return null;
    }
  }

  /**
   * ENHANCED: Search for specific CVE by ID from CIRCL
   * Added comprehensive error handling for individual CVE lookups
   */
  async searchCVEFromCIRCL(cveId) {
    const url = `${this.circlBaseUrl}/cve/${encodeURIComponent(cveId)}`;

    try {
      logger.info(`🔍 [CIRCL] Searching for ${cveId}...`);

      const response = await axios.get(url, {
        timeout: 15000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0'
        },
        validateStatus: (status) => status < 500
      });

      // Handle HTTP error statuses
      if (response.status === 404) {
        logger.info(`ℹ️ [CIRCL] CVE ${cveId} not found (404)`);
        return null;
      }

      if (response.status === 429) {
        logger.error(`❌ [CIRCL] Rate limit exceeded when looking up ${cveId}`);
        return null;
      }

      if (response.status >= 400) {
        logger.error(`❌ [CIRCL] HTTP error ${response.status} for ${cveId}`);
        return null;
      }

      // Validate response data
      const entry = response.data;
      if (!entry || (typeof entry === 'object' && Object.keys(entry).length === 0)) {
        logger.warn(`⚠️ [CIRCL] Empty/null entry for ${cveId}`);
        return null;
      }

      // Format the record
      let base;
      try {
        base = this.formatCirclRecord(entry);
      } catch (formatError) {
        logger.error(`❌ [CIRCL] Formatting error for ${cveId}:`, formatError.message);
        return null;
      }

      if (!base) {
        logger.warn(`⚠️ [CIRCL] Failed to format entry for ${cveId} (returned null)`);
        return null;
      }

      // Extract additional fields safely
      const references = Array.isArray(entry.references) ? entry.references : [];
      const patches = references.filter(ref => /patch|advisory|update/i.test(ref));

      logger.info(`✅ [CIRCL] Successfully retrieved and formatted ${cveId}`);

      return {
        ...base,
        description: entry.summary || entry.description || base.summary,
        cvss_v3_vector: entry.cvss3_vector || entry.cvss_vector,
        patch_available: patches.length > 0,
        vendor: entry.vendor,
        product: entry.product,
        source: 'CIRCL'
      };
    } catch (error) {
      // Enhanced error logging
      const errorContext = {
        cveId: cveId,
        url: url,
        message: error.message,
        code: error.code || 'UNKNOWN',
        status: error.response?.status,
        timeout: error.code === 'ECONNABORTED' || error.message?.includes('timeout')
      };

      if (errorContext.timeout) {
        logger.error(`❌ [CIRCL] Network timeout looking up ${cveId} - API did not respond within 15000ms`);
      } else if (error.response?.status) {
        logger.error(`❌ [CIRCL] HTTP ${error.response.status} looking up ${cveId}:`, errorContext);
      } else {
        logger.error(`❌ [CIRCL] Lookup failed for ${cveId}:`, errorContext);
      }

      return null;
    }
  }

  buildSearchCacheKey(provider, keyword, limit, year = null) {
    const yearPart = year ? `::year${year}` : '';
    return `SEARCH::${provider}::${keyword.trim().toLowerCase()}::${limit}${yearPart}`;
  }

  normalizeDetailForList(detail) {
    if (!detail || !detail.id) {
      return null;
    }

    const summary = detail.summary || detail.description || 'No description';
    const score = typeof detail.cvss === 'number' ? detail.cvss : parseFloat(detail.cvss || 0) || 0;

    return {
      id: detail.id,
      summary: summary.substring(0, 400),
      published: detail.published || null,
      modified: detail.modified || null,
      cvss: score,
      severity: this.getSeverity(score),
      vulnerable_products: detail.vulnerable_products || [],
      references: detail.references || [],
      source: detail.source || 'CVE'
    };
  }

  /**
   * FIXED: Better error handling and CIRCL returns ARRAY directly
   *
   * ENHANCED ERROR HANDLING:
   * - Distinguishes network timeouts from JSON errors
   * - Validates response format comprehensively
   * - Provides detailed error context for debugging
   * - Handles empty arrays vs malformed responses
   * - Returns structured errors with error codes
   */
  async fetchLatestFromCircl(count = 100) {
    const now = Date.now();
    // Use cache if available and fresh
    if (this.circlLatestCache.data && now - this.circlLatestCache.timestamp < 5 * 60 * 1000) {
      logger.info(`📦 [CIRCL] Using cached latest CVEs (${this.circlLatestCache.data.length} records)`);
      return this.circlLatestCache.data;
    }

    const url = `${this.circlBaseUrl}/last/${count}`;
    logger.info(`📡 [CIRCL] Fetching last ${count} CVEs from ${url}`);

    try {
      const response = await axios.get(url, {
        timeout: 8000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0'
        },
        validateStatus: (status) => status < 500 // Accept 4xx as valid responses to handle them
      });

      // Handle HTTP error statuses
      if (response.status === 404) {
        const error = new Error(`CIRCL endpoint not found: ${url}`);
        error.code = 'ENDPOINT_NOT_FOUND';
        error.url = url;
        error.status = 404;
        logger.error(`❌ [CIRCL] Endpoint not found (404): ${url}`);
        throw error;
      }

      if (response.status === 429) {
        const error = new Error('CIRCL rate limit exceeded');
        error.code = 'RATE_LIMIT_EXCEEDED';
        error.url = url;
        error.status = 429;
        logger.error(`❌ [CIRCL] Rate limit exceeded (429)`);
        throw error;
      }

      if (response.status >= 400) {
        const error = new Error(`CIRCL API error: HTTP ${response.status}`);
        error.code = 'HTTP_ERROR';
        error.url = url;
        error.status = response.status;
        logger.error(`❌ [CIRCL] HTTP error ${response.status} from ${url}`);
        throw error;
      }

      // Validate response data exists
      if (response.data === null || response.data === undefined) {
        const error = new Error('CIRCL returned null/undefined response');
        error.code = 'EMPTY_RESPONSE';
        error.url = url;
        error.responseType = typeof response.data;
        logger.error(`❌ [CIRCL] Empty response from /last/${count} (null/undefined)`);
        throw error;
      }

      // FIXED: CIRCL /last/{count} endpoint returns ARRAY directly, not object
      if (!Array.isArray(response.data)) {
        const error = new Error('CIRCL returned non-array data structure');
        error.code = 'RESPONSE_FORMAT_ERROR';
        error.url = url;
        error.receivedType = typeof response.data;
        error.details = `Expected array, got ${typeof response.data}`;

        // Log the structure for debugging
        if (typeof response.data === 'object') {
          const keys = Object.keys(response.data).slice(0, 10);
          error.responseKeys = keys;
          logger.error(`❌ [CIRCL] Unexpected response type: ${typeof response.data}, keys: ${keys.join(', ')}`);
        } else {
          logger.error(`❌ [CIRCL] Unexpected response type: ${typeof response.data}`);
        }

        throw error;
      }

      // Empty array is valid (no results, not an error)
      if (response.data.length === 0) {
        logger.warn(`⚠️ [CIRCL] Empty array returned from /last/${count} (no CVEs available, not an error)`);
        return [];
      }

      logger.info(`📥 [CIRCL] Received ${response.data.length} raw CVE records`);

      // Format and validate each record
      const formatted = [];
      const formatErrors = [];

      for (let i = 0; i < response.data.length; i++) {
        try {
          const entry = response.data[i];
          const formattedEntry = this.formatCirclRecord(entry);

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
            cveId: response.data[i]?.id || response.data[i]?.cve_id || 'unknown'
          });
        }
      }

      logger.info(`✅ [CIRCL] Successfully formatted ${formatted.length}/${response.data.length} CVE records`);

      if (formatErrors.length > 0) {
        logger.warn(`⚠️ [CIRCL] ${formatErrors.length} records failed formatting:`, formatErrors.slice(0, 5));
      }

      // If all records failed formatting, this is an error
      if (formatted.length === 0 && response.data.length > 0) {
        const error = new Error(`All ${response.data.length} CIRCL records failed formatting validation`);
        error.code = 'FORMATTING_FAILED';
        error.url = url;
        error.totalRecords = response.data.length;
        error.formatErrors = formatErrors.slice(0, 10);
        logger.error(`❌ [CIRCL] All records failed formatting validation`, {
          totalRecords: response.data.length,
          sampleErrors: formatErrors.slice(0, 3)
        });
        throw error;
      }

      // Cache the results
      this.circlLatestCache = { data: formatted, timestamp: now };

      return formatted;
    } catch (error) {
      // Enhanced error logging with context
      const errorContext = {
        message: error.message,
        code: error.code || 'UNKNOWN',
        url: url,
        status: error.response?.status,
        timeout: error.code === 'ECONNABORTED' || error.message?.includes('timeout')
      };

      // Categorize errors for better logging
      if (error.code === 'ECONNABORTED' || errorContext.timeout) {
        error.code = 'NETWORK_TIMEOUT';
        logger.error(`❌ [CIRCL] Network timeout fetching latest CVEs - API did not respond within 8000ms`, errorContext);
      } else if (error.response?.status) {
        logger.error(`❌ [CIRCL] HTTP error ${error.response.status} from ${url}`, errorContext);
      } else if (error.code === 'RESPONSE_FORMAT_ERROR') {
        logger.error(`❌ [CIRCL] Response format mismatch:`, errorContext);
      } else if (error.code === 'FORMATTING_FAILED') {
        logger.error(`❌ [CIRCL] All records failed formatting:`, errorContext);
      } else if (error.code === 'EMPTY_RESPONSE') {
        logger.error(`❌ [CIRCL] Empty/null response received:`, errorContext);
      } else {
        logger.error(`❌ [CIRCL] Failed to fetch latest CVEs:`, errorContext);
      }

      // Set cooldown on failure (except for empty results)
      if (error.code !== 'EMPTY_RESPONSE' || error.receivedType !== 'object') {
        this.setProviderCooldown('circl', 10 * 60 * 1000);
      }

      throw error;
    }
  }

  filterResultsByKeyword(results, keyword, loose = false) {
    if (!keyword) return results;

    const normalized = keyword.toLowerCase();
    return results.filter(item => {
      const haystacks = [
        item.id,
        item.summary,
        ...(item.vulnerable_products || [])
      ]
        .filter(Boolean)
        .map(value => value.toLowerCase());

      if (haystacks.some(value => value.includes(normalized))) {
        return true;
      }

      if (!loose) return false;

      return normalized.split(/\s+/).every(term => haystacks.some(value => value.includes(term)));
    });
  }

  mergeUniqueResults(results, limit) {
    const uniqueMap = new Map();
    results.forEach(result => {
      if (result && result.id && !uniqueMap.has(result.id)) {
        uniqueMap.set(result.id, result);
      }
    });

    return Array.from(uniqueMap.values()).slice(0, limit);
  }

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
   * FIXED: CIRCL vendor/product search returns nested structure with results.nvd array
   * Each entry is [cve_id, record] pair
   *
   * ENHANCED ERROR HANDLING:
   * - Handles both nested { results: { nvd: [...] } } and legacy array formats
   * - Validates response structure with detailed logging
   * - Distinguishes empty results (valid) from format errors
   * - Handles network timeouts and HTTP errors
   * - Returns structured errors for debugging
   * - Implements fallback behavior for format variations
   */
  async fetchCirclByVendorProduct(vendor, product) {
    const vendorSafe = encodeURIComponent(vendor.toLowerCase());
    const productSafe = encodeURIComponent(product.toLowerCase());
    const url = `${this.circlBaseUrl}/search/${vendorSafe}/${productSafe}`;

    logger.info(`📡 [CIRCL] Searching vendor/product: ${url}`);

    try {
      const response = await axios.get(url, {
        timeout: 5000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0'
        },
        validateStatus: (status) => status < 500 // Accept 4xx as valid responses to handle them
      });

      // Handle HTTP error statuses
      if (response.status === 404) {
        logger.info(`ℹ️ [CIRCL] No results for ${vendor}/${product} (404 - not found, normal for no matches)`);
        return [];
      }

      if (response.status === 429) {
        const error = new Error(`CIRCL rate limit exceeded for ${vendor}/${product}`);
        error.code = 'RATE_LIMIT_EXCEEDED';
        error.url = url;
        error.status = 429;
        logger.error(`❌ [CIRCL] Rate limit exceeded (429) for ${vendor}/${product}`);
        throw error;
      }

      if (response.status >= 400) {
        const error = new Error(`CIRCL API error: HTTP ${response.status}`);
        error.code = 'HTTP_ERROR';
        error.url = url;
        error.status = response.status;
        logger.error(`❌ [CIRCL] HTTP error ${response.status} for ${vendor}/${product}`);
        throw error;
      }

      // Validate response data exists
      if (!response.data) {
        logger.info(`ℹ️ [CIRCL] Empty response for ${vendor}/${product} (no matches)`);
        return [];
      }

      // FIXED: Handle multiple possible response formats
      let entries = [];
      let formatType = 'unknown';

      // Format 1: Nested structure { results: { nvd: [[cve_id, record], ...] } }
      if (response.data.results?.nvd) {
        formatType = 'nested_nvd';
        const nvdResults = response.data.results.nvd;

        if (!Array.isArray(nvdResults)) {
          const error = new Error('CIRCL results.nvd is not an array');
          error.code = 'MISSING_FIELD';
          error.field = 'results.nvd (expected array)';
          error.url = url;
          error.receivedType = typeof nvdResults;
          logger.error(`❌ [CIRCL] Invalid results.nvd format for ${vendor}/${product}: expected array, got ${typeof nvdResults}`);
          throw error;
        }

        if (nvdResults.length === 0) {
          logger.info(`ℹ️ [CIRCL] Empty results.nvd array for ${vendor}/${product} (no matches)`);
          return [];
        }

        logger.info(`📥 [CIRCL] Received ${nvdResults.length} NVD records for ${vendor}/${product} (nested format)`);

        entries = nvdResults.map((pair, index) => {
          if (Array.isArray(pair) && pair.length >= 2) {
            // pair[0] is cve_id, pair[1] is the record
            return pair[1];
          } else if (Array.isArray(pair) && pair.length === 1) {
            // Some records might be single-element arrays
            return pair[0];
          } else if (pair && typeof pair === 'object') {
            // Direct object (not in array pair)
            return pair;
          } else {
            logger.warn(`⚠️ [CIRCL] Unexpected pair format at index ${index} for ${vendor}/${product}:`, typeof pair);
            return null;
          }
        }).filter(Boolean);

        logger.info(`📋 [CIRCL] Extracted ${entries.length} record objects from ${nvdResults.length} pairs`);
      }
      // Format 2: Legacy direct array of records
      else if (Array.isArray(response.data)) {
        formatType = 'legacy_array';

        if (response.data.length === 0) {
          logger.info(`ℹ️ [CIRCL] Empty array for ${vendor}/${product} (no matches)`);
          return [];
        }

        logger.info(`📥 [CIRCL] Received ${response.data.length} records (legacy array format) for ${vendor}/${product}`);
        entries = response.data;
      }
      // Format 3: Other nested structures (check for common variations)
      else if (typeof response.data === 'object') {
        formatType = 'object_unknown';
        const keys = Object.keys(response.data);

        // Check if it's an empty object (no results)
        if (keys.length === 0) {
          logger.info(`ℹ️ [CIRCL] Empty object for ${vendor}/${product} (no matches)`);
          return [];
        }

        // Check for other possible data locations
        if (response.data.data && Array.isArray(response.data.data)) {
          formatType = 'nested_data';
          entries = response.data.data;
          logger.info(`📥 [CIRCL] Found data in response.data.data array (${entries.length} records)`);
        } else if (response.data.vulnerabilities && Array.isArray(response.data.vulnerabilities)) {
          formatType = 'nested_vulnerabilities';
          entries = response.data.vulnerabilities;
          logger.info(`📥 [CIRCL] Found data in response.data.vulnerabilities array (${entries.length} records)`);
        } else {
          // Unknown object structure
          const error = new Error(`CIRCL returned unexpected object structure for ${vendor}/${product}`);
          error.code = 'RESPONSE_FORMAT_ERROR';
          error.url = url;
          error.receivedKeys = keys;
          error.details = `Expected { results: { nvd: [...] } } or array, got object with keys: ${keys.join(', ')}`;
          logger.error(`❌ [CIRCL] Unexpected response structure for ${vendor}/${product}. Keys:`, keys);
          logger.error(`❌ [CIRCL] Full response structure:`, JSON.stringify(response.data).substring(0, 500));
          throw error;
        }
      }
      // Format 4: Primitive type (string, number, etc) - definitely an error
      else {
        const error = new Error(`CIRCL returned invalid data type for ${vendor}/${product}`);
        error.code = 'INVALID_JSON';
        error.url = url;
        error.receivedType = typeof response.data;
        error.details = `Expected object or array, got ${typeof response.data}`;
        logger.error(`❌ [CIRCL] Invalid response type for ${vendor}/${product}: ${typeof response.data}`);
        throw error;
      }

      // If we still have no entries after all format checks, return empty
      if (entries.length === 0) {
        logger.info(`ℹ️ [CIRCL] No results found for ${vendor}/${product} after processing ${formatType} format`);
        return [];
      }

      // Format and validate each record
      const formatted = [];
      const formatErrors = [];

      for (let i = 0; i < entries.length; i++) {
        try {
          const entry = entries[i];
          const formattedEntry = this.formatCirclRecord(entry);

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
            cveId: entries[i]?.id || entries[i]?.cve_id || 'unknown'
          });
        }
      }

      logger.info(`✅ [CIRCL] Formatted ${formatted.length}/${entries.length} records for ${vendor}/${product} (format: ${formatType})`);

      if (formatErrors.length > 0) {
        logger.warn(`⚠️ [CIRCL] ${formatErrors.length} records failed formatting for ${vendor}/${product}:`, formatErrors.slice(0, 3));
      }

      return formatted;

    } catch (error) {
      // Enhanced error context
      const errorContext = {
        message: error.message,
        code: error.code || 'UNKNOWN',
        url: url,
        vendor: vendor,
        product: product,
        status: error.response?.status,
        timeout: error.code === 'ECONNABORTED' || error.message?.includes('timeout')
      };

      // Categorize and log errors
      if (error.code === 'ECONNABORTED' || errorContext.timeout) {
        error.code = 'NETWORK_TIMEOUT';
        logger.error(`❌ [CIRCL] Network timeout for ${vendor}/${product} - API did not respond within 5000ms`, errorContext);
      } else if (error.code === 'RESPONSE_FORMAT_ERROR') {
        logger.error(`❌ [CIRCL] Response format mismatch for ${vendor}/${product}:`, errorContext);
      } else if (error.code === 'MISSING_FIELD') {
        logger.error(`❌ [CIRCL] Missing expected field for ${vendor}/${product}: ${error.field}`, errorContext);
      } else if (error.code === 'INVALID_JSON') {
        logger.error(`❌ [CIRCL] Invalid JSON/data type for ${vendor}/${product}:`, errorContext);
      } else if (error.response?.status) {
        logger.error(`❌ [CIRCL] HTTP error ${error.response.status} for ${vendor}/${product}`, errorContext);
      } else {
        logger.warn(`⚠️ [CIRCL] Vendor/product search failed for ${vendor}/${product}:`, errorContext);
      }

      // Don't set cooldown for individual vendor/product failures
      // (unless it's a rate limit error, which is already handled above)

      // Re-throw to allow caller to handle
      throw error;
    }
  }

  async getCVEDetails(cveId, preferredProvider = null) {
    logger.info(`📋 Getting CVE details for ${cveId}`);

    const cached = this.getCached(cveId);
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
        data = await this.searchCVEFromNVD(cveId);
      } else if (provider === 'cve_org') {
        data = await this.searchCVEFromCVEOrg(cveId);
      } else if (provider === 'circl') {
        data = await this.searchCVEFromCIRCL(cveId);
      }

      if (data) {
        logger.info(`✅ Using ${provider.toUpperCase()} data for ${cveId}`);
        this.setCached(cveId, data);
        return data;
      }
    }

    logger.error(`❌ CVE ${cveId} not found in any provider (NVD, CVE.ORG, CIRCL)`);
    throw new Error(`CVE ${cveId} not found in any provider`);
  }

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
   * IMPROVED: Better validation and logging for NVD CVE formatting
   */
  formatNvdCVE(vuln) {
    if (!vuln) {
      logger.warn(`⚠️ [NVD] Cannot format null/undefined CVE`);
      return null;
    }

    if (!vuln.id) {
      logger.warn(`⚠️ [NVD] CVE missing ID field`);
      return null;
    }

    const cvssData = vuln.metrics?.cvssMetricV31?.[0]?.cvssData || vuln.metrics?.cvssMetricV30?.[0]?.cvssData;
    const baseScore = cvssData?.baseScore || 0;
    const description = vuln.descriptions?.find(d => d.lang === 'en')?.value || vuln.descriptions?.[0]?.value || 'No description';
    const products = this.extractProductsFromConfigurations(vuln);

    const formatted = {
      id: vuln.id,
      summary: description.substring(0, 400),
      published: vuln.published,
      modified: vuln.lastModified,
      cvss: baseScore,
      severity: this.getSeverity(baseScore),
      vulnerable_products: products,
      references: vuln.references?.slice(0, 5).map(r => r.url) || [],
      source: 'NVD',
      cwe: vuln.weaknesses?.[0]?.description?.[0]?.value,
      mitre_attack: []
    };

    logger.info(`✅ [NVD] Formatted ${vuln.id}: ${description.substring(0, 50)}...`);

    return formatted;
  }

  /**
   * IMPROVED: Better validation and field extraction for CVE.org records
   */
  formatCveOrgRecord(record) {
    if (!record) {
      logger.warn(`⚠️ [CVE.ORG] Cannot format null/undefined record`);
      return null;
    }

    // Handle different response formats
    const actualRecord = record.cveRecord || record;
    const meta = actualRecord.cveMetadata || {};
    const cna = actualRecord.containers?.cna || {};

    // Extract ID from multiple possible locations
    const identifier = meta.cveId || meta.ID || meta.id || actualRecord.id;

    if (!identifier) {
      logger.warn(`⚠️ [CVE.ORG] Record missing CVE ID`);
      return null;
    }

    // Extract description
    const descriptions = cna.descriptions || [];
    const description = descriptions.find(d => d.lang === 'en')?.value || descriptions[0]?.value || 'No description';

    // Extract CVSS metrics
    const metrics = (cna.metrics || []).find(metric =>
      metric.cvssV3_1 || metric.cvssV3 || metric.cvssV31 || metric.cvssV30
    ) || {};
    const cvssData = metrics.cvssV3_1 || metrics.cvssV3 || metrics.cvssV31 || metrics.cvssV30 || {};
    const baseScore = cvssData.baseScore || cvssData.base_score || 0;

    // Extract affected products
    const affected = [];
    (cna.affected || []).forEach(item => {
      const vendor = item.vendor || item.vendor_name;
      const product = item.product || item.product_name;
      const versions = (item.versions || []).map(v => v.version || v.version_value).filter(Boolean);

      if (vendor && product) {
        if (versions.length) {
          versions.forEach(version => affected.push(`${vendor} ${product} ${version}`.trim()));
        } else {
          affected.push(`${vendor} ${product}`.trim());
        }
      }
    });

    const formatted = {
      id: identifier,
      summary: description.substring(0, 400),
      published: meta.datePublished || meta.dateReserved || meta.dateUpdated,
      modified: meta.dateUpdated || meta.datePublished,
      cvss: baseScore,
      severity: this.getSeverity(baseScore),
      vulnerable_products: Array.from(new Set(affected)),
      references: (cna.references || []).map(ref => ref.url).filter(Boolean),
      source: 'CVE.ORG',
      cwe: (cna.problemTypes?.[0]?.descriptions || []).find(d => d.lang === 'en')?.cweId,
      mitre_attack: (cna.exploits || []).map(exp => exp.id).filter(Boolean)
    };

    logger.info(`✅ [CVE.ORG] Formatted ${identifier}: ${description.substring(0, 50)}...`);

    return formatted;
  }

  /**
   * FIXED: Handle both CVE 5.0/5.1 format AND legacy CIRCL format
   * CIRCL API now returns CVE 5.0/5.1 format records (same as CVE.org)
   */
  formatCirclRecord(entry) {
    if (!entry) {
      logger.warn(`⚠️ [CIRCL] Cannot format null/undefined entry`);
      return null;
    }

    // Check if this is CVE 5.0/5.1 format (new CIRCL format)
    if (entry.dataType === 'CVE_RECORD' || entry.cveMetadata) {
      return this.formatCirclCve5Record(entry);
    }

    // Legacy CIRCL format handling (old format - may still be used in some endpoints)
    const identifier = entry.id || entry.cve_id || entry.CVE || entry.cve;

    if (!identifier) {
      logger.warn(`⚠️ [CIRCL] Entry missing CVE ID`);
      return null;
    }

    // Validate CVE ID format (CVE-YYYY-NNNNN) - filter out GHSA and other formats
    const cvePattern = /^CVE-\d{4}-\d{4,}$/i;
    if (!cvePattern.test(identifier)) {
      logger.warn(`⚠️ [CIRCL] Invalid CVE ID format: ${identifier} (skipping non-CVE entry)`);
      return null;
    }

    // Extract CVSS score
    const baseScore = parseFloat(entry.cvss || entry.cvss3 || entry.cvss2 || 0) || 0;

    // Extract summary/description
    const summary = entry.summary || entry.description || entry.Description || 'No description';

    // Extract vulnerable products - handle different field names
    let vulnerableProducts = [];
    if (entry.vulnerable_product) {
      vulnerableProducts = Array.isArray(entry.vulnerable_product)
        ? entry.vulnerable_product
        : [entry.vulnerable_product];
    } else if (entry.vulnerable_configuration) {
      vulnerableProducts = Array.isArray(entry.vulnerable_configuration)
        ? entry.vulnerable_configuration
        : [entry.vulnerable_configuration];
    }

    // Extract references
    let references = [];
    if (entry.references) {
      references = Array.isArray(entry.references) ? entry.references : [entry.references];
    }

    const formatted = {
      id: identifier,
      summary: summary.substring(0, 400),
      published: entry.Published || entry.published || entry.publishedDate,
      modified: entry.Modified || entry.modified || entry.lastModifiedDate,
      cvss: baseScore,
      severity: this.getSeverity(baseScore),
      vulnerable_products: vulnerableProducts.slice(0, 15),
      references: references.slice(0, 5),
      source: 'CIRCL',
      cwe: entry.cwe || entry.CWE,
      mitre_attack: []
    };

    logger.info(`✅ [CIRCL] Formatted ${identifier}: ${summary.substring(0, 50)}...`);

    return formatted;
  }

  /**
   * NEW: Format CVE 5.0/5.1 records from CIRCL
   * CIRCL now returns the same format as CVE.org
   */
  formatCirclCve5Record(record) {
    if (!record) {
      logger.warn(`⚠️ [CIRCL] Cannot format null/undefined CVE 5.0 record`);
      return null;
    }

    const meta = record.cveMetadata || {};
    const cna = record.containers?.cna || {};

    // Extract ID
    const identifier = meta.cveId || meta.ID || meta.id;

    if (!identifier) {
      logger.warn(`⚠️ [CIRCL] CVE 5.0 record missing CVE ID`);
      return null;
    }

    // Validate CVE ID format
    const cvePattern = /^CVE-\d{4}-\d{4,}$/i;
    if (!cvePattern.test(identifier)) {
      logger.warn(`⚠️ [CIRCL] Invalid CVE ID format: ${identifier}`);
      return null;
    }

    // Extract description
    const descriptions = cna.descriptions || [];
    const description = descriptions.find(d => d.lang === 'en')?.value ||
                       descriptions[0]?.value ||
                       cna.title ||
                       'No description';

    // Extract CVSS metrics - check both CNA and ADP containers
    let baseScore = 0;
    let vectorString = '';

    // Try CNA metrics first
    const cnaMetrics = (cna.metrics || []).find(metric =>
      metric.cvssV3_1 || metric.cvssV3 || metric.cvssV31 || metric.cvssV30
    ) || {};
    const cnaCvss = cnaMetrics.cvssV3_1 || cnaMetrics.cvssV3 || cnaMetrics.cvssV31 || cnaMetrics.cvssV30;

    if (cnaCvss?.baseScore) {
      baseScore = cnaCvss.baseScore;
      vectorString = cnaCvss.vectorString || '';
    }

    // Fallback to ADP metrics if CNA doesn't have score
    if (!baseScore && record.containers?.adp) {
      const adpContainers = Array.isArray(record.containers.adp) ? record.containers.adp : [record.containers.adp];
      for (const adp of adpContainers) {
        const adpMetrics = (adp.metrics || []).find(metric =>
          metric.cvssV3_1 || metric.cvssV3 || metric.cvssV31 || metric.cvssV30
        ) || {};
        const adpCvss = adpMetrics.cvssV3_1 || adpMetrics.cvssV3 || adpMetrics.cvssV31 || adpMetrics.cvssV30;
        if (adpCvss?.baseScore) {
          baseScore = adpCvss.baseScore;
          vectorString = adpCvss.vectorString || '';
          break;
        }
      }
    }

    // Extract affected products
    const affected = [];
    (cna.affected || []).forEach(item => {
      const vendor = item.vendor || item.vendor_name;
      const product = item.product || item.product_name;
      const versions = (item.versions || []).map(v => v.version || v.version_value).filter(Boolean);

      if (vendor && product) {
        if (versions.length) {
          versions.forEach(version => affected.push(`${vendor} ${product} ${version}`.trim()));
        } else {
          affected.push(`${vendor} ${product}`.trim());
        }
      }
    });

    // Extract references
    const references = (cna.references || []).map(ref => ref.url).filter(Boolean);

    // Extract CWE
    let cweId = null;
    const problemTypes = cna.problemTypes || [];
    for (const pt of problemTypes) {
      const cwes = pt.descriptions || [];
      const cwe = cwes.find(d => d.cweId);
      if (cwe?.cweId) {
        cweId = cwe.cweId;
        break;
      }
    }

    const formatted = {
      id: identifier,
      summary: description.substring(0, 400),
      published: meta.datePublished || meta.dateReserved || meta.dateUpdated,
      modified: meta.dateUpdated || meta.datePublished,
      cvss: baseScore,
      severity: this.getSeverity(baseScore),
      vulnerable_products: Array.from(new Set(affected)),
      references: references,
      source: 'CIRCL',
      cwe: cweId,
      cvss_v3_vector: vectorString,
      mitre_attack: []
    };

    logger.info(`✅ [CIRCL] Formatted CVE 5.0 ${identifier}: ${description.substring(0, 50)}...`);

    return formatted;
  }

  extractProductsFromConfigurations(vuln) {
    if (!vuln?.configurations?.nodes) {
      return [];
    }

    const products = new Set();

    const traverseNodes = (nodes) => {
      if (!Array.isArray(nodes)) return;

      nodes.forEach(node => {
        if (Array.isArray(node?.cpeMatch)) {
          node.cpeMatch.forEach(match => {
            const formatted = this.formatProductFromCpe(match);
            if (formatted) {
              products.add(formatted);
            }
          });
        }

        if (Array.isArray(node?.children)) {
          traverseNodes(node.children);
        }
      });
    };

    traverseNodes(vuln.configurations.nodes);
    return Array.from(products).slice(0, 10);
  }

  formatProductFromCpe(match) {
    if (!match?.criteria) {
      return null;
    }

    const criteria = match.criteria;
    const parts = criteria.split(':');

    if (parts.length < 6) {
      return null;
    }

    const vendorRaw = this.cleanCpeComponent(parts[3]);
    const productRaw = this.cleanCpeComponent(parts[4]);
    const versionRaw = this.cleanCpeComponent(parts[5]);

    const vendor = this.formatVendorName(vendorRaw);
    const product = this.formatProductName(productRaw);
    const version = this.formatVersionLabel(match, versionRaw);

    if (!vendor && !product) {
      return null;
    }

    let displayName = '';

    if (vendor) {
      displayName += vendor;
    }

    if (product) {
      if (vendor && !product.toLowerCase().startsWith(vendor.toLowerCase())) {
        displayName += ` ${product}`;
      } else if (!vendor) {
        displayName += product;
      } else {
        const escapeVendor = vendor.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const regex = new RegExp(`^${escapeVendor}\\s*`, 'i');
        displayName += product.replace(regex, '');
      }
    }

    if (version) {
      displayName += ` ${version}`;
    }

    return displayName.trim();
  }

  cleanCpeComponent(value) {
    if (!value || value === '*' || value === '-') {
      return '';
    }

    try {
      const decoded = decodeURIComponent(value.replace(/\+/g, ' '));
      return decoded.replace(/_/g, ' ').replace(/\s+/g, ' ').trim();
    } catch (error) {
      return value.replace(/_/g, ' ').replace(/\s+/g, ' ').trim();
    }
  }

  formatVendorName(vendor) {
    if (!vendor) return '';

    const normalized = vendor.toLowerCase();
    const overrides = {
      microsoft: 'Microsoft',
      'palo alto networks': 'Palo Alto Networks',
      paloalto: 'Palo Alto Networks',
      'palo alto': 'Palo Alto Networks',
      cisco: 'Cisco',
      fortinet: 'Fortinet',
      vmware: 'VMware',
      apache: 'Apache',
      nginx: 'Nginx',
      docker: 'Docker'
    };

    if (overrides[normalized]) {
      return overrides[normalized];
    }

    return this.titleCase(vendor);
  }

  formatProductName(product) {
    if (!product) return '';
    return this.titleCase(product);
  }

  formatVersionLabel(match, versionFromCriteria) {
    if (
      match?.versionEndExcluding ||
      match?.versionEndIncluding ||
      match?.versionStartIncluding ||
      match?.versionStartExcluding
    ) {
      const segments = [];

      if (match.versionStartIncluding) {
        segments.push(`>= ${match.versionStartIncluding}`);
      } else if (match.versionStartExcluding) {
        segments.push(`> ${match.versionStartExcluding}`);
      }

      if (match.versionEndIncluding) {
        segments.push(`<= ${match.versionEndIncluding}`);
      } else if (match.versionEndExcluding) {
        segments.push(`< ${match.versionEndExcluding}`);
      }

      if (segments.length > 0) {
        return segments.join(' ');
      }
    }

    if (versionFromCriteria && versionFromCriteria !== '*' && versionFromCriteria !== '-') {
      return versionFromCriteria;
    }

    return '';
  }

  titleCase(value) {
    return value
      .split(' ')
      .filter(Boolean)
      .map(word => {
        const upperOverrides = ['OS', 'SQL', 'VM', 'VPN', 'FTP', 'SSH', 'TLS', 'SSL', 'ICS', 'ERP', 'CRM', 'IPS', 'IDS', 'WAF'];
        if (upperOverrides.includes(word.toUpperCase())) {
          return word.toUpperCase();
        }

        if (word.length <= 3 && /^[A-Za-z]+$/.test(word)) {
          return word.toUpperCase();
        }

        return word.charAt(0).toUpperCase() + word.slice(1);
      })
      .join(' ');
  }

  isProviderOnCooldown(provider) {
    const until = this.providerCooldowns[provider];
    return until ? until > Date.now() : false;
  }

  setProviderCooldown(provider, durationMs = 55 * 60 * 1000) {
    this.providerCooldowns[provider] = Date.now() + durationMs;
    logger.warn(`⏱️ [${provider.toUpperCase()}] Provider rate-limited until ${new Date(this.providerCooldowns[provider]).toISOString()}`);
  }

  clearProviderCooldown(provider) {
    if (this.providerCooldowns[provider]) {
      delete this.providerCooldowns[provider];
      logger.info(`✅ [${provider.toUpperCase()}] Cooldown cleared`);
    }
  }

  getSeverity(cvss) {
    if (!cvss) return 'none';
    if (cvss >= 9.0) return 'critical';
    if (cvss >= 7.0) return 'high';
    if (cvss >= 4.0) return 'medium';
    if (cvss >= 0.1) return 'low';
    return 'none';
  }

  getRateLimitStatus() {
    cveRateLimitOps.cleanOldRequests();
    const result = cveRateLimitOps.getRequestCount();

    return {
      used: result,
      remaining: this.maxRequestsPerHour - result,
      limit: this.maxRequestsPerHour,
      resetTime: new Date(Date.now() + 60 * 60 * 1000).toISOString()
    };
  }

  /**
   * NEW: Search in local PostgreSQL database
   * This avoids API calls and rate limits
   * @param {string} keyword - Search term
   * @param {number} limit - Max results
   * @param {string|null} year - Year filter
   * @returns {Promise<Array>} CVE results from database
   */
  async searchInDatabase(keyword, limit = 20, year = null) {
    try {
      const { pool } = require('../database/db');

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

      // Add year filter if provided
      if (year && year !== 'all') {
        query += ` AND EXTRACT(YEAR FROM published_at) = $${paramIndex}`;
        params.push(parseInt(year));
        paramIndex++;
      }

      query += ` ORDER BY published_at DESC LIMIT $${paramIndex}`;
      params.push(limit);

      const result = await pool.query(query, params);

      // Format results to match NVD format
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

module.exports = CVEFeedService;
