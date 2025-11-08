const axios = require('axios');
const logger = require('../../utils/logger');

/**
 * CVEFeedApiService
 *
 * Responsible for all external API calls to:
 * - NVD (National Vulnerability Database)
 * - CVE.org (Official CVE API)
 * - CIRCL (CVE Feed)
 *
 * Handles HTTP communication, error handling, and response validation
 */
class CVEFeedApiService {
  constructor(config = {}) {
    this.nvdBaseUrl = config.nvdBaseUrl || 'https://services.nvd.nist.gov/rest/json/cves/2.0';
    this.cveOrgBaseUrl = config.cveOrgBaseUrl || 'https://cveawg.mitre.org/api/cve';
    this.circlBaseUrl = config.circlBaseUrl || config.baseUrl || 'https://cve.circl.lu/api';
    this.timeout = config.timeout || 15000;
  }

  /**
   * Search CVEs from NVD API
   * @param {string} keyword - Search keyword
   * @param {number} limit - Results per page
   * @param {string|null} year - Year filter
   * @returns {Promise<Object>} API response
   */
  async searchNVD(keyword, limit = 20, year = null) {
    if (year) {
      logger.info(`🔍 [NVD API] Searching for CVEs matching "${keyword}" (year: ${year})...`);
    } else {
      logger.info(`🔍 [NVD API] Searching for CVEs matching "${keyword}"...`);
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
        logger.info(`📅 [NVD API] Date range: ${params.pubStartDate} to ${params.pubEndDate}`);
      }

      const response = await axios.get(`${this.nvdBaseUrl}`, {
        params,
        timeout: 12000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0'
        }
      });

      if (!response.data?.vulnerabilities?.length) {
        logger.warn(`⚠️ [NVD API] No results found for "${keyword}"${year ? ` in year ${year}` : ''}`);
        return { vulnerabilities: [] };
      }

      logger.info(`✅ [NVD API] Found ${response.data.vulnerabilities.length} CVEs for "${keyword}"${year ? ` in year ${year}` : ''}`);
      return response.data;
    } catch (error) {
      logger.error(`❌ [NVD API] Search failed for "${keyword}": ${error.message}`);
      throw this.enhanceError(error, 'NVD', 'search');
    }
  }

  /**
   * Get specific CVE from NVD
   * @param {string} cveId - CVE ID
   * @returns {Promise<Object|null>} CVE data or null
   */
  async getCVEFromNVD(cveId) {
    logger.info(`🔍 [NVD API] Searching for ${cveId}...`);

    try {
      const response = await axios.get(`${this.nvdBaseUrl}`, {
        params: { cveId },
        timeout: 10000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0'
        }
      });

      if (response.data?.vulnerabilities?.length > 0) {
        logger.info(`✅ [NVD API] Found ${cveId}`);
        return response.data.vulnerabilities[0].cve;
      }

      return null;
    } catch (error) {
      logger.error(`❌ [NVD API] Lookup failed for ${cveId}:`, error.message);
      return null;
    }
  }

  /**
   * Search CVEs from CVE.org API
   * @param {string} keyword - Search keyword
   * @param {number} limit - Results per page
   * @returns {Promise<Array>} CVE records
   */
  async searchCVEOrg(keyword, limit = 20) {
    logger.info(`🔍 [CVE.ORG API] Searching for CVEs matching "${keyword}"...`);

    try {
      const searchUrl = `${this.cveOrgBaseUrl}-list`;
      logger.info(`📡 [CVE.ORG API] Fetching from: ${searchUrl}`);

      const response = await axios.get(searchUrl, {
        params: {
          state: 'PUBLISHED',
          pageSize: Math.max(limit * 3, 100)
        },
        timeout: this.timeout,
        headers: {
          'User-Agent': 'CTI-Platform/1.0',
          'Accept': 'application/json'
        }
      });

      logger.info(`📥 [CVE.ORG API] Response status: ${response.status}`);

      if (!response.data) {
        logger.warn(`⚠️ [CVE.ORG API] Empty response data`);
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
        logger.warn(`⚠️ [CVE.ORG API] Unexpected response structure:`, Object.keys(response.data));
        throw new Error('CVE.ORG returned unexpected data structure');
      }

      if (cveList.length === 0) {
        logger.warn(`⚠️ [CVE.ORG API] No CVE records in response`);
        return [];
      }

      logger.info(`📋 [CVE.ORG API] Retrieved ${cveList.length} CVE records`);
      return cveList;
    } catch (error) {
      logger.error(`❌ [CVE.ORG API] Search failed:`, {
        message: error.message,
        response: error.response?.status,
        data: error.response?.data ? JSON.stringify(error.response.data).substring(0, 200) : 'N/A'
      });

      throw this.enhanceError(error, 'CVE.ORG', 'search');
    }
  }

  /**
   * Get specific CVE from CVE.org
   * @param {string} cveId - CVE ID
   * @returns {Promise<Object|null>} CVE record or null
   */
  async getCVEFromCVEOrg(cveId) {
    logger.info(`🔍 [CVE.ORG API] Searching for ${cveId}...`);

    try {
      const response = await axios.get(`${this.cveOrgBaseUrl}/${encodeURIComponent(cveId)}`, {
        timeout: this.timeout,
        headers: {
          'User-Agent': 'CTI-Platform/1.0',
          'Accept': 'application/json'
        }
      });

      const record = response.data?.cveRecord || response.data;
      if (!record) {
        logger.warn(`⚠️ [CVE.ORG API] No record found for ${cveId}`);
        return null;
      }

      logger.info(`✅ [CVE.ORG API] Successfully retrieved ${cveId}`);
      return record;
    } catch (error) {
      logger.error(`❌ [CVE.ORG API] Lookup failed for ${cveId}:`, error.message);
      return null;
    }
  }

  /**
   * Fetch latest CVEs from CIRCL
   * @param {number} count - Number of CVEs to fetch
   * @returns {Promise<Array>} Array of CVE records
   */
  async fetchLatestFromCircl(count = 100) {
    const url = `${this.circlBaseUrl}/last/${count}`;
    logger.info(`📡 [CIRCL API] Fetching last ${count} CVEs from ${url}`);

    try {
      const response = await axios.get(url, {
        timeout: 8000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0'
        },
        validateStatus: (status) => status < 500
      });

      // Handle HTTP error statuses
      if (response.status === 404) {
        const error = new Error(`CIRCL endpoint not found: ${url}`);
        error.code = 'ENDPOINT_NOT_FOUND';
        error.url = url;
        error.status = 404;
        logger.error(`❌ [CIRCL API] Endpoint not found (404): ${url}`);
        throw error;
      }

      if (response.status === 429) {
        const error = new Error('CIRCL rate limit exceeded');
        error.code = 'RATE_LIMIT_EXCEEDED';
        error.url = url;
        error.status = 429;
        logger.error(`❌ [CIRCL API] Rate limit exceeded (429)`);
        throw error;
      }

      if (response.status >= 400) {
        const error = new Error(`CIRCL API error: HTTP ${response.status}`);
        error.code = 'HTTP_ERROR';
        error.url = url;
        error.status = response.status;
        logger.error(`❌ [CIRCL API] HTTP error ${response.status} from ${url}`);
        throw error;
      }

      // Validate response data
      if (response.data === null || response.data === undefined) {
        const error = new Error('CIRCL returned null/undefined response');
        error.code = 'EMPTY_RESPONSE';
        error.url = url;
        logger.error(`❌ [CIRCL API] Empty response from /last/${count}`);
        throw error;
      }

      if (!Array.isArray(response.data)) {
        const error = new Error('CIRCL returned non-array data structure');
        error.code = 'RESPONSE_FORMAT_ERROR';
        error.url = url;
        error.receivedType = typeof response.data;
        logger.error(`❌ [CIRCL API] Expected array, got ${typeof response.data}`);
        throw error;
      }

      if (response.data.length === 0) {
        logger.warn(`⚠️ [CIRCL API] Empty array returned from /last/${count}`);
        return [];
      }

      logger.info(`📥 [CIRCL API] Received ${response.data.length} raw CVE records`);
      return response.data;
    } catch (error) {
      logger.error(`❌ [CIRCL API] Failed to fetch latest CVEs:`, {
        message: error.message,
        code: error.code || 'UNKNOWN',
        url: url
      });
      throw this.enhanceError(error, 'CIRCL', 'fetch_latest');
    }
  }

  /**
   * Fetch CVEs by vendor/product from CIRCL
   * @param {string} vendor - Vendor name
   * @param {string} product - Product name
   * @returns {Promise<Array>} Array of CVE records
   */
  async fetchCirclByVendorProduct(vendor, product) {
    const vendorSafe = encodeURIComponent(vendor.toLowerCase());
    const productSafe = encodeURIComponent(product.toLowerCase());
    const url = `${this.circlBaseUrl}/search/${vendorSafe}/${productSafe}`;

    logger.info(`📡 [CIRCL API] Searching vendor/product: ${url}`);

    try {
      const response = await axios.get(url, {
        timeout: 5000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0'
        },
        validateStatus: (status) => status < 500
      });

      // Handle HTTP error statuses
      if (response.status === 404) {
        logger.info(`ℹ️ [CIRCL API] No results for ${vendor}/${product} (404)`);
        return [];
      }

      if (response.status === 429) {
        const error = new Error(`CIRCL rate limit exceeded for ${vendor}/${product}`);
        error.code = 'RATE_LIMIT_EXCEEDED';
        error.url = url;
        error.status = 429;
        logger.error(`❌ [CIRCL API] Rate limit exceeded (429) for ${vendor}/${product}`);
        throw error;
      }

      if (response.status >= 400) {
        const error = new Error(`CIRCL API error: HTTP ${response.status}`);
        error.code = 'HTTP_ERROR';
        error.url = url;
        error.status = response.status;
        logger.error(`❌ [CIRCL API] HTTP error ${response.status} for ${vendor}/${product}`);
        throw error;
      }

      if (!response.data) {
        logger.info(`ℹ️ [CIRCL API] Empty response for ${vendor}/${product}`);
        return [];
      }

      // Parse response structure
      let entries = [];

      // Format 1: Nested structure { results: { nvd: [[cve_id, record], ...] } }
      if (response.data.results?.nvd) {
        const nvdResults = response.data.results.nvd;
        if (!Array.isArray(nvdResults)) {
          throw new Error('CIRCL results.nvd is not an array');
        }
        entries = nvdResults.map(pair => {
          if (Array.isArray(pair) && pair.length >= 2) {
            return pair[1]; // pair[0] is cve_id, pair[1] is the record
          } else if (pair && typeof pair === 'object') {
            return pair;
          }
          return null;
        }).filter(Boolean);
      }
      // Format 2: Legacy direct array
      else if (Array.isArray(response.data)) {
        entries = response.data;
      }
      // Format 3: Other nested structures
      else if (typeof response.data === 'object') {
        if (response.data.data && Array.isArray(response.data.data)) {
          entries = response.data.data;
        } else if (response.data.vulnerabilities && Array.isArray(response.data.vulnerabilities)) {
          entries = response.data.vulnerabilities;
        } else if (Object.keys(response.data).length === 0) {
          return [];
        }
      }

      if (entries.length === 0) {
        logger.info(`ℹ️ [CIRCL API] No results found for ${vendor}/${product}`);
        return [];
      }

      logger.info(`📥 [CIRCL API] Retrieved ${entries.length} records for ${vendor}/${product}`);
      return entries;
    } catch (error) {
      logger.error(`❌ [CIRCL API] Vendor/product search failed for ${vendor}/${product}:`, {
        message: error.message,
        code: error.code || 'UNKNOWN'
      });
      throw this.enhanceError(error, 'CIRCL', 'vendor_product_search');
    }
  }

  /**
   * Get specific CVE from CIRCL
   * @param {string} cveId - CVE ID
   * @returns {Promise<Object|null>} CVE record or null
   */
  async getCVEFromCIRCL(cveId) {
    const url = `${this.circlBaseUrl}/cve/${encodeURIComponent(cveId)}`;
    logger.info(`🔍 [CIRCL API] Searching for ${cveId}...`);

    try {
      const response = await axios.get(url, {
        timeout: this.timeout,
        headers: {
          'User-Agent': 'CTI-Platform/1.0'
        },
        validateStatus: (status) => status < 500
      });

      if (response.status === 404) {
        logger.info(`ℹ️ [CIRCL API] CVE ${cveId} not found (404)`);
        return null;
      }

      if (response.status === 429) {
        logger.error(`❌ [CIRCL API] Rate limit exceeded when looking up ${cveId}`);
        return null;
      }

      if (response.status >= 400) {
        logger.error(`❌ [CIRCL API] HTTP error ${response.status} for ${cveId}`);
        return null;
      }

      const entry = response.data;
      if (!entry || (typeof entry === 'object' && Object.keys(entry).length === 0)) {
        logger.warn(`⚠️ [CIRCL API] Empty entry for ${cveId}`);
        return null;
      }

      logger.info(`✅ [CIRCL API] Successfully retrieved ${cveId}`);
      return entry;
    } catch (error) {
      logger.error(`❌ [CIRCL API] Lookup failed for ${cveId}:`, {
        message: error.message,
        code: error.code || 'UNKNOWN'
      });
      return null;
    }
  }

  /**
   * Enhance error with additional context
   * @param {Error} error - Original error
   * @param {string} provider - Provider name
   * @param {string} operation - Operation type
   * @returns {Error} Enhanced error
   */
  enhanceError(error, provider, operation) {
    const enhanced = error;
    enhanced.provider = provider;
    enhanced.operation = operation;

    // Check for rate limiting
    if (error.response?.status === 429 || /rate limit/i.test(error.message)) {
      enhanced.isRateLimit = true;
    }

    // Check for timeout
    if (error.code === 'ECONNABORTED' || error.message?.includes('timeout')) {
      enhanced.isTimeout = true;
      enhanced.code = 'NETWORK_TIMEOUT';
    }

    return enhanced;
  }
}

module.exports = CVEFeedApiService;
