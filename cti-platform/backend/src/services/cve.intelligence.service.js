const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


/**
 * CVE Intelligence Service
 * Advanced CVE search and intelligence gathering from multiple external sources
 *
 * Features:
 * - NVD API 2.0 integration (official NIST source)
 * - CVE.org API integration (MITRE)
 * - CIRCL.lu API integration (Luxembourg CERT)
 * - Product-specific vulnerability search
 * - Intelligent caching to reduce API calls
 * - Rate limiting protection
 * - Multi-source fallback
 */
class CVEIntelligenceService {
  constructor() {
    // API Configuration
    this.nvdApiKey = config.apis.nvd?.apiKey || process.env.NVD_API_KEY;
    this.nvdBaseUrl = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
    this.cveOrgBaseUrl = 'https://cveawg.mitre.org/api/cve';
    this.circlBaseUrl = 'https://cve.circl.lu/api';

    // Rate limiting (NVD without API key: 5 requests/30s, with key: 50 requests/30s)
    this.nvdRateLimit = this.nvdApiKey ? 50 : 5;
    this.nvdRequestWindow = 30000; // 30 seconds
    this.nvdRequests = [];

    // Cache configuration (15 minutes for CVE data)
    this.cache = new Map();
    this.cacheTTL = 15 * 60 * 1000; // 15 minutes

    // Product name mapping for better search results
    this.productMapping = {
      'exchange 2019': { vendor: 'microsoft', product: 'exchange_server', version: '2019' },
      'exchange 2016': { vendor: 'microsoft', product: 'exchange_server', version: '2016' },
      'exchange 2013': { vendor: 'microsoft', product: 'exchange_server', version: '2013' },
      'windows server 2022': { vendor: 'microsoft', product: 'windows_server_2022' },
      'windows server 2019': { vendor: 'microsoft', product: 'windows_server_2019' },
      'windows server 2016': { vendor: 'microsoft', product: 'windows_server_2016' },
      'windows 11': { vendor: 'microsoft', product: 'windows_11' },
      'windows 10': { vendor: 'microsoft', product: 'windows_10' },
      'sql server 2019': { vendor: 'microsoft', product: 'sql_server', version: '2019' },
      'sql server 2017': { vendor: 'microsoft', product: 'sql_server', version: '2017' },
      'iis 10': { vendor: 'microsoft', product: 'internet_information_services', version: '10.0' },
      'sharepoint 2019': { vendor: 'microsoft', product: 'sharepoint_server', version: '2019' },
      'office 365': { vendor: 'microsoft', product: 'office_365' },
      'azure ad': { vendor: 'microsoft', product: 'azure_active_directory' },
      'apache 2.4': { vendor: 'apache', product: 'http_server', version: '2.4' },
      'nginx': { vendor: 'f5', product: 'nginx' },
      'tomcat 9': { vendor: 'apache', product: 'tomcat', version: '9.0' },
      'docker': { vendor: 'docker', product: 'docker' },
      'kubernetes': { vendor: 'kubernetes', product: 'kubernetes' },
      'vmware esxi': { vendor: 'vmware', product: 'esxi' },
      'citrix': { vendor: 'citrix', product: 'virtual_apps_and_desktops' }
    };
  }

  // =====================================================
  // CACHE MANAGEMENT
  // =====================================================

  getCached(key) {
    const cached = this.cache.get(key);
    if (!cached) return null;

    const isExpired = Date.now() - cached.timestamp > this.cacheTTL;
    if (isExpired) {
      this.cache.delete(key);
      return null;
    }

    return cached.data;
  }

  setCached(key, data) {
    this.cache.set(key, {
      data,
      timestamp: Date.now()
    });
  }

  // =====================================================
  // RATE LIMITING
  // =====================================================

  async waitForNVDRateLimit() {
    const now = Date.now();

    // Clean old requests outside the window
    this.nvdRequests = this.nvdRequests.filter(time => now - time < this.nvdRequestWindow);

    // Check if we need to wait
    if (this.nvdRequests.length >= this.nvdRateLimit) {
      const oldestRequest = this.nvdRequests[0];
      const waitTime = this.nvdRequestWindow - (now - oldestRequest);

      if (waitTime > 0) {
        logger.info(`⏳ NVD rate limit reached, waiting ${waitTime}ms...`);
        await new Promise(resolve => setTimeout(resolve, waitTime + 100));
      }
    }

    // Record this request
    this.nvdRequests.push(Date.now());
  }

  // =====================================================
  // CVE SEARCH BY ID
  // =====================================================

  /**
   * Search CVE by ID from multiple sources
   * @param {string} cveId - CVE ID (e.g., CVE-2024-1234)
   * @returns {Promise<Object>} CVE details
   */
  async searchCVEById(cveId) {
    // Validate CVE ID format
    const cvePattern = /^CVE-\d{4}-\d{4,}$/i;
    if (!cvePattern.test(cveId)) {
      throw new Error('Invalid CVE ID format. Expected format: CVE-YYYY-NNNN');
    }

    const normalizedId = cveId.toUpperCase();
    const cacheKey = `cve:id:${normalizedId}`;

    // Check cache
    const cached = this.getCached(cacheKey);
    if (cached) {
      return { ...cached, source: 'cache', cached: true };
    }

    try {
      // Try NVD API first (most comprehensive)
      const nvdData = await this.fetchFromNVD(normalizedId);
      if (nvdData) {
        this.setCached(cacheKey, nvdData);
        return { ...nvdData, source: 'NVD', cached: false };
      }
    } catch (error) {
      logger.warn(`NVD fetch failed for ${normalizedId}:`, error.message);
    }

    try {
      // Fallback to CIRCL
      const circlData = await this.fetchFromCIRCL(normalizedId);
      if (circlData) {
        this.setCached(cacheKey, circlData);
        return { ...circlData, source: 'CIRCL', cached: false };
      }
    } catch (error) {
      logger.warn(`CIRCL fetch failed for ${normalizedId}:`, error.message);
    }

    throw new Error(`CVE ${normalizedId} not found in any source`);
  }

  /**
   * Fetch CVE from NVD API 2.0
   */
  async fetchFromNVD(cveId) {
    await this.waitForNVDRateLimit();

    const headers = {
      'User-Agent': 'CTI-Platform/1.0'
    };

    if (this.nvdApiKey) {
      headers['apiKey'] = this.nvdApiKey;
    }

    const response = await axios.get(`${this.nvdBaseUrl}`, {
      params: { cveId },
      headers,
      timeout: 10000
    });

    if (!response.data?.vulnerabilities?.length) {
      return null;
    }

    const vuln = response.data.vulnerabilities[0].cve;
    return this.normalizeNVDData(vuln);
  }

  /**
   * Fetch CVE from CIRCL.lu API
   */
  async fetchFromCIRCL(cveId) {
    const response = await axios.get(`${this.circlBaseUrl}/cve/${cveId}`, {
      timeout: 5000
    });

    if (!response.data) {
      return null;
    }

    return this.normalizeCIRCLData(response.data);
  }

  // =====================================================
  // CVE SEARCH BY KEYWORD
  // =====================================================

  /**
   * Search CVEs by keyword
   * @param {string} keyword - Search keyword
   * @param {Object} options - Search options
   * @returns {Promise<Array>} List of CVEs
   */
  async searchCVEByKeyword(keyword, options = {}) {
    const {
      limit = 20,
      minSeverity = null, // CRITICAL, HIGH, MEDIUM, LOW
      startDate = null,
      endDate = null,
      includeRejected = false
    } = options;

    const cacheKey = `cve:keyword:${keyword}:${JSON.stringify(options)}`;

    // Check cache
    const cached = this.getCached(cacheKey);
    if (cached) {
      return { data: cached, source: 'cache', cached: true };
    }

    try {
      await this.waitForNVDRateLimit();

      const params = {
        keywordSearch: keyword,
        resultsPerPage: Math.min(limit, 100)
      };

      if (startDate) {
        params.pubStartDate = new Date(startDate).toISOString();
      }
      if (endDate) {
        params.pubEndDate = new Date(endDate).toISOString();
      }

      const headers = {
        'User-Agent': 'CTI-Platform/1.0'
      };

      if (this.nvdApiKey) {
        headers['apiKey'] = this.nvdApiKey;
      }

      const response = await axios.get(this.nvdBaseUrl, {
        params,
        headers,
        timeout: 15000
      });

      let cves = response.data.vulnerabilities?.map(v => this.normalizeNVDData(v.cve)) || [];

      // Filter by severity if requested
      if (minSeverity) {
        const severityOrder = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };
        const minLevel = severityOrder[minSeverity.toUpperCase()];
        cves = cves.filter(cve => {
          const cveLevel = severityOrder[cve.severity];
          return cveLevel >= minLevel;
        });
      }

      // Filter rejected CVEs
      if (!includeRejected) {
        cves = cves.filter(cve => cve.status !== 'REJECTED');
      }

      this.setCached(cacheKey, cves);
      return { data: cves, source: 'NVD', cached: false, total: cves.length };
    } catch (error) {
      logger.error('CVE keyword search error:', error.message);
      throw new Error(`Failed to search CVEs: ${error.message}`);
    }
  }

  // =====================================================
  // PRODUCT-SPECIFIC CVE SEARCH
  // =====================================================

  /**
   * Search CVEs for a specific product
   * @param {string} productName - Product name (e.g., "Exchange 2019")
   * @param {Object} options - Search options
   * @returns {Promise<Object>} Product CVEs
   */
  async searchCVEForProduct(productName, options = {}) {
    const {
      version = null,
      severity = ['CRITICAL', 'HIGH'], // Only critical/high by default
      daysBack = 365, // Last year by default
      limit = 50
    } = options;

    const normalizedProduct = productName.toLowerCase();
    const cacheKey = `cve:product:${normalizedProduct}:${JSON.stringify(options)}`;

    // Check cache
    const cached = this.getCached(cacheKey);
    if (cached) {
      return { ...cached, source: 'cache', cached: true };
    }

    // Get product mapping
    const productInfo = this.getProductInfo(normalizedProduct);

    if (!productInfo) {
      throw new Error(`Product "${productName}" not found in database. Please provide vendor:product format.`);
    }

    try {
      await this.waitForNVDRateLimit();

      // Calculate date range
      const endDate = new Date();
      const startDate = new Date();
      startDate.setDate(startDate.getDate() - daysBack);

      let cves = [];

      // Try CPE-based search first
      try {
        const cpeParams = {
          cpeName: this.buildCPEName(productInfo),
          pubStartDate: startDate.toISOString(),
          pubEndDate: endDate.toISOString(),
          resultsPerPage: Math.min(limit, 100)
        };

        const headers = {
          'User-Agent': 'CTI-Platform/1.0'
        };

        if (this.nvdApiKey) {
          headers['apiKey'] = this.nvdApiKey;
        }

        const cpeResponse = await axios.get(this.nvdBaseUrl, {
          params: cpeParams,
          headers,
          timeout: 15000
        });

        cves = cpeResponse.data.vulnerabilities?.map(v => this.normalizeNVDData(v.cve)) || [];
        logger.info(`✅ Found ${cves.length} CVEs via CPE search for ${productName}`);
      } catch (cpeError) {
        logger.warn(`CPE search failed for ${productName}, falling back to keyword search:`, cpeError.message);

        // Fallback to keyword search
        await this.waitForNVDRateLimit();

        const keywordParams = {
          keywordSearch: `${productInfo.vendor} ${productInfo.product}`,
          pubStartDate: startDate.toISOString(),
          pubEndDate: endDate.toISOString(),
          resultsPerPage: Math.min(limit, 100)
        };

        const headers = {
          'User-Agent': 'CTI-Platform/1.0'
        };

        if (this.nvdApiKey) {
          headers['apiKey'] = this.nvdApiKey;
        }

        const keywordResponse = await axios.get(this.nvdBaseUrl, {
          params: keywordParams,
          headers,
          timeout: 15000
        });

        cves = keywordResponse.data.vulnerabilities?.map(v => this.normalizeNVDData(v.cve)) || [];
        logger.info(`✅ Found ${cves.length} CVEs via keyword search for ${productName}`);
      }

      // Filter by severity
      if (severity && severity.length > 0) {
        cves = cves.filter(cve => severity.includes(cve.severity));
      }

      // Sort by severity and date
      cves.sort((a, b) => {
        const severityOrder = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, NONE: 0 };
        const severityDiff = (severityOrder[b.severity] || 0) - (severityOrder[a.severity] || 0);
        if (severityDiff !== 0) return severityDiff;

        return new Date(b.published) - new Date(a.published);
      });

      const result = {
        product: productName,
        vendor: productInfo.vendor,
        total: cves.length,
        critical: cves.filter(c => c.severity === 'CRITICAL').length,
        high: cves.filter(c => c.severity === 'HIGH').length,
        medium: cves.filter(c => c.severity === 'MEDIUM').length,
        low: cves.filter(c => c.severity === 'LOW').length,
        cves: cves,
        searchPeriod: {
          from: startDate.toISOString(),
          to: endDate.toISOString(),
          days: daysBack
        }
      };

      this.setCached(cacheKey, result);
      return { ...result, source: 'NVD', cached: false };
    } catch (error) {
      logger.error(`Product CVE search error for ${productName}:`, error.message);
      throw new Error(`Failed to search CVEs for product: ${error.message}`);
    }
  }

  // =====================================================
  // HELPER METHODS
  // =====================================================

  getProductInfo(productName) {
    // Check direct mapping
    if (this.productMapping[productName]) {
      return this.productMapping[productName];
    }

    // Try partial match
    for (const [key, value] of Object.entries(this.productMapping)) {
      if (productName.includes(key) || key.includes(productName)) {
        return value;
      }
    }

    // Try to parse vendor:product format
    if (productName.includes(':')) {
      const [vendor, product, version] = productName.split(':');
      return { vendor, product, version };
    }

    return null;
  }

  buildCPEName(productInfo) {
    // Build CPE 2.3 name
    // Format: cpe:2.3:part:vendor:product:version:*:*:*:*:*:*:*
    const { vendor, product, version } = productInfo;

    if (version) {
      return `cpe:2.3:a:${vendor}:${product}:${version}`;
    }

    return `cpe:2.3:a:${vendor}:${product}`;
  }

  normalizeNVDData(nvdCve) {
    // Extract CVSS scores
    const cvssV3 = nvdCve.metrics?.cvssMetricV31?.[0]?.cvssData;
    const cvssV2 = nvdCve.metrics?.cvssMetricV2?.[0]?.cvssData;

    const baseScore = cvssV3?.baseScore || cvssV2?.baseScore || 0;
    const severity = cvssV3?.baseSeverity || cvssV2?.baseSeverity || 'NONE';

    // Extract description
    const description = nvdCve.descriptions?.find(d => d.lang === 'en')?.value || 'No description available';

    // Extract references
    const references = nvdCve.references?.map(ref => ({
      url: ref.url,
      source: ref.source,
      tags: ref.tags || []
    })) || [];

    // Extract CPEs
    const cpes = nvdCve.configurations?.nodes?.flatMap(node =>
      node.cpeMatch?.map(match => match.criteria) || []
    ) || [];

    return {
      id: nvdCve.id,
      description,
      severity,
      cvss: {
        version: cvssV3 ? 'v3.1' : 'v2.0',
        baseScore,
        vectorString: cvssV3?.vectorString || cvssV2?.vectorString,
        exploitabilityScore: cvssV3?.exploitabilityScore || cvssV2?.exploitabilityScore,
        impactScore: cvssV3?.impactScore || cvssV2?.impactScore
      },
      published: nvdCve.published,
      modified: nvdCve.lastModified,
      status: nvdCve.vulnStatus,
      references,
      cpes,
      weaknesses: nvdCve.weaknesses?.map(w => w.description?.[0]?.value).filter(Boolean) || []
    };
  }

  normalizeCIRCLData(circlData) {
    return {
      id: circlData.id,
      description: circlData.summary || 'No description available',
      severity: this.mapCIRCLSeverity(circlData.cvss),
      cvss: {
        version: 'v2.0',
        baseScore: circlData.cvss || 0,
        vectorString: circlData.access?.vector || null
      },
      published: circlData.Published,
      modified: circlData.Modified,
      status: 'ANALYZED',
      references: circlData.references || [],
      cpes: circlData.vulnerable_product || [],
      weaknesses: circlData.cwe ? [circlData.cwe] : []
    };
  }

  mapCIRCLSeverity(cvss) {
    if (!cvss) return 'NONE';
    if (cvss >= 9.0) return 'CRITICAL';
    if (cvss >= 7.0) return 'HIGH';
    if (cvss >= 4.0) return 'MEDIUM';
    if (cvss > 0) return 'LOW';
    return 'NONE';
  }

  // =====================================================
  // STATISTICS & TRENDS
  // =====================================================

  /**
   * Get CVE statistics for a product over time
   */
  async getProductCVEStats(productName, daysBack = 90) {
    const result = await this.searchCVEForProduct(productName, {
      severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'],
      daysBack,
      limit: 200
    });

    // Group by month
    const monthlyStats = {};
    result.cves.forEach(cve => {
      const date = new Date(cve.published);
      const monthKey = `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}`;

      if (!monthlyStats[monthKey]) {
        monthlyStats[monthKey] = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, total: 0 };
      }

      monthlyStats[monthKey][cve.severity]++;
      monthlyStats[monthKey].total++;
    });

    return {
      product: productName,
      period: { days: daysBack },
      summary: {
        total: result.total,
        critical: result.critical,
        high: result.high,
        medium: result.medium,
        low: result.low
      },
      monthlyTrend: monthlyStats,
      recentCritical: result.cves.filter(c => c.severity === 'CRITICAL').slice(0, 10)
    };
  }
}

module.exports = CVEIntelligenceService;
