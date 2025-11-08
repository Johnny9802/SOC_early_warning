/**
 * F5 BIG-IP CVE Service
 *
 * Fetches CVEs from F5 Security Advisories and NVD
 * Official F5 Security Advisories: https://my.f5.com/manage/s/article/K4602
 * F5 DevCentral API: https://clouddocs.f5.com/api/security-advisories/
 *
 * Features:
 * - Multi-source CVE fetching (F5 API + NVD fallback)
 * - Product-specific searches (BIG-IP, BIG-IQ, NGINX)
 * - Intelligent caching (30 minute TTL)
 * - Rate limiting protection
 * - F5-specific metadata (advisory IDs, affected versions, fixes)
 */

const axios = require('axios');
const config = require('../../config/config');
const logger = require('../../utils/logger');


class F5BigIPService {
  constructor() {
    this.vendorName = 'f5_bigip';
    this.displayName = 'F5 BIG-IP';

    // API Configuration
    this.baseUrl = config.apis?.f5?.baseUrl || 'https://clouddocs.f5.com/api/security-advisories';
    this.apiKey = config.apis?.f5?.apiKey || process.env.F5_API_KEY;

    // F5 Security Advisory URL pattern
    this.advisoryBaseUrl = 'https://my.f5.com/manage/s/article';

    // Rate limiting (conservative estimate for F5 API)
    this.requestsPerHour = 100;
    this.requests = [];
    this.requestWindow = 3600000; // 1 hour

    // Caching (30 minutes for F5 advisories)
    this.cache = new Map();
    this.cacheTTL = 30 * 60 * 1000;

    // Product mapping for better searches
    this.productMapping = {
      'big-ip': ['big-ip', 'bigip', 'big ip'],
      'big-iq': ['big-iq', 'bigiq', 'big iq'],
      'nginx': ['nginx', 'nginx plus', 'nginx+']
    };

    logger.info(`✅ [${this.displayName}] Service initialized`);
  }

  /**
   * Check if service is configured
   * Note: F5 API key is optional - will fallback to NVD
   */
  isConfigured() {
    return true; // Always configured - NVD fallback available
  }

  /**
   * Main entry point: Fetch CVEs for F5 products
   * @param {Object} options - Fetch options
   * @returns {Promise<Array>} Normalized CVE data
   */
  async fetchCVEs(options = {}) {
    const {
      product = 'big-ip',
      severity = ['Critical', 'High'],
      limit = 50,
      year = new Date().getFullYear()
    } = options;

    const cacheKey = `f5:${product}:${year}:${severity.join(',')}:${limit}`;

    // Check cache first
    const cached = this.getCached(cacheKey);
    if (cached) {
      logger.info(`💾 [${this.displayName}] Cache hit for ${product} ${year}`);
      return cached;
    }

    logger.info(`🔍 [${this.displayName}] Fetching CVEs: product=${product}, year=${year}, limit=${limit}`);

    try {
      let cves = [];

      // Strategy 1: Try F5 API if configured
      if (this.apiKey) {
        logger.info(`📡 [${this.displayName}] Trying F5 API...`);
        cves = await this.fetchFromF5API(product, year, limit);

        if (cves.length > 0) {
          logger.info(`✅ [${this.displayName}] F5 API returned ${cves.length} CVEs`);
          this.setCached(cacheKey, cves);
          return cves;
        }
      }

      // Strategy 2: Fallback to NVD keyword search
      logger.info(`⚠️ [${this.displayName}] Falling back to NVD search`);
      cves = await this.fetchFromNVD(product, year, limit);

      if (cves.length > 0) {
        logger.info(`✅ [${this.displayName}] NVD returned ${cves.length} F5 CVEs`);
        this.setCached(cacheKey, cves);
        return cves;
      }

      logger.warn(`⚠️ [${this.displayName}] No CVEs found for ${product} in ${year}`);
      return [];

    } catch (error) {
      logger.error(`❌ [${this.displayName}] Fetch failed:`, error.message);

      // Return cached data if available (even if stale)
      const staleCache = this.cache.get(cacheKey);
      if (staleCache) {
        logger.info(`📦 [${this.displayName}] Returning stale cache due to error`);
        return staleCache.data;
      }

      return [];
    }
  }

  /**
   * Fetch from F5 Security Advisories API
   * Note: This is a placeholder - actual F5 API might have different structure
   */
  async fetchFromF5API(product, year, limit) {
    await this.checkRateLimit();

    try {
      const response = await axios.get(`${this.baseUrl}/advisories`, {
        params: {
          product: product,
          year: year,
          severity: 'Critical,High',
          limit: limit
        },
        headers: {
          'Authorization': `Bearer ${this.apiKey}`,
          'Accept': 'application/json',
          'User-Agent': 'CTI-Platform/1.0'
        },
        timeout: 15000
      });

      const advisories = response.data.advisories || response.data.data || [];

      if (!Array.isArray(advisories)) {
        logger.warn(`⚠️ [${this.displayName}] Unexpected API response format`);
        return [];
      }

      return advisories.map(advisory => this.normalizeF5Advisory(advisory));

    } catch (error) {
      if (error.response?.status === 401) {
        logger.error(`❌ [${this.displayName}] API authentication failed - check F5_API_KEY`);
      } else if (error.response?.status === 404) {
        logger.warn(`⚠️ [${this.displayName}] F5 API endpoint not found - may need to verify URL`);
      }

      throw error;
    }
  }

  /**
   * Fallback: Fetch from NVD using keyword search
   */
  async fetchFromNVD(product, year, limit) {
    const CVEFeedService = require('../cvefeed.service');
    const cveFeedService = new CVEFeedService();

    // Build search keyword based on product
    const keywords = {
      'big-ip': 'f5 big-ip',
      'big-iq': 'f5 big-iq',
      'nginx': 'f5 nginx'
    };

    const keyword = keywords[product] || 'f5 big-ip';

    logger.info(`🔍 [${this.displayName}] Searching NVD for: "${keyword}" (year: ${year})`);

    try {
      const cves = await cveFeedService.searchCVEsByKeyword(keyword, limit, 'nvd', year);

      if (!cves || cves.length === 0) {
        return [];
      }

      // Enhance NVD CVEs with F5-specific metadata
      return cves.map(cve => ({
        ...cve,
        vendor: 'f5',
        product: product,
        source: `NVD (F5 ${product})`,

        // Add placeholder F5 fields (will be null for NVD data)
        f5_advisory_id: null,
        f5_advisory_url: null,
        f5_affected_versions: [],
        f5_fixed_versions: [],
        f5_recommended_action: null,

        // Enhance references with F5 links
        references: [
          ...(cve.references || []),
          `https://my.f5.com/manage/s/article/K9970?search=${cve.id}` // F5 CVE search
        ]
      }));

    } catch (error) {
      logger.error(`❌ [${this.displayName}] NVD search failed:`, error.message);
      throw error;
    }
  }

  /**
   * Normalize F5 advisory to standard CVE format
   */
  normalizeF5Advisory(advisory) {
    // Extract CVSS score
    const cvssScore = advisory.cvss_score ||
                      advisory.cvss?.baseScore ||
                      advisory.severity_score ||
                      0;

    // Extract severity
    const severity = this.mapSeverity(advisory.severity || advisory.cvss?.baseSeverity);

    // Extract affected products
    const affectedProducts = this.extractAffectedProducts(advisory);

    // Build CVE object
    return {
      // Standard CVE fields
      cve_id: advisory.cve_id || advisory.cve || advisory.id,
      summary: advisory.title || advisory.summary || advisory.description?.substring(0, 200),
      description: advisory.description || advisory.summary || '',
      cvss_score: parseFloat(cvssScore) || 0,
      cvss_vector: advisory.cvss_vector || advisory.cvss?.vectorString,
      severity: severity,
      published_at: advisory.published_date || advisory.datePublished || advisory.published,
      modified_at: advisory.modified_date || advisory.dateModified || advisory.modified,

      // Product identification
      vendor: 'f5',
      product: advisory.affected_product || advisory.product || 'big-ip',
      affected_products: affectedProducts,
      patch_available: !!(advisory.fix || advisory.patched_versions || advisory.fixed_versions?.length),

      // F5-specific metadata
      f5_advisory_id: advisory.advisory_id || advisory.id || advisory.article_id,
      f5_advisory_url: advisory.url || this.buildAdvisoryUrl(advisory),
      f5_affected_versions: advisory.affected_versions || [],
      f5_fixed_versions: advisory.fixed_versions || advisory.patched_versions || [],
      f5_cve_impact: advisory.impact || advisory.impact_description,
      f5_recommended_action: advisory.recommended_action || advisory.remediation,

      // References
      references: this.buildReferences(advisory),

      // Source tracking
      source: this.displayName
    };
  }

  /**
   * Extract affected F5 products from advisory
   */
  extractAffectedProducts(advisory) {
    const products = [];

    // Strategy 1: Use affected_products array
    if (Array.isArray(advisory.affected_products)) {
      advisory.affected_products.forEach(product => {
        if (typeof product === 'string') {
          products.push(product);
        } else if (product.name) {
          const versions = product.versions || [];
          if (versions.length > 0) {
            versions.forEach(version => {
              products.push(`${product.name} ${version}`.trim());
            });
          } else {
            products.push(product.name);
          }
        }
      });
    }

    // Strategy 2: Use affected_versions
    if (Array.isArray(advisory.affected_versions) && advisory.affected_versions.length > 0) {
      const productName = advisory.product || 'BIG-IP';
      advisory.affected_versions.forEach(version => {
        products.push(`F5 ${productName} ${version}`.trim());
      });
    }

    // Strategy 3: Generic fallback
    if (products.length === 0 && advisory.product) {
      products.push(`F5 ${advisory.product}`);
    }

    return products.slice(0, 20); // Limit to 20 products
  }

  /**
   * Build F5 advisory URL
   */
  buildAdvisoryUrl(advisory) {
    if (advisory.url) return advisory.url;

    const articleId = advisory.article_id || advisory.advisory_id || advisory.id;
    if (articleId) {
      return `${this.advisoryBaseUrl}/${articleId}`;
    }

    // Fallback: F5 CVE search
    const cveId = advisory.cve_id || advisory.cve;
    if (cveId) {
      return `https://my.f5.com/manage/s/article/K9970?search=${cveId}`;
    }

    return null;
  }

  /**
   * Build references array
   */
  buildReferences(advisory) {
    const refs = [];

    // Add advisory URL
    const advisoryUrl = this.buildAdvisoryUrl(advisory);
    if (advisoryUrl) {
      refs.push(advisoryUrl);
    }

    // Add existing references
    if (Array.isArray(advisory.references)) {
      refs.push(...advisory.references);
    }

    // Add NVD link
    const cveId = advisory.cve_id || advisory.cve;
    if (cveId) {
      refs.push(`https://nvd.nist.gov/vuln/detail/${cveId}`);
    }

    return [...new Set(refs)]; // Remove duplicates
  }

  /**
   * Map F5 severity to standard format
   */
  mapSeverity(f5Severity) {
    if (!f5Severity) return 'UNKNOWN';

    const severity = f5Severity.toString().toUpperCase();

    const severityMap = {
      'CRITICAL': 'CRITICAL',
      'HIGH': 'HIGH',
      'MEDIUM': 'MEDIUM',
      'MODERATE': 'MEDIUM',
      'LOW': 'LOW',
      'INFORMATIONAL': 'LOW',
      'INFO': 'LOW'
    };

    return severityMap[severity] || 'UNKNOWN';
  }

  /**
   * Rate limiting check
   */
  async checkRateLimit() {
    const now = Date.now();

    // Clean old requests outside the window
    this.requests = this.requests.filter(t => now - t < this.requestWindow);

    // Check if we need to wait
    if (this.requests.length >= this.requestsPerHour) {
      const oldestRequest = Math.min(...this.requests);
      const waitTime = this.requestWindow - (now - oldestRequest) + 100;

      logger.info(`⏳ [${this.displayName}] Rate limit reached, waiting ${waitTime}ms`);
      await new Promise(resolve => setTimeout(resolve, waitTime));
    }

    this.requests.push(now);
  }

  /**
   * Cache management
   */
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

    // Limit cache size to 100 entries
    if (this.cache.size > 100) {
      const firstKey = this.cache.keys().next().value;
      this.cache.delete(firstKey);
    }
  }

  /**
   * Get service status
   */
  async getStatus() {
    return {
      name: this.displayName,
      vendor: this.vendorName,
      configured: this.isConfigured(),
      apiKeyConfigured: !!this.apiKey,
      status: this.apiKey ? 'operational' : 'degraded',
      fallbackMode: !this.apiKey ? 'NVD' : null,
      capabilities: {
        f5_api: !!this.apiKey,
        nvd_fallback: true,
        caching: true,
        rate_limiting: true
      },
      cache: {
        size: this.cache.size,
        maxSize: 100,
        ttl: `${this.cacheTTL / 60000} minutes`
      },
      rateLimit: {
        requestsPerHour: this.requestsPerHour,
        currentWindow: this.requests.length
      },
      supportedProducts: ['big-ip', 'big-iq', 'nginx']
    };
  }

  /**
   * Search for a specific CVE by ID
   * @param {string} cveId - CVE ID (e.g., CVE-2023-46747)
   * @returns {Promise<Object|null>} CVE details or null
   */
  async getCVEById(cveId) {
    const cacheKey = `f5:cve:${cveId}`;

    // Check cache
    const cached = this.getCached(cacheKey);
    if (cached) {
      return cached;
    }

    try {
      // Try fetching recent CVEs and find the match
      const currentYear = new Date().getFullYear();
      const years = [currentYear, currentYear - 1, currentYear - 2];

      for (const year of years) {
        const cves = await this.fetchCVEs({ product: 'big-ip', year, limit: 500 });
        const found = cves.find(cve => cve.cve_id === cveId);

        if (found) {
          this.setCached(cacheKey, found);
          return found;
        }
      }

      return null;

    } catch (error) {
      logger.error(`❌ [${this.displayName}] Failed to get CVE ${cveId}:`, error.message);
      return null;
    }
  }
}

module.exports = F5BigIPService;
