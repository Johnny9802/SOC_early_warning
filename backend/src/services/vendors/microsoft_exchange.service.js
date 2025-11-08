/**
 * Microsoft Exchange CVE Service
 *
 * Fetches CVEs from Microsoft Security Response Center (MSRC) API
 * Official API: https://api.msrc.microsoft.com/
 *
 * Features:
 * - REST API with JSON responses
 * - Simple API key authentication
 * - Rate limit: 1000 requests/day
 * - Focus: Microsoft Exchange Server vulnerabilities
 */

const axios = require('axios');
const config = require('../../config/config');
const logger = require('../../utils/logger');


class MicrosoftExchangeService {
  constructor() {
    this.vendorName = 'microsoft_exchange';
    this.displayName = 'Microsoft Exchange';
    this.baseUrl = 'https://api.msrc.microsoft.com';
    this.apiKey = config.apis?.microsoftExchange?.apiKey || process.env.MICROSOFT_MSRC_API_KEY;

    // Rate limiting
    this.dailyQuota = 1000;
    this.requestsPerMinute = 20;
    this.requests = [];
    this.requestWindow = 60000; // 1 minute

    // Caching
    this.cache = new Map();
    this.cacheTTL = 30 * 60 * 1000; // 30 minutes

    logger.info(`✅ [${this.displayName}] Service initialized`);
  }

  /**
   * Check if service is configured
   */
  isConfigured() {
    return !!(this.apiKey && this.baseUrl);
  }

  /**
   * Rate limiting check
   */
  async checkRateLimit() {
    const now = Date.now();
    this.requests = this.requests.filter(t => now - t < this.requestWindow);

    if (this.requests.length >= this.requestsPerMinute) {
      const oldestRequest = Math.min(...this.requests);
      const waitTime = this.requestWindow - (now - oldestRequest) + 100;
      logger.info(`⏳ [${this.displayName}] Rate limit reached, waiting ${waitTime}ms`);
      await new Promise(resolve => setTimeout(resolve, waitTime));
    }

    this.requests.push(now);
  }

  /**
   * Search CVEs for Microsoft Exchange
   */
  async searchExchangeCVEs(options = {}) {
    const {
      year = new Date().getFullYear(),
      severity = ['Critical', 'Important'],
      limit = 50
    } = options;

    const cacheKey = `search:exchange:${year}:${severity.join(',')}:${limit}`;

    // Check cache
    const cached = this.getCached(cacheKey);
    if (cached) {
      logger.info(`💾 [${this.displayName}] Cache hit for Exchange ${year}`);
      return cached;
    }

    if (!this.isConfigured()) {
      logger.warn(`⚠️  [${this.displayName}] API not configured - skipping`);
      return [];
    }

    await this.checkRateLimit();

    try {
      // Fetch security updates for the year
      const response = await axios.get(`${this.baseUrl}/cvrf/v2.0/updates`, {
        params: {
          'api-version': '2.0'
        },
        headers: {
          'api-key': this.apiKey,
          'Accept': 'application/json'
        },
        timeout: 15000
      });

      const updates = response.data.value || [];
      const exchangeCVEs = [];

      // Filter for Exchange vulnerabilities
      for (const update of updates) {
        if (!update.ID || !update.ID.includes(`${year}`)) continue;

        try {
          const details = await this.getUpdateDetails(update.ID);
          if (details && details.affectsExchange) {
            exchangeCVEs.push(...details.cves);
          }
        } catch (error) {
          logger.error(`❌ [${this.displayName}] Failed to fetch update ${update.ID}:`, error.message);
        }

        if (exchangeCVEs.length >= limit) break;
      }

      const normalized = exchangeCVEs
        .slice(0, limit)
        .map(cve => this.normalizeCVE(cve));

      this.setCached(cacheKey, normalized);

      logger.info(`✅ [${this.displayName}] Found ${normalized.length} Exchange CVEs for ${year}`);
      return normalized;

    } catch (error) {
      logger.error(`❌ [${this.displayName}] API error:`, error.message);
      return [];
    }
  }

  /**
   * Get update details by ID
   */
  async getUpdateDetails(updateId) {
    const cacheKey = `update:${updateId}`;
    const cached = this.getCached(cacheKey);
    if (cached) return cached;

    await this.checkRateLimit();

    try {
      const response = await axios.get(`${this.baseUrl}/cvrf/v2.0/document/${updateId}`, {
        params: {
          'api-version': '2.0'
        },
        headers: {
          'api-key': this.apiKey,
          'Accept': 'application/json'
        },
        timeout: 10000
      });

      const document = response.data;
      const affectsExchange = this.checkIfAffectsExchange(document);
      const cves = this.extractCVEsFromDocument(document);

      const result = { affectsExchange, cves };
      this.setCached(cacheKey, result);

      return result;

    } catch (error) {
      if (error.response?.status === 404) {
        return null;
      }
      throw error;
    }
  }

  /**
   * Check if update affects Exchange
   */
  checkIfAffectsExchange(document) {
    if (!document.ProductTree?.FullProductName) return false;

    const products = Array.isArray(document.ProductTree.FullProductName)
      ? document.ProductTree.FullProductName
      : [document.ProductTree.FullProductName];

    return products.some(product =>
      product.Value?.toLowerCase().includes('exchange')
    );
  }

  /**
   * Extract CVEs from MSRC document
   */
  extractCVEsFromDocument(document) {
    if (!document.Vulnerability) return [];

    const vulnerabilities = Array.isArray(document.Vulnerability)
      ? document.Vulnerability
      : [document.Vulnerability];

    return vulnerabilities.map(vuln => ({
      cve_id: vuln.CVE,
      title: vuln.Title?.Value || '',
      description: this.extractDescription(vuln),
      cvss_score: this.extractCVSSScore(vuln),
      severity: this.extractSeverity(vuln),
      published: document.DocumentTracking?.InitialReleaseDate,
      modified: document.DocumentTracking?.CurrentReleaseDate,
      kb_articles: this.extractKBArticles(vuln),
      affected_products: this.extractAffectedProducts(vuln, document),
      remediation: this.extractRemediation(vuln)
    }));
  }

  /**
   * Extract description from vulnerability
   */
  extractDescription(vuln) {
    if (!vuln.Notes) return '';

    const notes = Array.isArray(vuln.Notes.Note) ? vuln.Notes.Note : [vuln.Notes.Note];
    const description = notes.find(note => note.Type === 'Description');

    return description?.Value || '';
  }

  /**
   * Extract CVSS score
   */
  extractCVSSScore(vuln) {
    if (!vuln.CVSSScoreSets?.ScoreSet) return 0;

    const scoreSets = Array.isArray(vuln.CVSSScoreSets.ScoreSet)
      ? vuln.CVSSScoreSets.ScoreSet
      : [vuln.CVSSScoreSets.ScoreSet];

    const scoreSet = scoreSets[0];
    return parseFloat(scoreSet?.BaseScore) || 0;
  }

  /**
   * Extract severity
   */
  extractSeverity(vuln) {
    if (!vuln.Threats) return 'UNKNOWN';

    const threats = Array.isArray(vuln.Threats.Threat)
      ? vuln.Threats.Threat
      : [vuln.Threats.Threat];

    const severity = threats.find(t => t.Type === 'Severity');

    const severityValue = severity?.Description?.Value || 'Unknown';
    return severityValue.toUpperCase();
  }

  /**
   * Extract KB articles
   */
  extractKBArticles(vuln) {
    if (!vuln.Remediations?.Remediation) return [];

    const remediations = Array.isArray(vuln.Remediations.Remediation)
      ? vuln.Remediations.Remediation
      : [vuln.Remediations.Remediation];

    return remediations
      .filter(r => r.Type === 'Vendor Fix')
      .map(r => r.Description?.Value)
      .filter(Boolean);
  }

  /**
   * Extract affected products
   */
  extractAffectedProducts(vuln, document) {
    if (!vuln.ProductStatuses?.Status) return [];

    const statuses = Array.isArray(vuln.ProductStatuses.Status)
      ? vuln.ProductStatuses.Status
      : [vuln.ProductStatuses.Status];

    const affectedStatus = statuses.find(s => s.Type === 'Known Affected');
    if (!affectedStatus?.ProductID) return [];

    const productIds = Array.isArray(affectedStatus.ProductID)
      ? affectedStatus.ProductID
      : [affectedStatus.ProductID];

    const productTree = document.ProductTree?.FullProductName || [];
    const products = Array.isArray(productTree) ? productTree : [productTree];

    return productIds
      .map(id => {
        const product = products.find(p => p.ProductID === id);
        return product?.Value;
      })
      .filter(Boolean)
      .filter(name => name.toLowerCase().includes('exchange'));
  }

  /**
   * Extract remediation info
   */
  extractRemediation(vuln) {
    if (!vuln.Remediations?.Remediation) return null;

    const remediations = Array.isArray(vuln.Remediations.Remediation)
      ? vuln.Remediations.Remediation
      : [vuln.Remediations.Remediation];

    const vendorFix = remediations.find(r => r.Type === 'Vendor Fix');

    return {
      type: 'Vendor Fix',
      description: vendorFix?.Description?.Value,
      url: vendorFix?.URL
    };
  }

  /**
   * Get CVE by ID
   */
  async getCVEById(cveId) {
    const cacheKey = `cve:${cveId}`;
    const cached = this.getCached(cacheKey);
    if (cached) return cached;

    if (!this.isConfigured()) {
      return null;
    }

    // Search through recent updates
    const currentYear = new Date().getFullYear();
    const years = [currentYear, currentYear - 1];

    for (const year of years) {
      const cves = await this.searchExchangeCVEs({ year, limit: 500 });
      const found = cves.find(cve => cve.cve_id === cveId);

      if (found) {
        this.setCached(cacheKey, found);
        return found;
      }
    }

    return null;
  }

  /**
   * Normalize CVE data to standard format
   */
  normalizeCVE(cveData) {
    return {
      cve_id: cveData.cve_id,
      summary: cveData.title || cveData.description,
      description: cveData.description,
      cvss_score: cveData.cvss_score,
      cvss_vector: null, // MSRC doesn't provide vector string
      severity: this.mapSeverity(cveData.severity),
      published_at: cveData.published ? new Date(cveData.published) : null,
      modified_at: cveData.modified ? new Date(cveData.modified) : null,

      // Vendor-specific enrichment
      vendor_specific_data: {
        microsoft_exchange: {
          kb_articles: cveData.kb_articles || [],
          affected_products: cveData.affected_products || [],
          remediation: cveData.remediation,
          vendor_severity: cveData.severity
        }
      },

      vendor_sources: [this.displayName],
      source: this.displayName,
      vulnerable_products: cveData.affected_products || []
    };
  }

  /**
   * Map MSRC severity to standard format
   */
  mapSeverity(msrcSeverity) {
    const severity = msrcSeverity?.toUpperCase();

    switch (severity) {
      case 'CRITICAL':
        return 'CRITICAL';
      case 'IMPORTANT':
        return 'HIGH';
      case 'MODERATE':
        return 'MEDIUM';
      case 'LOW':
        return 'LOW';
      default:
        return 'UNKNOWN';
    }
  }

  /**
   * Cache management
   */
  getCached(key) {
    const cached = this.cache.get(key);
    if (!cached) return null;

    if (Date.now() - cached.timestamp > this.cacheTTL) {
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

    // Limit cache size to 200 entries
    if (this.cache.size > 200) {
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
      status: this.isConfigured() ? 'operational' : 'not_configured',
      cache: {
        size: this.cache.size,
        maxSize: 200
      },
      rateLimit: {
        requestsPerMinute: this.requestsPerMinute,
        dailyQuota: this.dailyQuota
      }
    };
  }
}

module.exports = new MicrosoftExchangeService();
