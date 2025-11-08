/**
 * Splunk CVE Service
 *
 * Fetches CVEs from Splunk Security Bulletins RSS Feed
 * Feed URL: https://www.splunk.com/en_us/product-security.rss.xml
 *
 * Features:
 * - Public RSS feed (no authentication required)
 * - Focus: Splunk Enterprise, Cloud, and related products
 * - Updates: As security bulletins are published
 */

const axios = require('axios');
const xml2js = require('xml2js');
const logger = require('../../utils/logger');


class SplunkSecurityService {
  constructor() {
    this.vendorName = 'splunk';
    this.displayName = 'Splunk';
    this.rssUrl = 'https://www.splunk.com/en_us/product-security.rss.xml';

    // Rate limiting
    this.requestsPerMinute = 5;
    this.requests = [];
    this.requestWindow = 60000;

    // Caching (longer TTL for stable RSS)
    this.cache = new Map();
    this.cacheTTL = 60 * 60 * 1000; // 60 minutes

    logger.info(`✅ [${this.displayName}] Service initialized`);
  }

  /**
   * Always configured (public RSS)
   */
  isConfigured() {
    return true;
  }

  /**
   * Rate limiting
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
   * Search Splunk CVEs
   */
  async searchCVEs(options = {}) {
    const {
      product = null,
      severity = ['CRITICAL', 'HIGH'],
      limit = 50
    } = options;

    const cacheKey = `search:${product || 'all'}:${severity.join(',')}:${limit}`;

    const cached = this.getCached(cacheKey);
    if (cached) {
      logger.info(`💾 [${this.displayName}] Cache hit`);
      return cached;
    }

    await this.checkRateLimit();

    try {
      const response = await axios.get(this.rssUrl, {
        timeout: 15000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0'
        }
      });

      const parser = new xml2js.Parser({
        explicitArray: false,
        ignoreAttrs: false,
        tagNameProcessors: [xml2js.processors.stripPrefix]
      });

      const parsed = await parser.parseStringPromise(response.data);
      const items = parsed.rss?.channel?.item || [];
      const bulletins = Array.isArray(items) ? items : [items];

      const cves = [];

      for (const bulletin of bulletins) {
        try {
          const bulletinCVEs = this.parseBulletin(bulletin);

          // Filter by product
          if (product) {
            const filtered = bulletinCVEs.filter(cve =>
              cve.affected_products?.some(p =>
                p.toLowerCase().includes(product.toLowerCase())
              )
            );
            cves.push(...filtered);
          } else {
            cves.push(...bulletinCVEs);
          }

        } catch (error) {
          logger.error(`❌ [${this.displayName}] Failed to parse bulletin:`, error.message);
        }

        if (cves.length >= limit) break;
      }

      // Filter by severity
      const filtered = cves.filter(cve =>
        severity.includes(cve.severity)
      );

      const result = filtered.slice(0, limit);

      this.setCached(cacheKey, result);

      logger.info(`✅ [${this.displayName}] Found ${result.length} CVEs`);
      return result;

    } catch (error) {
      logger.error(`❌ [${this.displayName}] RSS feed error:`, error.message);
      return [];
    }
  }

  /**
   * Parse bulletin from RSS item
   */
  parseBulletin(item) {
    const title = item.title || '';
    const description = item.description || '';
    const link = item.link || '';
    const pubDate = item.pubDate ? new Date(item.pubDate) : null;

    // Extract CVE IDs
    const cvePattern = /CVE-\d{4}-\d{4,}/gi;
    const cveIds = [...new Set([
      ...(title.match(cvePattern) || []),
      ...(description.match(cvePattern) || [])
    ])];

    if (cveIds.length === 0) {
      return [];
    }

    // Extract SVD ID (Splunk Vulnerability Disclosure, e.g., SVD-2024-0101)
    const svdPattern = /SVD-\d{4}-\d{4}/i;
    const svdMatch = title.match(svdPattern) || description.match(svdPattern);
    const svdId = svdMatch ? svdMatch[0] : null;

    // Extract severity
    const severity = this.extractSeverity(description);

    // Extract affected products
    const affectedProducts = this.extractAffectedProducts(description);

    // Extract CVSS score
    const cvssScore = this.extractCVSSScore(description);

    return cveIds.map(cveId => ({
      cve_id: cveId.toUpperCase(),
      summary: title,
      description: this.cleanDescription(description),
      severity,
      cvss_score: cvssScore,
      published_at: pubDate,
      svd_id: svdId,
      bulletin_url: link,
      affected_products: affectedProducts,
      vendor_sources: [this.displayName],
      source: this.displayName
    }));
  }

  /**
   * Extract severity
   */
  extractSeverity(text) {
    const lower = text.toLowerCase();

    if (lower.includes('critical')) return 'CRITICAL';
    if (lower.includes('high')) return 'HIGH';
    if (lower.includes('medium') || lower.includes('moderate')) return 'MEDIUM';
    if (lower.includes('low')) return 'LOW';

    return 'MEDIUM';
  }

  /**
   * Extract CVSS score from description
   */
  extractCVSSScore(text) {
    // Look for patterns like "CVSS 8.5" or "CVSS:8.5"
    const cvssPattern = /CVSS\s*:?\s*(\d+\.\d+)/i;
    const match = text.match(cvssPattern);

    if (match) {
      return parseFloat(match[1]);
    }

    // Fallback: estimate from severity keywords
    const lower = text.toLowerCase();
    if (lower.includes('critical')) return 9.5;
    if (lower.includes('high')) return 7.5;
    if (lower.includes('medium')) return 5.0;
    if (lower.includes('low')) return 2.5;

    return 0;
  }

  /**
   * Extract affected products
   */
  extractAffectedProducts(text) {
    const products = [];
    const lower = text.toLowerCase();

    if (lower.includes('splunk enterprise')) products.push('Splunk Enterprise');
    if (lower.includes('splunk cloud')) products.push('Splunk Cloud');
    if (lower.includes('universal forwarder')) products.push('Universal Forwarder');
    if (lower.includes('heavy forwarder')) products.push('Heavy Forwarder');
    if (lower.includes('splunk app') || lower.includes('add-on')) products.push('Splunk Apps/Add-ons');

    return products.length > 0 ? products : ['Splunk Enterprise'];
  }

  /**
   * Clean HTML/special chars from description
   */
  cleanDescription(html) {
    if (!html) return '';

    return html
      .replace(/<[^>]*>/g, '')
      .replace(/&nbsp;/g, ' ')
      .replace(/&amp;/g, '&')
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'")
      .replace(/\s+/g, ' ')
      .trim();
  }

  /**
   * Get CVE by ID
   */
  async getCVEById(cveId) {
    const cacheKey = `cve:${cveId}`;
    const cached = this.getCached(cacheKey);
    if (cached) return cached;

    const allCVEs = await this.searchCVEs({ limit: 200 });
    const found = allCVEs.find(cve => cve.cve_id === cveId);

    if (found) {
      const normalized = this.normalizeCVE(found);
      this.setCached(cacheKey, normalized);
      return normalized;
    }

    return null;
  }

  /**
   * Normalize to standard format
   */
  normalizeCVE(cveData) {
    return {
      cve_id: cveData.cve_id,
      summary: cveData.summary,
      description: cveData.description,
      cvss_score: cveData.cvss_score || this.severityToScore(cveData.severity),
      cvss_vector: null,
      severity: cveData.severity,
      published_at: cveData.published_at,
      modified_at: cveData.published_at,

      vendor_specific_data: {
        splunk: {
          svd_id: cveData.svd_id,
          bulletin_url: cveData.bulletin_url,
          affected_products: cveData.affected_products || [],
          vendor_severity: cveData.severity
        }
      },

      vendor_sources: [this.displayName],
      source: this.displayName,
      vulnerable_products: cveData.affected_products || []
    };
  }

  /**
   * Convert severity to CVSS score
   */
  severityToScore(severity) {
    switch (severity?.toUpperCase()) {
      case 'CRITICAL': return 9.5;
      case 'HIGH': return 7.5;
      case 'MEDIUM': return 5.0;
      case 'LOW': return 2.5;
      default: return 0;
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
      configured: true,
      status: 'operational',
      cache: {
        size: this.cache.size,
        maxSize: 100
      },
      rateLimit: {
        requestsPerMinute: this.requestsPerMinute
      },
      source: 'RSS Feed (Public)'
    };
  }
}

module.exports = new SplunkSecurityService();
