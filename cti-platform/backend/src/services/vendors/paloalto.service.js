/**
 * Palo Alto Networks CVE Service
 *
 * Fetches CVEs from Palo Alto Networks Security Advisories
 * Feed URL: https://security.paloaltonetworks.com/rss.xml
 *
 * Features:
 * - Public RSS feed (no authentication required)
 * - Focus: PAN-OS, Panorama, GlobalProtect vulnerabilities
 * - Updates: Real-time as advisories are published
 */

const axios = require('axios');
const xml2js = require('xml2js');
const logger = require('../../utils/logger');


class PaloAltoNetworksService {
  constructor() {
    this.vendorName = 'paloalto';
    this.displayName = 'Palo Alto Networks';
    this.rssUrl = 'https://security.paloaltonetworks.com/rss.xml';

    // Rate limiting (be respectful to public feed)
    this.requestsPerMinute = 5;
    this.requests = [];
    this.requestWindow = 60000; // 1 minute

    // Caching
    this.cache = new Map();
    this.cacheTTL = 60 * 60 * 1000; // 60 minutes (RSS feed doesn't change often)

    logger.info(`✅ [${this.displayName}] Service initialized`);
  }

  /**
   * Service is always configured (public RSS feed)
   */
  isConfigured() {
    return true;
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
   * Search CVEs from RSS feed
   */
  async searchCVEs(options = {}) {
    const {
      product = null,
      severity = ['CRITICAL', 'HIGH'],
      limit = 50
    } = options;

    const cacheKey = `search:${product || 'all'}:${severity.join(',')}:${limit}`;

    // Check cache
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
      const advisories = Array.isArray(items) ? items : [items];

      const cves = [];

      for (const advisory of advisories) {
        try {
          const advisoryCVEs = await this.parseAdvisory(advisory);

          // Filter by product if specified
          if (product) {
            const filtered = advisoryCVEs.filter(cve =>
              cve.affected_products?.some(p =>
                p.toLowerCase().includes(product.toLowerCase())
              )
            );
            cves.push(...filtered);
          } else {
            cves.push(...advisoryCVEs);
          }

        } catch (error) {
          logger.error(`❌ [${this.displayName}] Failed to parse advisory:`, error.message);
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
   * Parse advisory from RSS item
   */
  async parseAdvisory(item) {
    const title = item.title || '';
    const description = item.description || '';
    const link = item.link || '';
    const pubDate = item.pubDate ? new Date(item.pubDate) : null;

    // Extract CVE IDs from title/description
    const cvePattern = /CVE-\d{4}-\d{4,}/gi;
    const cveIds = [...new Set([
      ...(title.match(cvePattern) || []),
      ...(description.match(cvePattern) || [])
    ])];

    if (cveIds.length === 0) {
      return [];
    }

    // Extract advisory ID (e.g., PAN-SA-2024-0001)
    const advisoryIdMatch = title.match(/PAN-SA-\d{4}-\d{4}/i);
    const advisoryId = advisoryIdMatch ? advisoryIdMatch[0] : null;

    // Extract severity from description
    const severity = this.extractSeverity(description);

    // Extract affected products
    const affectedProducts = this.extractAffectedProducts(description);

    // Create CVE entries
    return cveIds.map(cveId => ({
      cve_id: cveId.toUpperCase(),
      summary: title,
      description: this.cleanDescription(description),
      severity,
      published_at: pubDate,
      advisory_id: advisoryId,
      advisory_url: link,
      affected_products: affectedProducts,
      vendor_sources: [this.displayName],
      source: this.displayName
    }));
  }

  /**
   * Extract severity from description
   */
  extractSeverity(description) {
    const text = description.toLowerCase();

    if (text.includes('critical') || text.includes('cvss 9') || text.includes('cvss 10')) {
      return 'CRITICAL';
    } else if (text.includes('high') || text.includes('cvss 7') || text.includes('cvss 8')) {
      return 'HIGH';
    } else if (text.includes('medium') || text.includes('moderate') || text.includes('cvss 4') || text.includes('cvss 5') || text.includes('cvss 6')) {
      return 'MEDIUM';
    } else if (text.includes('low') || text.includes('cvss 1') || text.includes('cvss 2') || text.includes('cvss 3')) {
      return 'LOW';
    }

    return 'MEDIUM'; // Default
  }

  /**
   * Extract affected products from description
   */
  extractAffectedProducts(description) {
    const products = [];
    const text = description.toLowerCase();

    if (text.includes('pan-os')) products.push('PAN-OS');
    if (text.includes('panorama')) products.push('Panorama');
    if (text.includes('globalprotect')) products.push('GlobalProtect');
    if (text.includes('prisma')) products.push('Prisma Access');
    if (text.includes('cortex')) products.push('Cortex XDR');

    return products.length > 0 ? products : ['PAN-OS']; // Default to PAN-OS
  }

  /**
   * Clean HTML from description
   */
  cleanDescription(html) {
    if (!html) return '';

    return html
      .replace(/<[^>]*>/g, '') // Remove HTML tags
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

    // Search through all CVEs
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
   * Normalize CVE data to standard format
   */
  normalizeCVE(cveData) {
    return {
      cve_id: cveData.cve_id,
      summary: cveData.summary,
      description: cveData.description,
      cvss_score: this.severityToScore(cveData.severity),
      cvss_vector: null,
      severity: cveData.severity,
      published_at: cveData.published_at,
      modified_at: cveData.published_at,

      // Vendor-specific enrichment
      vendor_specific_data: {
        paloalto: {
          advisory_id: cveData.advisory_id,
          advisory_url: cveData.advisory_url,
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
   * Convert severity to approximate CVSS score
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

    // Limit cache size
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

module.exports = new PaloAltoNetworksService();
