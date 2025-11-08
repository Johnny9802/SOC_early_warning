const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


/**
 * CISA KEV (Known Exploited Vulnerabilities) Service
 * Fetches and caches data from CISA's official KEV catalog
 *
 * Official source: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
 * JSON feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
 */
class CISAKEVService {
  constructor() {
    this.baseUrl = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
    this.cache = null;
    this.cacheTimestamp = null;
    this.cacheTTL = 6 * 60 * 60 * 1000; // 6 hours (CISA updates daily)
  }

  /**
   * Check if cache is still valid
   * @returns {boolean} True if cache is valid
   */
  isCacheValid() {
    if (!this.cache || !this.cacheTimestamp) {
      return false;
    }

    const age = Date.now() - this.cacheTimestamp;
    return age < this.cacheTTL;
  }

  /**
   * Fetch KEV catalog from CISA
   * @param {boolean} forceRefresh - Force refresh even if cached
   * @returns {Promise<Object>} KEV catalog data
   */
  async fetchKEVCatalog(forceRefresh = false) {
    // Return cached data if valid
    if (!forceRefresh && this.isCacheValid()) {
      logger.info('🗂️  [CISA KEV] Returning cached data');
      return {
        ...this.cache,
        cached: true,
        cacheAge: Math.floor((Date.now() - this.cacheTimestamp) / 1000 / 60) // minutes
      };
    }

    try {
      logger.info('🔄 [CISA KEV] Fetching from CISA...');

      const response = await axios.get(this.baseUrl, {
        timeout: 15000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0 (Threat Intelligence System)',
          'Accept': 'application/json'
        }
      });

      if (!response.data) {
        throw new Error('Empty response from CISA KEV API');
      }

      // Validate response structure
      if (!response.data.vulnerabilities || !Array.isArray(response.data.vulnerabilities)) {
        throw new Error('Invalid KEV catalog structure');
      }

      // Cache the response
      this.cache = response.data;
      this.cacheTimestamp = Date.now();

      logger.info(`✅ [CISA KEV] Fetched ${response.data.vulnerabilities.length} KEV entries`);

      return {
        ...response.data,
        cached: false,
        cacheAge: 0
      };
    } catch (error) {
      logger.error('❌ [CISA KEV] Fetch failed:', error.message);

      // Return cached data if available, even if expired
      if (this.cache) {
        logger.warn('⚠️  [CISA KEV] Returning stale cache due to fetch error');
        return {
          ...this.cache,
          cached: true,
          stale: true,
          cacheAge: Math.floor((Date.now() - this.cacheTimestamp) / 1000 / 60)
        };
      }

      throw new Error(`Failed to fetch CISA KEV catalog: ${error.message}`);
    }
  }

  /**
   * Get all KEV entries with optional filtering
   * @param {Object} filters - Filter options
   * @param {string} filters.keyword - Search keyword
   * @param {string} filters.vendor - Vendor filter
   * @param {string} filters.product - Product filter
   * @param {boolean} filters.ransomware - Ransomware campaign filter
   * @param {number} filters.limit - Max results
   * @param {number} filters.offset - Offset for pagination
   * @param {string} filters.sortBy - Sort field
   * @param {string} filters.order - Sort order (asc/desc)
   * @returns {Promise<Object>} Filtered KEV catalog
   */
  async getKEVs(filters = {}) {
    const {
      keyword = '',
      vendor = '',
      product = '',
      ransomware = null,
      limit = 50,
      offset = 0,
      sortBy = 'date_added',
      order = 'desc'
    } = filters;

    // Fetch full catalog
    const catalog = await this.fetchKEVCatalog();
    let vulnerabilities = catalog.vulnerabilities;

    // Apply filters
    if (keyword) {
      const searchTerm = keyword.toLowerCase();
      vulnerabilities = vulnerabilities.filter(vuln =>
        vuln.cveID.toLowerCase().includes(searchTerm) ||
        vuln.vulnerabilityName.toLowerCase().includes(searchTerm) ||
        vuln.vendorProject.toLowerCase().includes(searchTerm) ||
        vuln.product.toLowerCase().includes(searchTerm) ||
        (vuln.shortDescription && vuln.shortDescription.toLowerCase().includes(searchTerm))
      );
    }

    if (vendor) {
      vulnerabilities = vulnerabilities.filter(vuln =>
        vuln.vendorProject.toLowerCase().includes(vendor.toLowerCase())
      );
    }

    if (product) {
      vulnerabilities = vulnerabilities.filter(vuln =>
        vuln.product.toLowerCase().includes(product.toLowerCase())
      );
    }

    if (ransomware !== null) {
      const isRansomware = ransomware === 'true' || ransomware === true;
      vulnerabilities = vulnerabilities.filter(vuln =>
        vuln.knownRansomwareCampaignUse === (isRansomware ? 'Known' : 'Unknown')
      );
    }

    // Sort
    vulnerabilities.sort((a, b) => {
      let aVal, bVal;

      switch (sortBy) {
        case 'date_added':
          aVal = new Date(a.dateAdded);
          bVal = new Date(b.dateAdded);
          break;
        case 'due_date':
          aVal = new Date(a.dueDate);
          bVal = new Date(b.dueDate);
          break;
        case 'cve_id':
          aVal = a.cveID;
          bVal = b.cveID;
          break;
        case 'vendor':
          aVal = a.vendorProject;
          bVal = b.vendorProject;
          break;
        default:
          aVal = new Date(a.dateAdded);
          bVal = new Date(b.dateAdded);
      }

      if (order === 'asc') {
        return aVal > bVal ? 1 : -1;
      } else {
        return aVal < bVal ? 1 : -1;
      }
    });

    // Paginate
    const total = vulnerabilities.length;
    const paginated = vulnerabilities.slice(offset, offset + limit);

    // Normalize format for frontend
    const normalized = paginated.map(this.normalizeKEV);

    return {
      success: true,
      data: normalized,
      total: total,
      limit: limit,
      offset: offset,
      cached: catalog.cached,
      cacheAge: catalog.cacheAge,
      lastSync: this.cacheTimestamp ? new Date(this.cacheTimestamp).toISOString() : null
    };
  }

  /**
   * Get single KEV by CVE ID
   * @param {string} cveId - CVE identifier
   * @returns {Promise<Object>} KEV entry
   */
  async getKEVByCVE(cveId) {
    const catalog = await this.fetchKEVCatalog();

    const vuln = catalog.vulnerabilities.find(v =>
      v.cveID.toUpperCase() === cveId.toUpperCase()
    );

    if (!vuln) {
      return {
        success: false,
        error: `CVE ${cveId} not found in CISA KEV catalog`,
        found: false
      };
    }

    return {
      success: true,
      data: this.normalizeKEV(vuln),
      found: true
    };
  }

  /**
   * Get critical KEVs (overdue or due soon)
   * @param {number} daysUntilDue - Consider KEVs due within this many days as critical
   * @param {number} limit - Max results
   * @returns {Promise<Object>} Critical KEVs
   */
  async getCriticalKEVs(daysUntilDue = 30, limit = 20) {
    const catalog = await this.fetchKEVCatalog();
    const now = new Date();
    const threshold = new Date(now.getTime() + (daysUntilDue * 24 * 60 * 60 * 1000));

    const critical = catalog.vulnerabilities
      .filter(vuln => {
        if (!vuln.dueDate) return false;
        const dueDate = new Date(vuln.dueDate);
        return dueDate <= threshold;
      })
      .sort((a, b) => new Date(a.dueDate) - new Date(b.dueDate))
      .slice(0, limit);

    const overdue = critical.filter(vuln => new Date(vuln.dueDate) < now);

    return {
      success: true,
      data: critical.map(this.normalizeKEV),
      urgentCount: critical.length,
      overdueCount: overdue.length
    };
  }

  /**
   * Get KEV statistics
   * @returns {Promise<Object>} Statistics
   */
  async getKEVStats() {
    const catalog = await this.fetchKEVCatalog();
    const now = new Date();

    const stats = {
      total: catalog.vulnerabilities.length,
      byVendor: {},
      byYear: {},
      ransomwareCount: 0,
      overdueCount: 0,
      lastSync: this.cacheTimestamp ? new Date(this.cacheTimestamp).toISOString() : null,
      cacheAge: catalog.cacheAge || 0
    };

    catalog.vulnerabilities.forEach(vuln => {
      // Count by vendor
      if (!stats.byVendor[vuln.vendorProject]) {
        stats.byVendor[vuln.vendorProject] = 0;
      }
      stats.byVendor[vuln.vendorProject]++;

      // Count by year
      const year = vuln.dateAdded.split('-')[0];
      if (!stats.byYear[year]) {
        stats.byYear[year] = 0;
      }
      stats.byYear[year]++;

      // Count ransomware
      if (vuln.knownRansomwareCampaignUse === 'Known') {
        stats.ransomwareCount++;
      }

      // Count overdue
      if (vuln.dueDate && new Date(vuln.dueDate) < now) {
        stats.overdueCount++;
      }
    });

    // Sort vendors by count (top 20)
    const sortedVendors = Object.entries(stats.byVendor)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 20)
      .reduce((obj, [vendor, count]) => {
        obj[vendor] = count;
        return obj;
      }, {});

    stats.byVendor = sortedVendors;

    return {
      success: true,
      data: stats
    };
  }

  /**
   * Get unique vendors from KEV catalog
   * @returns {Promise<Object>} List of vendors
   */
  async getVendors() {
    const catalog = await this.fetchKEVCatalog();

    const vendors = [...new Set(catalog.vulnerabilities.map(v => v.vendorProject))]
      .sort();

    return {
      success: true,
      data: vendors
    };
  }

  /**
   * Get products for a specific vendor
   * @param {string} vendor - Vendor name
   * @returns {Promise<Object>} List of products
   */
  async getProducts(vendor) {
    const catalog = await this.fetchKEVCatalog();

    const products = catalog.vulnerabilities
      .filter(v => v.vendorProject.toLowerCase().includes(vendor.toLowerCase()))
      .map(v => v.product);

    const uniqueProducts = [...new Set(products)].sort();

    return {
      success: true,
      vendor: vendor,
      data: uniqueProducts
    };
  }

  /**
   * Normalize KEV entry to consistent format
   * @param {Object} vuln - Raw KEV entry from CISA
   * @returns {Object} Normalized entry
   */
  normalizeKEV(vuln) {
    return {
      cve_id: vuln.cveID,
      vulnerability_name: vuln.vulnerabilityName,
      vendor_project: vuln.vendorProject,
      product: vuln.product,
      date_added: vuln.dateAdded,
      short_description: vuln.shortDescription,
      required_action: vuln.requiredAction,
      due_date: vuln.dueDate,
      known_ransomware_campaign_use: vuln.knownRansomwareCampaignUse === 'Known',
      notes: vuln.notes || null
    };
  }

  /**
   * Clear cache (force refresh on next request)
   */
  clearCache() {
    this.cache = null;
    this.cacheTimestamp = null;
    logger.info('🗑️  [CISA KEV] Cache cleared');
  }

  /**
   * Get cache status
   * @returns {Object} Cache metadata
   */
  getCacheStatus() {
    return {
      cached: this.isCacheValid(),
      cacheAge: this.cacheTimestamp
        ? Math.floor((Date.now() - this.cacheTimestamp) / 1000 / 60)
        : null,
      lastSync: this.cacheTimestamp
        ? new Date(this.cacheTimestamp).toISOString()
        : null,
      cacheTTL: this.cacheTTL / 1000 / 60 // minutes
    };
  }
}

// Export singleton instance
module.exports = new CISAKEVService();
