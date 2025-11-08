/**
 * NVD CPE Match Service
 *
 * Resolves CPE version ranges using NVD CPE Match Criteria API
 * API: https://services.nvd.nist.gov/rest/json/cpematch/2.0
 * Purpose: Accurate version matching for vulnerability queries
 *
 * Rate Limit: 5 requests per 30 seconds (no API key) or 50/30s (with key)
 */

const axios = require('axios');
const { query } = require('../database/postgres');
const config = require('../config/config');
const logger = require('../utils/logger');


class NVDCPEMatchService {
  constructor() {
    this.baseUrl = 'https://services.nvd.nist.gov/rest/json/cpematch/2.0';
    this.apiKey = process.env.NVD_API_KEY || null; // Optional API key for higher rate limit
    this.requestQueue = [];
    this.isProcessing = false;
    this.rateLimitDelay = this.apiKey ? 600 : 6000; // 600ms (50/30s) or 6s (5/30s)
  }

  /**
   * Query CPE match criteria for vendor/product/version
   * @param {Object} params - Query parameters
   * @param {string} params.vendor - Vendor name
   * @param {string} params.product - Product name
   * @param {string} params.version - Version (optional)
   * @returns {Promise<Object>} Matched CPE criteria
   */
  async queryCPEMatch(params = {}) {
    const { vendor, product, version } = params;

    if (!vendor || !product) {
      throw new Error('Vendor and product are required for CPE match query');
    }

    try {
      logger.info(`🔍 [NVD CPE Match] Querying: ${vendor}:${product}${version ? `:${version}` : ''}`);

      // Build CPE match string
      const cpeMatchString = `cpe:2.3:*:${this.normalizeCPEComponent(vendor)}:${this.normalizeCPEComponent(product)}:${version ? this.normalizeCPEComponent(version) : '*'}`;

      // Query NVD CPE Match API
      const response = await this.makeAPIRequest({
        cpeMatchString: cpeMatchString,
        resultsPerPage: 100
      });

      if (!response.data || !response.data.matchStrings) {
        return {
          success: true,
          matches: [],
          total: 0
        };
      }

      const matches = response.data.matchStrings;

      // Store matches in database
      await this.storeCPEMatches(matches);

      logger.info(`✅ [NVD CPE Match] Found ${matches.length} matches`);

      return {
        success: true,
        matches: matches,
        total: matches.length,
        query: { vendor, product, version }
      };

    } catch (error) {
      logger.error('❌ [NVD CPE Match] Query failed:', error.message);
      return {
        success: false,
        error: error.message,
        matches: [],
        total: 0
      };
    }
  }

  /**
   * Check if a specific version matches a CPE version range
   * @param {string} vendor - Vendor name
   * @param {string} product - Product name
   * @param {string} version - Version to check
   * @returns {Promise<Object>} Match result
   */
  async checkVersionMatch(vendor, product, version) {
    try {
      // First check database cache
      const cachedResult = await query(
        `SELECT * FROM cpe_match
         WHERE vendor = $1 AND product = $2 AND status = 'Active'
         ORDER BY created_at DESC`,
        [vendor.toLowerCase(), product.toLowerCase()]
      );

      if (cachedResult.rows.length > 0) {
        logger.info(`📦 [NVD CPE Match] Using cached CPE matches (${cachedResult.rows.length} entries)`);

        // Check version against cached ranges
        const matches = cachedResult.rows.filter(cpe => {
          return this.isVersionInRange(
            version,
            cpe.version_start_including,
            cpe.version_start_excluding,
            cpe.version_end_including,
            cpe.version_end_excluding
          );
        });

        return {
          success: true,
          matched: matches.length > 0,
          matchCount: matches.length,
          matches: matches.map(m => ({
            criteria: m.criteria,
            versionRange: {
              startIncluding: m.version_start_including,
              startExcluding: m.version_start_excluding,
              endIncluding: m.version_end_including,
              endExcluding: m.version_end_excluding
            }
          })),
          cached: true
        };
      }

      // If not cached, query NVD API
      const result = await this.queryCPEMatch({ vendor, product, version });

      if (!result.success) {
        return {
          success: false,
          error: result.error,
          matched: false
        };
      }

      // Check if any match includes the version
      const matchedCriteria = result.matches.filter(match => {
        return this.isVersionInRange(
          version,
          match.versionStartIncluding,
          match.versionStartExcluding,
          match.versionEndIncluding,
          match.versionEndExcluding
        );
      });

      return {
        success: true,
        matched: matchedCriteria.length > 0,
        matchCount: matchedCriteria.length,
        matches: matchedCriteria,
        cached: false
      };

    } catch (error) {
      logger.error('❌ [NVD CPE Match] Version check failed:', error.message);
      return {
        success: false,
        error: error.message,
        matched: false
      };
    }
  }

  /**
   * Store CPE matches in database for caching
   * @param {Array} matches - CPE match criteria array
   */
  async storeCPEMatches(matches) {
    for (const match of matches) {
      try {
        // Parse vendor/product from CPE string
        const cpeMatch = match.criteria.match(/cpe:2\.3:.:([^:]+):([^:]+):([^:]*)/);
        if (!cpeMatch) continue;

        const [, vendor, product, version] = cpeMatch;

        await query(
          `INSERT INTO cpe_match (
            match_criteria_id, criteria, match_string,
            vendor, product, version,
            version_start_including, version_start_excluding,
            version_end_including, version_end_excluding,
            status, vulnerable, last_modified, created
          ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14
          )
          ON CONFLICT (match_criteria_id) DO UPDATE SET
            criteria = EXCLUDED.criteria,
            match_string = EXCLUDED.match_string,
            version_start_including = EXCLUDED.version_start_including,
            version_start_excluding = EXCLUDED.version_start_excluding,
            version_end_including = EXCLUDED.version_end_including,
            version_end_excluding = EXCLUDED.version_end_excluding,
            status = EXCLUDED.status,
            last_modified = EXCLUDED.last_modified,
            updated_at = NOW()`,
          [
            match.matchCriteriaId,
            match.criteria,
            match.matchString || match.criteria,
            vendor.toLowerCase(),
            product.toLowerCase(),
            version || null,
            match.versionStartIncluding || null,
            match.versionStartExcluding || null,
            match.versionEndIncluding || null,
            match.versionEndExcluding || null,
            match.status || 'Active',
            match.vulnerable !== false,
            match.lastModified || null,
            match.created || null
          ]
        );
      } catch (error) {
        logger.error(`❌ [NVD CPE Match] Error storing match ${match.matchCriteriaId}:`, error.message);
      }
    }
  }

  /**
   * Check if version is in range
   * @param {string} version - Version to check
   * @param {string} startIncluding - Start version (inclusive)
   * @param {string} startExcluding - Start version (exclusive)
   * @param {string} endIncluding - End version (inclusive)
   * @param {string} endExcluding - End version (exclusive)
   * @returns {boolean} True if version is in range
   */
  isVersionInRange(version, startIncluding, startExcluding, endIncluding, endExcluding) {
    // Simple string comparison (production should use semver)
    // This is a placeholder - real implementation should handle semantic versioning

    if (startIncluding && this.compareVersions(version, startIncluding) < 0) {
      return false;
    }

    if (startExcluding && this.compareVersions(version, startExcluding) <= 0) {
      return false;
    }

    if (endIncluding && this.compareVersions(version, endIncluding) > 0) {
      return false;
    }

    if (endExcluding && this.compareVersions(version, endExcluding) >= 0) {
      return false;
    }

    return true;
  }

  /**
   * Simple version comparison
   * Returns: -1 if a < b, 0 if a == b, 1 if a > b
   * @param {string} a - Version A
   * @param {string} b - Version B
   * @returns {number} Comparison result
   */
  compareVersions(a, b) {
    const aParts = a.split('.').map(n => parseInt(n) || 0);
    const bParts = b.split('.').map(n => parseInt(n) || 0);

    const maxLength = Math.max(aParts.length, bParts.length);

    for (let i = 0; i < maxLength; i++) {
      const aVal = aParts[i] || 0;
      const bVal = bParts[i] || 0;

      if (aVal < bVal) return -1;
      if (aVal > bVal) return 1;
    }

    return 0;
  }

  /**
   * Normalize CPE component (escape special chars)
   * @param {string} component - CPE component
   * @returns {string} Normalized component
   */
  normalizeCPEComponent(component) {
    return component
      .toLowerCase()
      .replace(/\s+/g, '_')
      .replace(/[^a-z0-9_*.-]/g, '');
  }

  /**
   * Make rate-limited API request to NVD
   * @param {Object} params - Query parameters
   * @returns {Promise<Object>} API response
   */
  async makeAPIRequest(params) {
    return new Promise((resolve, reject) => {
      this.requestQueue.push({ params, resolve, reject });

      if (!this.isProcessing) {
        this.processQueue();
      }
    });
  }

  /**
   * Process request queue with rate limiting
   */
  async processQueue() {
    if (this.isProcessing || this.requestQueue.length === 0) {
      return;
    }

    this.isProcessing = true;

    while (this.requestQueue.length > 0) {
      const { params, resolve, reject } = this.requestQueue.shift();

      try {
        const headers = {
          'User-Agent': 'CTI-Platform/1.0 (NVD Integration)',
          'Accept': 'application/json'
        };

        if (this.apiKey) {
          headers['apiKey'] = this.apiKey;
        }

        const response = await axios.get(this.baseUrl, {
          params: params,
          headers: headers,
          timeout: 30000
        });

        resolve(response);

      } catch (error) {
        reject(error);
      }

      // Rate limiting delay
      if (this.requestQueue.length > 0) {
        await this.sleep(this.rateLimitDelay);
      }
    }

    this.isProcessing = false;
  }

  /**
   * Sleep helper
   * @param {number} ms - Milliseconds to sleep
   * @returns {Promise<void>}
   */
  sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  /**
   * Get CPE match statistics
   * @returns {Promise<Object>} Statistics
   */
  async getStatistics() {
    try {
      const result = await query(
        `SELECT
          COUNT(*) as total_matches,
          COUNT(DISTINCT vendor) as unique_vendors,
          COUNT(DISTINCT product) as unique_products,
          COUNT(*) FILTER (WHERE status = 'Active') as active_matches,
          MAX(last_modified) as latest_update
         FROM cpe_match`
      );

      return {
        success: true,
        statistics: result.rows[0]
      };
    } catch (error) {
      logger.error('[NVD CPE Match] Failed to get statistics:', error.message);
      return {
        success: false,
        error: error.message,
        statistics: {
          total_matches: 0,
          unique_vendors: 0,
          unique_products: 0,
          active_matches: 0,
          latest_update: null
        }
      };
    }
  }
}

// Export singleton
module.exports = new NVDCPEMatchService();
