/**
 * OSV.dev Enrichment Service
 *
 * Enriches vulnerabilities with OSV.dev (Open Source Vulnerabilities) data
 * API: https://api.osv.dev/v1/query
 * Coverage: npm, PyPI, Go, Maven, RubyGems, NuGet, etc.
 * Rate Limit: No official limit, but use reasonable throttling
 */

const axios = require('axios');
const { query } = require('../database/postgres');
const logger = require('../utils/logger');


class OSVEnricherService {
  constructor() {
    this.baseUrl = 'https://api.osv.dev/v1';
    this.requestDelay = 500; // 500ms between requests (conservative)
    this.cache = new Map();
    this.cacheTTL = 24 * 60 * 60 * 1000; // 24 hours
  }

  /**
   * Query OSV.dev for package vulnerabilities
   * @param {Object} params - Query parameters
   * @param {string} params.ecosystem - Package ecosystem (npm, PyPI, Go, etc.)
   * @param {string} params.package - Package name
   * @param {string} params.version - Package version (optional)
   * @returns {Promise<Object>} OSV vulnerabilities
   */
  async queryPackage(params = {}) {
    const { ecosystem, package: packageName, version } = params;

    if (!ecosystem || !packageName) {
      throw new Error('Ecosystem and package name are required');
    }

    try {
      logger.info(`🔍 [OSV] Querying: ${ecosystem}:${packageName}${version ? `@${version}` : ''}`);

      // Check cache
      const cacheKey = `${ecosystem}:${packageName}:${version || '*'}`;
      if (this.cache.has(cacheKey)) {
        const cached = this.cache.get(cacheKey);
        if (Date.now() - cached.timestamp < this.cacheTTL) {
          logger.info('📦 [OSV] Using cached data');
          return {
            success: true,
            vulnerabilities: cached.data,
            total: cached.data.length,
            cached: true
          };
        }
      }

      // Query OSV.dev API
      const requestBody = {
        package: {
          ecosystem: ecosystem,
          name: packageName
        }
      };

      if (version) {
        requestBody.version = version;
      }

      const response = await axios.post(`${this.baseUrl}/query`, requestBody, {
        timeout: 15000,
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'CTI-Platform/1.0 (OSV Integration)'
        }
      });

      const vulnerabilities = response.data.vulns || [];

      // Store in database
      await this.storeOSVVulnerabilities(vulnerabilities, ecosystem, packageName);

      // Cache result
      this.cache.set(cacheKey, {
        data: vulnerabilities,
        timestamp: Date.now()
      });

      logger.info(`✅ [OSV] Found ${vulnerabilities.length} vulnerabilities`);

      return {
        success: true,
        vulnerabilities: vulnerabilities,
        total: vulnerabilities.length,
        cached: false
      };

    } catch (error) {
      logger.error('❌ [OSV] Query failed:', error.message);
      return {
        success: false,
        error: error.message,
        vulnerabilities: [],
        total: 0
      };
    }
  }

  /**
   * Query OSV.dev by CVE ID
   * @param {string} cveId - CVE identifier
   * @returns {Promise<Object>} OSV vulnerability data
   */
  async queryByCVE(cveId) {
    try {
      logger.info(`🔍 [OSV] Querying by CVE: ${cveId}`);

      const response = await axios.get(`${this.baseUrl}/vulns/${cveId}`, {
        timeout: 15000,
        headers: {
          'Accept': 'application/json',
          'User-Agent': 'CTI-Platform/1.0 (OSV Integration)'
        }
      });

      if (response.data) {
        await this.storeOSVVulnerabilities([response.data], null, null);

        return {
          success: true,
          vulnerability: response.data,
          found: true
        };
      }

      return {
        success: true,
        found: false
      };

    } catch (error) {
      if (error.response?.status === 404) {
        return {
          success: true,
          found: false
        };
      }

      logger.error('❌ [OSV] CVE query failed:', error.message);
      return {
        success: false,
        error: error.message,
        found: false
      };
    }
  }

  /**
   * Enrich CVE with OSV.dev data
   * @param {string} cveId - CVE identifier
   * @returns {Promise<Object>} Enrichment result
   */
  async enrichCVE(cveId) {
    try {
      logger.info(`🔄 [OSV] Enriching CVE: ${cveId}`);

      const osvResult = await this.queryByCVE(cveId);

      if (!osvResult.found) {
        return {
          success: true,
          enriched: false,
          message: 'No OSV data found for this CVE'
        };
      }

      const osvData = osvResult.vulnerability;

      // Extract related package ecosystems
      const affectedEcosystems = [];
      const affectedPackages = [];
      const osvIds = [osvData.id];

      if (osvData.affected) {
        for (const affected of osvData.affected) {
          if (affected.package) {
            affectedEcosystems.push(affected.package.ecosystem);
            affectedPackages.push(`${affected.package.ecosystem}:${affected.package.name}`);
          }
        }
      }

      // Update CVE with OSV enrichment
      await query(
        `UPDATE vulnerabilities SET
          osv_enriched = true,
          osv_ids = $1,
          last_enriched_at = NOW(),
          updated_at = NOW()
         WHERE cve_id = $2`,
        [osvIds, cveId]
      );

      logger.info(`✅ [OSV] Enriched ${cveId} with OSV data`);

      return {
        success: true,
        enriched: true,
        osvId: osvData.id,
        affectedEcosystems: [...new Set(affectedEcosystems)],
        affectedPackages: affectedPackages
      };

    } catch (error) {
      logger.error(`❌ [OSV] Enrichment failed for ${cveId}:`, error.message);
      return {
        success: false,
        error: error.message,
        enriched: false
      };
    }
  }

  /**
   * Batch enrich CVEs with OSV data
   * @param {Array<string>} cveIds - Array of CVE IDs
   * @returns {Promise<Object>} Batch enrichment results
   */
  async batchEnrichCVEs(cveIds = []) {
    const results = {
      total: cveIds.length,
      enriched: 0,
      skipped: 0,
      errors: []
    };

    logger.info(`🔄 [OSV] Batch enriching ${cveIds.length} CVEs...`);

    for (const cveId of cveIds) {
      try {
        const result = await this.enrichCVE(cveId);

        if (result.enriched) {
          results.enriched++;
        } else {
          results.skipped++;
        }

        // Rate limiting
        await this.sleep(this.requestDelay);

      } catch (error) {
        logger.error(`❌ [OSV] Error enriching ${cveId}:`, error.message);
        results.errors.push({
          cveId: cveId,
          error: error.message
        });
      }
    }

    logger.info(`✅ [OSV] Batch enrichment completed: ${results.enriched} enriched, ${results.skipped} skipped`);

    return {
      success: true,
      results: results
    };
  }

  /**
   * Store OSV vulnerabilities in database
   * @param {Array} vulnerabilities - OSV vulnerability array
   * @param {string} ecosystem - Package ecosystem
   * @param {string} packageName - Package name
   */
  async storeOSVVulnerabilities(vulnerabilities, ecosystem, packageName) {
    for (const vuln of vulnerabilities) {
      try {
        // Extract affected versions
        const affectedRanges = [];
        const affectedVersions = [];

        if (vuln.affected) {
          for (const affected of vuln.affected) {
            if (affected.ranges) {
              affectedRanges.push(...affected.ranges);
            }
            if (affected.versions) {
              affectedVersions.push(...affected.versions);
            }
          }
        }

        // Extract related CVEs
        const relatedCVEs = [];
        if (vuln.aliases) {
          relatedCVEs.push(...vuln.aliases.filter(alias => alias.startsWith('CVE-')));
        }

        // Extract CVSS if available
        let cvssScore = null;
        let cvssVector = null;
        if (vuln.severity) {
          if (Array.isArray(vuln.severity)) {
            const cvss = vuln.severity.find(s => s.type === 'CVSS_V3');
            if (cvss) {
              cvssScore = cvss.score;
              cvssVector = cvss.vector;
            }
          }
        }

        // Determine severity
        const severity = vuln.database_specific?.severity || this.calculateSeverity(cvssScore);

        await query(
          `INSERT INTO package_vuln (
            osv_id, ecosystem, package_name,
            affected_ranges, affected_versions,
            summary, details, severity, cvss_vector, cvss_score,
            related_cves, "references", database_specific,
            published, modified, withdrawn
          ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16
          )
          ON CONFLICT (osv_id) DO UPDATE SET
            ecosystem = EXCLUDED.ecosystem,
            package_name = EXCLUDED.package_name,
            affected_ranges = EXCLUDED.affected_ranges,
            affected_versions = EXCLUDED.affected_versions,
            summary = EXCLUDED.summary,
            details = EXCLUDED.details,
            severity = EXCLUDED.severity,
            cvss_vector = EXCLUDED.cvss_vector,
            cvss_score = EXCLUDED.cvss_score,
            related_cves = EXCLUDED.related_cves,
            "references" = EXCLUDED."references",
            database_specific = EXCLUDED.database_specific,
            modified = EXCLUDED.modified,
            withdrawn = EXCLUDED.withdrawn,
            updated_at = NOW()`,
          [
            vuln.id,
            ecosystem || vuln.affected?.[0]?.package?.ecosystem || 'unknown',
            packageName || vuln.affected?.[0]?.package?.name || 'unknown',
            JSON.stringify(affectedRanges),
            affectedVersions,
            vuln.summary || '',
            vuln.details || '',
            severity,
            cvssVector,
            cvssScore,
            relatedCVEs,
            JSON.stringify(vuln.references || []),
            JSON.stringify(vuln.database_specific || {}),
            vuln.published || null,
            vuln.modified || null,
            vuln.withdrawn || null
          ]
        );
      } catch (error) {
        logger.error(`❌ [OSV] Error storing ${vuln.id}:`, error.message);
      }
    }
  }

  /**
   * Calculate severity from CVSS score
   * @param {number} cvssScore - CVSS score
   * @returns {string} Severity level
   */
  calculateSeverity(cvssScore) {
    if (!cvssScore) return 'UNKNOWN';
    if (cvssScore >= 9.0) return 'CRITICAL';
    if (cvssScore >= 7.0) return 'HIGH';
    if (cvssScore >= 4.0) return 'MEDIUM';
    return 'LOW';
  }

  /**
   * Get OSV statistics
   * @returns {Promise<Object>} Statistics
   */
  async getStatistics() {
    try {
      const result = await query(
        `SELECT
          COUNT(*) as total_vulnerabilities,
          COUNT(DISTINCT ecosystem) as unique_ecosystems,
          COUNT(DISTINCT package_name) as unique_packages,
          COUNT(*) FILTER (WHERE severity = 'CRITICAL') as critical_count,
          COUNT(*) FILTER (WHERE severity = 'HIGH') as high_count,
          COUNT(*) FILTER (WHERE array_length(related_cves, 1) > 0) as with_cve_count
         FROM package_vuln`
      );

      return {
        success: true,
        statistics: result.rows[0]
      };
    } catch (error) {
      logger.error('[OSV] Failed to get statistics:', error.message);
      return {
        success: false,
        error: error.message,
        statistics: {
          total_vulnerabilities: 0,
          unique_ecosystems: 0,
          unique_packages: 0,
          critical_count: 0,
          high_count: 0,
          with_cve_count: 0
        }
      };
    }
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
   * Clear cache
   */
  clearCache() {
    this.cache.clear();
    logger.info('🗑️  [OSV] Cache cleared');
  }
}

// Export singleton
module.exports = new OSVEnricherService();
