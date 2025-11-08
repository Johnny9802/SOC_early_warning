/**
 * FleetDM Daily NVD Database Service
 *
 * Fetches complete NVD database dump from FleetDM GitHub repository
 * Source: https://github.com/fleetdm/nvd
 * Frequency: Daily (during night hours)
 * Format: Large JSON database file
 */

const axios = require('axios');
const { query } = require('../database/postgres');
const logger = require('../utils/logger');


class FleetDMDailyService {
  constructor() {
    // Use environment variable or GitHub releases API
    // FleetDM publishes NVD data as daily releases with multiple assets
    // Format: https://github.com/fleetdm/nvd/releases/latest
    this.feedUrl = process.env.FLEETDM_DAILY_URL || 'https://api.github.com/repos/fleetdm/nvd/releases/latest';
    this.useReleasesApi = !process.env.FLEETDM_DAILY_URL || this.feedUrl.includes('api.github.com');
    this.enabled = process.env.FLEETDM_DAILY_ENABLED !== 'false'; // Allow disabling via env
    this.isRunning = false;
    this.lastSync = null;
  }

  /**
   * Fetch and sync complete NVD database from FleetDM
   * @param {Object} options - Sync options
   * @returns {Promise<Object>} Sync result
   */
  async syncDatabase(options = {}) {
    // Check if service is disabled
    if (!this.enabled) {
      logger.info('⏸️  [FleetDM Daily] Service is disabled via FLEETDM_DAILY_ENABLED=false');
      return {
        success: false,
        error: 'FleetDM daily sync is disabled',
        disabled: true
      };
    }

    if (this.isRunning) {
      return {
        success: false,
        error: 'Daily sync already in progress',
        running: true
      };
    }

    this.isRunning = true;
    const startTime = Date.now();
    let syncLogId = null;

    try {
      // Create sync log entry
      const logResult = await query(
        `INSERT INTO fleetdm_sync_log (sync_type, status, parameters, started_at)
         VALUES ($1, $2, $3, NOW())
         RETURNING id`,
        ['daily_db', 'running', JSON.stringify({ url: this.feedUrl, useReleasesApi: this.useReleasesApi, ...options })]
      );
      syncLogId = logResult.rows[0].id;

      logger.info('🔄 [FleetDM Daily] Starting NVD database sync...');

      let databaseData;

      if (this.useReleasesApi) {
        // Fetch from GitHub Releases API
        logger.info('📡 [FleetDM Daily] Using GitHub Releases API...');
        databaseData = await this.fetchFromReleasesApi();
      } else {
        // Direct URL fetch
        logger.info(`📡 [FleetDM Daily] Fetching from: ${this.feedUrl}`);
        const response = await axios.get(this.feedUrl, {
          timeout: 120000, // 2 minutes for large file
          maxContentLength: 500 * 1024 * 1024, // 500MB max
          headers: {
            'User-Agent': 'CTI-Platform/1.0 (FleetDM NVD Integration)',
            'Accept': 'application/json'
          }
        });

        if (!response.data) {
          throw new Error('Empty response from FleetDM NVD database');
        }
        databaseData = response.data;
      }

      logger.info('📥 [FleetDM Daily] Database downloaded, processing...');

      // Process database
      const result = await this.processDatabase(databaseData, options);

      // Update sync log
      await query(
        `UPDATE fleetdm_sync_log SET
          status = 'completed',
          records_fetched = $1,
          records_new = $2,
          records_updated = $3,
          duration_ms = $4,
          completed_at = NOW()
         WHERE id = $5`,
        [
          result.fetched,
          result.inserted,
          result.updated,
          Date.now() - startTime,
          syncLogId
        ]
      );

      this.lastSync = new Date();

      logger.info(`✅ [FleetDM Daily] Sync completed: ${result.inserted} new, ${result.updated} updated`);
      logger.info(`⏱️  [FleetDM Daily] Duration: ${Math.floor((Date.now() - startTime) / 1000)}s`);

      return {
        success: true,
        ...result,
        duration: Date.now() - startTime
      };

    } catch (error) {
      // Enhanced error handling with specific messages
      let errorMessage = error.message;
      let errorDetails = {};

      if (error.response) {
        // HTTP error response
        const status = error.response.status;
        errorDetails.status = status;
        errorDetails.url = this.feedUrl;

        if (status === 404) {
          errorMessage = `FleetDM NVD database not found (404). The URL may be incorrect: ${this.feedUrl}. ` +
            `FleetDM publishes NVD data as GitHub releases. Consider setting FLEETDM_DAILY_URL or using the Releases API. ` +
            `To disable this sync, set FLEETDM_DAILY_ENABLED=false`;
        } else if (status === 403) {
          errorMessage = `GitHub API rate limit exceeded (403). Try again later or provide a GitHub token.`;
        } else if (status >= 500) {
          errorMessage = `GitHub server error (${status}). The service may be temporarily unavailable.`;
        } else {
          errorMessage = `HTTP ${status} error fetching FleetDM NVD data: ${error.message}`;
        }
      } else if (error.code === 'ENOTFOUND') {
        errorMessage = `DNS lookup failed - cannot reach ${this.feedUrl}. Check your internet connection.`;
      } else if (error.code === 'ETIMEDOUT') {
        errorMessage = `Request timeout - GitHub may be slow or unreachable.`;
      }

      logger.error('❌ [FleetDM Daily] Sync failed:', errorMessage);
      if (Object.keys(errorDetails).length > 0) {
        logger.error('   Error details:', errorDetails);
      }

      // Update sync log with error
      if (syncLogId) {
        await query(
          `UPDATE fleetdm_sync_log SET
            status = 'failed',
            error_message = $1,
            duration_ms = $2,
            completed_at = NOW()
           WHERE id = $3`,
          [errorMessage, Date.now() - startTime, syncLogId]
        );
      }

      return {
        success: false,
        error: errorMessage,
        errorDetails,
        duration: Date.now() - startTime
      };
    } finally {
      this.isRunning = false;
    }
  }

  /**
   * Process NVD database and upsert into vulnerabilities table
   * @param {Object|Array} database - FleetDM NVD database
   * @param {Object} options - Processing options
   * @returns {Promise<Object>} Processing stats
   */
  async processDatabase(database, options = {}) {
    const stats = {
      fetched: 0,
      inserted: 0,
      updated: 0,
      skipped: 0,
      errors: []
    };

    // Handle different database formats
    let vulnerabilities = [];
    if (Array.isArray(database)) {
      vulnerabilities = database;
    } else if (database.CVE_Items) {
      vulnerabilities = database.CVE_Items; // NVD 1.x format
    } else if (database.vulnerabilities) {
      vulnerabilities = database.vulnerabilities; // NVD 2.0 format
    } else {
      throw new Error('Unknown NVD database format');
    }

    stats.fetched = vulnerabilities.length;
    logger.info(`📊 [FleetDM Daily] Processing ${stats.fetched} vulnerabilities...`);

    // Process in batches to avoid memory issues
    const batchSize = 100;
    for (let i = 0; i < vulnerabilities.length; i += batchSize) {
      const batch = vulnerabilities.slice(i, i + batchSize);

      for (const vuln of batch) {
        try {
          const normalized = this.normalizeNVDVulnerability(vuln);

          // Upsert into vulnerabilities table
          const result = await query(
            `INSERT INTO vulnerabilities (
              cve_id, summary, description, cvss_score, cvss_vector, severity,
              vulnerable_products, "references", vendor, product, cwe,
              published_at, modified_at, source,
              fleetdm_id, fleetdm_source, fleetdm_synced_at, fleetdm_modified_at,
              matched_cpes, last_enriched_at
            ) VALUES (
              $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, NOW(), $17, $18, NOW()
            )
            ON CONFLICT (cve_id) DO UPDATE SET
              summary = EXCLUDED.summary,
              description = EXCLUDED.description,
              cvss_score = EXCLUDED.cvss_score,
              cvss_vector = EXCLUDED.cvss_vector,
              severity = EXCLUDED.severity,
              vulnerable_products = EXCLUDED.vulnerable_products,
              "references" = EXCLUDED."references",
              vendor = EXCLUDED.vendor,
              product = EXCLUDED.product,
              cwe = EXCLUDED.cwe,
              modified_at = EXCLUDED.modified_at,
              fleetdm_synced_at = NOW(),
              fleetdm_modified_at = EXCLUDED.fleetdm_modified_at,
              matched_cpes = EXCLUDED.matched_cpes,
              last_enriched_at = NOW(),
              updated_at = NOW()
            RETURNING (xmax = 0) AS inserted`,
            [
              normalized.cve_id,
              normalized.summary,
              normalized.description,
              normalized.cvss_score,
              normalized.cvss_vector,
              normalized.severity,
              normalized.vulnerable_products,
              JSON.stringify(normalized.references),
              normalized.vendor,
              normalized.product,
              normalized.cwe,
              normalized.published_at,
              normalized.modified_at,
              'FleetDM-NVD',
              normalized.fleetdm_id,
              'daily_db',
              normalized.modified_at,
              normalized.matched_cpes
            ]
          );

          if (result.rows[0].inserted) {
            stats.inserted++;
          } else {
            stats.updated++;
          }

        } catch (error) {
          logger.error(`❌ [FleetDM Daily] Error processing ${vuln.cve?.id || 'unknown'}:`, error.message);
          stats.errors.push({
            cve_id: vuln.cve?.id,
            error: error.message
          });
          stats.skipped++;
        }
      }

      // Log progress every batch
      if ((i + batchSize) % 1000 === 0) {
        logger.info(`📊 [FleetDM Daily] Processed ${i + batchSize}/${stats.fetched} vulnerabilities...`);
      }
    }

    return stats;
  }

  /**
   * Normalize NVD vulnerability format to database schema
   * @param {Object} vuln - NVD vulnerability object (NVD 1.x or 2.0 format)
   * @returns {Object} Normalized vulnerability
   */
  normalizeNVDVulnerability(vuln) {
    // Handle both NVD 1.x and 2.0 formats
    const cveData = vuln.cve || vuln;
    const cveId = cveData.id || cveData.CVE_data_meta?.ID;

    // Extract description
    let description = '';
    if (cveData.descriptions) {
      const enDesc = cveData.descriptions.find(d => d.lang === 'en');
      description = enDesc?.value || cveData.descriptions[0]?.value || '';
    } else if (cveData.description?.description_data) {
      const enDesc = cveData.description.description_data.find(d => d.lang === 'en');
      description = enDesc?.value || cveData.description.description_data[0]?.value || '';
    }

    // Extract CVSS score (prefer v3.1, fall back to v3.0, then v2)
    let cvssScore = null;
    let cvssVector = null;
    let severity = 'unknown';

    if (vuln.metrics) {
      const cvssV31 = vuln.metrics.cvssMetricV31?.[0];
      const cvssV30 = vuln.metrics.cvssMetricV30?.[0];
      const cvssV2 = vuln.metrics.cvssMetricV2?.[0];

      if (cvssV31) {
        cvssScore = cvssV31.cvssData?.baseScore;
        cvssVector = cvssV31.cvssData?.vectorString;
        severity = cvssV31.cvssData?.baseSeverity?.toLowerCase() || 'unknown';
      } else if (cvssV30) {
        cvssScore = cvssV30.cvssData?.baseScore;
        cvssVector = cvssV30.cvssData?.vectorString;
        severity = cvssV30.cvssData?.baseSeverity?.toLowerCase() || 'unknown';
      } else if (cvssV2) {
        cvssScore = cvssV2.cvssData?.baseScore;
        cvssVector = cvssV2.cvssData?.vectorString;
      }
    }

    // Extract CPE URIs
    const cpes = [];
    if (vuln.configurations) {
      for (const config of vuln.configurations) {
        if (config.nodes) {
          for (const node of config.nodes) {
            if (node.cpeMatch) {
              for (const cpe of node.cpeMatch) {
                if (cpe.criteria && cpe.vulnerable) {
                  cpes.push(cpe.criteria);
                }
              }
            }
          }
        }
      }
    }

    // Extract vendor/product from first CPE
    let vendor = null;
    let product = null;
    if (cpes.length > 0) {
      const cpeMatch = cpes[0].match(/cpe:2\.3:.:([^:]+):([^:]+):/);
      if (cpeMatch) {
        vendor = cpeMatch[1];
        product = cpeMatch[2];
      }
    }

    // Extract CWE
    let cwe = null;
    if (cveData.weaknesses) {
      const cweData = cveData.weaknesses[0]?.description?.find(d => d.lang === 'en');
      cwe = cweData?.value;
    }

    // Extract references
    const references = [];
    if (cveData.references) {
      references.push(...cveData.references.map(ref => ({
        url: ref.url,
        source: ref.source,
        tags: ref.tags || []
      })));
    }

    return {
      cve_id: cveId,
      summary: description.substring(0, 500),
      description: description,
      cvss_score: cvssScore,
      cvss_vector: cvssVector,
      severity: severity,
      vulnerable_products: cpes,
      references: references,
      vendor: vendor,
      product: product,
      cwe: cwe,
      published_at: cveData.published || vuln.publishedDate,
      modified_at: cveData.lastModified || vuln.lastModifiedDate,
      fleetdm_id: cveId,
      matched_cpes: cpes
    };
  }

  /**
   * Fetch NVD database from GitHub Releases API
   * FleetDM publishes NVD data as daily releases with CPE databases and translations
   * @returns {Promise<Object>} Aggregated NVD database object
   */
  async fetchFromReleasesApi() {
    try {
      // Step 1: Get latest release metadata
      logger.info('📡 [FleetDM Daily] Fetching latest release info from GitHub API...');
      const releaseResponse = await axios.get(this.feedUrl, {
        timeout: 30000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0 (FleetDM NVD Integration)',
          'Accept': 'application/vnd.github.v3+json'
        }
      });

      const release = releaseResponse.data;
      logger.info(`📦 [FleetDM Daily] Found release: ${release.tag_name} (${release.name || 'Unnamed'})`);
      logger.info(`📅 [FleetDM Daily] Published: ${release.published_at}`);

      // Step 2: Find CPE database and translation files in assets
      const assets = release.assets || [];
      logger.info(`📂 [FleetDM Daily] Found ${assets.length} assets in release`);

      // Look for CPE database (SQLite format, gzipped) and CPE translations JSON
      const cpeDbAsset = assets.find(asset => asset.name.includes('cpe-') && asset.name.endsWith('.sqlite.gz'));
      const cpeTranslationsAsset = assets.find(asset => asset.name.includes('cpe_translations') && asset.name.endsWith('.json'));

      if (!cpeDbAsset && !cpeTranslationsAsset) {
        throw new Error('No CPE database or translations found in latest release. FleetDM may have changed their release format.');
      }

      logger.info(`📊 [FleetDM Daily] Found ${cpeDbAsset ? 'CPE database' : ''} ${cpeTranslationsAsset ? 'CPE translations' : ''}`);

      // For this implementation, we'll focus on CPE translations JSON as it's easier to parse
      // The SQLite database would require additional dependencies
      if (cpeTranslationsAsset) {
        logger.info(`📥 [FleetDM Daily] Downloading: ${cpeTranslationsAsset.name} (${(cpeTranslationsAsset.size / 1024).toFixed(2)} KB)`);

        const translationsResponse = await axios.get(cpeTranslationsAsset.browser_download_url, {
          timeout: 60000,
          headers: {
            'User-Agent': 'CTI-Platform/1.0 (FleetDM NVD Integration)',
            'Accept': 'application/json'
          }
        });

        logger.info(`✅ [FleetDM Daily] Successfully downloaded CPE translations`);
        return translationsResponse.data;
      }

      // If only SQLite DB is available, inform user
      if (cpeDbAsset) {
        throw new Error(
          'Only SQLite CPE database found in release. This requires additional processing. ' +
          'Please provide a direct JSON URL via FLEETDM_DAILY_URL or wait for CPE translations JSON to be available.'
        );
      }

    } catch (error) {
      if (error.response?.status === 404) {
        throw new Error(
          'GitHub Releases API returned 404. The fleetdm/nvd repository may not have releases, ' +
          'or the repository structure has changed. Please verify the repository at: ' +
          'https://github.com/fleetdm/nvd/releases'
        );
      }
      throw error;
    }
  }

  /**
   * Get sync status
   * @returns {Promise<Object>} Recent sync logs
   */
  async getSyncStatus() {
    const result = await query(
      `SELECT * FROM fleetdm_sync_log
       WHERE sync_type = 'daily_db'
       ORDER BY created_at DESC
       LIMIT 10`
    );

    return {
      success: true,
      isRunning: this.isRunning,
      lastSync: this.lastSync ? this.lastSync.toISOString() : null,
      recentSyncs: result.rows
    };
  }

  /**
   * Check if daily sync is due (run once per day)
   * @returns {boolean} True if sync is needed
   */
  isSyncDue() {
    if (!this.lastSync) return true;

    const hoursSinceSync = (Date.now() - this.lastSync.getTime()) / (1000 * 60 * 60);
    return hoursSinceSync >= 24;
  }
}

// Export singleton
module.exports = new FleetDMDailyService();
