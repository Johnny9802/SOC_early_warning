/**
 * FleetDM Hourly Vulnerabilities Service
 *
 * Fetches vulnerability feed from FleetDM GitHub repository
 * Source: https://github.com/fleetdm/vulnerabilities
 * Frequency: 2x per hour (FleetDM updates hourly)
 * Format: JSON feed with CVE data
 */

const axios = require('axios');
const { query } = require('../database/postgres');
const logger = require('../utils/logger');
const ConnectorStatusService = require('./connector-status.service');


class FleetDMHourlyService {
  constructor() {
    // Use environment variable or GitHub releases API
    // FleetDM publishes vulnerability data as releases, not as a single file
    // Format: https://github.com/fleetdm/vulnerabilities/releases/latest/download/[filename]
    this.feedUrl = process.env.FLEETDM_HOURLY_URL || 'https://api.github.com/repos/fleetdm/vulnerabilities/releases/latest';
    this.useReleasesApi = !process.env.FLEETDM_HOURLY_URL || this.feedUrl.includes('api.github.com');
    this.enabled = process.env.FLEETDM_HOURLY_ENABLED !== 'false'; // Allow disabling via env
    this.cache = null;
    this.cacheTimestamp = null;
    this.cacheTTL = 30 * 60 * 1000; // 30 minutes (run 2x/hour)
    this.isRunning = false;
    this.connectorStatus = new ConnectorStatusService();
  }

  /**
   * Fetch vulnerabilities from FleetDM hourly feed
   * @param {boolean} forceRefresh - Force refresh even if cached
   * @returns {Promise<Object>} Sync result
   */
  async fetchVulnerabilities(forceRefresh = false) {
    // Check if service is disabled
    if (!this.enabled) {
      logger.info('⏸️  [FleetDM Hourly] Service is disabled via FLEETDM_HOURLY_ENABLED=false');
      return {
        success: false,
        error: 'FleetDM hourly sync is disabled',
        disabled: true
      };
    }

    if (this.isRunning) {
      return {
        success: false,
        error: 'Sync already in progress',
        running: true
      };
    }

    // Return cached if valid
    if (!forceRefresh && this.isCacheValid()) {
      logger.info('📦 [FleetDM Hourly] Using cached data');
      return {
        success: true,
        cached: true,
        cacheAge: Math.floor((Date.now() - this.cacheTimestamp) / 1000 / 60)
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
        ['hourly_feed', 'running', JSON.stringify({ url: this.feedUrl, useReleasesApi: this.useReleasesApi })]
      );
      syncLogId = logResult.rows[0].id;

      logger.info('🔄 [FleetDM Hourly] Fetching from GitHub...');

      let vulnerabilityData;

      if (this.useReleasesApi) {
        // Fetch from GitHub Releases API
        logger.info('📡 [FleetDM Hourly] Using GitHub Releases API...');
        vulnerabilityData = await this.fetchFromReleasesApi();
      } else {
        // Direct URL fetch
        logger.info(`📡 [FleetDM Hourly] Fetching from: ${this.feedUrl}`);
        const response = await axios.get(this.feedUrl, {
          timeout: 30000,
          headers: {
            'User-Agent': 'CTI-Platform/1.0 (FleetDM Integration)',
            'Accept': 'application/json'
          }
        });
        vulnerabilityData = response.data;
      }

      if (!vulnerabilityData || !Array.isArray(vulnerabilityData)) {
        throw new Error('Invalid FleetDM feed format - expected array of vulnerabilities');
      }

      logger.info(`📥 [FleetDM Hourly] Received ${vulnerabilityData.length} vulnerabilities`);

      // Process vulnerabilities
      const result = await this.processVulnerabilities(vulnerabilityData);

      // Update cache
      this.cache = vulnerabilityData;
      this.cacheTimestamp = Date.now();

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

      logger.info(`✅ [FleetDM Hourly] Completed: ${result.inserted} new, ${result.updated} updated`);

      // Update connector status
      await this.connectorStatus.updateSyncStatus(
        'fleetdm-nvd',
        true,
        result.inserted + result.updated,
        null
      );

      return {
        success: true,
        cached: false,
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
          errorMessage = `FleetDM feed not found (404). The URL may be incorrect: ${this.feedUrl}. ` +
            `FleetDM publishes data as GitHub releases. Consider setting FLEETDM_HOURLY_URL or using the Releases API. ` +
            `To disable this sync, set FLEETDM_HOURLY_ENABLED=false`;
        } else if (status === 403) {
          errorMessage = `GitHub API rate limit exceeded (403). Try again later or provide a GitHub token.`;
        } else if (status >= 500) {
          errorMessage = `GitHub server error (${status}). The service may be temporarily unavailable.`;
        } else {
          errorMessage = `HTTP ${status} error fetching FleetDM data: ${error.message}`;
        }
      } else if (error.code === 'ENOTFOUND') {
        errorMessage = `DNS lookup failed - cannot reach ${this.feedUrl}. Check your internet connection.`;
      } else if (error.code === 'ETIMEDOUT') {
        errorMessage = `Request timeout - GitHub may be slow or unreachable.`;
      }

      logger.error('❌ [FleetDM Hourly] Sync failed:', errorMessage);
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

      // Update connector status with error
      await this.connectorStatus.updateSyncStatus(
        'fleetdm-nvd',
        false,
        0,
        errorMessage
      );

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
   * Process and upsert vulnerabilities into database
   * @param {Array} vulnerabilities - FleetDM vulnerability array
   * @returns {Promise<Object>} Processing stats
   */
  async processVulnerabilities(vulnerabilities) {
    const stats = {
      fetched: vulnerabilities.length,
      inserted: 0,
      updated: 0,
      skipped: 0,
      errors: []
    };

    for (const vuln of vulnerabilities) {
      try {
        const normalized = this.normalizeVulnerability(vuln);

        // Upsert into vulnerabilities table
        const result = await query(
          `INSERT INTO vulnerabilities (
            cve_id, summary, description, cvss_score, cvss_vector, severity,
            vulnerable_products, "references", vendor, product,
            published_at, modified_at, source,
            fleetdm_id, fleetdm_source, fleetdm_synced_at, fleetdm_modified_at,
            matched_cpes, last_enriched_at
          ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11, $12, $13, $14, $15, NOW(), $16, $17, NOW()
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
            JSON.stringify(normalized.references || []),
            normalized.vendor,
            normalized.product,
            normalized.published_at,
            normalized.modified_at,
            'FleetDM',
            normalized.fleetdm_id,
            'hourly_feed',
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
        logger.error(`❌ [FleetDM Hourly] Error processing ${vuln.cve || 'unknown'}:`, error.message);
        stats.errors.push({
          cve_id: vuln.cve,
          error: error.message
        });
        stats.skipped++;
      }
    }

    return stats;
  }

  /**
   * Normalize FleetDM vulnerability format to database schema
   * @param {Object} vuln - FleetDM vulnerability object
   * @returns {Object} Normalized vulnerability
   */
  normalizeVulnerability(vuln) {
    // Extract CVSS score and severity
    const cvssScore = vuln.cvss_score || vuln.cvss?.base_score || null;
    const cvssVector = vuln.cvss_vector || vuln.cvss?.vector_string || null;

    // Map severity
    let severity = 'unknown';
    if (cvssScore !== null) {
      if (cvssScore >= 9.0) severity = 'critical';
      else if (cvssScore >= 7.0) severity = 'high';
      else if (cvssScore >= 4.0) severity = 'medium';
      else severity = 'low';
    }

    // Extract CPE URIs
    const cpes = [];
    if (vuln.cpe) {
      if (Array.isArray(vuln.cpe)) {
        cpes.push(...vuln.cpe);
      } else if (typeof vuln.cpe === 'string') {
        cpes.push(vuln.cpe);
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

    return {
      cve_id: vuln.cve || vuln.id,
      summary: vuln.summary || vuln.description?.substring(0, 500) || '',
      description: vuln.description || vuln.summary || '',
      cvss_score: cvssScore,
      cvss_vector: cvssVector,
      severity: severity,
      vulnerable_products: cpes,
      references: vuln.references || [],
      vendor: vendor,
      product: product,
      published_at: vuln.published || vuln.published_date || null,
      modified_at: vuln.modified || vuln.last_modified || null,
      fleetdm_id: vuln.id || vuln.cve,
      matched_cpes: cpes
    };
  }

  /**
   * Fetch vulnerability data from GitHub Releases API
   * FleetDM publishes vulnerability data as releases with multiple assets
   * @returns {Promise<Array>} Array of vulnerabilities
   */
  async fetchFromReleasesApi() {
    try {
      // Step 1: Get latest release metadata
      logger.info('📡 [FleetDM Hourly] Fetching latest release info from GitHub API...');
      const releaseResponse = await axios.get(this.feedUrl, {
        timeout: 30000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0 (FleetDM Integration)',
          'Accept': 'application/vnd.github.v3+json'
        }
      });

      const release = releaseResponse.data;
      logger.info(`📦 [FleetDM Hourly] Found release: ${release.tag_name} (${release.name || 'Unnamed'})`);
      logger.info(`📅 [FleetDM Hourly] Published: ${release.published_at}`);

      // Step 2: Find vulnerability JSON files in assets
      // FleetDM releases contain multiple NVD JSON files (nvdcve-1.1-YYYY.json.gz)
      // For hourly feed, we need to aggregate all or get a specific one
      const assets = release.assets || [];
      logger.info(`📂 [FleetDM Hourly] Found ${assets.length} assets in release`);

      // Look for NVD JSON files (compressed)
      const nvdAssets = assets.filter(asset =>
        asset.name.match(/nvdcve-1\.1-\d{4}\.json\.gz$/)
      );

      if (nvdAssets.length === 0) {
        throw new Error('No NVD vulnerability JSON files found in latest release. FleetDM may have changed their release format.');
      }

      logger.info(`📊 [FleetDM Hourly] Found ${nvdAssets.length} NVD JSON files. Using most recent data...`);

      // For now, we'll fetch the most recent year's data
      // In production, you might want to fetch all or configure which years to fetch
      const latestAsset = nvdAssets[nvdAssets.length - 1]; // Last in array is typically most recent
      logger.info(`📥 [FleetDM Hourly] Downloading: ${latestAsset.name} (${(latestAsset.size / 1024 / 1024).toFixed(2)} MB)`);

      // Step 3: Download and decompress the asset
      const assetResponse = await axios.get(latestAsset.browser_download_url, {
        timeout: 60000, // Longer timeout for compressed files
        responseType: 'arraybuffer',
        headers: {
          'User-Agent': 'CTI-Platform/1.0 (FleetDM Integration)',
          'Accept': 'application/gzip'
        }
      });

      // Note: This is a compressed file (.gz). We need to decompress it.
      // For simplicity, we'll document that the URL should point to uncompressed data
      // or implement decompression here using zlib
      const zlib = require('zlib');
      const decompressed = zlib.gunzipSync(Buffer.from(assetResponse.data));
      const jsonData = JSON.parse(decompressed.toString('utf-8'));

      // Extract CVE items from NVD format
      let vulnerabilities = [];
      if (jsonData.CVE_Items) {
        vulnerabilities = jsonData.CVE_Items;
      } else if (Array.isArray(jsonData)) {
        vulnerabilities = jsonData;
      } else {
        throw new Error('Unknown JSON format in FleetDM release asset');
      }

      logger.info(`✅ [FleetDM Hourly] Successfully extracted ${vulnerabilities.length} vulnerabilities`);
      return vulnerabilities;

    } catch (error) {
      if (error.response?.status === 404) {
        throw new Error(
          'GitHub Releases API returned 404. The fleetdm/vulnerabilities repository may not have releases, ' +
          'or the repository structure has changed. Please verify the repository at: ' +
          'https://github.com/fleetdm/vulnerabilities/releases'
        );
      }
      throw error;
    }
  }

  /**
   * Check if cache is valid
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
   * Get sync status
   * @returns {Promise<Object>} Recent sync logs
   */
  async getSyncStatus() {
    const result = await query(
      `SELECT * FROM fleetdm_sync_log
       WHERE sync_type = 'hourly_feed'
       ORDER BY created_at DESC
       LIMIT 10`
    );

    return {
      success: true,
      isRunning: this.isRunning,
      cacheValid: this.isCacheValid(),
      lastSync: this.cacheTimestamp ? new Date(this.cacheTimestamp).toISOString() : null,
      recentSyncs: result.rows
    };
  }

  /**
   * Clear cache
   */
  clearCache() {
    this.cache = null;
    this.cacheTimestamp = null;
    logger.info('🗑️  [FleetDM Hourly] Cache cleared');
  }
}

// Export singleton
module.exports = new FleetDMHourlyService();
