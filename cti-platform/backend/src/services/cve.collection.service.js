const { vulnerabilityOps, query } = require('../database/postgres');
const CVEFeedService = require('./cvefeed.service');
const axios = require('axios');
const logger = require('../utils/logger');


/**
 * CVE Collection Service - MVP Version
 *
 * Proactive CVE collection with priority scoring for configured devices.
 * This is a simplified version focused on:
 * 1. Daily CVE collection from NVD/CIRCL
 * 2. Basic priority scoring (CVSS + Device Match + EPSS)
 * 3. Vendor-specific matching (Palo Alto, Cisco)
 * 4. Database storage with enrichment
 *
 * @version 1.0.0 (MVP - Quick Wins)
 */
class CVECollectionService {
  constructor() {
    this.cveFeedService = new CVEFeedService();
    this.epssApiUrl = 'https://api.first.org/data/v1/epss';
  }

  /**
   * Run daily CVE collection (main entry point)
   * Collects CVEs from last 24-48 hours, enriches, and prioritizes
   *
   * @param {Object} options - Collection options
   * @param {number} options.hours - Hours to look back (default: 24)
   * @param {string[]} options.vendors - Specific vendors to focus on
   * @param {string} options.severity - Min severity (default: 'all')
   * @returns {Promise<Object>} Collection results
   */
  async runDailyCollection(options = {}) {
    const {
      hours = 24,
      vendors = ['Palo Alto', 'Cisco', 'Microsoft', 'Apache'],
      severity = 'all'
    } = options;

    logger.info(`\n🔄 [CVE Collection] Starting daily collection...`);
    logger.info(`   Hours: ${hours}, Vendors: ${vendors.join(', ')}, Severity: ${severity}`);

    // Create job record
    const jobId = await this.createCollectionJob('daily', {
      hours,
      vendors,
      severity,
      startTime: new Date().toISOString()
    });

    try {
      await this.updateJobStatus(jobId, 'running');

      // Step 1: Collect CVEs from multiple sources
      logger.info(`\n📥 [Step 1/4] Collecting CVEs from feeds...`);
      const collectedCVEs = await this.collectFromSources(hours, vendors);
      logger.info(`   Collected: ${collectedCVEs.length} CVEs`);

      // Step 2: Enrich with EPSS scores
      logger.info(`\n📊 [Step 2/4] Enriching with EPSS scores...`);
      const enrichedCVEs = await this.enrichWithEPSS(collectedCVEs);
      logger.info(`   Enriched: ${enrichedCVEs.filter(c => c.epss_score).length} CVEs with EPSS`);

      // Step 3: Match against configured devices
      logger.info(`\n🎯 [Step 3/4] Matching against configured devices...`);
      const matchedCVEs = await this.matchConfiguredDevices(enrichedCVEs);
      logger.info(`   Matched: ${matchedCVEs.filter(c => c.affects_configured_device).length} CVEs affect devices`);

      // Step 4: Calculate priority scores and save
      logger.info(`\n💾 [Step 4/4] Calculating priority scores and saving...`);
      const savedCount = await this.saveWithPriorityScores(matchedCVEs);
      logger.info(`   Saved: ${savedCount} CVEs to database`);

      // Update job as completed
      await this.completeJob(jobId, {
        cves_collected: collectedCVEs.length,
        cves_enriched: enrichedCVEs.filter(c => c.epss_score).length,
        cves_new: savedCount,
        high_priority_count: matchedCVEs.filter(c => c.priority_score >= 70).length
      });

      logger.info(`\n✅ [CVE Collection] Daily collection completed successfully`);
      logger.info(`   Total CVEs: ${collectedCVEs.length}`);
      logger.info(`   High Priority (≥70): ${matchedCVEs.filter(c => c.priority_score >= 70).length}`);
      logger.info(`   Affecting Devices: ${matchedCVEs.filter(c => c.affects_configured_device).length}`);

      return {
        success: true,
        jobId,
        collected: collectedCVEs.length,
        enriched: enrichedCVEs.filter(c => c.epss_score).length,
        saved: savedCount,
        highPriority: matchedCVEs.filter(c => c.priority_score >= 70).length
      };

    } catch (error) {
      logger.error(`❌ [CVE Collection] Failed:`, error.message);
      await this.failJob(jobId, error.message);
      throw error;
    }
  }

  /**
   * Collect CVEs from multiple sources (NVD, CIRCL)
   * @private
   */
  async collectFromSources(hours, vendors) {
    const allCVEs = [];

    // Collect from each vendor
    for (const vendor of vendors) {
      try {
        logger.info(`   Fetching CVEs for ${vendor}...`);
        const cves = await this.cveFeedService.searchCVEsByKeyword(vendor, 50, 'nvd');

        // Filter by time range (last N hours)
        const cutoffDate = new Date(Date.now() - hours * 60 * 60 * 1000);
        const recentCVEs = cves.filter(cve => {
          const published = new Date(cve.published || cve.published_at);
          return published >= cutoffDate;
        });

        logger.info(`   ${vendor}: ${recentCVEs.length} recent CVEs`);
        allCVEs.push(...recentCVEs);
      } catch (error) {
        logger.warn(`   ⚠️  Failed to fetch CVEs for ${vendor}: ${error.message}`);
      }
    }

    // Deduplicate by CVE ID
    const uniqueCVEs = [];
    const seen = new Set();

    for (const cve of allCVEs) {
      const id = cve.id || cve.cve_id;
      if (!seen.has(id)) {
        seen.add(id);
        uniqueCVEs.push(cve);
      }
    }

    return uniqueCVEs;
  }

  /**
   * Enrich CVEs with EPSS (Exploit Prediction Scoring System)
   * @private
   */
  async enrichWithEPSS(cves) {
    logger.info(`   Fetching EPSS scores from FIRST.org...`);

    // EPSS API accepts max 30 CVEs per request
    const batchSize = 30;
    const enriched = [...cves];

    for (let i = 0; i < cves.length; i += batchSize) {
      const batch = cves.slice(i, i + batchSize);
      const cveIds = batch.map(c => c.id || c.cve_id).filter(Boolean);

      if (cveIds.length === 0) continue;

      try {
        // Call EPSS API
        const response = await axios.get(this.epssApiUrl, {
          params: { cve: cveIds.join(',') },
          timeout: 10000
        });

        if (response.data && response.data.data) {
          const epssData = response.data.data;

          // Map EPSS scores back to CVEs
          for (let j = 0; j < batch.length; j++) {
            const cveId = batch[j].id || batch[j].cve_id;
            const epssEntry = epssData.find(e => e.cve === cveId);

            if (epssEntry) {
              enriched[i + j].epss_score = parseFloat(epssEntry.epss);
              enriched[i + j].epss_percentile = parseFloat(epssEntry.percentile);
            }
          }
        }

        // Rate limit: 1 request per second
        await new Promise(resolve => setTimeout(resolve, 1000));

      } catch (error) {
        logger.warn(`   ⚠️  EPSS enrichment batch ${i / batchSize + 1} failed: ${error.message}`);
      }
    }

    return enriched;
  }

  /**
   * Match CVEs against configured devices
   * @private
   */
  async matchConfiguredDevices(cves) {
    // Fetch active configured devices
    const devicesResult = await query(
      `SELECT vendor, product, versions, priority, criticality
       FROM configured_devices
       WHERE active = true`
    );

    const devices = devicesResult.rows;
    logger.info(`   Checking against ${devices.length} configured devices...`);

    for (const cve of cves) {
      cve.affects_configured_device = false;
      cve.matched_devices = [];

      const products = cve.vulnerable_products || [];
      const description = (cve.description || cve.summary || '').toLowerCase();

      for (const device of devices) {
        const productMatch = products.some(p =>
          p.toLowerCase().includes(device.product.toLowerCase()) ||
          p.toLowerCase().includes(device.vendor.toLowerCase())
        );

        const descMatch = description.includes(device.product.toLowerCase()) ||
                         description.includes(device.vendor.toLowerCase());

        if (productMatch || descMatch) {
          cve.affects_configured_device = true;
          cve.matched_devices.push({
            vendor: device.vendor,
            product: device.product,
            priority: device.priority,
            criticality: device.criticality
          });
        }
      }
    }

    return cves;
  }

  /**
   * Calculate priority scores and save to database
   * Formula: CVSS (40pts) + EPSS (25pts) + Device (20pts) + APT (15pts)
   * @private
   */
  async saveWithPriorityScores(cves) {
    let savedCount = 0;

    for (const cve of cves) {
      try {
        // Calculate priority score
        const cvssComponent = ((cve.cvss || cve.cvss_score || 0) / 10) * 40;
        const epssComponent = (cve.epss_score || 0) * 25;
        const deviceComponent = cve.affects_configured_device ? 20 : 0;
        const aptComponent = (cve.apt_groups && cve.apt_groups.length > 0) ? 15 : 0;

        const priorityScore = Math.round((cvssComponent + epssComponent + deviceComponent + aptComponent) * 100) / 100;

        // Prepare CVE object for database
        const cveData = {
          cve_id: cve.id || cve.cve_id,
          summary: (cve.summary || '').substring(0, 500),
          description: cve.description || cve.summary || '',
          cvss_score: cve.cvss || cve.cvss_score || 0,
          severity: cve.severity || this.getSeverityFromCVSS(cve.cvss || cve.cvss_score),
          vulnerable_products: cve.vulnerable_products || [],
          references: cve.references || [],
          source: cve.source || 'NVD',
          published_at: cve.published || cve.published_at,
          modified_at: cve.modified || cve.modified_at,

          // Priority scoring fields
          priority_score: priorityScore,
          epss_score: cve.epss_score,
          epss_percentile: cve.epss_percentile,
          affects_configured_device: cve.affects_configured_device,
          exploit_available: (cve.epss_score && cve.epss_score > 0.5) || false,
          last_enriched_at: new Date().toISOString(),

          // APT groups
          apt_groups: cve.apt_groups || []
        };

        // Upsert to database
        await vulnerabilityOps.upsert(cveData);
        savedCount++;

      } catch (error) {
        logger.warn(`   ⚠️  Failed to save ${cve.id || cve.cve_id}: ${error.message}`);
      }
    }

    return savedCount;
  }

  /**
   * Get severity from CVSS score
   * @private
   */
  getSeverityFromCVSS(score) {
    if (!score || score === 0) return 'none';
    if (score >= 9.0) return 'critical';
    if (score >= 7.0) return 'high';
    if (score >= 4.0) return 'medium';
    return 'low';
  }

  // ====================================
  // Job Management Methods
  // ====================================

  /**
   * Create collection job record
   * @private
   */
  async createCollectionJob(jobType, parameters) {
    const result = await query(
      `INSERT INTO cve_collection_jobs (job_type, status, parameters, created_at)
       VALUES ($1, $2, $3, NOW())
       RETURNING id`,
      [jobType, 'pending', JSON.stringify(parameters)]
    );
    return result.rows[0].id;
  }

  /**
   * Update job status
   * @private
   */
  async updateJobStatus(jobId, status) {
    await query(
      `UPDATE cve_collection_jobs
       SET status = $2::VARCHAR, started_at = CASE WHEN $2::VARCHAR = 'running' THEN NOW() ELSE started_at END
       WHERE id = $1`,
      [jobId, status]
    );
  }

  /**
   * Mark job as completed
   * @private
   */
  async completeJob(jobId, stats) {
    await query(
      `UPDATE cve_collection_jobs
       SET status = 'completed',
           completed_at = NOW(),
           cves_collected = $2,
           cves_enriched = $3,
           cves_new = $4
       WHERE id = $1`,
      [jobId, stats.cves_collected, stats.cves_enriched, stats.cves_new]
    );
  }

  /**
   * Mark job as failed
   * @private
   */
  async failJob(jobId, errorMessage) {
    await query(
      `UPDATE cve_collection_jobs
       SET status = 'failed',
           completed_at = NOW(),
           error_message = $2
       WHERE id = $1`,
      [jobId, errorMessage]
    );
  }

  /**
   * Get recent collection jobs
   */
  async getRecentJobs(limit = 10) {
    const result = await query(
      `SELECT id, job_type, status, cves_collected, cves_new, cves_enriched,
              created_at, completed_at, error_message
       FROM cve_collection_jobs
       ORDER BY created_at DESC
       LIMIT $1`,
      [limit]
    );
    return result.rows;
  }

  /**
   * Get collection statistics
   */
  async getCollectionStats() {
    const result = await query(`
      SELECT
        COUNT(*) as total_jobs,
        COUNT(*) FILTER (WHERE status = 'completed') as completed_jobs,
        COUNT(*) FILTER (WHERE status = 'failed') as failed_jobs,
        SUM(cves_collected) FILTER (WHERE status = 'completed') as total_cves_collected,
        SUM(cves_new) FILTER (WHERE status = 'completed') as total_cves_new,
        MAX(completed_at) FILTER (WHERE status = 'completed') as last_successful_run
      FROM cve_collection_jobs
      WHERE created_at >= NOW() - INTERVAL '30 days'
    `);
    return result.rows[0];
  }
}

module.exports = CVECollectionService;
