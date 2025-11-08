/**
 * Real-Time CVE Enrichment Service
 *
 * Handles:
 * 1. Real-time EPSS fetching from FIRST.org
 * 2. Real-time CVE import from multiple sources (NVD, OpenCTI, etc.)
 * 3. Automatic filtering (last 2 years only)
 * 4. Integration with threat actors
 */

const axios = require('axios');
const logger = require('../utils/logger');
const { query } = require('../database/db');

class RealtimeEnrichmentService {
  constructor() {
    this.epssApiUrl = 'https://api.first.org/data/v1/epss';
    this.nvdApiUrl = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
    this.twoYearsAgo = new Date();
    this.twoYearsAgo.setFullYear(this.twoYearsAgo.getFullYear() - 2);
  }

  /**
   * Fetch EPSS score real-time from FIRST.org
   * @param {string} cveId - CVE identifier
   * @returns {Promise<object|null>} EPSS data or null
   */
  async fetchEPSSRealtime(cveId) {
    try {
      logger.info(`🔍 [EPSS Real-time] Fetching ${cveId} from FIRST.org`);

      const response = await axios.get(this.epssApiUrl, {
        params: { cve: cveId },
        timeout: 10000
      });

      if (response.data && response.data.data && response.data.data.length > 0) {
        const epssData = response.data.data[0];
        logger.info(`✅ [EPSS Real-time] ${cveId}: ${epssData.epss} (${(parseFloat(epssData.percentile) * 100).toFixed(1)}%)`);

        return {
          epss_score: parseFloat(epssData.epss),
          epss_percentile: parseFloat(epssData.percentile),
          epss_date: epssData.date
        };
      }

      logger.warn(`⚠️  [EPSS Real-time] No data found for ${cveId}`);
      return null;
    } catch (error) {
      logger.error(`❌ [EPSS Real-time] Error fetching ${cveId}:`, error.message);
      return null;
    }
  }

  /**
   * Fetch CVE from NVD real-time
   * @param {string} cveId - CVE identifier
   * @returns {Promise<object|null>} CVE data or null
   */
  async fetchCVEFromNVD(cveId) {
    try {
      logger.info(`🔍 [NVD Real-time] Fetching ${cveId}`);

      const response = await axios.get(this.nvdApiUrl, {
        params: { cveId },
        timeout: 15000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0'
        }
      });

      if (response.data && response.data.vulnerabilities && response.data.vulnerabilities.length > 0) {
        const vuln = response.data.vulnerabilities[0].cve;

        // Check if CVE is within last 2 years
        const published = new Date(vuln.published);
        if (published < this.twoYearsAgo) {
          logger.warn(`⚠️  [NVD Real-time] ${cveId} is older than 2 years, skipping`);
          return null;
        }

        const cvssData = vuln.metrics?.cvssMetricV31?.[0] || vuln.metrics?.cvssMetricV3?.[0] || vuln.metrics?.cvssMetricV2?.[0];
        const cvssScore = cvssData?.cvssData?.baseScore || 0;
        const cvssVector = cvssData?.cvssData?.vectorString || '';

        // Determine severity based on CVSS score
        let severity = 'unknown';
        if (cvssScore >= 9.0) severity = 'critical';
        else if (cvssScore >= 7.0) severity = 'high';
        else if (cvssScore >= 4.0) severity = 'medium';
        else if (cvssScore > 0) severity = 'low';
        else severity = 'none';

        logger.info(`✅ [NVD Real-time] ${cveId} fetched (CVSS: ${cvssScore}, Severity: ${severity})`);

        return {
          cve_id: cveId,
          summary: vuln.descriptions?.find(d => d.lang === 'en')?.value || '',
          description: vuln.descriptions?.find(d => d.lang === 'en')?.value || '',
          cvss_score: cvssScore,
          cvss_vector: cvssVector,
          severity,
          published_at: vuln.published,
          modified_at: vuln.lastModified,
          source: 'NVD',
          cwe: vuln.weaknesses?.[0]?.description?.[0]?.value || null
        };
      }

      logger.warn(`⚠️  [NVD Real-time] ${cveId} not found`);
      return null;
    } catch (error) {
      logger.error(`❌ [NVD Real-time] Error fetching ${cveId}:`, error.message);
      return null;
    }
  }

  /**
   * Enrich CVE with real-time data (EPSS + NVD + save to DB)
   * @param {string} cveId - CVE identifier
   * @returns {Promise<object>} Enrichment result
   */
  async enrichCVERealtime(cveId) {
    try {
      logger.info(`🔄 [Real-time Enrichment] Starting for ${cveId}`);

      // 1. Fetch EPSS data
      const epssData = await this.fetchEPSSRealtime(cveId);

      // 2. Fetch CVE data from NVD
      const cveData = await this.fetchCVEFromNVD(cveId);

      if (!cveData) {
        return {
          success: false,
          error: `CVE ${cveId} not found or older than 2 years`
        };
      }

      // 3. Merge EPSS data
      const enrichedData = {
        ...cveData,
        epss_score: epssData?.epss_score || 0,
        epss_percentile: epssData?.epss_percentile || 0,
        cisa_kev: false,
        exploit_available: false
      };

      // 4. Save to database
      await query(
        `INSERT INTO vulnerabilities (
          cve_id, summary, description, cvss_score, cvss_vector, severity,
          epss_score, epss_percentile, source, published_at, modified_at,
          cisa_kev, exploit_available, cwe, created_at, updated_at
        ) VALUES (
          $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NOW(), NOW()
        )
        ON CONFLICT (cve_id) DO UPDATE SET
          summary = EXCLUDED.summary,
          description = EXCLUDED.description,
          cvss_score = EXCLUDED.cvss_score,
          cvss_vector = EXCLUDED.cvss_vector,
          severity = EXCLUDED.severity,
          epss_score = EXCLUDED.epss_score,
          epss_percentile = EXCLUDED.epss_percentile,
          modified_at = EXCLUDED.modified_at,
          cwe = EXCLUDED.cwe,
          updated_at = NOW()`,
        [
          enrichedData.cve_id,
          enrichedData.summary,
          enrichedData.description,
          enrichedData.cvss_score,
          enrichedData.cvss_vector,
          enrichedData.severity,
          enrichedData.epss_score,
          enrichedData.epss_percentile,
          enrichedData.source,
          enrichedData.published_at,
          enrichedData.modified_at,
          enrichedData.cisa_kev,
          enrichedData.exploit_available,
          enrichedData.cwe
        ]
      );

      logger.info(`✅ [Real-time Enrichment] ${cveId} saved to database`);

      return {
        success: true,
        data: enrichedData,
        epss: {
          score: enrichedData.epss_score,
          percentile: enrichedData.epss_percentile
        }
      };
    } catch (error) {
      logger.error(`❌ [Real-time Enrichment] Error for ${cveId}:`, error);
      return {
        success: false,
        error: error.message
      };
    }
  }

  /**
   * Get or enrich CVE (from DB or fetch real-time)
   * @param {string} cveId - CVE identifier
   * @returns {Promise<object>} CVE data
   */
  async getOrEnrichCVE(cveId) {
    try {
      // 1. Check if exists in database
      const existingResult = await query(
        `SELECT * FROM vulnerabilities WHERE cve_id = $1`,
        [cveId]
      );

      if (existingResult.rows.length > 0) {
        const cve = existingResult.rows[0];

        // If EPSS is missing or outdated (>24h), refresh it
        const epssAge = cve.updated_at ? (Date.now() - new Date(cve.updated_at).getTime()) : Infinity;
        const needsEPSSRefresh = !cve.epss_score || epssAge > 24 * 60 * 60 * 1000;

        if (needsEPSSRefresh) {
          logger.info(`🔄 [Get or Enrich] ${cveId} needs EPSS refresh`);
          const epssData = await this.fetchEPSSRealtime(cveId);

          if (epssData) {
            await query(
              `UPDATE vulnerabilities SET
                epss_score = $1,
                epss_percentile = $2,
                updated_at = NOW()
               WHERE cve_id = $3`,
              [epssData.epss_score, epssData.epss_percentile, cveId]
            );

            cve.epss_score = epssData.epss_score;
            cve.epss_percentile = epssData.epss_percentile;
          }
        }

        logger.info(`✅ [Get or Enrich] ${cveId} found in database`);
        return {
          success: true,
          source: 'database',
          data: cve
        };
      }

      // 2. Not in database - fetch real-time
      logger.info(`🔄 [Get or Enrich] ${cveId} not in database, fetching real-time`);
      return await this.enrichCVERealtime(cveId);
    } catch (error) {
      logger.error(`❌ [Get or Enrich] Error for ${cveId}:`, error);
      throw error;
    }
  }
}

module.exports = new RealtimeEnrichmentService();
