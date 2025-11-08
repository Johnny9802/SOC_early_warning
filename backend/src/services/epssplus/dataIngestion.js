/**
 * EPSS-Plus Data Ingestion Service
 *
 * Coordinates ingestion of all data sources required for EPSS-Plus:
 * - EPSS scores from FIRST.org
 * - CISA KEV flags (via existing service)
 * - Metasploit module detection
 * - MITRE ATT&CK threat actor intelligence
 * - EPSS historical data for trend analysis
 */

const axios = require('axios');
const db = require('../../database/db');
const logger = require('../../utils/logger');
const cisaKevService = require('../cisa-kev.service');

class DataIngestionService {
  constructor() {
    this.lastSync = {};
  }

  /**
   * Ingest EPSS scores from FIRST.org
   * Official source: https://api.first.org/data/v1/epss
   *
   * @param {boolean} fullSync - If true, fetches all CVEs; if false, only recent updates
   * @returns {Promise<object>} Sync results
   */
  async ingestEPSSScores(fullSync = false) {
    const startTime = Date.now();
    let imported = 0;
    let updated = 0;
    let errors = 0;

    try {
      logger.info('🔄 [EPSS Ingestion] Starting EPSS data sync...');

      // Update data source status
      await this.updateDataSourceStatus('epss_ingestion', 'running');

      // FIRST.org EPSS API endpoint
      const baseUrl = 'https://api.first.org/data/v1/epss';

      // Get current date for historical tracking
      const today = new Date().toISOString().split('T')[0];

      // Fetch EPSS data
      // Note: The API returns all CVEs in one call (can be large ~200MB)
      // For production, consider using offset/limit parameters
      logger.info('📥 [EPSS Ingestion] Fetching from FIRST.org API...');

      const response = await axios.get(baseUrl, {
        timeout: 120000, // 2 minutes for large dataset
        headers: {
          'User-Agent': 'CTI-Platform/1.0 (Security Research)',
          'Accept': 'application/json'
        },
        params: fullSync ? {} : { date: today }
      });

      if (!response.data || !response.data.data) {
        throw new Error('Invalid response from EPSS API');
      }

      const epssData = response.data.data;
      logger.info(`📊 [EPSS Ingestion] Received ${epssData.length} EPSS entries`);

      // Process in batches to avoid overwhelming the database
      const batchSize = 500;
      for (let i = 0; i < epssData.length; i += batchSize) {
        const batch = epssData.slice(i, i + batchSize);

        try {
          await this.processBatchEPSS(batch, today);
          imported += batch.length;

          // Log progress
          if (i % 5000 === 0) {
            logger.info(`📊 [EPSS Ingestion] Progress: ${i}/${epssData.length}`);
          }
        } catch (batchError) {
          logger.error(`❌ [EPSS Ingestion] Batch error at ${i}:`, batchError.message);
          errors += batch.length;
        }
      }

      const duration = Date.now() - startTime;

      // Update data source status
      await this.updateDataSourceStatus('epss_ingestion', 'completed', {
        last_run: new Date(),
        records_processed: imported,
        errors: errors,
        duration_ms: duration
      });

      logger.info(`✅ [EPSS Ingestion] Completed: ${imported} imported, ${errors} errors, ${duration}ms`);

      return {
        success: true,
        imported,
        updated,
        errors,
        duration_ms: duration
      };

    } catch (error) {
      logger.error('❌ [EPSS Ingestion] Failed:', error.message);

      await this.updateDataSourceStatus('epss_ingestion', 'failed', {
        last_run: new Date(),
        error_message: error.message
      });

      throw error;
    }
  }

  /**
   * Process a batch of EPSS scores
   *
   * @param {Array} batch - Array of EPSS entries
   * @param {string} recordDate - Date for historical tracking
   */
  async processBatchEPSS(batch, recordDate) {
    const client = await db.pool.connect();

    try {
      await client.query('BEGIN');

      for (const entry of batch) {
        const cveId = entry.cve;
        const epssScore = parseFloat(entry.epss);
        const percentile = parseFloat(entry.percentile);

        // Update vulnerabilities table
        await client.query(`
          UPDATE vulnerabilities
          SET
            epss_score = $1,
            updated_at = NOW()
          WHERE cve_id = $2
        `, [epssScore, cveId]);

        // Insert into EPSS history for trend analysis
        await client.query(`
          INSERT INTO epss_history (cve_id, recorded_date, epss_score, percentile)
          VALUES ($1, $2, $3, $4)
          ON CONFLICT (cve_id, recorded_date) DO UPDATE SET
            epss_score = EXCLUDED.epss_score,
            percentile = EXCLUDED.percentile,
            updated_at = NOW()
        `, [cveId, recordDate, epssScore, percentile]);
      }

      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  /**
   * Ingest CISA KEV flags and update database
   * Uses existing CISA KEV service
   *
   * @returns {Promise<object>} Sync results
   */
  async ingestKEVFlags() {
    const startTime = Date.now();
    let updated = 0;
    let errors = 0;

    try {
      logger.info('🔄 [KEV Ingestion] Starting CISA KEV sync...');

      await this.updateDataSourceStatus('kev_ingestion', 'running');

      // Fetch KEV catalog from existing service (force refresh)
      const catalog = await cisaKevService.fetchKEVCatalog(true);

      if (!catalog || !catalog.vulnerabilities) {
        throw new Error('Failed to fetch KEV catalog');
      }

      logger.info(`📊 [KEV Ingestion] Processing ${catalog.vulnerabilities.length} KEV entries`);

      // First, clear all KEV flags (reset)
      await db.query('UPDATE vulnerabilities SET cisa_kev = false');

      // Then set flags for CVEs in the catalog
      for (const vuln of catalog.vulnerabilities) {
        try {
          const result = await db.query(`
            UPDATE vulnerabilities
            SET
              cisa_kev = true,
              updated_at = NOW()
            WHERE cve_id = $1
          `, [vuln.cveID]);

          if (result.rowCount > 0) {
            updated++;
          }
        } catch (error) {
          logger.error(`❌ [KEV Ingestion] Error updating ${vuln.cveID}:`, error.message);
          errors++;
        }
      }

      const duration = Date.now() - startTime;

      await this.updateDataSourceStatus('kev_ingestion', 'completed', {
        last_run: new Date(),
        records_processed: updated,
        errors: errors,
        duration_ms: duration
      });

      logger.info(`✅ [KEV Ingestion] Completed: ${updated} updated, ${errors} errors`);

      return {
        success: true,
        updated,
        errors,
        duration_ms: duration
      };

    } catch (error) {
      logger.error('❌ [KEV Ingestion] Failed:', error.message);

      await this.updateDataSourceStatus('kev_ingestion', 'failed', {
        last_run: new Date(),
        error_message: error.message
      });

      throw error;
    }
  }

  /**
   * Detect Metasploit modules for CVEs
   * Uses Metasploit public modules database
   *
   * @returns {Promise<object>} Sync results
   */
  async ingestMetasploitModules() {
    const startTime = Date.now();
    let detected = 0;
    let errors = 0;

    try {
      logger.info('🔄 [Metasploit Ingestion] Starting Metasploit module detection...');

      await this.updateDataSourceStatus('metasploit_ingestion', 'running');

      // Metasploit module database (GitHub mirror)
      // Alternative: Use Rapid7 Vulndb API if available
      const metasploitUrl = 'https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json';

      logger.info('📥 [Metasploit Ingestion] Fetching module metadata...');

      const response = await axios.get(metasploitUrl, {
        timeout: 60000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0',
          'Accept': 'application/json'
        }
      });

      if (!response.data) {
        throw new Error('Failed to fetch Metasploit modules');
      }

      const modules = response.data;
      logger.info(`📊 [Metasploit Ingestion] Processing ${Object.keys(modules).length} modules`);

      // Extract CVE references from modules
      const cveModuleMap = new Map();

      for (const [modulePath, moduleData] of Object.entries(modules)) {
        if (moduleData.references && Array.isArray(moduleData.references)) {
          const cveRefs = moduleData.references
            .filter(ref => ref.startsWith('CVE-'))
            .map(ref => ref.toUpperCase());

          cveRefs.forEach(cve => {
            if (!cveModuleMap.has(cve)) {
              cveModuleMap.set(cve, []);
            }
            cveModuleMap.get(cve).push(modulePath);
          });
        }
      }

      logger.info(`📊 [Metasploit Ingestion] Found modules for ${cveModuleMap.size} CVEs`);

      // Update database
      for (const [cveId, modules] of cveModuleMap.entries()) {
        try {
          const result = await db.query(`
            UPDATE vulnerabilities
            SET
              exploit_available = true,
              updated_at = NOW()
            WHERE cve_id = $1
          `, [cveId]);

          if (result.rowCount > 0) {
            detected++;
          }
        } catch (error) {
          errors++;
        }
      }

      const duration = Date.now() - startTime;

      await this.updateDataSourceStatus('metasploit_ingestion', 'completed', {
        last_run: new Date(),
        records_processed: detected,
        errors: errors,
        duration_ms: duration
      });

      logger.info(`✅ [Metasploit Ingestion] Completed: ${detected} detected, ${errors} errors`);

      return {
        success: true,
        detected,
        errors,
        duration_ms: duration,
        total_cves_with_modules: cveModuleMap.size
      };

    } catch (error) {
      logger.error('❌ [Metasploit Ingestion] Failed:', error.message);

      await this.updateDataSourceStatus('metasploit_ingestion', 'failed', {
        last_run: new Date(),
        error_message: error.message
      });

      throw error;
    }
  }

  /**
   * Ingest threat actor intelligence from MITRE ATT&CK
   *
   * @returns {Promise<object>} Sync results
   */
  async ingestThreatActors() {
    const startTime = Date.now();
    let imported = 0;
    let errors = 0;

    try {
      logger.info('🔄 [Threat Actor Ingestion] Starting MITRE ATT&CK sync...');

      await this.updateDataSourceStatus('threat_actor_ingestion', 'running');

      // MITRE ATT&CK STIX data
      const attackUrl = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json';

      logger.info('📥 [Threat Actor Ingestion] Fetching MITRE ATT&CK data...');

      const response = await axios.get(attackUrl, {
        timeout: 60000,
        headers: {
          'User-Agent': 'CTI-Platform/1.0',
          'Accept': 'application/json'
        }
      });

      if (!response.data || !response.data.objects) {
        throw new Error('Invalid MITRE ATT&CK data');
      }

      // Filter for threat actors (intrusion-set)
      const actors = response.data.objects.filter(obj => obj.type === 'intrusion-set');

      logger.info(`📊 [Threat Actor Ingestion] Processing ${actors.length} threat actors`);

      for (const actor of actors) {
        try {
          // Extract actor data
          const name = actor.name;
          const description = actor.description || '';
          const aliases = actor.aliases || [];
          const externalId = actor.external_references?.[0]?.external_id || null;

          // Try to infer target sectors and countries from description
          const targetSectors = this.extractSectors(description);
          const targetCountries = this.extractCountries(description);

          // Insert or update threat actor
          await db.query(`
            INSERT INTO threat_actors (
              external_id,
              name,
              aliases,
              description,
              target_sectors,
              target_countries,
              sophistication,
              activity_trend_score
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT (name) DO UPDATE SET
              aliases = EXCLUDED.aliases,
              description = EXCLUDED.description,
              target_sectors = EXCLUDED.target_sectors,
              target_countries = EXCLUDED.target_countries,
              updated_at = NOW()
          `, [
            externalId,
            name,
            aliases,
            description,
            targetSectors,
            targetCountries,
            'medium', // Default sophistication
            0.5 // Default activity trend
          ]);

          imported++;
        } catch (error) {
          logger.error(`❌ [Threat Actor Ingestion] Error importing ${actor.name}:`, error.message);
          errors++;
        }
      }

      const duration = Date.now() - startTime;

      await this.updateDataSourceStatus('threat_actor_ingestion', 'completed', {
        last_run: new Date(),
        records_processed: imported,
        errors: errors,
        duration_ms: duration
      });

      logger.info(`✅ [Threat Actor Ingestion] Completed: ${imported} imported, ${errors} errors`);

      return {
        success: true,
        imported,
        errors,
        duration_ms: duration
      };

    } catch (error) {
      logger.error('❌ [Threat Actor Ingestion] Failed:', error.message);

      await this.updateDataSourceStatus('threat_actor_ingestion', 'failed', {
        last_run: new Date(),
        error_message: error.message
      });

      throw error;
    }
  }

  /**
   * Extract sector information from text
   *
   * @param {string} text - Text to analyze
   * @returns {Array<string>} Detected sectors
   */
  extractSectors(text) {
    const sectors = [];
    const lowerText = text.toLowerCase();

    const sectorKeywords = {
      'Financial Services': ['bank', 'financial', 'finance', 'credit', 'payment'],
      'Healthcare': ['healthcare', 'hospital', 'medical', 'pharma', 'health'],
      'Government': ['government', 'public sector', 'military', 'defense', 'embassy'],
      'Technology': ['technology', 'software', 'tech', 'telecommunications', 'telecom'],
      'Energy': ['energy', 'power', 'oil', 'gas', 'utilities', 'electricity'],
      'Manufacturing': ['manufacturing', 'industrial', 'factory', 'production'],
      'Education': ['education', 'university', 'school', 'academic', 'research'],
      'Retail': ['retail', 'ecommerce', 'shopping', 'commerce'],
      'Media': ['media', 'journalism', 'news', 'broadcasting', 'entertainment']
    };

    for (const [sector, keywords] of Object.entries(sectorKeywords)) {
      if (keywords.some(keyword => lowerText.includes(keyword))) {
        sectors.push(sector);
      }
    }

    return sectors.length > 0 ? sectors : ['Unknown'];
  }

  /**
   * Extract country information from text
   *
   * @param {string} text - Text to analyze
   * @returns {Array<string>} Detected country codes
   */
  extractCountries(text) {
    const countries = [];
    const lowerText = text.toLowerCase();

    const countryKeywords = {
      'US': ['united states', 'america', 'u.s.'],
      'EU': ['europe', 'european'],
      'CN': ['china', 'chinese'],
      'RU': ['russia', 'russian'],
      'KR': ['korea', 'korean'],
      'IR': ['iran', 'iranian'],
      'KP': ['north korea'],
      'IT': ['italy', 'italian'],
      'FR': ['france', 'french'],
      'DE': ['germany', 'german'],
      'UK': ['united kingdom', 'britain', 'british'],
      'JP': ['japan', 'japanese']
    };

    for (const [code, keywords] of Object.entries(countryKeywords)) {
      if (keywords.some(keyword => lowerText.includes(keyword))) {
        countries.push(code);
      }
    }

    return countries.length > 0 ? countries : ['Unknown'];
  }

  /**
   * Update data source status in database
   *
   * @param {string} sourceName - Name of the data source
   * @param {string} status - Status (running, completed, failed)
   * @param {object} metadata - Additional metadata
   */
  async updateDataSourceStatus(sourceName, status, metadata = {}) {
    try {
      await db.query(`
        INSERT INTO data_source_status (
          source_name,
          status,
          last_run,
          records_processed,
          error_message,
          duration_ms,
          metadata
        ) VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (source_name) DO UPDATE SET
          status = EXCLUDED.status,
          last_run = EXCLUDED.last_run,
          records_processed = EXCLUDED.records_processed,
          error_message = EXCLUDED.error_message,
          duration_ms = EXCLUDED.duration_ms,
          metadata = EXCLUDED.metadata,
          updated_at = NOW()
      `, [
        sourceName,
        status,
        metadata.last_run || new Date(),
        metadata.records_processed || 0,
        metadata.error_message || null,
        metadata.duration_ms || 0,
        metadata
      ]);
    } catch (error) {
      logger.error(`Error updating data source status for ${sourceName}:`, error);
    }
  }

  /**
   * Get status of all data sources
   *
   * @returns {Promise<Array>} Array of data source statuses
   */
  async getDataSourceStatuses() {
    try {
      const result = await db.query(`
        SELECT
          source_name,
          status,
          last_run,
          records_processed,
          error_message,
          duration_ms,
          metadata,
          updated_at
        FROM data_source_status
        ORDER BY source_name
      `);

      return result.rows;
    } catch (error) {
      logger.error('Error fetching data source statuses:', error);
      return [];
    }
  }

  /**
   * Run full data sync (all sources)
   *
   * @param {object} options - Sync options
   * @returns {Promise<object>} Aggregated sync results
   */
  async runFullSync(options = {}) {
    const {
      includeEPSS = true,
      includeKEV = true,
      includeMetasploit = true,
      includeThreatActors = true,
      fullEPSSSync = false
    } = options;

    logger.info('🚀 [Data Ingestion] Starting full data sync...');

    const results = {
      epss: null,
      kev: null,
      metasploit: null,
      threatActors: null,
      errors: []
    };

    // Run ingestions sequentially to avoid overwhelming the system
    try {
      if (includeEPSS) {
        results.epss = await this.ingestEPSSScores(fullEPSSSync);
      }
    } catch (error) {
      results.errors.push({ source: 'epss', error: error.message });
    }

    try {
      if (includeKEV) {
        results.kev = await this.ingestKEVFlags();
      }
    } catch (error) {
      results.errors.push({ source: 'kev', error: error.message });
    }

    try {
      if (includeMetasploit) {
        results.metasploit = await this.ingestMetasploitModules();
      }
    } catch (error) {
      results.errors.push({ source: 'metasploit', error: error.message });
    }

    try {
      if (includeThreatActors) {
        results.threatActors = await this.ingestThreatActors();
      }
    } catch (error) {
      results.errors.push({ source: 'threatActors', error: error.message });
    }

    logger.info(`✅ [Data Ingestion] Full sync completed with ${results.errors.length} errors`);

    return results;
  }
}

module.exports = new DataIngestionService();
