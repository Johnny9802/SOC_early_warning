const OpenCTIService = require('./opencti.service');
const logger = require('../utils/logger');

const {
  threatActorOps,
  malwareOps,
  indicatorOps,
  reportOps,
  relationshipOps,
  syncMetadataOps,
  bulkOps,
} = require('../database/opencti.ops');

/**
 * OpenCTI Persistence Service
 * Manages intelligent caching and persistence of OpenCTI data
 *
 * Features:
 * - Automatic cache refresh based on configurable intervals
 * - Fallback to cached data when OpenCTI unavailable
 * - Bulk operations for efficiency
 * - Sync status tracking
 * - NO MOCK DATA - Real data sources only
 */
class OpenCTIPersistenceService {
  constructor() {
    this.openctiService = new OpenCTIService();
    this.defaultRefreshIntervals = {
      threat_actors: 24, // hours
      malware: 24,
      indicators: 12,
      reports: 24,
      relationships: 24,
    };
  }

  // =====================================================
  // THREAT ACTORS
  // =====================================================

  /**
   * Get threat actors with intelligent caching
   * @param {Object} options - Query options
   * @returns {Promise<Object>} { data, source, cached, synced_at }
   */
  async getThreatActors(options = {}) {
    const {
      limit = 50,
      forceRefresh = false,
      maxAgeHours = this.defaultRefreshIntervals.threat_actors,
    } = options;

    try {
      // Check if refresh needed
      const needsRefresh =
        forceRefresh || (await threatActorOps.needsRefresh(maxAgeHours));

      if (needsRefresh && this.openctiService.isConfigured()) {
        logger.info(
          '🔄 Refreshing threat actors from OpenCTI (cache stale or forced refresh)...'
        );
        await this.syncThreatActors(limit);
      }

      // Get from database (fresh or cached)
      const actors = await threatActorOps.getAll({
        limit,
        maxAgeHours: forceRefresh ? null : maxAgeHours * 2, // Allow slightly older cache
      });

      if (actors.length === 0 && this.openctiService.isConfigured()) {
        // No data in DB, try to fetch
        logger.info('⚠️ No cached data, fetching from OpenCTI...');
        await this.syncThreatActors(limit);
        const freshActors = await threatActorOps.getAll({ limit });
        return {
          data: freshActors,
          source: 'OpenCTI (fresh)',
          cached: false,
          count: freshActors.length,
        };
      }

      const isCached =
        actors.length > 0 && actors[0].hours_since_sync > maxAgeHours;

      return {
        data: actors,
        source: isCached ? 'Database (cached)' : 'Database (fresh)',
        cached: isCached,
        count: actors.length,
        oldest_sync_hours: actors[0]?.hours_since_sync || null,
      };
    } catch (error) {
      logger.error('Error getting threat actors:', error);

      // Fallback to any cached data
      const cachedActors = await threatActorOps.getAll({ limit });
      if (cachedActors.length > 0) {
        logger.info(
          `✅ Returning ${cachedActors.length} cached threat actors (fallback)`
        );
        return {
          data: cachedActors,
          source: 'Database (cached - fallback)',
          cached: true,
          count: cachedActors.length,
          error: error.message,
        };
      }

      // NO MOCK DATA - Return empty array
      logger.info('⚠️ No cache available, returning empty array (NO MOCK DATA)');
      return {
        data: [],
        source: 'No data available',
        cached: false,
        count: 0,
        error: error.message,
      };
    }
  }

  /**
   * Sync threat actors from OpenCTI to database
   */
  async syncThreatActors(limit = 100) {
    const startTime = Date.now();
    let stats = { entities_added: 0, entities_updated: 0, entities_failed: 0 };

    try {
      logger.info(`🔄 Syncing threat actors from OpenCTI (limit: ${limit})...`);

      // Fetch from OpenCTI with targeting data
      const actors = await this.openctiService.getThreatActors(limit);

      if (!actors || actors.length === 0) {
        logger.info('⚠️ No threat actors received from OpenCTI');
        await syncMetadataOps.updateStatus('threat_actors', false, {
          error: 'No data received',
          ...stats,
        });
        return { success: false, stats };
      }

      // Transform and save
      const transformedActors = actors.map((actor) =>
        this.transformThreatActor(actor)
      );

      // Get existing count to determine adds vs updates
      const existingCount = await threatActorOps.getCount();

      // Bulk upsert
      const { results, stats: bulkStats } = await bulkOps.upsertThreatActors(
        transformedActors
      );

      stats.entities_added = Math.max(
        0,
        bulkStats.success - existingCount
      );
      stats.entities_updated = Math.min(bulkStats.success, existingCount);
      stats.entities_failed = bulkStats.failed;

      const duration = Date.now() - startTime;

      logger.info(
        `✅ Synced ${bulkStats.success}/${bulkStats.total} threat actors (${stats.entities_added} new, ${stats.entities_updated} updated) in ${duration}ms`
      );

      // Update sync metadata
      await syncMetadataOps.updateStatus('threat_actors', true, {
        duration_ms: duration,
        ...stats,
      });

      return { success: true, stats, duration };
    } catch (error) {
      logger.error('Error syncing threat actors:', error);
      await syncMetadataOps.updateStatus('threat_actors', false, {
        error: error.message,
        ...stats,
      });
      throw error;
    }
  }

  /**
   * Transform OpenCTI threat actor to database format
   * ENHANCED: Now includes targeting information
   */
  transformThreatActor(actor) {
    return {
      opencti_id: actor.id || actor.standard_id,
      standard_id: actor.standard_id,
      name: actor.name,
      aliases: actor.aliases || [],
      description: actor.description || '',
      country: actor.origin_country || actor.country || null,
      motivation: Array.isArray(actor.motivation)
        ? actor.motivation
        : actor.primary_motivation
        ? [actor.primary_motivation]
        : [],
      sophistication: actor.sophistication || 'unknown',
      resource_level: actor.resource_level || 'unknown',
      goals: actor.goals || [],

      // ENHANCED: Targeting information
      primary_targets: actor.targeted_countries || actor.primary_targets || [],
      targeted_countries: actor.targeted_countries || [],
      targeted_sectors: actor.targeted_sectors || [],

      malware_families: actor.malware_families || [],
      tools: actor.tools || [],
      techniques: actor.techniques || [],
      source: actor.source || 'OpenCTI',
      confidence_score: actor.confidence || 50,
      first_seen: actor.first_seen,
      last_seen: actor.last_seen,
      created: actor.created,
      modified: actor.modified,
    };
  }

  // =====================================================
  // MALWARE
  // =====================================================

  /**
   * Get malware with intelligent caching
   * NO MOCK DATA - Real data sources only
   */
  async getMalware(options = {}) {
    const {
      limit = 50,
      forceRefresh = false,
      maxAgeHours = this.defaultRefreshIntervals.malware,
    } = options;

    try {
      const needsRefresh =
        forceRefresh || (await malwareOps.needsRefresh(maxAgeHours));

      if (needsRefresh && this.openctiService.isConfigured()) {
        logger.info('🔄 Refreshing malware from OpenCTI...');
        await this.syncMalware(limit);
      }

      const malware = await malwareOps.getAll({ limit });

      if (malware.length === 0 && this.openctiService.isConfigured()) {
        logger.info('⚠️ No cached malware, fetching from OpenCTI...');
        await this.syncMalware(limit);
        const freshMalware = await malwareOps.getAll({ limit });
        return {
          data: freshMalware,
          source: 'OpenCTI (fresh)',
          cached: false,
          count: freshMalware.length,
        };
      }

      const isCached =
        malware.length > 0 && malware[0].hours_since_sync > maxAgeHours;

      return {
        data: malware,
        source: isCached ? 'Database (cached)' : 'Database (fresh)',
        cached: isCached,
        count: malware.length,
        oldest_sync_hours: malware[0]?.hours_since_sync || null,
      };
    } catch (error) {
      logger.error('Error getting malware:', error);

      const cachedMalware = await malwareOps.getAll({ limit });
      if (cachedMalware.length > 0) {
        return {
          data: cachedMalware,
          source: 'Database (cached - fallback)',
          cached: true,
          count: cachedMalware.length,
          error: error.message,
        };
      }

      // NO MOCK DATA - Return empty array
      logger.info('⚠️ No malware cache available, returning empty array (NO MOCK DATA)');
      return {
        data: [],
        source: 'No data available',
        cached: false,
        count: 0,
        error: error.message,
      };
    }
  }

  /**
   * Sync malware from OpenCTI
   */
  async syncMalware(limit = 100) {
    const startTime = Date.now();
    let stats = { entities_added: 0, entities_updated: 0, entities_failed: 0 };

    try {
      logger.info(`🔄 Syncing malware from OpenCTI (limit: ${limit})...`);

      const malwareList = await this.openctiService.getMalware(limit);

      if (!malwareList || malwareList.length === 0) {
        await syncMetadataOps.updateStatus('malware', false, {
          error: 'No data received',
          ...stats,
        });
        return { success: false, stats };
      }

      const transformedMalware = malwareList.map((m) =>
        this.transformMalware(m)
      );

      const existingCount = await malwareOps.getCount();

      const { results, stats: bulkStats } = await bulkOps.upsertMalware(
        transformedMalware
      );

      stats.entities_added = Math.max(0, bulkStats.success - existingCount);
      stats.entities_updated = Math.min(bulkStats.success, existingCount);
      stats.entities_failed = bulkStats.failed;

      const duration = Date.now() - startTime;

      logger.info(
        `✅ Synced ${bulkStats.success}/${bulkStats.total} malware (${stats.entities_added} new, ${stats.entities_updated} updated) in ${duration}ms`
      );

      await syncMetadataOps.updateStatus('malware', true, {
        duration_ms: duration,
        ...stats,
      });

      return { success: true, stats, duration };
    } catch (error) {
      logger.error('Error syncing malware:', error);
      await syncMetadataOps.updateStatus('malware', false, {
        error: error.message,
        ...stats,
      });
      throw error;
    }
  }

  /**
   * Transform OpenCTI malware to database format
   */
  transformMalware(malware) {
    return {
      opencti_id: malware.id || malware.standard_id,
      standard_id: malware.standard_id,
      name: malware.name,
      aliases: malware.aliases || [],
      description: malware.description || '',
      malware_types: malware.malware_types || [],
      is_family: malware.is_family || false,
      platforms: malware.platforms || [],
      architecture_execution_envs: malware.architecture_execution_envs || [],
      implementation_languages: malware.implementation_languages || [],
      capabilities: malware.capabilities || [],
      threat_actors: malware.threat_actors || [],
      source: malware.source || 'OpenCTI',
      first_seen: malware.first_seen,
      last_seen: malware.last_seen,
    };
  }

  // =====================================================
  // SYNC MANAGEMENT
  // =====================================================

  /**
   * Get sync status for all entity types
   */
  async getSyncStatus() {
    try {
      const status = await syncMetadataOps.getAllStatus();
      return {
        success: true,
        data: status,
        opencti_configured: this.openctiService.isConfigured(),
      };
    } catch (error) {
      logger.error('Error getting sync status:', error);
      return {
        success: false,
        error: error.message,
        opencti_configured: this.openctiService.isConfigured(),
      };
    }
  }

  /**
   * Get entities that need synchronization
   */
  async getEntitiesNeedingSync() {
    try {
      const entities = await syncMetadataOps.getNeedingSync();
      return {
        success: true,
        data: entities,
        count: entities.length,
      };
    } catch (error) {
      logger.error('Error getting entities needing sync:', error);
      return {
        success: false,
        error: error.message,
      };
    }
  }



  /**
   * Get indicators with intelligent caching
   * NO MOCK DATA - Real data only
   */
  async getIndicators(options = {}) {
    const {
      limit = 50,
      forceRefresh = false,
      maxAgeHours = this.defaultRefreshIntervals.indicators,
    } = options;

    try {
      const needsRefresh =
        forceRefresh || (await indicatorOps.needsRefresh(maxAgeHours));

      if (needsRefresh && this.openctiService.isConfigured()) {
        logger.info('🔄 Refreshing indicators from OpenCTI...');
        await this.syncIndicators(limit);
      }

      const indicators = await indicatorOps.getActive({ limit });

      if (indicators.length === 0 && this.openctiService.isConfigured()) {
        logger.info('⚠️ No cached indicators, fetching from OpenCTI...');
        await this.syncIndicators(limit);
        const freshIndicators = await indicatorOps.getActive({ limit });
        return {
          data: freshIndicators,
          source: 'OpenCTI (fresh)',
          cached: false,
          count: freshIndicators.length,
        };
      }

      const isCached =
        indicators.length > 0 && indicators[0].hours_since_sync > maxAgeHours;

      return {
        data: indicators,
        source: isCached ? 'Database (cached)' : 'Database (fresh)',
        cached: isCached,
        count: indicators.length,
        oldest_sync_hours: indicators[0]?.hours_since_sync || null,
      };
    } catch (error) {
      logger.error('Error getting indicators:', error);

      const cachedIndicators = await indicatorOps.getActive({ limit });
      if (cachedIndicators.length > 0) {
        return {
          data: cachedIndicators,
          source: 'Database (cached - fallback)',
          cached: true,
          count: cachedIndicators.length,
          error: error.message,
        };
      }

      // NO MOCK DATA - Return empty array
      logger.info('⚠️ No indicators cache available, returning empty array (NO MOCK DATA)');
      return {
        data: [],
        source: 'No data available',
        cached: false,
        count: 0,
        error: error.message,
      };
    }
  }

  /**
   * Sync indicators from OpenCTI
   */
  async syncIndicators(limit = 100) {
    const startTime = Date.now();
    let stats = { entities_added: 0, entities_updated: 0, entities_failed: 0 };

    try {
      logger.info(`🔄 Syncing indicators from OpenCTI (limit: ${limit})...`);

      const indicators = await this.openctiService.getIndicators(limit);

      if (!indicators || indicators.length === 0) {
        await syncMetadataOps.updateStatus('indicators', false, {
          error: 'No data received',
          ...stats,
        });
        return { success: false, stats };
      }

      const transformedIndicators = indicators.map((ind) =>
        this.transformIndicator(ind)
      );

      const existingCount = await indicatorOps.getCount();

      const { results, stats: bulkStats } = await bulkOps.upsertIndicators(
        transformedIndicators
      );

      stats.entities_added = Math.max(0, bulkStats.success - existingCount);
      stats.entities_updated = Math.min(bulkStats.success, existingCount);
      stats.entities_failed = bulkStats.failed;

      const duration = Date.now() - startTime;

      logger.info(
        `✅ Synced ${bulkStats.success}/${bulkStats.total} indicators (${stats.entities_added} new, ${stats.entities_updated} updated) in ${duration}ms`
      );

      await syncMetadataOps.updateStatus('indicators', true, {
        duration_ms: duration,
        ...stats,
      });

      return { success: true, stats, duration };
    } catch (error) {
      logger.error('Error syncing indicators:', error);
      await syncMetadataOps.updateStatus('indicators', false, {
        error: error.message,
        ...stats,
      });
      throw error;
    }
  }

  /**
   * Transform OpenCTI indicator to database format
   */
  transformIndicator(indicator) {
    return {
      opencti_id: indicator.opencti_id,
      standard_id: indicator.standard_id,
      indicator_type: this.extractIndicatorType(indicator.pattern),
      pattern: indicator.pattern,
      pattern_type: indicator.pattern_type,
      name: indicator.name,
      description: indicator.description || '',
      indicator_types: indicator.indicator_types || [],
      valid_from: indicator.valid_from,
      valid_until: indicator.valid_until,
      confidence: indicator.confidence || 50,
      detection_enabled: indicator.detection_enabled || false,
      source: 'OpenCTI',
      created_by: indicator.created_by,
      opencti_created_at: indicator.opencti_created_at,
      opencti_modified_at: indicator.opencti_modified_at,
    };
  }

  /**
   * Extract indicator type from STIX pattern
   */
  extractIndicatorType(pattern) {
    if (!pattern) return 'unknown';
    if (pattern.includes('ipv4-addr')) return 'ipv4-addr';
    if (pattern.includes('ipv6-addr')) return 'ipv6-addr';
    if (pattern.includes('domain-name')) return 'domain-name';
    if (pattern.includes('url')) return 'url';
    if (pattern.includes('file:hashes')) return 'file';
    if (pattern.includes('email-addr')) return 'email-addr';
    return 'unknown';
  }


  /**
   * Get reports with intelligent caching
   * NO MOCK DATA - Real data only
   */
  async getReports(options = {}) {
    const {
      limit = 50,
      forceRefresh = false,
      maxAgeHours = this.defaultRefreshIntervals.reports,
    } = options;

    try {
      const needsRefresh =
        forceRefresh || (await reportOps.needsRefresh(maxAgeHours));

      if (needsRefresh && this.openctiService.isConfigured()) {
        logger.info('🔄 Refreshing reports from OpenCTI...');
        await this.syncReports(limit);
      }

      const reports = await reportOps.getRecent({ limit });

      if (reports.length === 0 && this.openctiService.isConfigured()) {
        logger.info('⚠️ No cached reports, fetching from OpenCTI...');
        await this.syncReports(limit);
        const freshReports = await reportOps.getRecent({ limit });
        return {
          data: freshReports,
          source: 'OpenCTI (fresh)',
          cached: false,
          count: freshReports.length,
        };
      }

      const isCached =
        reports.length > 0 && reports[0].hours_since_sync > maxAgeHours;

      return {
        data: reports,
        source: isCached ? 'Database (cached)' : 'Database (fresh)',
        cached: isCached,
        count: reports.length,
        oldest_sync_hours: reports[0]?.hours_since_sync || null,
      };
    } catch (error) {
      logger.error('Error getting reports:', error);

      const cachedReports = await reportOps.getRecent({ limit });
      if (cachedReports.length > 0) {
        return {
          data: cachedReports,
          source: 'Database (cached - fallback)',
          cached: true,
          count: cachedReports.length,
          error: error.message,
        };
      }

      // NO MOCK DATA - Return empty array
      logger.info('⚠️ No reports cache available, returning empty array (NO MOCK DATA)');
      return {
        data: [],
        source: 'No data available',
        cached: false,
        count: 0,
        error: error.message,
      };
    }
  }

  /**
   * Sync reports from OpenCTI
   */
  async syncReports(limit = 100) {
    const startTime = Date.now();
    let stats = { entities_added: 0, entities_updated: 0, entities_failed: 0 };

    try {
      logger.info(`🔄 Syncing reports from OpenCTI (limit: ${limit})...`);

      const reports = await this.openctiService.getReports(limit);

      if (!reports || reports.length === 0) {
        await syncMetadataOps.updateStatus('reports', false, {
          error: 'No data received',
          ...stats,
        });
        return { success: false, stats };
      }

      const transformedReports = reports.map((rep) =>
        this.transformReport(rep)
      );

      const existingCount = await reportOps.getCount();

      const results = [];
      for (const report of transformedReports) {
        try {
          const result = await reportOps.upsert(report);
          results.push({ success: true, data: result });
        } catch (error) {
          results.push({ success: false, error: error.message, data: report });
        }
      }

      const bulkStats = {
        total: transformedReports.length,
        success: results.filter((r) => r.success).length,
        failed: results.filter((r) => !r.success).length,
      };

      stats.entities_added = Math.max(0, bulkStats.success - existingCount);
      stats.entities_updated = Math.min(bulkStats.success, existingCount);
      stats.entities_failed = bulkStats.failed;

      const duration = Date.now() - startTime;

      logger.info(
        `✅ Synced ${bulkStats.success}/${bulkStats.total} reports (${stats.entities_added} new, ${stats.entities_updated} updated) in ${duration}ms`
      );

      await syncMetadataOps.updateStatus('reports', true, {
        duration_ms: duration,
        ...stats,
      });

      return { success: true, stats, duration };
    } catch (error) {
      logger.error('Error syncing reports:', error);
      await syncMetadataOps.updateStatus('reports', false, {
        error: error.message,
        ...stats,
      });
      throw error;
    }
  }

  /**
   * Transform OpenCTI report to database format
   */
  transformReport(report) {
    return {
      opencti_id: report.opencti_id,
      standard_id: report.standard_id,
      name: report.name,
      description: report.description || '',
      report_types: report.report_types || [],
      published: report.published,
      confidence: report.confidence || 50,
      source: 'OpenCTI',
      created_by: report.created_by,
      opencti_created_at: report.opencti_created_at,
      opencti_modified_at: report.opencti_modified_at,
    };
  }



  /**
   * Sync all entity types
   */
  async syncAll(options = {}) {
    const { limit = 100 } = options;
    const results = {};

    logger.info('🔄 Starting full OpenCTI sync...');

    try {
      // Sync threat actors
      try {
        results.threat_actors = await this.syncThreatActors(limit);
      } catch (error) {
        results.threat_actors = {
          success: false,
          error: error.message,
        };
      }

      // Sync malware
      try {
        results.malware = await this.syncMalware(limit);
      } catch (error) {
        results.malware = {
          success: false,
          error: error.message,
        };
      }

      // Sync indicators
      try {
        results.indicators = await this.syncIndicators(limit);
      } catch (error) {
        results.indicators = {
          success: false,
          error: error.message,
        };
      }

      // Sync reports
      try {
        results.reports = await this.syncReports(limit);
      } catch (error) {
        results.reports = {
          success: false,
          error: error.message,
        };
      }


      const successCount = Object.values(results).filter(
        (r) => r.success
      ).length;
      const totalCount = Object.keys(results).length;

      logger.info(
        `✅ OpenCTI sync complete: ${successCount}/${totalCount} entity types synced successfully`
      );

      return {
        success: successCount > 0,
        results,
        summary: {
          total: totalCount,
          success: successCount,
          failed: totalCount - successCount,
        },
      };
    } catch (error) {
      logger.error('Error in syncAll:', error);
      return {
        success: false,
        error: error.message,
        results,
      };
    }
  }

  /**
   * Check if OpenCTI is configured and connected
   */
  async checkConnection() {
    try {
      const isConfigured = this.openctiService.isConfigured();

      if (!isConfigured) {
        return {
          configured: false,
          connected: false,
          message: 'OpenCTI not configured',
        };
      }

      // Try a simple query
      await this.openctiService.getThreatActors(1);

      return {
        configured: true,
        connected: true,
        message: 'OpenCTI connected',
        url: this.openctiService.baseUrl,
      };
    } catch (error) {
      return {
        configured: true,
        connected: false,
        message: `Connection failed: ${error.message}`,
        url: this.openctiService.baseUrl,
        error: error.message,
      };
    }
  }

  /**
   * Get database statistics
   */
  async getStatistics() {
    try {
      const stats = {
        threat_actors: await threatActorOps.getCount(),
        malware: await malwareOps.getCount(),
        indicators: await indicatorOps.getCount(),
        reports: await reportOps.getCount(),
        relationships: await relationshipOps.getCount(),
      };

      const syncStatus = await syncMetadataOps.getAllStatus();

      return {
        success: true,
        counts: stats,
        sync_status: syncStatus,
        total_entities: Object.values(stats).reduce((a, b) => a + b, 0),
      };
    } catch (error) {
      logger.error('Error getting statistics:', error);
      return {
        success: false,
        error: error.message,
      };
    }
  }
}

module.exports = OpenCTIPersistenceService;
