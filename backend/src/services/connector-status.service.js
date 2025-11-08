/**
 * OpenCTI Connector Status Service
 *
 * Manages connector status, triggering, and statistics
 */

const { query } = require('../database/postgres');
const axios = require('axios');
const logger = require('../utils/logger');


class ConnectorStatusService {
  constructor() {
    this.openctiUrl = process.env.OPENCTI_URL || 'http://opencti:8080';
    this.openctiToken = process.env.OPENCTI_ADMIN_TOKEN;

    // Define our custom connectors
    this.connectors = {
      'fleetdm-nvd': {
        id: 'fleetdm-nvd-connector',
        name: 'FleetDM-NVD CVE Importer',
        type: 'EXTERNAL_IMPORT',
        description: 'Imports CVE data from FleetDM vulnerabilities feed and NVD database',
        icon: 'database',
        color: 'blue',
        capabilities: ['import', 'scheduled'],
        schedule: {
          hourly: '1h',
          daily: '2:00'
        }
      },
      'cve-osv-enricher': {
        id: 'cve-osv-enricher',
        name: 'CVE-OSV Enricher',
        type: 'INTERNAL_ENRICHMENT',
        description: 'Enriches CVE and package entities with OSV.dev vulnerability data',
        icon: 'sparkles',
        color: 'purple',
        capabilities: ['enrichment', 'manual'],
        triggerTypes: ['software', 'artifact', 'package', 'vulnerability']
      }
    };

    this.statusCache = new Map();
    this.cacheTimeout = 30000; // 30 seconds
  }

  /**
   * Get status of all connectors
   */
  async getAllStatus() {
    const statuses = [];

    for (const [key, config] of Object.entries(this.connectors)) {
      try {
        const status = await this.getConnectorStatus(key);
        statuses.push(status);
      } catch (error) {
        logger.error(`[Connector Status] Error getting status for ${key}:`, error);
        statuses.push({
          id: key,
          ...config,
          status: 'error',
          error: error.message,
          lastUpdate: new Date().toISOString()
        });
      }
    }

    return statuses;
  }

  /**
   * Get status of specific connector
   */
  async getConnectorStatus(connectorId) {
    const config = this.connectors[connectorId];
    if (!config) {
      throw new Error(`Unknown connector: ${connectorId}`);
    }

    // Check cache
    const cached = this.statusCache.get(connectorId);
    if (cached && (Date.now() - cached.timestamp) < this.cacheTimeout) {
      return cached.data;
    }

    // Get status from database (our custom tracking)
    const dbStatus = await this.getConnectorDBStatus(connectorId);

    // Get status from OpenCTI API if available
    let openctiStatus = null;
    try {
      openctiStatus = await this.getOpenCTIConnectorStatus(config.id);
    } catch (error) {
      logger.warn(`[Connector Status] Could not get OpenCTI status for ${connectorId}:`, error.message);
    }

    // Merge statuses
    const status = {
      id: connectorId,
      ...config,
      status: this.determineStatus(dbStatus, openctiStatus),
      running: openctiStatus?.active || false,
      lastSync: dbStatus?.last_sync,
      lastSuccess: dbStatus?.last_success,
      lastError: dbStatus?.last_error,
      stats: dbStatus?.stats || {},
      opencti: openctiStatus,
      lastUpdate: new Date().toISOString()
    };

    // Cache it
    this.statusCache.set(connectorId, {
      data: status,
      timestamp: Date.now()
    });

    return status;
  }

  /**
   * Get connector status from our database
   */
  async getConnectorDBStatus(connectorId) {
    try {
      // Use the connector's id field for DB lookup
      const config = this.connectors[connectorId];
      const dbId = config?.id || connectorId;

      const result = await query(
        `SELECT
          connector_id,
          last_sync,
          last_success,
          last_error,
          total_imports,
          total_enrichments,
          last_import_count,
          error_count,
          metadata
         FROM connector_status
         WHERE connector_id = $1`,
        [dbId]
      );

      if (result.rows.length === 0) {
        // Initialize if not exists
        await this.initializeConnectorStatus(connectorId);
        return null;
      }

      const row = result.rows[0];
      return {
        last_sync: row.last_sync,
        last_success: row.last_success,
        last_error: row.last_error,
        stats: {
          totalImports: row.total_imports || 0,
          totalEnrichments: row.total_enrichments || 0,
          lastImportCount: row.last_import_count || 0,
          errorCount: row.error_count || 0
        },
        metadata: row.metadata
      };

    } catch (error) {
      logger.error(`[Connector Status] DB error for ${connectorId}:`, error);
      return null;
    }
  }

  /**
   * Get connector status from OpenCTI API
   */
  async getOpenCTIConnectorStatus(connectorOpenCTIId) {
    if (!this.openctiToken) {
      throw new Error('OpenCTI token not configured');
    }

    try {
      const response = await axios({
        method: 'post',
        url: `${this.openctiUrl}/graphql`,
        headers: {
          'Authorization': `Bearer ${this.openctiToken}`,
          'Content-Type': 'application/json'
        },
        data: {
          query: `
            query GetConnector($id: String!) {
              connector(id: $id) {
                id
                name
                active
                connector_type
                connector_scope
                updated_at
                connector_state
              }
            }
          `,
          variables: {
            id: connectorOpenCTIId
          }
        },
        timeout: 10000
      });

      return response.data?.data?.connector || null;

    } catch (error) {
      logger.error(`[OpenCTI API] Error getting connector status:`, error.message);
      return null;
    }
  }

  /**
   * Determine overall connector status
   */
  determineStatus(dbStatus, openctiStatus) {
    // If OpenCTI says it's active, it's running
    if (openctiStatus?.active) {
      return 'running';
    }

    // Check if it has errored recently
    if (dbStatus?.last_error) {
      const errorTime = new Date(dbStatus.last_error);
      const now = new Date();
      const hoursSinceError = (now - errorTime) / (1000 * 60 * 60);

      if (hoursSinceError < 1) {
        return 'error';
      }
    }

    // Check if it's syncing regularly
    if (dbStatus?.last_sync) {
      const lastSync = new Date(dbStatus.last_sync);
      const now = new Date();
      const hoursSinceSync = (now - lastSync) / (1000 * 60 * 60);

      if (hoursSinceSync < 2) {
        return 'healthy';
      } else if (hoursSinceSync < 24) {
        return 'idle';
      } else {
        return 'stale';
      }
    }

    return 'unknown';
  }

  /**
   * Initialize connector status in database
   */
  async initializeConnectorStatus(connectorId) {
    try {
      const config = this.connectors[connectorId];
      const dbId = config?.id || connectorId;

      await query(
        `INSERT INTO connector_status (
          connector_id,
          total_imports,
          total_enrichments,
          error_count
        ) VALUES ($1, 0, 0, 0)
        ON CONFLICT (connector_id) DO NOTHING`,
        [dbId]
      );
    } catch (error) {
      logger.error(`[Connector Status] Error initializing ${connectorId}:`, error);
    }
  }

  /**
   * Trigger connector manually
   */
  async triggerConnector(connectorId, options = {}) {
    const config = this.connectors[connectorId];
    if (!config) {
      throw new Error(`Unknown connector: ${connectorId}`);
    }

    logger.info(`[Connector] Triggering ${connectorId} with options:`, options);

    // For FleetDM-NVD, we can trigger via our API
    if (connectorId === 'fleetdm-nvd') {
      const syncType = options.syncType || 'hourly';

      // Trigger via FleetDM API
      const fleetdmService = require('./fleetdm-hourly.service');
      const result = await fleetdmService.fetchVulnerabilities(true);

      // Log trigger
      await this.logConnectorActivity(connectorId, 'trigger', {
        syncType,
        manual: true,
        result
      });

      return {
        workId: `manual-${Date.now()}`,
        message: `FleetDM ${syncType} sync triggered successfully`
      };
    }

    // For OSV enricher, we trigger via OpenCTI if entity provided
    if (connectorId === 'cve-osv-enricher') {
      if (!options.entityId) {
        throw new Error('Entity ID required for enrichment connector');
      }

      // Trigger enrichment via OpenCTI
      const result = await this.triggerOpenCTIEnrichment(config.id, options.entityId);

      // Log trigger
      await this.logConnectorActivity(connectorId, 'trigger', {
        entityId: options.entityId,
        manual: true
      });

      return {
        workId: result.workId,
        message: `Enrichment triggered for entity ${options.entityId}`
      };
    }

    throw new Error(`Connector ${connectorId} does not support manual triggering`);
  }

  /**
   * Trigger OpenCTI enrichment
   */
  async triggerOpenCTIEnrichment(connectorId, entityId) {
    if (!this.openctiToken) {
      throw new Error('OpenCTI token not configured');
    }

    try {
      const response = await axios({
        method: 'post',
        url: `${this.openctiUrl}/graphql`,
        headers: {
          'Authorization': `Bearer ${this.openctiToken}`,
          'Content-Type': 'application/json'
        },
        data: {
          query: `
            mutation EnrichEntity($connectorId: String!, $entityId: String!) {
              connectorEnrich(connectorId: $connectorId, entityId: $entityId) {
                id
              }
            }
          `,
          variables: {
            connectorId,
            entityId
          }
        },
        timeout: 10000
      });

      return {
        workId: response.data?.data?.connectorEnrich?.id || 'unknown'
      };

    } catch (error) {
      logger.error(`[OpenCTI API] Error triggering enrichment:`, error.message);
      throw new Error(`Failed to trigger enrichment: ${error.message}`);
    }
  }

  /**
   * Get connector logs
   */
  async getConnectorLogs(connectorId, options = {}) {
    const { limit = 100, level } = options;

    try {
      let whereClause = 'WHERE connector_id = $1';
      const params = [connectorId];

      if (level) {
        whereClause += ' AND level = $2';
        params.push(level);
      }

      const result = await query(
        `SELECT
          id,
          connector_id,
          level,
          message,
          details,
          created_at
         FROM connector_logs
         ${whereClause}
         ORDER BY created_at DESC
         LIMIT $${params.length + 1}`,
        [...params, limit]
      );

      return result.rows;

    } catch (error) {
      logger.error(`[Connector Logs] Error getting logs for ${connectorId}:`, error);
      return [];
    }
  }

  /**
   * Get connector statistics
   */
  async getConnectorStats(connectorId, timeRange = '24h') {
    try {
      // Parse time range
      const hours = this.parseTimeRange(timeRange);
      const since = new Date(Date.now() - hours * 60 * 60 * 1000);

      // Get activity stats
      const activityResult = await query(
        `SELECT
          COUNT(*) as total_activities,
          COUNT(CASE WHEN activity_type = 'import' THEN 1 END) as imports,
          COUNT(CASE WHEN activity_type = 'enrichment' THEN 1 END) as enrichments,
          COUNT(CASE WHEN activity_type = 'error' THEN 1 END) as errors,
          SUM((details->>'count')::int) FILTER (WHERE details->>'count' IS NOT NULL) as total_items
         FROM connector_activity
         WHERE connector_id = $1
           AND created_at >= $2`,
        [connectorId, since]
      );

      // Get error logs
      const errorResult = await query(
        `SELECT
          COUNT(*) as error_count,
          array_agg(message ORDER BY created_at DESC) FILTER (WHERE created_at >= $2) as recent_errors
         FROM connector_logs
         WHERE connector_id = $1
           AND level = 'error'
           AND created_at >= $2
         LIMIT 5`,
        [connectorId, since]
      );

      const activity = activityResult.rows[0] || {};
      const errors = errorResult.rows[0] || {};

      return {
        timeRange,
        period: {
          start: since.toISOString(),
          end: new Date().toISOString()
        },
        activities: {
          total: parseInt(activity.total_activities) || 0,
          imports: parseInt(activity.imports) || 0,
          enrichments: parseInt(activity.enrichments) || 0,
          errors: parseInt(activity.errors) || 0,
          items: parseInt(activity.total_items) || 0
        },
        recentErrors: errors.recent_errors || []
      };

    } catch (error) {
      logger.error(`[Connector Stats] Error getting stats for ${connectorId}:`, error);
      return null;
    }
  }

  /**
   * Parse time range string to hours
   */
  parseTimeRange(timeRange) {
    const match = timeRange.match(/^(\d+)([hd])$/);
    if (!match) return 24; // default 24h

    const value = parseInt(match[1]);
    const unit = match[2];

    if (unit === 'h') return value;
    if (unit === 'd') return value * 24;

    return 24;
  }

  /**
   * Get connector work history
   */
  async getConnectorWorks(connectorId, limit = 50) {
    try {
      const result = await query(
        `SELECT
          id,
          connector_id,
          activity_type,
          status,
          details,
          created_at,
          completed_at
         FROM connector_activity
         WHERE connector_id = $1
         ORDER BY created_at DESC
         LIMIT $2`,
        [connectorId, limit]
      );

      return result.rows;

    } catch (error) {
      logger.error(`[Connector Works] Error getting works for ${connectorId}:`, error);
      return [];
    }
  }

  /**
   * Reset connector state
   */
  async resetConnector(connectorId) {
    const config = this.connectors[connectorId];
    if (!config) {
      throw new Error(`Unknown connector: ${connectorId}`);
    }

    try {
      // Reset database state
      await query(
        `UPDATE connector_status
         SET last_error = NULL,
             error_count = 0,
             metadata = '{}'
         WHERE connector_id = $1`,
        [connectorId]
      );

      // Clear cache
      this.statusCache.delete(connectorId);

      // Log reset
      await this.logConnectorActivity(connectorId, 'reset', {
        manual: true
      });

      return {
        message: `Connector ${connectorId} state reset successfully`
      };

    } catch (error) {
      logger.error(`[Connector Reset] Error resetting ${connectorId}:`, error);
      throw error;
    }
  }

  /**
   * Log connector activity
   */
  async logConnectorActivity(connectorId, activityType, details = {}) {
    try {
      await query(
        `INSERT INTO connector_activity (
          connector_id,
          activity_type,
          status,
          details
        ) VALUES ($1, $2, 'completed', $3)`,
        [connectorId, activityType, JSON.stringify(details)]
      );
    } catch (error) {
      logger.error(`[Connector Activity] Error logging activity:`, error);
    }
  }

  /**
   * Update connector sync status
   */
  async updateSyncStatus(connectorId, success, count = 0, error = null) {
    try {
      // Use the connector's id field for DB lookup
      const config = this.connectors[connectorId];
      const dbId = config?.id || connectorId;

      if (success) {
        await query(
          `UPDATE connector_status
           SET last_sync = NOW(),
               last_success = NOW(),
               total_imports = total_imports + $2,
               last_import_count = $2
           WHERE connector_id = $1`,
          [dbId, count]
        );
        logger.info(`[Connector Status] Updated ${dbId}: +${count} imports`);
      } else {
        await query(
          `UPDATE connector_status
           SET last_sync = NOW(),
               last_error = NOW(),
               error_count = error_count + 1
           WHERE connector_id = $1`,
          [dbId]
        );

        // Log error
        await this.logError(dbId, error);
        logger.error(`[Connector Status] Updated ${dbId} with error: ${error}`);
      }

      // Clear cache
      this.statusCache.delete(connectorId);

    } catch (error) {
      logger.error(`[Connector Status] Error updating sync status:`, error);
    }
  }

  /**
   * Log connector error
   */
  async logError(connectorId, errorMessage) {
    try {
      await query(
        `INSERT INTO connector_logs (
          connector_id,
          level,
          message
        ) VALUES ($1, 'error', $2)`,
        [connectorId, errorMessage]
      );
    } catch (error) {
      logger.error(`[Connector Logs] Error logging error:`, error);
    }
  }
}

module.exports = ConnectorStatusService;
