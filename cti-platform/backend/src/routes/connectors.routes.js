/**
 * OpenCTI Connectors Management API Routes
 *
 * Endpoints:
 * - GET /status - Get all connectors status
 * - GET /:connectorId/status - Get specific connector status
 * - POST /:connectorId/trigger - Manually trigger connector
 * - GET /:connectorId/logs - Get connector logs
 * - GET /:connectorId/stats - Get connector statistics
 */

const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const { query } = require('../database/postgres');

// Import connector services
const ConnectorStatusService = require('../services/connector-status.service');
const connectorStatus = new ConnectorStatusService();

/**
 * GET /status
 * Get status of all OpenCTI connectors
 */
router.get('/status', async (req, res) => {
  try {
    logger.info('[Connectors API] Getting all connectors status');

    const status = await connectorStatus.getAllStatus();

    return res.json({
      success: true,
      timestamp: new Date().toISOString(),
      connectors: status
    });

  } catch (error) {
    logger.error('[Connectors API] Error getting status:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /:connectorId/status
 * Get status of specific connector
 */
router.get('/:connectorId/status', async (req, res) => {
  try {
    const { connectorId } = req.params;
    logger.info(`[Connectors API] Getting status for: ${connectorId}`);

    const status = await connectorStatus.getConnectorStatus(connectorId);

    if (!status) {
      return res.status(404).json({
        success: false,
        error: 'Connector not found'
      });
    }

    return res.json({
      success: true,
      connector: status
    });

  } catch (error) {
    logger.error('[Connectors API] Error getting connector status:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /:connectorId/trigger
 * Manually trigger connector execution
 */
router.post('/:connectorId/trigger', async (req, res) => {
  try {
    const { connectorId } = req.params;
    const { options = {} } = req.body;

    logger.info(`[Connectors API] Triggering connector: ${connectorId}`);

    const result = await connectorStatus.triggerConnector(connectorId, options);

    return res.json({
      success: true,
      connector: connectorId,
      triggered: true,
      workId: result.workId,
      message: result.message
    });

  } catch (error) {
    logger.error('[Connectors API] Error triggering connector:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /:connectorId/logs
 * Get connector execution logs
 */
router.get('/:connectorId/logs', async (req, res) => {
  try {
    const { connectorId } = req.params;
    const { limit = 100, level } = req.query;

    logger.info(`[Connectors API] Getting logs for: ${connectorId}`);

    const logs = await connectorStatus.getConnectorLogs(connectorId, {
      limit: parseInt(limit),
      level
    });

    return res.json({
      success: true,
      connector: connectorId,
      logs: logs,
      total: logs.length
    });

  } catch (error) {
    logger.error('[Connectors API] Error getting logs:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /:connectorId/stats
 * Get connector statistics
 */
router.get('/:connectorId/stats', async (req, res) => {
  try {
    const { connectorId } = req.params;
    const { timeRange = '24h' } = req.query;

    logger.info(`[Connectors API] Getting stats for: ${connectorId}`);

    const stats = await connectorStatus.getConnectorStats(connectorId, timeRange);

    return res.json({
      success: true,
      connector: connectorId,
      timeRange: timeRange,
      stats: stats
    });

  } catch (error) {
    logger.error('[Connectors API] Error getting stats:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /:connectorId/works
 * Get connector work history
 */
router.get('/:connectorId/works', async (req, res) => {
  try {
    const { connectorId } = req.params;
    const { limit = 50 } = req.query;

    logger.info(`[Connectors API] Getting work history for: ${connectorId}`);

    const works = await connectorStatus.getConnectorWorks(connectorId, parseInt(limit));

    return res.json({
      success: true,
      connector: connectorId,
      works: works,
      total: works.length
    });

  } catch (error) {
    logger.error('[Connectors API] Error getting works:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /:connectorId/reset
 * Reset connector state
 */
router.post('/:connectorId/reset', async (req, res) => {
  try {
    const { connectorId } = req.params;

    logger.info(`[Connectors API] Resetting connector: ${connectorId}`);

    const result = await connectorStatus.resetConnector(connectorId);

    return res.json({
      success: true,
      connector: connectorId,
      reset: true,
      message: result.message
    });

  } catch (error) {
    logger.error('[Connectors API] Error resetting connector:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

module.exports = router;
