/**
 * Data Ingestion Routes
 * API endpoints for EPSS-Plus data population
 */

const express = require('express');
const router = express.Router();
const dataIngestionService = require('../services/epssplus/dataIngestion');
const logger = require('../utils/logger');

/**
 * POST /api/data-ingestion/epss
 * Ingest EPSS scores from FIRST.org
 */
router.post('/epss', async (req, res) => {
  try {
    const { fullSync = false } = req.body;

    logger.info(`📥 [API] EPSS ingestion requested (fullSync: ${fullSync})`);

    const result = await dataIngestionService.ingestEPSSScores(fullSync);

    res.json({
      success: true,
      message: 'EPSS ingestion completed',
      data: result
    });
  } catch (error) {
    logger.error('❌ [API] EPSS ingestion failed:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/data-ingestion/kev
 * Ingest CISA KEV flags
 */
router.post('/kev', async (req, res) => {
  try {
    logger.info('📥 [API] KEV ingestion requested');

    const result = await dataIngestionService.ingestKEVFlags();

    res.json({
      success: true,
      message: 'KEV ingestion completed',
      data: result
    });
  } catch (error) {
    logger.error('❌ [API] KEV ingestion failed:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/data-ingestion/metasploit
 * Detect Metasploit modules
 */
router.post('/metasploit', async (req, res) => {
  try {
    logger.info('📥 [API] Metasploit ingestion requested');

    const result = await dataIngestionService.ingestMetasploitModules();

    res.json({
      success: true,
      message: 'Metasploit ingestion completed',
      data: result
    });
  } catch (error) {
    logger.error('❌ [API] Metasploit ingestion failed:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/data-ingestion/threat-actors
 * Ingest threat actor intelligence from MITRE ATT&CK
 */
router.post('/threat-actors', async (req, res) => {
  try {
    logger.info('📥 [API] Threat actor ingestion requested');

    const result = await dataIngestionService.ingestThreatActors();

    res.json({
      success: true,
      message: 'Threat actor ingestion completed',
      data: result
    });
  } catch (error) {
    logger.error('❌ [API] Threat actor ingestion failed:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/data-ingestion/full-sync
 * Run full data sync (all sources)
 */
router.post('/full-sync', async (req, res) => {
  try {
    const options = req.body || {};

    logger.info('📥 [API] Full data sync requested');

    // Run sync asynchronously to avoid timeout
    // Return immediately with job started status
    res.json({
      success: true,
      message: 'Full data sync started',
      status: 'running'
    });

    // Run sync in background
    dataIngestionService.runFullSync(options)
      .then(result => {
        logger.info('✅ [API] Full sync completed:', result);
      })
      .catch(error => {
        logger.error('❌ [API] Full sync failed:', error);
      });

  } catch (error) {
    logger.error('❌ [API] Full sync startup failed:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/data-ingestion/status
 * Get status of all data sources
 */
router.get('/status', async (req, res) => {
  try {
    const statuses = await dataIngestionService.getDataSourceStatuses();

    res.json({
      success: true,
      data: statuses
    });
  } catch (error) {
    logger.error('❌ [API] Failed to get data source statuses:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

module.exports = router;
