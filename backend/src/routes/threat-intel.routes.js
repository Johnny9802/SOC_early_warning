/**
 * Threat Intelligence Routes
 *
 * Exposes OpenCTI Stream data for real-time threat intelligence visualization
 */

const express = require('express');
const router = express.Router();
const openCTIStream = require('../services/opencti-stream.service');
const logger = require('../utils/logger');

/**
 * GET /api/threat-intel/feed
 * Get comprehensive threat intelligence feed
 */
router.get('/feed', async (req, res) => {
  try {
    logger.info('[API] Threat intelligence feed requested');

    const feed = await openCTIStream.getThreatIntelligenceFeed();

    if (!feed.success) {
      return res.status(500).json({
        success: false,
        error: feed.error,
        message: 'Failed to fetch threat intelligence feed'
      });
    }

    res.json(feed);
  } catch (error) {
    logger.error('[API] Threat intelligence feed error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/threat-intel/threat-actors
 * Get recent threat actors
 */
router.get('/threat-actors', async (req, res) => {
  try {
    const limit = parseInt(req.query.limit) || 20;
    logger.info(`[API] Threat actors requested (limit: ${limit})`);

    const threatActors = await openCTIStream.getRecentThreatActors(limit);

    res.json({
      success: true,
      data: threatActors,
      count: threatActors.length
    });
  } catch (error) {
    logger.error('[API] Threat actors error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/threat-intel/malware
 * Get recent malware
 */
router.get('/malware', async (req, res) => {
  try {
    const limit = parseInt(req.query.limit) || 20;
    logger.info(`[API] Malware requested (limit: ${limit})`);

    const malware = await openCTIStream.getRecentMalware(limit);

    res.json({
      success: true,
      data: malware,
      count: malware.length
    });
  } catch (error) {
    logger.error('[API] Malware error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/threat-intel/indicators
 * Get recent indicators (IoCs)
 */
router.get('/indicators', async (req, res) => {
  try {
    const limit = parseInt(req.query.limit) || 50;
    logger.info(`[API] Indicators requested (limit: ${limit})`);

    const indicators = await openCTIStream.getRecentIndicators(limit);

    res.json({
      success: true,
      data: indicators,
      count: indicators.length
    });
  } catch (error) {
    logger.error('[API] Indicators error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/threat-intel/attack-patterns
 * Get recent attack patterns
 */
router.get('/attack-patterns', async (req, res) => {
  try {
    const limit = parseInt(req.query.limit) || 20;
    logger.info(`[API] Attack patterns requested (limit: ${limit})`);

    const patterns = await openCTIStream.getRecentAttackPatterns(limit);

    res.json({
      success: true,
      data: patterns,
      count: patterns.length
    });
  } catch (error) {
    logger.error('[API] Attack patterns error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/threat-intel/stats
 * Get stream statistics
 */
router.get('/stats', async (req, res) => {
  try {
    logger.info('[API] Stream stats requested');

    const stats = await openCTIStream.getStreamStats();

    res.json(stats);
  } catch (error) {
    logger.error('[API] Stream stats error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/threat-intel/refresh
 * Force refresh cache
 */
router.post('/refresh', async (req, res) => {
  try {
    logger.info('[API] Cache refresh requested');

    openCTIStream.clearCache();

    const feed = await openCTIStream.getThreatIntelligenceFeed();

    res.json({
      success: true,
      message: 'Cache refreshed successfully',
      data: feed
    });
  } catch (error) {
    logger.error('[API] Cache refresh error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

module.exports = router;
