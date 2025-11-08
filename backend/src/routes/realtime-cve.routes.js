/**
 * Real-time CVE Enrichment Routes
 */

const express = require('express');
const router = express.Router();
const realtimeEnrichment = require('../services/realtime-enrichment.service');
const logger = require('../utils/logger');

/**
 * GET /api/realtime-cve/:cveId
 * Get CVE with real-time enrichment (auto-fetch if not in DB)
 */
router.get('/:cveId', async (req, res) => {
  try {
    const { cveId } = req.params;

    logger.info(`[API] Real-time CVE request: ${cveId}`);

    const result = await realtimeEnrichment.getOrEnrichCVE(cveId);

    return res.json(result);
  } catch (error) {
    logger.error('[API] Real-time CVE error:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/realtime-cve/:cveId/enrich
 * Force real-time enrichment (bypass cache)
 */
router.post('/:cveId/enrich', async (req, res) => {
  try {
    const { cveId } = req.params;

    logger.info(`[API] Force real-time enrichment: ${cveId}`);

    const result = await realtimeEnrichment.enrichCVERealtime(cveId);

    return res.json(result);
  } catch (error) {
    logger.error('[API] Real-time enrichment error:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

module.exports = router;
