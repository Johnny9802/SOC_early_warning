/**
 * Rate Limit Management Routes
 * Admin endpoints for monitoring and managing rate limits
 */

const express = require('express');
const router = express.Router();
const { getInstance } = require('../utils/redis-rate-limiter');
const logger = require('../utils/logger');

/**
 * @swagger
 * /api/rate-limit/stats:
 *   get:
 *     summary: Get rate limit statistics
 *     description: Returns statistics for all rate limit tiers
 *     tags: [Rate Limit]
 *     responses:
 *       200:
 *         description: Rate limit statistics
 */
router.get('/stats', async (req, res) => {
  try {
    const rateLimiter = getInstance();
    const stats = await rateLimiter.getStats();

    res.json({
      success: true,
      timestamp: new Date().toISOString(),
      stats
    });
  } catch (error) {
    logger.error('Failed to get rate limit stats:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to retrieve rate limit statistics'
    });
  }
});

/**
 * @swagger
 * /api/rate-limit/status/{identifier}:
 *   get:
 *     summary: Get rate limit status for identifier
 *     description: Check current rate limit status for an IP or user
 *     tags: [Rate Limit]
 *     parameters:
 *       - in: path
 *         name: identifier
 *         required: true
 *         schema:
 *           type: string
 *         description: IP address or user ID
 *       - in: query
 *         name: tier
 *         schema:
 *           type: string
 *           enum: [health, analytics, general, strict, external_api]
 *         description: Rate limit tier
 *     responses:
 *       200:
 *         description: Rate limit status
 */
router.get('/status/:identifier', async (req, res) => {
  try {
    const { identifier } = req.params;
    const { tier = 'general' } = req.query;

    const rateLimiter = getInstance();
    const status = await rateLimiter.getStatus(identifier, tier);

    res.json({
      success: true,
      identifier,
      tier,
      status
    });
  } catch (error) {
    logger.error('Failed to get rate limit status:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to retrieve rate limit status'
    });
  }
});

/**
 * @swagger
 * /api/rate-limit/reset/{identifier}:
 *   post:
 *     summary: Reset rate limit for identifier
 *     description: Clear rate limit for an IP or user (admin only)
 *     tags: [Rate Limit]
 *     parameters:
 *       - in: path
 *         name: identifier
 *         required: true
 *         schema:
 *           type: string
 *         description: IP address or user ID
 *       - in: query
 *         name: tier
 *         schema:
 *           type: string
 *           enum: [health, analytics, general, strict, external_api]
 *         description: Rate limit tier
 *     responses:
 *       200:
 *         description: Rate limit reset successfully
 */
router.post('/reset/:identifier', async (req, res) => {
  try {
    const { identifier } = req.params;
    const { tier = 'general' } = req.query;

    // Admin authentication required for rate limit reset
    if (!req.user?.isAdmin) {
      logger.warn(`Unauthorized rate limit reset attempt for ${identifier}`);
      return res.status(403).json({
        success: false,
        error: 'Forbidden: Admin privileges required'
      });
    }

    const rateLimiter = getInstance();
    await rateLimiter.reset(identifier, tier);

    logger.info(`✅ Rate limit reset for ${identifier} on tier ${tier} by admin`);

    res.json({
      success: true,
      message: `Rate limit reset for ${identifier} on tier ${tier}`
    });
  } catch (error) {
    logger.error('Failed to reset rate limit:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to reset rate limit'
    });
  }
});

/**
 * @swagger
 * /api/rate-limit/cleanup:
 *   post:
 *     summary: Cleanup expired rate limit keys
 *     description: Manually trigger cleanup of expired keys (admin only)
 *     tags: [Rate Limit]
 *     responses:
 *       200:
 *         description: Cleanup completed
 */
router.post('/cleanup', async (req, res) => {
  try {
    // Admin authentication required for cleanup operation
    if (!req.user?.isAdmin) {
      logger.warn('Unauthorized rate limit cleanup attempt');
      return res.status(403).json({
        success: false,
        error: 'Forbidden: Admin privileges required'
      });
    }

    const rateLimiter = getInstance();
    await rateLimiter.cleanup();

    res.json({
      success: true,
      message: 'Rate limit cleanup completed'
    });
  } catch (error) {
    logger.error('Failed to cleanup rate limits:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to cleanup rate limits'
    });
  }
});

module.exports = router;
