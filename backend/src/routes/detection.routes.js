/**
 * Detection API Routes
 * Asynchronous detection jobs using BullMQ
 */

const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const { DetectionQueue } = require('../services/detection.queue');

const detectionQueue = DetectionQueue.getInstance();

/**
 * Auto-detect indicator type based on pattern matching
 * @param {string} indicator - The indicator to classify
 * @returns {string} - Detected type: 'ip', 'domain', 'hash', 'url', or 'ioc'
 */
function detectIndicatorType(indicator) {
  const trimmed = indicator.trim();

  // IP address (IPv4)
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(trimmed)) {
    return 'ip';
  }

  // Domain (basic pattern)
  if (/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(trimmed)) {
    return 'domain';
  }

  // MD5 hash (32 hex chars)
  if (/^[a-f0-9]{32}$/i.test(trimmed)) {
    return 'hash';
  }

  // SHA1 hash (40 hex chars)
  if (/^[a-f0-9]{40}$/i.test(trimmed)) {
    return 'hash';
  }

  // SHA256 hash (64 hex chars)
  if (/^[a-f0-9]{64}$/i.test(trimmed)) {
    return 'hash';
  }

  // URL (starts with http/https)
  if (/^https?:\/\//i.test(trimmed)) {
    return 'url';
  }

  // Default to IOC
  return 'ioc';
}

/**
 * POST /api/detection/run
 * Submit a new detection job
 * Body: { country (optional), indicators: [...], type: 'ioc', metadata: {...} }
 */
router.post('/run', async (req, res) => {
  try {
    const { country, indicators, type = 'ioc', metadata = {} } = req.body;

    if (!indicators || !Array.isArray(indicators) || indicators.length === 0) {
      return res.status(400).json({
        success: false,
        error: 'indicators array is required and must not be empty'
      });
    }

    if (indicators.length > 1000) {
      return res.status(400).json({
        success: false,
        error: 'Maximum 1000 indicators per job'
      });
    }

    // Validate indicator type
    const validTypes = ['ioc', 'ip', 'domain', 'hash', 'url', 'all'];
    if (!validTypes.includes(type)) {
      return res.status(400).json({
        success: false,
        error: `Invalid type. Must be one of: ${validTypes.join(', ')}`
      });
    }

    // Handle 'all' type with auto-detection
    if (type === 'all') {
      logger.info('[Detection API] Auto-detecting indicator types...');

      // Categorize each indicator
      const categorized = indicators.map(indicator => {
        const detectedType = detectIndicatorType(indicator);
        logger.info(`  - "${indicator}" -> ${detectedType}`);
        return {
          value: indicator,
          type: detectedType
        };
      });

      // Get unique types found
      const typesFound = [...new Set(categorized.map(i => i.type))];

      logger.info(`[Detection API] Auto-detection complete:`);
      logger.info(`  - Total indicators: ${categorized.length}`);
      logger.info(`  - Types found: ${typesFound.join(', ')}`);

      // Queue job with mixed types
      const job = await detectionQueue.addDetectionJob({
        country,
        indicators: categorized,
        type: 'all',
        metadata: {
          ...metadata,
          autoDetected: true,
          originalCount: indicators.length,
          typesFound
        }
      });

      // Return job details
      return res.status(202).json({
        success: true,
        message: 'Mixed indicator scan queued successfully',
        job: {
          id: job.id,
          status: 'queued',
          total_indicators: categorized.length,
          type: 'all',
          types_detected: typesFound,
          country: country?.toUpperCase() || 'GLOBAL'
        },
        status_url: `/api/detection/status/${job.id}`
      });
    }

    // Queue the detection job (for non-'all' types)
    const job = await detectionQueue.addDetectionJob({
      country,
      indicators,
      type,
      metadata
    });

    res.status(202).json({
      success: true,
      message: 'Detection job queued successfully',
      job: {
        id: job.id,
        status: 'queued',
        total_indicators: indicators.length,
        type,
        country: country?.toUpperCase() || 'GLOBAL'
      },
      status_url: `/api/detection/status/${job.id}`
    });
  } catch (error) {
    logger.error('POST /run error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/detection/status/:jobId
 * Get status of a detection job
 */
router.get('/status/:jobId', async (req, res) => {
  try {
    const { jobId } = req.params;

    const status = await detectionQueue.getJobStatus(jobId);

    if (!status.exists) {
      return res.status(404).json({
        success: false,
        error: 'Job not found'
      });
    }

    res.json({
      success: true,
      job: status
    });
  } catch (error) {
    logger.error('GET /status error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/detection/jobs
 * Get list of jobs by state
 * Query params: state (active, waiting, completed, failed), start, end
 */
router.get('/jobs', async (req, res) => {
  try {
    const { state = 'active', start = 0, end = 10 } = req.query;

    const validStates = ['active', 'waiting', 'completed', 'failed', 'delayed'];
    if (!validStates.includes(state)) {
      return res.status(400).json({
        success: false,
        error: `Invalid state. Must be one of: ${validStates.join(', ')}`
      });
    }

    const jobs = await detectionQueue.getJobsByState(
      state,
      parseInt(start, 10),
      parseInt(end, 10)
    );

    res.json({
      success: true,
      state,
      count: jobs.length,
      jobs
    });
  } catch (error) {
    logger.error('GET /jobs error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/detection/metrics
 * Get queue metrics
 */
router.get('/metrics', async (req, res) => {
  try {
    const metrics = await detectionQueue.getMetrics();

    res.json({
      success: true,
      metrics
    });
  } catch (error) {
    logger.error('GET /metrics error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/detection/clean
 * Clean old completed/failed jobs
 * Body: { grace (optional, default: 3600000 ms) }
 */
router.post('/clean', async (req, res) => {
  try {
    const { grace = 3600000 } = req.body;

    await detectionQueue.cleanQueue(parseInt(grace, 10));

    res.json({
      success: true,
      message: 'Queue cleaned successfully'
    });
  } catch (error) {
    logger.error('POST /clean error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/detection/pause
 * Pause the queue
 */
router.post('/pause', async (req, res) => {
  try {
    await detectionQueue.pause();

    res.json({
      success: true,
      message: 'Queue paused'
    });
  } catch (error) {
    logger.error('POST /pause error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/detection/resume
 * Resume the queue
 */
router.post('/resume', async (req, res) => {
  try {
    await detectionQueue.resume();

    res.json({
      success: true,
      message: 'Queue resumed'
    });
  } catch (error) {
    logger.error('POST /resume error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

module.exports = router;
