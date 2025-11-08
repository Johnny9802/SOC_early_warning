/**
 * Health Check Routes
 * Centralized health monitoring for all services
 */

const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const { Pool } = require('pg');
const Redis = require('ioredis');
const axios = require('axios');
const config = require('../config/config');
const CVEStore = require('../services/cve.store');
const { DetectionQueue } = require('../services/detection.queue');

// Initialize health check clients
const pgPool = new Pool({
  connectionString: config.database?.url || process.env.DATABASE_URL
});

/**
 * Parse Redis connection details from environment
 */
function getRedisConfig() {
  // Check if REDIS_URL is provided (connection string format)
  const redisUrl = process.env.REDIS_URL;

  if (redisUrl) {
    // Parse redis://[:password@]host[:port]
    try {
      const url = new URL(redisUrl);
      return {
        host: url.hostname || 'redis',
        port: parseInt(url.port || '6379', 10),
        password: url.password || undefined,
        retryStrategy: (times) => {
          const delay = Math.min(times * 50, 2000);
          return delay;
        },
        maxRetriesPerRequest: 3
      };
    } catch (error) {
      logger.error('Failed to parse REDIS_URL:', error.message);
    }
  }

  // Fallback to individual environment variables
  return {
    host: process.env.REDIS_HOST || 'redis',
    port: parseInt(process.env.REDIS_PORT || '6379', 10),
    password: process.env.REDIS_PASSWORD || undefined,
    retryStrategy: (times) => {
      const delay = Math.min(times * 50, 2000);
      return delay;
    },
    maxRetriesPerRequest: 3
  };
}

// Use parsed Redis configuration
const redis = new Redis(getRedisConfig());

/**
 * @swagger
 * /api/health:
 *   get:
 *     summary: Overall system health status
 *     description: Returns comprehensive health status of all CTI Platform services
 *     tags: [Health]
 *     responses:
 *       200:
 *         description: System is healthy or degraded
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 status:
 *                   type: string
 *                   enum: [healthy, degraded, critical]
 *                 timestamp:
 *                   type: string
 *                   format: date-time
 *                 uptime:
 *                   type: number
 *                   description: Server uptime in seconds
 *                 response_time_ms:
 *                   type: number
 *                 services:
 *                   type: object
 *                   properties:
 *                     postgresql:
 *                       type: object
 *                     redis:
 *                       type: object
 *                     elasticsearch:
 *                       type: object
 *                     opencti:
 *                       type: object
 *                     cve_store:
 *                       type: object
 *                     detection_queue:
 *                       type: object
 *       503:
 *         description: System is in critical state
 */
router.get('/', async (req, res) => {
  const startTime = Date.now();

  const health = {
    status: 'healthy',
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
    services: {}
  };

  // Check all services in parallel
  const checks = await Promise.allSettled([
    checkPostgreSQL(),
    checkRedis(),
    checkElasticsearch(),
    checkOpenCTI(),
    checkCVEStore(),
    checkDetectionQueue()
  ]);

  health.services.postgresql = checks[0].status === 'fulfilled' ? checks[0].value : { status: 'unhealthy', error: checks[0].reason?.message };
  health.services.redis = checks[1].status === 'fulfilled' ? checks[1].value : { status: 'unhealthy', error: checks[1].reason?.message };
  health.services.elasticsearch = checks[2].status === 'fulfilled' ? checks[2].value : { status: 'unhealthy', error: checks[2].reason?.message };
  health.services.opencti = checks[3].status === 'fulfilled' ? checks[3].value : { status: 'unhealthy', error: checks[3].reason?.message };
  health.services.cve_store = checks[4].status === 'fulfilled' ? checks[4].value : { status: 'unhealthy', error: checks[4].reason?.message };
  health.services.detection_queue = checks[5].status === 'fulfilled' ? checks[5].value : { status: 'unhealthy', error: checks[5].reason?.message };

  // Determine overall status
  const unhealthyServices = Object.values(health.services).filter(s => s.status === 'unhealthy');
  if (unhealthyServices.length > 0) {
    health.status = unhealthyServices.length >= 3 ? 'critical' : 'degraded';
  }

  health.response_time_ms = Date.now() - startTime;

  const statusCode = health.status === 'healthy' ? 200 : health.status === 'degraded' ? 200 : 503;

  res.status(statusCode).json(health);
});

/**
 * GET /api/health/postgresql
 * PostgreSQL health check
 */
router.get('/postgresql', async (req, res) => {
  try {
    const result = await checkPostgreSQL();
    res.json({ success: true, ...result });
  } catch (error) {
    res.status(503).json({
      success: false,
      status: 'unhealthy',
      error: error.message
    });
  }
});

/**
 * GET /api/health/redis
 * Redis health check
 */
router.get('/redis', async (req, res) => {
  try {
    const result = await checkRedis();
    res.json({ success: true, ...result });
  } catch (error) {
    res.status(503).json({
      success: false,
      status: 'unhealthy',
      error: error.message
    });
  }
});

/**
 * GET /api/health/elasticsearch
 * Elasticsearch health check
 */
router.get('/elasticsearch', async (req, res) => {
  try {
    const result = await checkElasticsearch();
    res.json({ success: true, ...result });
  } catch (error) {
    res.status(503).json({
      success: false,
      status: 'unhealthy',
      error: error.message
    });
  }
});

/**
 * GET /api/health/opencti
 * OpenCTI health check
 */
router.get('/opencti', async (req, res) => {
  try {
    const result = await checkOpenCTI();
    res.json({ success: true, ...result });
  } catch (error) {
    res.status(503).json({
      success: false,
      status: 'unhealthy',
      error: error.message
    });
  }
});

/**
 * GET /api/health/cve-store
 * CVE Store health check
 */
router.get('/cve-store', async (req, res) => {
  try {
    const result = await checkCVEStore();
    res.json({ success: true, ...result });
  } catch (error) {
    res.status(503).json({
      success: false,
      status: 'unhealthy',
      error: error.message
    });
  }
});

/**
 * GET /api/health/detection-queue
 * Detection Queue health check
 */
router.get('/detection-queue', async (req, res) => {
  try {
    const result = await checkDetectionQueue();
    res.json({ success: true, ...result });
  } catch (error) {
    res.status(503).json({
      success: false,
      status: 'unhealthy',
      error: error.message
    });
  }
});

/**
 * GET /api/health/detailed
 * Detailed health information including metrics
 */
router.get('/detailed', async (req, res) => {
  const startTime = Date.now();

  try {
    const [
      pgHealth,
      redisHealth,
      esHealth,
      openctiHealth,
      cveHealth,
      queueHealth,
      queueMetrics
    ] = await Promise.allSettled([
      checkPostgreSQL(),
      checkRedis(),
      checkElasticsearch(),
      checkOpenCTI(),
      checkCVEStore(),
      checkDetectionQueue(),
      getDetectionQueueMetrics()
    ]);

    const health = {
      status: 'healthy',
      timestamp: new Date().toISOString(),
      uptime: process.uptime(),
      memory: process.memoryUsage(),
      response_time_ms: Date.now() - startTime,
      services: {
        postgresql: pgHealth.status === 'fulfilled' ? pgHealth.value : { status: 'unhealthy' },
        redis: redisHealth.status === 'fulfilled' ? redisHealth.value : { status: 'unhealthy' },
        elasticsearch: esHealth.status === 'fulfilled' ? esHealth.value : { status: 'unhealthy' },
        opencti: openctiHealth.status === 'fulfilled' ? openctiHealth.value : { status: 'unhealthy' },
        cve_store: cveHealth.status === 'fulfilled' ? cveHealth.value : { status: 'unhealthy' },
        detection_queue: queueHealth.status === 'fulfilled' ? queueHealth.value : { status: 'unhealthy' }
      },
      metrics: {
        detection_queue: queueMetrics.status === 'fulfilled' ? queueMetrics.value : null
      }
    };

    res.json(health);
  } catch (error) {
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

// ===== Health Check Functions =====

async function checkPostgreSQL() {
  const startTime = Date.now();
  try {
    const result = await pgPool.query('SELECT NOW()');
    return {
      status: 'healthy',
      response_time_ms: Date.now() - startTime,
      timestamp: result.rows[0].now
    };
  } catch (error) {
    return {
      status: 'unhealthy',
      error: error.message,
      response_time_ms: Date.now() - startTime
    };
  }
}

async function checkRedis() {
  const startTime = Date.now();
  try {
    await redis.ping();
    const info = await redis.info('server');
    const version = info.match(/redis_version:([^\r\n]+)/)?.[1];

    return {
      status: 'healthy',
      response_time_ms: Date.now() - startTime,
      version
    };
  } catch (error) {
    return {
      status: 'unhealthy',
      error: error.message,
      response_time_ms: Date.now() - startTime
    };
  }
}

async function checkElasticsearch() {
  const startTime = Date.now();
  try {
    const esUrl = config.elasticsearch?.url || process.env.ELASTICSEARCH_URL || 'http://elasticsearch:9200';
    const response = await axios.get(`${esUrl}/_cluster/health`, { timeout: 5000 });

    return {
      status: 'healthy',
      response_time_ms: Date.now() - startTime,
      cluster_status: response.data.status,
      cluster_name: response.data.cluster_name
    };
  } catch (error) {
    return {
      status: 'unhealthy',
      error: error.message,
      response_time_ms: Date.now() - startTime
    };
  }
}

async function checkOpenCTI() {
  const startTime = Date.now();
  try {
    const openctiUrl = config.apis.openCTI?.url || process.env.OPENCTI_URL || 'http://opencti:8080';
    const response = await axios.get(`${openctiUrl}/health`, {
      timeout: 5000,
      validateStatus: () => true // Don't throw on any status
    });

    const isHealthy = response.status === 200;

    return {
      status: isHealthy ? 'healthy' : 'unhealthy',
      response_time_ms: Date.now() - startTime,
      http_status: response.status
    };
  } catch (error) {
    return {
      status: 'unhealthy',
      error: error.message,
      response_time_ms: Date.now() - startTime
    };
  }
}

async function checkCVEStore() {
  const startTime = Date.now();
  try {
    const cveStore = CVEStore.getInstance();
    const health = await cveStore.healthCheck();

    return {
      ...health,
      response_time_ms: Date.now() - startTime
    };
  } catch (error) {
    return {
      status: 'unhealthy',
      error: error.message,
      response_time_ms: Date.now() - startTime
    };
  }
}

async function checkDetectionQueue() {
  const startTime = Date.now();
  try {
    const queue = DetectionQueue.getInstance();
    const metrics = await queue.getMetrics();

    return {
      status: 'healthy',
      response_time_ms: Date.now() - startTime,
      jobs: {
        active: metrics.active,
        waiting: metrics.waiting,
        failed: metrics.failed
      }
    };
  } catch (error) {
    return {
      status: 'unhealthy',
      error: error.message,
      response_time_ms: Date.now() - startTime
    };
  }
}

async function getDetectionQueueMetrics() {
  const queue = DetectionQueue.getInstance();
  return await queue.getMetrics();
}

module.exports = router;
