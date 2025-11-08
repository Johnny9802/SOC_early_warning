/**
 * Prometheus Metrics Routes
 *
 * Exposes application metrics in Prometheus format for monitoring and alerting.
 *
 * Day 4 Performance Monitoring:
 * - PostgreSQL connection pool metrics
 * - Redis cache performance metrics
 * - HTTP request duration histograms
 * - Application-level custom metrics
 *
 * @module routes/metrics
 */

const express = require('express');
const promClient = require('prom-client');
const logger = require('../utils/logger');
const { getPoolStats } = require('../database/postgres');
const cacheService = require('../services/cache.service');

const router = express.Router();

// =====================================================
// PROMETHEUS REGISTRY
// =====================================================

/**
 * Create a new Prometheus registry
 * Using a separate registry to avoid conflicts
 */
const register = new promClient.Registry();

// Add default metrics (CPU, memory, event loop lag, etc.)
promClient.collectDefaultMetrics({
  register,
  prefix: 'cti_platform_',
  gcDurationBuckets: [0.001, 0.01, 0.1, 1, 2, 5]
});

// =====================================================
// CUSTOM METRICS - POSTGRESQL
// =====================================================

/**
 * PostgreSQL Connection Pool Metrics
 */
const pgPoolTotalConnections = new promClient.Gauge({
  name: 'cti_platform_pg_pool_total_connections',
  help: 'Total number of connections in the PostgreSQL pool',
  registers: [register]
});

const pgPoolIdleConnections = new promClient.Gauge({
  name: 'cti_platform_pg_pool_idle_connections',
  help: 'Number of idle connections in the PostgreSQL pool',
  registers: [register]
});

const pgPoolActiveConnections = new promClient.Gauge({
  name: 'cti_platform_pg_pool_active_connections',
  help: 'Number of active connections in the PostgreSQL pool',
  registers: [register]
});

const pgPoolWaitingClients = new promClient.Gauge({
  name: 'cti_platform_pg_pool_waiting_clients',
  help: 'Number of clients waiting for a connection from the pool',
  registers: [register]
});

const pgPoolConnectCount = new promClient.Counter({
  name: 'cti_platform_pg_pool_connect_total',
  help: 'Total number of connections created',
  registers: [register]
});

const pgPoolAcquireCount = new promClient.Counter({
  name: 'cti_platform_pg_pool_acquire_total',
  help: 'Total number of connection acquisitions',
  registers: [register]
});

const pgPoolErrorCount = new promClient.Counter({
  name: 'cti_platform_pg_pool_error_total',
  help: 'Total number of pool errors',
  registers: [register]
});

const pgPoolPressureWarnings = new promClient.Counter({
  name: 'cti_platform_pg_pool_pressure_warnings_total',
  help: 'Total number of pool pressure warnings (>80% capacity)',
  registers: [register]
});

const pgPoolUsagePercent = new promClient.Gauge({
  name: 'cti_platform_pg_pool_usage_percent',
  help: 'PostgreSQL pool usage percentage',
  registers: [register]
});

// =====================================================
// CUSTOM METRICS - REDIS CACHE
// =====================================================

/**
 * Redis Cache Performance Metrics
 */
const cacheHits = new promClient.Counter({
  name: 'cti_platform_cache_hits_total',
  help: 'Total number of cache hits',
  registers: [register]
});

const cacheMisses = new promClient.Counter({
  name: 'cti_platform_cache_misses_total',
  help: 'Total number of cache misses',
  registers: [register]
});

const cacheSets = new promClient.Counter({
  name: 'cti_platform_cache_sets_total',
  help: 'Total number of cache set operations',
  registers: [register]
});

const cacheDeletes = new promClient.Counter({
  name: 'cti_platform_cache_deletes_total',
  help: 'Total number of cache delete operations',
  registers: [register]
});

const cacheErrors = new promClient.Counter({
  name: 'cti_platform_cache_errors_total',
  help: 'Total number of cache errors',
  registers: [register]
});

const cacheHitRatio = new promClient.Gauge({
  name: 'cti_platform_cache_hit_ratio',
  help: 'Cache hit ratio (percentage)',
  registers: [register]
});

const cacheConnected = new promClient.Gauge({
  name: 'cti_platform_cache_connected',
  help: 'Redis cache connection status (1 = connected, 0 = disconnected)',
  registers: [register]
});

// =====================================================
// CUSTOM METRICS - HTTP REQUESTS
// =====================================================

/**
 * HTTP Request Duration Histogram
 */
const httpRequestDuration = new promClient.Histogram({
  name: 'cti_platform_http_request_duration_seconds',
  help: 'Duration of HTTP requests in seconds',
  labelNames: ['method', 'route', 'status_code'],
  buckets: [0.01, 0.05, 0.1, 0.5, 1, 2, 5, 10],
  registers: [register]
});

/**
 * HTTP Request Total Counter
 */
const httpRequestTotal = new promClient.Counter({
  name: 'cti_platform_http_requests_total',
  help: 'Total number of HTTP requests',
  labelNames: ['method', 'route', 'status_code'],
  registers: [register]
});

// =====================================================
// METRICS UPDATE FUNCTION
// =====================================================

/**
 * Update PostgreSQL metrics from pool statistics
 */
function updatePostgresMetrics() {
  try {
    const stats = getPoolStats();

    pgPoolTotalConnections.set(stats.totalConnections);
    pgPoolIdleConnections.set(stats.idleConnections);
    pgPoolActiveConnections.set(stats.activeConnections);
    pgPoolWaitingClients.set(stats.waitingClients);

    // Update counters (set to current cumulative value)
    pgPoolConnectCount.inc(Math.max(0, stats.stats.connectCount - (pgPoolConnectCount._getValue() || 0)));
    pgPoolAcquireCount.inc(Math.max(0, stats.stats.acquireCount - (pgPoolAcquireCount._getValue() || 0)));
    pgPoolErrorCount.inc(Math.max(0, stats.stats.errorCount - (pgPoolErrorCount._getValue() || 0)));
    pgPoolPressureWarnings.inc(Math.max(0, stats.stats.poolPressureWarnings - (pgPoolPressureWarnings._getValue() || 0)));

    // Update usage percentage
    const usagePercent = parseFloat(stats.poolUsage.replace('%', ''));
    pgPoolUsagePercent.set(usagePercent);

  } catch (error) {
    logger.error('Failed to update PostgreSQL metrics', { error: error.message });
  }
}

/**
 * Update cache metrics from CacheService
 */
function updateCacheMetrics() {
  try {
    const metrics = cacheService.getMetrics();

    // Update counters
    cacheHits.inc(Math.max(0, metrics.hits - (cacheHits._getValue() || 0)));
    cacheMisses.inc(Math.max(0, metrics.misses - (cacheMisses._getValue() || 0)));
    cacheSets.inc(Math.max(0, metrics.sets - (cacheSets._getValue() || 0)));
    cacheDeletes.inc(Math.max(0, metrics.deletes - (cacheDeletes._getValue() || 0)));
    cacheErrors.inc(Math.max(0, metrics.errors - (cacheErrors._getValue() || 0)));

    // Update gauges
    const hitRatio = parseFloat(metrics.hitRatio.replace('%', ''));
    cacheHitRatio.set(hitRatio);
    cacheConnected.set(metrics.connected ? 1 : 0);

  } catch (error) {
    logger.error('Failed to update cache metrics', { error: error.message });
  }
}

// =====================================================
// MIDDLEWARE - REQUEST TRACKING
// =====================================================

/**
 * Middleware to track HTTP request metrics
 */
function metricsMiddleware(req, res, next) {
  const start = Date.now();

  // Track response
  res.on('finish', () => {
    const duration = (Date.now() - start) / 1000; // Convert to seconds
    const route = req.route ? req.route.path : req.path;
    const method = req.method;
    const statusCode = res.statusCode;

    // Update histogram
    httpRequestDuration.labels(method, route, statusCode).observe(duration);

    // Update counter
    httpRequestTotal.labels(method, route, statusCode).inc();
  });

  next();
}

// =====================================================
// ROUTES
// =====================================================

/**
 * GET /api/metrics
 * Prometheus metrics endpoint (Prometheus format)
 */
router.get('/', async (req, res) => {
  try {
    // Update all metrics before scraping
    updatePostgresMetrics();
    updateCacheMetrics();

    // Set content type for Prometheus
    res.set('Content-Type', register.contentType);

    // Return metrics
    const metrics = await register.metrics();
    res.end(metrics);

  } catch (error) {
    logger.error('Failed to generate Prometheus metrics', { error: error.message });
    res.status(500).end('# Error generating metrics\n');
  }
});

/**
 * GET /api/metrics/json
 * Metrics in JSON format (for debugging and custom dashboards)
 */
router.get('/json', async (req, res) => {
  try {
    // Update all metrics
    updatePostgresMetrics();
    updateCacheMetrics();

    const poolStats = getPoolStats();
    const cacheMetrics = cacheService.getMetrics();
    const cacheHealth = await cacheService.health();

    res.json({
      success: true,
      timestamp: new Date().toISOString(),
      metrics: {
        postgres: {
          pool: {
            total: poolStats.totalConnections,
            idle: poolStats.idleConnections,
            active: poolStats.activeConnections,
            waiting: poolStats.waitingClients,
            usage: poolStats.poolUsage
          },
          events: {
            connects: poolStats.stats.connectCount,
            acquires: poolStats.stats.acquireCount,
            errors: poolStats.stats.errorCount,
            pressureWarnings: poolStats.stats.poolPressureWarnings
          },
          config: {
            max: poolStats.maxConnections,
            min: poolStats.minConnections,
            idleTimeout: poolStats.idleTimeout,
            connectionTimeout: poolStats.connectionTimeout
          }
        },
        cache: {
          performance: {
            hits: cacheMetrics.hits,
            misses: cacheMetrics.misses,
            sets: cacheMetrics.sets,
            deletes: cacheMetrics.deletes,
            errors: cacheMetrics.errors,
            hitRatio: cacheMetrics.hitRatio,
            totalRequests: cacheMetrics.totalRequests
          },
          health: {
            status: cacheHealth.status,
            connected: cacheMetrics.connected
          }
        }
      }
    });

  } catch (error) {
    logger.error('Failed to generate JSON metrics', { error: error.message });
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/metrics/health
 * Overall system health check
 */
router.get('/health', async (req, res) => {
  try {
    const poolStats = getPoolStats();
    const cacheHealth = await cacheService.health();

    const pgHealthy = poolStats.stats.errorCount === 0 || poolStats.totalConnections > 0;
    const cacheHealthy = cacheHealth.status === 'healthy';

    const overallStatus = pgHealthy && cacheHealthy ? 'healthy' :
                         pgHealthy || cacheHealthy ? 'degraded' : 'unhealthy';

    res.status(overallStatus === 'healthy' ? 200 : overallStatus === 'degraded' ? 207 : 503).json({
      status: overallStatus,
      timestamp: new Date().toISOString(),
      components: {
        postgres: {
          status: pgHealthy ? 'healthy' : 'unhealthy',
          connections: poolStats.totalConnections,
          errors: poolStats.stats.errorCount
        },
        cache: {
          status: cacheHealth.status,
          connected: cacheHealth.connected
        }
      }
    });

  } catch (error) {
    logger.error('Health check failed', { error: error.message });
    res.status(503).json({
      status: 'unhealthy',
      error: error.message
    });
  }
});

// =====================================================
// EXPORTS
// =====================================================

module.exports = {
  router,
  metricsMiddleware,
  register
};
