/**
 * Metrics Collector Service
 *
 * Collects infrastructure and application metrics:
 * - Database connection pool metrics (PostgreSQL)
 * - Redis connection and performance metrics
 * - External API call metrics (success/failure rates)
 * - Queue depth metrics (BullMQ)
 * - Cache hit/miss ratios
 */

const client = require('prom-client');
const logger = require('../utils/logger');

class MetricsCollectorService {
  constructor(register) {
    this.register = register;
    this.initMetrics();
    this.collectors = {};
  }

  /**
   * Initialize all infrastructure metrics
   */
  initMetrics() {
    // ===================================
    // Database Metrics
    // ===================================

    this.dbConnectionPoolSize = new client.Gauge({
      name: 'cti_db_connection_pool_size',
      help: 'Current size of database connection pool',
      labelNames: ['state'] // state: idle, active, waiting
    });
    this.register.registerMetric(this.dbConnectionPoolSize);

    this.dbQueryDuration = new client.Histogram({
      name: 'cti_db_query_duration_seconds',
      help: 'Duration of database queries in seconds',
      labelNames: ['operation', 'table'],
      buckets: [0.001, 0.01, 0.1, 0.5, 1, 2, 5] // seconds
    });
    this.register.registerMetric(this.dbQueryDuration);

    this.dbQueryCounter = new client.Counter({
      name: 'cti_db_queries_total',
      help: 'Total number of database queries',
      labelNames: ['operation', 'table', 'status'] // operation: select, insert, update, delete
    });
    this.register.registerMetric(this.dbQueryCounter);

    this.dbErrors = new client.Counter({
      name: 'cti_db_errors_total',
      help: 'Total number of database errors',
      labelNames: ['error_type']
    });
    this.register.registerMetric(this.dbErrors);

    // ===================================
    // Redis Metrics
    // ===================================

    this.redisConnectionStatus = new client.Gauge({
      name: 'cti_redis_connection_status',
      help: 'Redis connection status (1 = connected, 0 = disconnected)'
    });
    this.register.registerMetric(this.redisConnectionStatus);

    this.redisCommandDuration = new client.Histogram({
      name: 'cti_redis_command_duration_seconds',
      help: 'Duration of Redis commands in seconds',
      labelNames: ['command'],
      buckets: [0.001, 0.01, 0.05, 0.1, 0.5, 1] // seconds
    });
    this.register.registerMetric(this.redisCommandDuration);

    this.redisCommandCounter = new client.Counter({
      name: 'cti_redis_commands_total',
      help: 'Total number of Redis commands',
      labelNames: ['command', 'status']
    });
    this.register.registerMetric(this.redisCommandCounter);

    this.redisCacheHitRatio = new client.Gauge({
      name: 'cti_redis_cache_hit_ratio',
      help: 'Redis cache hit ratio (hits / total requests)'
    });
    this.register.registerMetric(this.redisCacheHitRatio);

    this.redisCacheHits = new client.Counter({
      name: 'cti_redis_cache_hits_total',
      help: 'Total number of cache hits'
    });
    this.register.registerMetric(this.redisCacheHits);

    this.redisCacheMisses = new client.Counter({
      name: 'cti_redis_cache_misses_total',
      help: 'Total number of cache misses'
    });
    this.register.registerMetric(this.redisCacheMisses);

    this.redisMemoryUsage = new client.Gauge({
      name: 'cti_redis_memory_usage_bytes',
      help: 'Redis memory usage in bytes'
    });
    this.register.registerMetric(this.redisMemoryUsage);

    this.redisKeyCount = new client.Gauge({
      name: 'cti_redis_keys_total',
      help: 'Total number of keys in Redis',
      labelNames: ['database']
    });
    this.register.registerMetric(this.redisKeyCount);

    // ===================================
    // External API Metrics
    // ===================================

    this.externalApiCalls = new client.Counter({
      name: 'cti_external_api_calls_total',
      help: 'Total number of external API calls',
      labelNames: ['service', 'endpoint', 'status'] // service: virustotal, abuseipdb, nvd
    });
    this.register.registerMetric(this.externalApiCalls);

    this.externalApiDuration = new client.Histogram({
      name: 'cti_external_api_duration_seconds',
      help: 'Duration of external API calls in seconds',
      labelNames: ['service', 'endpoint'],
      buckets: [0.1, 0.5, 1, 2, 5, 10, 30, 60] // seconds
    });
    this.register.registerMetric(this.externalApiDuration);

    this.externalApiErrors = new client.Counter({
      name: 'cti_external_api_errors_total',
      help: 'Total number of external API errors',
      labelNames: ['service', 'error_type'] // error_type: timeout, rate_limit, server_error
    });
    this.register.registerMetric(this.externalApiErrors);

    this.externalApiRateLimit = new client.Gauge({
      name: 'cti_external_api_rate_limit_remaining',
      help: 'Remaining API rate limit quota',
      labelNames: ['service']
    });
    this.register.registerMetric(this.externalApiRateLimit);

    this.externalApiQuotaUsage = new client.Gauge({
      name: 'cti_external_api_quota_usage_percent',
      help: 'API quota usage percentage',
      labelNames: ['service']
    });
    this.register.registerMetric(this.externalApiQuotaUsage);

    // ===================================
    // Queue Metrics (BullMQ)
    // ===================================

    this.queueDepth = new client.Gauge({
      name: 'cti_queue_depth',
      help: 'Number of jobs in queue',
      labelNames: ['queue', 'state'] // state: waiting, active, completed, failed, delayed
    });
    this.register.registerMetric(this.queueDepth);

    this.queueJobDuration = new client.Histogram({
      name: 'cti_queue_job_duration_seconds',
      help: 'Duration of queue job processing in seconds',
      labelNames: ['queue', 'job_type'],
      buckets: [0.1, 1, 5, 10, 30, 60, 300, 600] // seconds
    });
    this.register.registerMetric(this.queueJobDuration);

    this.queueJobCounter = new client.Counter({
      name: 'cti_queue_jobs_total',
      help: 'Total number of queue jobs processed',
      labelNames: ['queue', 'job_type', 'status']
    });
    this.register.registerMetric(this.queueJobCounter);

    this.queueWorkers = new client.Gauge({
      name: 'cti_queue_workers_active',
      help: 'Number of active queue workers',
      labelNames: ['queue']
    });
    this.register.registerMetric(this.queueWorkers);

    // ===================================
    // Circuit Breaker Metrics (Opossum)
    // ===================================

    this.circuitBreakerState = new client.Gauge({
      name: 'cti_circuit_breaker_state',
      help: 'Circuit breaker state (0 = closed, 1 = open, 2 = half-open)',
      labelNames: ['service']
    });
    this.register.registerMetric(this.circuitBreakerState);

    this.circuitBreakerTrips = new client.Counter({
      name: 'cti_circuit_breaker_trips_total',
      help: 'Total number of circuit breaker trips',
      labelNames: ['service']
    });
    this.register.registerMetric(this.circuitBreakerTrips);
  }

  // ===================================
  // Database Metrics Collection
  // ===================================

  /**
   * Set PostgreSQL connection pool metrics
   * @param {Object} poolStats - Pool statistics from pg.Pool
   */
  setDatabasePoolMetrics(poolStats) {
    if (!poolStats) return;

    this.dbConnectionPoolSize.set({ state: 'total' }, poolStats.totalCount || 0);
    this.dbConnectionPoolSize.set({ state: 'idle' }, poolStats.idleCount || 0);
    this.dbConnectionPoolSize.set({ state: 'waiting' }, poolStats.waitingCount || 0);
    this.dbConnectionPoolSize.set({ state: 'active' }, (poolStats.totalCount || 0) - (poolStats.idleCount || 0));
  }

  /**
   * Track database query execution
   * @param {string} operation - Query operation (select, insert, update, delete)
   * @param {string} table - Table name
   * @param {number} duration - Query duration in ms
   * @param {string} status - success or error
   */
  recordDatabaseQuery(operation, table, duration, status = 'success') {
    this.dbQueryDuration.observe({ operation, table }, duration / 1000);
    this.dbQueryCounter.inc({ operation, table, status });

    if (status === 'error') {
      this.dbErrors.inc({ error_type: operation });
    }
  }

  // ===================================
  // Redis Metrics Collection
  // ===================================

  /**
   * Update Redis connection status
   * @param {boolean} connected - Connection status
   */
  setRedisConnectionStatus(connected) {
    this.redisConnectionStatus.set(connected ? 1 : 0);
  }

  /**
   * Track Redis command execution
   * @param {string} command - Redis command (get, set, del, etc.)
   * @param {number} duration - Command duration in ms
   * @param {string} status - success or error
   */
  recordRedisCommand(command, duration, status = 'success') {
    this.redisCommandDuration.observe({ command }, duration / 1000);
    this.redisCommandCounter.inc({ command, status });
  }

  /**
   * Track cache hit/miss
   * @param {boolean} hit - Whether it was a cache hit
   */
  recordCacheAccess(hit) {
    if (hit) {
      this.redisCacheHits.inc();
    } else {
      this.redisCacheMisses.inc();
    }

    // Update hit ratio
    const hits = this.redisCacheHits._getValue().values;
    const misses = this.redisCacheMisses._getValue().values;
    const totalHits = Object.values(hits).reduce((sum, val) => sum + val, 0);
    const totalMisses = Object.values(misses).reduce((sum, val) => sum + val, 0);
    const total = totalHits + totalMisses;

    if (total > 0) {
      this.redisCacheHitRatio.set(totalHits / total);
    }
  }

  /**
   * Update Redis memory and key metrics
   * @param {Object} info - Redis INFO command output
   */
  updateRedisInfo(info) {
    if (info.used_memory) {
      this.redisMemoryUsage.set(parseInt(info.used_memory, 10));
    }

    if (info.db0) {
      // Parse "keys=123,expires=45" format
      const match = info.db0.match(/keys=(\d+)/);
      if (match) {
        this.redisKeyCount.set({ database: '0' }, parseInt(match[1], 10));
      }
    }
  }

  // ===================================
  // External API Metrics Collection
  // ===================================

  /**
   * Track external API call
   * @param {string} service - API service name (virustotal, abuseipdb, etc.)
   * @param {string} endpoint - API endpoint
   * @param {number} duration - Request duration in ms
   * @param {string} status - success or error
   */
  recordExternalApiCall(service, endpoint, duration, status = 'success') {
    this.externalApiCalls.inc({ service, endpoint, status });
    this.externalApiDuration.observe({ service, endpoint }, duration / 1000);
  }

  /**
   * Record external API error
   * @param {string} service - API service name
   * @param {string} errorType - Error type (timeout, rate_limit, server_error)
   */
  recordExternalApiError(service, errorType) {
    this.externalApiErrors.inc({ service, error_type: errorType });
  }

  /**
   * Update API rate limit information
   * @param {string} service - API service name
   * @param {number} remaining - Remaining quota
   * @param {number} limit - Total quota limit
   */
  updateApiRateLimit(service, remaining, limit) {
    this.externalApiRateLimit.set({ service }, remaining);

    if (limit > 0) {
      const usagePercent = ((limit - remaining) / limit) * 100;
      this.externalApiQuotaUsage.set({ service }, usagePercent);
    }
  }

  // ===================================
  // Queue Metrics Collection
  // ===================================

  /**
   * Update queue depth metrics
   * @param {string} queueName - Queue name
   * @param {Object} counts - Job counts by state
   */
  updateQueueDepth(queueName, counts) {
    if (!counts) return;

    this.queueDepth.set({ queue: queueName, state: 'waiting' }, counts.waiting || 0);
    this.queueDepth.set({ queue: queueName, state: 'active' }, counts.active || 0);
    this.queueDepth.set({ queue: queueName, state: 'completed' }, counts.completed || 0);
    this.queueDepth.set({ queue: queueName, state: 'failed' }, counts.failed || 0);
    this.queueDepth.set({ queue: queueName, state: 'delayed' }, counts.delayed || 0);
  }

  /**
   * Track queue job processing
   * @param {string} queueName - Queue name
   * @param {string} jobType - Job type
   * @param {number} duration - Processing duration in ms
   * @param {string} status - success or error
   */
  recordQueueJob(queueName, jobType, duration, status = 'success') {
    this.queueJobDuration.observe({ queue: queueName, job_type: jobType }, duration / 1000);
    this.queueJobCounter.inc({ queue: queueName, job_type: jobType, status });
  }

  /**
   * Update active worker count
   * @param {string} queueName - Queue name
   * @param {number} count - Number of active workers
   */
  setActiveWorkers(queueName, count) {
    this.queueWorkers.set({ queue: queueName }, count);
  }

  // ===================================
  // Circuit Breaker Metrics
  // ===================================

  /**
   * Update circuit breaker state
   * @param {string} service - Service name
   * @param {string} state - closed, open, or half-open
   */
  setCircuitBreakerState(service, state) {
    const stateMap = { closed: 0, open: 1, 'half-open': 2 };
    this.circuitBreakerState.set({ service }, stateMap[state] || 0);
  }

  /**
   * Record circuit breaker trip
   * @param {string} service - Service name
   */
  recordCircuitBreakerTrip(service) {
    this.circuitBreakerTrips.inc({ service });
  }

  // ===================================
  // Periodic Collection Tasks
  // ===================================

  /**
   * Start periodic metrics collection
   * @param {Object} deps - Dependencies (db, redis, queues)
   */
  startPeriodicCollection(deps = {}) {
    const { db, redis, queues } = deps;

    // Collect database pool metrics every 10 seconds
    if (db) {
      this.collectors.db = setInterval(() => {
        try {
          if (db.pool) {
            this.setDatabasePoolMetrics({
              totalCount: db.pool.totalCount,
              idleCount: db.pool.idleCount,
              waitingCount: db.pool.waitingCount
            });
          }
        } catch (error) {
          logger.error('Error collecting database metrics:', error);
        }
      }, 10000);
    }

    // Collect Redis metrics every 15 seconds
    if (redis) {
      this.collectors.redis = setInterval(async () => {
        try {
          const info = await redis.info('memory');
          const parsedInfo = this.parseRedisInfo(info);
          this.updateRedisInfo(parsedInfo);

          const dbInfo = await redis.info('keyspace');
          const parsedDbInfo = this.parseRedisInfo(dbInfo);
          this.updateRedisInfo(parsedDbInfo);

          this.setRedisConnectionStatus(redis.status === 'ready');
        } catch (error) {
          logger.error('Error collecting Redis metrics:', error);
          this.setRedisConnectionStatus(false);
        }
      }, 15000);
    }

    // Collect queue metrics every 30 seconds
    if (queues && Array.isArray(queues)) {
      this.collectors.queues = setInterval(async () => {
        for (const queue of queues) {
          try {
            const counts = await queue.getJobCounts();
            this.updateQueueDepth(queue.name, counts);
          } catch (error) {
            logger.error(`Error collecting queue metrics for ${queue.name}:`, error);
          }
        }
      }, 30000);
    }

    logger.info('Metrics collector: Periodic collection started');
  }

  /**
   * Stop periodic metrics collection
   */
  stopPeriodicCollection() {
    Object.values(this.collectors).forEach(interval => clearInterval(interval));
    this.collectors = {};
    logger.info('Metrics collector: Periodic collection stopped');
  }

  /**
   * Parse Redis INFO command output
   * @param {string} info - INFO command output
   * @returns {Object} Parsed key-value pairs
   */
  parseRedisInfo(info) {
    const result = {};
    const lines = info.split('\r\n');

    for (const line of lines) {
      if (line && !line.startsWith('#')) {
        const [key, value] = line.split(':');
        if (key && value) {
          result[key] = value;
        }
      }
    }

    return result;
  }
}

module.exports = MetricsCollectorService;
