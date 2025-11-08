/**
 * Circuit Breaker Factory
 * Reusable factory for creating service-specific circuit breakers
 * with monitoring, logging, and fallback strategies
 */

const CircuitBreaker = require('opossum');
const logger = require('./logger');
const { TTLCache } = require('./resilience');
const { getServiceConfig } = require('../config/resilience-config');

/**
 * Cache for storing service responses
 * Key: service-method-params hash
 * Value: response data with timestamp
 */
const responseCache = new TTLCache(600000); // 10 minutes default

/**
 * Map to store all active circuit breakers
 * Used for monitoring and management
 */
const circuitBreakerRegistry = new Map();

/**
 * Create a circuit breaker for a service method
 * @param {string} serviceName - Name of the service (e.g., 'defectdojo', 'cvemap')
 * @param {string} methodName - Name of the method being protected
 * @param {Function} serviceMethod - The async function to protect
 * @param {Object} options - Additional options to override defaults
 * @returns {CircuitBreaker} Configured circuit breaker instance
 */
function createCircuitBreaker(serviceName, methodName, serviceMethod, options = {}) {
  const config = getServiceConfig(serviceName);
  const breakerName = `${serviceName}-${methodName}`;

  // Check if circuit breaker already exists
  if (circuitBreakerRegistry.has(breakerName)) {
    logger.debug(`Reusing existing circuit breaker: ${breakerName}`);
    return circuitBreakerRegistry.get(breakerName);
  }

  // Merge configuration
  const circuitConfig = {
    ...config.circuitBreaker,
    ...options,
    name: breakerName
  };

  logger.info(`Creating circuit breaker: ${breakerName}`, {
    timeout: circuitConfig.timeout,
    errorThreshold: circuitConfig.errorThresholdPercentage,
    resetTimeout: circuitConfig.resetTimeout
  });

  // Create the circuit breaker
  const breaker = new CircuitBreaker(serviceMethod, circuitConfig);

  // Set up event handlers
  setupEventHandlers(breaker, breakerName, serviceName);

  // Enable fallback if configured
  if (config.fallback.enabled) {
    setupFallback(breaker, breakerName, serviceName, config.fallback);
  }

  // Register the circuit breaker
  circuitBreakerRegistry.set(breakerName, breaker);

  return breaker;
}

/**
 * Set up event handlers for circuit breaker monitoring
 * @param {CircuitBreaker} breaker - Circuit breaker instance
 * @param {string} breakerName - Name of the breaker
 * @param {string} serviceName - Name of the service
 */
function setupEventHandlers(breaker, breakerName, serviceName) {
  // Circuit opened - too many failures
  breaker.on('open', () => {
    logger.error(`Circuit breaker OPENED: ${breakerName}`, {
      service: serviceName,
      stats: breaker.stats.toJSON()
    });
  });

  // Circuit half-open - testing if service recovered
  breaker.on('halfOpen', () => {
    logger.warn(`Circuit breaker HALF-OPEN: ${breakerName}`, {
      service: serviceName,
      message: 'Testing service recovery'
    });
  });

  // Circuit closed - service healthy
  breaker.on('close', () => {
    logger.info(`Circuit breaker CLOSED: ${breakerName}`, {
      service: serviceName,
      message: 'Service recovered'
    });
  });

  // Successful call
  breaker.on('success', (result, latency) => {
    logger.debug(`Circuit breaker SUCCESS: ${breakerName}`, {
      service: serviceName,
      latency_ms: latency
    });
  });

  // Failed call
  breaker.on('failure', (error) => {
    logger.warn(`Circuit breaker FAILURE: ${breakerName}`, {
      service: serviceName,
      error: error.message,
      stats: breaker.stats.toJSON()
    });
  });

  // Timeout
  breaker.on('timeout', () => {
    logger.warn(`Circuit breaker TIMEOUT: ${breakerName}`, {
      service: serviceName,
      timeout_ms: breaker.options.timeout
    });
  });

  // Fallback executed
  breaker.on('fallback', (result) => {
    logger.info(`Circuit breaker FALLBACK executed: ${breakerName}`, {
      service: serviceName,
      cached: result && result.cached === true
    });
  });

  // Request rejected (circuit is open)
  breaker.on('reject', () => {
    logger.error(`Circuit breaker REJECTED request: ${breakerName}`, {
      service: serviceName,
      message: 'Circuit is OPEN, request rejected'
    });
  });

  // Cache hit
  breaker.on('cacheHit', () => {
    logger.debug(`Circuit breaker CACHE HIT: ${breakerName}`, {
      service: serviceName
    });
  });

  // Cache miss
  breaker.on('cacheMiss', () => {
    logger.debug(`Circuit breaker CACHE MISS: ${breakerName}`, {
      service: serviceName
    });
  });
}

/**
 * Set up fallback strategy for circuit breaker
 * @param {CircuitBreaker} breaker - Circuit breaker instance
 * @param {string} breakerName - Name of the breaker
 * @param {string} serviceName - Name of the service
 * @param {Object} fallbackConfig - Fallback configuration
 */
function setupFallback(breaker, breakerName, serviceName, fallbackConfig) {
  breaker.fallback(async (args, error) => {
    logger.info(`Executing fallback for ${breakerName}`, {
      service: serviceName,
      error: error?.message
    });

    // Try to return cached data
    if (fallbackConfig.cacheEnabled && fallbackConfig.returnStaleData) {
      const cacheKey = generateCacheKey(breakerName, args);
      const cachedData = responseCache.get(cacheKey);

      if (cachedData) {
        logger.info(`Returning stale cached data for ${breakerName}`, {
          service: serviceName,
          age_ms: Date.now() - cachedData.timestamp
        });

        return {
          ...cachedData.data,
          cached: true,
          stale: true,
          cachedAt: cachedData.timestamp
        };
      }
    }

    // Return default fallback response
    logger.warn(`No cached data available for ${breakerName}, returning default`, {
      service: serviceName
    });

    return {
      ...fallbackConfig.defaultResponse,
      fallback: true,
      timestamp: Date.now()
    };
  });
}

/**
 * Create a cache-aware circuit breaker wrapper
 * @param {string} serviceName - Name of the service
 * @param {string} methodName - Name of the method
 * @param {Function} serviceMethod - The async function to protect
 * @param {Object} options - Additional options
 * @returns {Function} Wrapped function with circuit breaker and caching
 */
function createCachedCircuitBreaker(serviceName, methodName, serviceMethod, options = {}) {
  const breaker = createCircuitBreaker(serviceName, methodName, serviceMethod, options);
  const config = getServiceConfig(serviceName);
  const breakerName = `${serviceName}-${methodName}`;

  return async function(...args) {
    // Check cache first if enabled
    if (config.fallback.cacheEnabled) {
      const cacheKey = generateCacheKey(breakerName, args);
      const cached = responseCache.get(cacheKey);

      if (cached) {
        logger.debug(`Cache hit for ${breakerName}`);
        breaker.emit('cacheHit');
        return {
          ...cached.data,
          cached: true,
          cachedAt: cached.timestamp
        };
      } else {
        breaker.emit('cacheMiss');
      }
    }

    try {
      // Execute through circuit breaker
      const result = await breaker.fire(...args);

      // Cache successful result
      if (config.fallback.cacheEnabled && result && result.success !== false) {
        const cacheKey = generateCacheKey(breakerName, args);
        responseCache.set(
          cacheKey,
          {
            data: result,
            timestamp: Date.now()
          },
          config.fallback.cacheTTL
        );
      }

      return result;
    } catch (error) {
      // Error already logged by event handlers
      throw error;
    }
  };
}

/**
 * Generate cache key from method name and arguments
 * @param {string} breakerName - Circuit breaker name
 * @param {Array} args - Method arguments
 * @returns {string} Cache key
 */
function generateCacheKey(breakerName, args) {
  // Simple cache key generation
  // In production, consider using a proper hash function
  const argsHash = JSON.stringify(args).substring(0, 100);
  return `${breakerName}:${argsHash}`;
}

/**
 * Get circuit breaker by name
 * @param {string} serviceName - Service name
 * @param {string} methodName - Method name
 * @returns {CircuitBreaker|null} Circuit breaker instance or null
 */
function getCircuitBreaker(serviceName, methodName) {
  const breakerName = `${serviceName}-${methodName}`;
  return circuitBreakerRegistry.get(breakerName) || null;
}

/**
 * Get all circuit breakers
 * @returns {Map} Map of all circuit breakers
 */
function getAllCircuitBreakers() {
  return circuitBreakerRegistry;
}

/**
 * Get circuit breaker statistics
 * @param {string} serviceName - Service name
 * @param {string} methodName - Method name (optional, if not provided returns all for service)
 * @returns {Object} Statistics object
 */
function getCircuitBreakerStats(serviceName, methodName = null) {
  if (methodName) {
    const breaker = getCircuitBreaker(serviceName, methodName);
    if (!breaker) {
      return null;
    }

    return {
      name: breaker.name,
      state: breaker.opened ? 'OPEN' : breaker.halfOpen ? 'HALF-OPEN' : 'CLOSED',
      stats: breaker.stats.toJSON(),
      options: {
        timeout: breaker.options.timeout,
        errorThresholdPercentage: breaker.options.errorThresholdPercentage,
        resetTimeout: breaker.options.resetTimeout
      }
    };
  }

  // Get all circuit breakers for service
  const stats = {};
  circuitBreakerRegistry.forEach((breaker, name) => {
    if (name.startsWith(`${serviceName}-`)) {
      stats[name] = {
        state: breaker.opened ? 'OPEN' : breaker.halfOpen ? 'HALF-OPEN' : 'CLOSED',
        stats: breaker.stats.toJSON()
      };
    }
  });

  return stats;
}

/**
 * Reset circuit breaker
 * @param {string} serviceName - Service name
 * @param {string} methodName - Method name
 * @returns {boolean} Success status
 */
function resetCircuitBreaker(serviceName, methodName) {
  const breaker = getCircuitBreaker(serviceName, methodName);
  if (!breaker) {
    return false;
  }

  breaker.close();
  logger.info(`Circuit breaker reset: ${serviceName}-${methodName}`);
  return true;
}

/**
 * Reset all circuit breakers for a service
 * @param {string} serviceName - Service name
 * @returns {number} Number of circuit breakers reset
 */
function resetServiceCircuitBreakers(serviceName) {
  let count = 0;
  circuitBreakerRegistry.forEach((breaker, name) => {
    if (name.startsWith(`${serviceName}-`)) {
      breaker.close();
      count++;
    }
  });

  logger.info(`Reset ${count} circuit breakers for service: ${serviceName}`);
  return count;
}

/**
 * Clear cache for a service
 * @param {string} serviceName - Service name
 */
function clearServiceCache(serviceName) {
  // This is a simplified version - in production you might want more sophisticated cache management
  responseCache.clear();
  logger.info(`Cleared cache for service: ${serviceName}`);
}

/**
 * Get cache statistics
 * @returns {Object} Cache statistics
 */
function getCacheStats() {
  return responseCache.stats();
}

/**
 * Health check for all circuit breakers
 * @returns {Object} Health status
 */
function healthCheck() {
  const health = {
    healthy: true,
    services: {},
    summary: {
      total: 0,
      open: 0,
      halfOpen: 0,
      closed: 0
    }
  };

  circuitBreakerRegistry.forEach((breaker, name) => {
    const state = breaker.opened ? 'OPEN' : breaker.halfOpen ? 'HALF-OPEN' : 'CLOSED';

    health.services[name] = {
      state,
      healthy: state === 'CLOSED',
      stats: breaker.stats.toJSON()
    };

    health.summary.total++;
    if (state === 'OPEN') {
      health.summary.open++;
      health.healthy = false;
    } else if (state === 'HALF-OPEN') {
      health.summary.halfOpen++;
    } else {
      health.summary.closed++;
    }
  });

  return health;
}

module.exports = {
  createCircuitBreaker,
  createCachedCircuitBreaker,
  getCircuitBreaker,
  getAllCircuitBreakers,
  getCircuitBreakerStats,
  resetCircuitBreaker,
  resetServiceCircuitBreakers,
  clearServiceCache,
  getCacheStats,
  healthCheck,
  responseCache
};
