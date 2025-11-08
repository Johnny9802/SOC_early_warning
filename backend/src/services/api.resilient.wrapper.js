/**
 * Generic API Resilience Wrapper
 * Wraps any existing API service with retry, circuit breaker, and caching
 */

const { ResilientHTTPClient, TTLCache } = require('../utils/resilience');
const logger = require('../utils/logger');


/**
 * Wrap an existing service class with resilience features
 * @param {Class} ServiceClass - The service class to wrap
 * @param {string} serviceName - Name for logging and circuit breaker
 * @param {Object} options - Resilience options
 */
function createResilientService(ServiceClass, serviceName, options = {}) {
  const defaultOptions = {
    timeout: 10000,
    retries: 3,
    cacheTTL: 300000, // 5 minutes
    circuitBreaker: true,
    ...options
  };

  return class ResilientWrapper extends ServiceClass {
    constructor(...args) {
      super(...args);

      this.serviceName = serviceName;
      this.resilienceClient = new ResilientHTTPClient(serviceName, {
        timeout: defaultOptions.timeout,
        retries: defaultOptions.retries,
        circuitBreaker: defaultOptions.circuitBreaker
      });

      this.cache = new TTLCache(defaultOptions.cacheTTL);

      logger.info(`🛡️  ${serviceName} wrapped with resilience features`);
    }

    /**
     * Execute a method with resilience
     * @param {Function} method - The method to execute
     * @param {string} cacheKey - Optional cache key
     * @param {*} fallbackValue - Fallback value if all retries fail
     */
    async executeWithResilience(method, cacheKey = null, fallbackValue = null) {
      // Check cache first
      if (cacheKey && this.cache.has(cacheKey)) {
        logger.info(`✅ ${this.serviceName} - Cache HIT: ${cacheKey}`);
        return this.cache.get(cacheKey);
      }

      try {
        const result = await this.resilienceClient.execute(method, fallbackValue);

        // Cache successful result
        if (result !== null && cacheKey) {
          this.cache.set(cacheKey, result);
        }

        return result;
      } catch (error) {
        logger.error(`❌ ${this.serviceName} - Method failed:`, error.message);
        return fallbackValue;
      }
    }

    /**
     * Get service status
     */
    getResilienceStatus() {
      return {
        service: this.serviceName,
        ...this.resilienceClient.getStatus(),
        cache: this.cache.stats()
      };
    }

    /**
     * Clear cache
     */
    clearCache() {
      this.cache.clear();
      logger.info(`🗑️  ${this.serviceName} - Cache cleared`);
    }

    /**
     * Reset circuit breaker
     */
    resetCircuit() {
      this.resilienceClient.reset();
    }
  };
}

/**
 * Decorator function to add resilience to individual methods
 * @param {Object} options - { cacheKey, cacheTTL, fallback }
 */
function resilient(options = {}) {
  return function (target, propertyKey, descriptor) {
    const originalMethod = descriptor.value;

    descriptor.value = async function (...args) {
      const cacheKey = options.cacheKey
        ? typeof options.cacheKey === 'function'
          ? options.cacheKey(...args)
          : options.cacheKey
        : null;

      const fallback = options.fallback;

      // Use executeWithResilience if available (wrapped service)
      if (this.executeWithResilience) {
        return this.executeWithResilience(
          () => originalMethod.apply(this, args),
          cacheKey,
          fallback
        );
      }

      // Otherwise just execute normally
      return originalMethod.apply(this, args);
    };

    return descriptor;
  };
}

module.exports = {
  createResilientService,
  resilient
};
