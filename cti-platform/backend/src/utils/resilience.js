/**
 * Resilience Utilities
 * Provides retry logic, circuit breaker, and timeout handling for external API calls
 */

const pRetry = require('p-retry');
const pTimeout = require('p-timeout');
const CircuitBreaker = require('opossum');
const logger = require('./logger');


/**
 * Default retry options
 */
const DEFAULT_RETRY_OPTIONS = {
  retries: 3,
  factor: 2, // Exponential backoff factor
  minTimeout: 1000, // 1 second
  maxTimeout: 10000, // 10 seconds
  randomize: true, // Add randomness to prevent thundering herd
  onFailedAttempt: (error) => {
    logger.warn(
      `⚠️  Retry attempt ${error.attemptNumber} failed. ${error.retriesLeft} retries left. Error: ${error.message}`
    );
  }
};

/**
 * Default circuit breaker options
 */
const DEFAULT_CIRCUIT_OPTIONS = {
  timeout: 15000, // 15 seconds
  errorThresholdPercentage: 50, // Open circuit if 50% of requests fail
  resetTimeout: 30000, // Try again after 30 seconds
  rollingCountTimeout: 10000, // Measure over 10 seconds window
  rollingCountBuckets: 10, // Number of buckets in rolling window
  name: 'default-circuit'
};

/**
 * Wrap a function with retry logic
 * @param {Function} fn - Async function to retry
 * @param {Object} options - p-retry options
 * @returns {Promise}
 */
async function withRetry(fn, options = {}) {
  const retryOptions = { ...DEFAULT_RETRY_OPTIONS, ...options };

  return pRetry(async () => {
    try {
      return await fn();
    } catch (error) {
      // Check if error is retryable
      if (shouldRetry(error)) {
        throw error; // Will be retried
      } else {
        // Non-retryable error - abort retries
        throw new pRetry.AbortError(error.message);
      }
    }
  }, retryOptions);
}

/**
 * Wrap a function with timeout
 * @param {Function} fn - Async function to timeout
 * @param {number} ms - Timeout in milliseconds
 * @returns {Promise}
 */
async function withTimeout(fn, ms = 10000) {
  return pTimeout(fn(), ms, `Operation timed out after ${ms}ms`);
}

/**
 * Wrap a function with both retry and timeout
 * @param {Function} fn - Async function
 * @param {Object} options - { timeout, retry }
 * @returns {Promise}
 */
async function withRetryAndTimeout(fn, options = {}) {
  const { timeout = 10000, ...retryOptions } = options;

  return withRetry(
    () => withTimeout(() => fn(), timeout),
    retryOptions
  );
}

/**
 * Determine if an error should trigger a retry
 * @param {Error} error - The error to check
 * @returns {boolean}
 */
function shouldRetry(error) {
  // Network errors - always retry
  if (error.code === 'ECONNREFUSED' || error.code === 'ENOTFOUND' || error.code === 'ETIMEDOUT') {
    return true;
  }

  // HTTP status codes that should be retried
  if (error.response) {
    const status = error.response.status;
    // Retry on 5xx (server errors) and specific 4xx codes
    return status >= 500 || status === 429 || status === 408;
  }

  // Timeout errors
  if (error.name === 'TimeoutError' || error.message.includes('timeout')) {
    return true;
  }

  // Default: don't retry
  return false;
}

/**
 * Create a circuit breaker for a function
 * @param {Function} fn - Async function to protect
 * @param {Object} options - Circuit breaker options
 * @returns {CircuitBreaker}
 */
function createCircuitBreaker(fn, options = {}) {
  const circuitOptions = { ...DEFAULT_CIRCUIT_OPTIONS, ...options };
  const breaker = new CircuitBreaker(fn, circuitOptions);

  // Event handlers
  breaker.on('open', () => {
    logger.error(`🔴 Circuit breaker OPENED: ${circuitOptions.name}`);
  });

  breaker.on('halfOpen', () => {
    logger.warn(`🟡 Circuit breaker HALF-OPEN: ${circuitOptions.name}`);
  });

  breaker.on('close', () => {
    logger.info(`🟢 Circuit breaker CLOSED: ${circuitOptions.name}`);
  });

  breaker.on('fallback', (result) => {
    logger.info(`⚡ Circuit breaker FALLBACK executed: ${circuitOptions.name}`);
  });

  return breaker;
}

/**
 * Resilient HTTP client wrapper
 * Combines retry, timeout, and circuit breaker
 */
class ResilientHTTPClient {
  constructor(name = 'http-client', options = {}) {
    this.name = name;
    this.options = {
      timeout: 10000,
      retries: 3,
      circuitBreaker: true,
      ...options
    };

    // Create circuit breaker if enabled
    if (this.options.circuitBreaker) {
      this.breaker = createCircuitBreaker(
        (requestFn) => withRetryAndTimeout(requestFn, this.options),
        { name: this.name, ...this.options.circuitOptions }
      );
    }
  }

  /**
   * Execute a request with full resilience
   * @param {Function} requestFn - Function that returns a Promise (e.g., axios call)
   * @param {Object} fallback - Optional fallback value if all retries fail
   * @returns {Promise}
   */
  async execute(requestFn, fallback = null) {
    try {
      if (this.breaker) {
        return await this.breaker.fire(requestFn);
      } else {
        return await withRetryAndTimeout(requestFn, this.options);
      }
    } catch (error) {
      logger.error(`❌ ${this.name} - All retries exhausted:`, error.message);

      if (fallback !== null) {
        logger.info(`🔄 ${this.name} - Using fallback value`);
        return fallback;
      }

      throw error;
    }
  }

  /**
   * Get circuit breaker status
   */
  getStatus() {
    if (!this.breaker) {
      return { circuitBreaker: false };
    }

    return {
      circuitBreaker: true,
      state: this.breaker.opened ? 'OPEN' : this.breaker.halfOpen ? 'HALF-OPEN' : 'CLOSED',
      stats: this.breaker.stats
    };
  }

  /**
   * Enable fallback function
   * @param {Function} fallbackFn - Function to call when circuit is open
   */
  setFallback(fallbackFn) {
    if (this.breaker) {
      this.breaker.fallback(fallbackFn);
    }
  }

  /**
   * Reset circuit breaker
   */
  reset() {
    if (this.breaker) {
      this.breaker.close();
      logger.info(`🔄 Circuit breaker reset: ${this.name}`);
    }
  }
}

/**
 * Cache with TTL for API responses
 */
class TTLCache {
  constructor(defaultTTL = 300000) { // 5 minutes default
    this.cache = new Map();
    this.defaultTTL = defaultTTL;
  }

  /**
   * Set a value with TTL
   * @param {string} key
   * @param {*} value
   * @param {number} ttl - Time to live in milliseconds
   */
  set(key, value, ttl = this.defaultTTL) {
    const expiresAt = Date.now() + ttl;
    this.cache.set(key, { value, expiresAt });

    // Auto-cleanup
    setTimeout(() => {
      this.delete(key);
    }, ttl);
  }

  /**
   * Get a value if not expired
   * @param {string} key
   * @returns {*}
   */
  get(key) {
    const entry = this.cache.get(key);

    if (!entry) {
      return null;
    }

    if (Date.now() > entry.expiresAt) {
      this.delete(key);
      return null;
    }

    return entry.value;
  }

  /**
   * Check if key exists and is not expired
   */
  has(key) {
    return this.get(key) !== null;
  }

  /**
   * Delete a key
   */
  delete(key) {
    this.cache.delete(key);
  }

  /**
   * Clear all cache
   */
  clear() {
    this.cache.clear();
  }

  /**
   * Get cache size
   */
  size() {
    return this.cache.size;
  }

  /**
   * Get cache stats
   */
  stats() {
    const entries = Array.from(this.cache.entries());
    const now = Date.now();

    return {
      size: this.cache.size,
      expired: entries.filter(([_, v]) => now > v.expiresAt).length,
      active: entries.filter(([_, v]) => now <= v.expiresAt).length
    };
  }
}

module.exports = {
  withRetry,
  withTimeout,
  withRetryAndTimeout,
  shouldRetry,
  createCircuitBreaker,
  ResilientHTTPClient,
  TTLCache,
  DEFAULT_RETRY_OPTIONS,
  DEFAULT_CIRCUIT_OPTIONS
};
