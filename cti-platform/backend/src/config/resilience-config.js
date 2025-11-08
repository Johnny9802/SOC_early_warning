/**
 * Resilience Configuration
 * Centralized configuration for retry logic, circuit breakers, and timeouts
 * for external service integrations
 */

/**
 * Service-specific resilience configurations
 */
const serviceConfigs = {
  // DefectDojo Configuration
  defectdojo: {
    // Circuit Breaker Settings
    circuitBreaker: {
      enabled: true,
      timeout: 30000, // 30 seconds (DefectDojo can be slow)
      errorThresholdPercentage: 60, // Open after 60% failures
      resetTimeout: 60000, // Try again after 60 seconds
      rollingCountTimeout: 30000, // Measure over 30 seconds window
      rollingCountBuckets: 10,
      name: 'defectdojo-circuit',
      volumeThreshold: 5 // Minimum requests before circuit can trip
    },

    // Retry Settings
    retry: {
      retries: 4, // More retries for DefectDojo as it can be intermittent
      factor: 2,
      minTimeout: 2000, // 2 seconds
      maxTimeout: 15000, // 15 seconds
      randomize: true
    },

    // Axios Retry Settings
    axiosRetry: {
      retries: 4,
      retryDelay: (retryCount) => {
        return Math.min(1000 * Math.pow(2, retryCount), 15000);
      },
      retryCondition: (error) => {
        // Retry on network errors
        if (!error.response) return true;

        const status = error.response.status;
        // Retry on 5xx, 429 (rate limit), 408 (timeout)
        return status >= 500 || status === 429 || status === 408;
      },
      shouldResetTimeout: true
    },

    // Timeout Settings
    timeout: {
      default: 30000, // 30 seconds default
      connection: 10000, // 10 seconds for connection
      read: 25000, // 25 seconds for reading response
      write: 20000 // 20 seconds for writing data
    },

    // Fallback Strategy
    fallback: {
      enabled: true,
      cacheEnabled: true,
      cacheTTL: 600000, // 10 minutes
      returnStaleData: true, // Return stale cache data on failure
      defaultResponse: {
        success: false,
        error: 'DefectDojo service unavailable',
        cached: false
      }
    }
  },

  // CVEMap Configuration
  cvemap: {
    // Circuit Breaker Settings
    circuitBreaker: {
      enabled: true,
      timeout: 60000, // 60 seconds (CVEMap CLI can take time)
      errorThresholdPercentage: 50,
      resetTimeout: 45000, // Try again after 45 seconds
      rollingCountTimeout: 20000, // Measure over 20 seconds window
      rollingCountBuckets: 10,
      name: 'cvemap-circuit',
      volumeThreshold: 3
    },

    // Retry Settings
    retry: {
      retries: 3,
      factor: 2,
      minTimeout: 1500,
      maxTimeout: 10000,
      randomize: true
    },

    // Timeout Settings (for CLI execution)
    timeout: {
      default: 60000, // 60 seconds for CLI operations
      search: 90000, // 90 seconds for search operations
      bulk: 120000 // 2 minutes for bulk operations
    },

    // Fallback Strategy
    fallback: {
      enabled: true,
      cacheEnabled: true,
      cacheTTL: 3600000, // 1 hour (CVE data doesn't change frequently)
      returnStaleData: true,
      defaultResponse: {
        success: false,
        error: 'CVEMap service unavailable',
        data: [],
        count: 0
      }
    }
  },

  // VirusTotal Configuration (for reference/future use)
  virustotal: {
    circuitBreaker: {
      enabled: true,
      timeout: 20000,
      errorThresholdPercentage: 50,
      resetTimeout: 30000,
      rollingCountTimeout: 15000,
      rollingCountBuckets: 10,
      name: 'virustotal-circuit',
      volumeThreshold: 5
    },
    retry: {
      retries: 3,
      factor: 2,
      minTimeout: 1000,
      maxTimeout: 8000,
      randomize: true
    },
    axiosRetry: {
      retries: 3,
      retryDelay: (retryCount) => Math.min(1000 * Math.pow(2, retryCount), 8000),
      retryCondition: (error) => {
        if (!error.response) return true;
        const status = error.response.status;
        // Don't retry on 403 (quota exceeded)
        if (status === 403) return false;
        return status >= 500 || status === 429 || status === 408;
      }
    },
    timeout: {
      default: 20000,
      connection: 8000,
      read: 15000
    },
    fallback: {
      enabled: true,
      cacheEnabled: true,
      cacheTTL: 1800000, // 30 minutes
      returnStaleData: true,
      defaultResponse: {
        success: false,
        error: 'VirusTotal service unavailable'
      }
    }
  },

  // AbuseIPDB Configuration (for reference/future use)
  abuseipdb: {
    circuitBreaker: {
      enabled: true,
      timeout: 15000,
      errorThresholdPercentage: 50,
      resetTimeout: 30000,
      rollingCountTimeout: 15000,
      rollingCountBuckets: 10,
      name: 'abuseipdb-circuit',
      volumeThreshold: 5
    },
    retry: {
      retries: 3,
      factor: 2,
      minTimeout: 1000,
      maxTimeout: 8000,
      randomize: true
    },
    axiosRetry: {
      retries: 3,
      retryDelay: (retryCount) => Math.min(1000 * Math.pow(2, retryCount), 8000),
      retryCondition: (error) => {
        if (!error.response) return true;
        const status = error.response.status;
        if (status === 429) return true; // Retry on rate limit with backoff
        return status >= 500 || status === 408;
      }
    },
    timeout: {
      default: 15000,
      connection: 5000,
      read: 12000
    },
    fallback: {
      enabled: true,
      cacheEnabled: true,
      cacheTTL: 900000, // 15 minutes
      returnStaleData: true,
      defaultResponse: {
        success: false,
        error: 'AbuseIPDB service unavailable'
      }
    }
  }
};

/**
 * Global resilience defaults
 */
const globalDefaults = {
  circuitBreaker: {
    enabled: true,
    timeout: 15000,
    errorThresholdPercentage: 50,
    resetTimeout: 30000,
    rollingCountTimeout: 10000,
    rollingCountBuckets: 10,
    volumeThreshold: 5
  },
  retry: {
    retries: 3,
    factor: 2,
    minTimeout: 1000,
    maxTimeout: 10000,
    randomize: true
  },
  timeout: {
    default: 15000,
    connection: 5000,
    read: 12000
  },
  fallback: {
    enabled: true,
    cacheEnabled: false,
    cacheTTL: 300000,
    returnStaleData: false
  }
};

/**
 * Get configuration for a specific service
 * @param {string} serviceName - Name of the service (defectdojo, cvemap, etc.)
 * @returns {Object} Service configuration merged with defaults
 */
function getServiceConfig(serviceName) {
  const serviceConfig = serviceConfigs[serviceName.toLowerCase()];

  if (!serviceConfig) {
    return globalDefaults;
  }

  return {
    circuitBreaker: {
      ...globalDefaults.circuitBreaker,
      ...serviceConfig.circuitBreaker
    },
    retry: {
      ...globalDefaults.retry,
      ...serviceConfig.retry
    },
    timeout: {
      ...globalDefaults.timeout,
      ...serviceConfig.timeout
    },
    fallback: {
      ...globalDefaults.fallback,
      ...serviceConfig.fallback
    },
    axiosRetry: serviceConfig.axiosRetry
  };
}

/**
 * Get all service configurations
 * @returns {Object} All service configurations
 */
function getAllConfigs() {
  return serviceConfigs;
}

/**
 * Update service configuration at runtime
 * @param {string} serviceName - Service name
 * @param {Object} updates - Configuration updates
 */
function updateServiceConfig(serviceName, updates) {
  const key = serviceName.toLowerCase();

  if (!serviceConfigs[key]) {
    serviceConfigs[key] = { ...globalDefaults };
  }

  serviceConfigs[key] = {
    ...serviceConfigs[key],
    ...updates,
    circuitBreaker: {
      ...serviceConfigs[key].circuitBreaker,
      ...updates.circuitBreaker
    },
    retry: {
      ...serviceConfigs[key].retry,
      ...updates.retry
    },
    timeout: {
      ...serviceConfigs[key].timeout,
      ...updates.timeout
    },
    fallback: {
      ...serviceConfigs[key].fallback,
      ...updates.fallback
    }
  };
}

/**
 * Check if service should use circuit breaker
 * @param {string} serviceName - Service name
 * @returns {boolean}
 */
function isCircuitBreakerEnabled(serviceName) {
  const config = getServiceConfig(serviceName);
  return config.circuitBreaker.enabled;
}

/**
 * Check if service should use caching
 * @param {string} serviceName - Service name
 * @returns {boolean}
 */
function isCacheEnabled(serviceName) {
  const config = getServiceConfig(serviceName);
  return config.fallback.cacheEnabled;
}

/**
 * Get cache TTL for service
 * @param {string} serviceName - Service name
 * @returns {number} TTL in milliseconds
 */
function getCacheTTL(serviceName) {
  const config = getServiceConfig(serviceName);
  return config.fallback.cacheTTL;
}

module.exports = {
  serviceConfigs,
  globalDefaults,
  getServiceConfig,
  getAllConfigs,
  updateServiceConfig,
  isCircuitBreakerEnabled,
  isCacheEnabled,
  getCacheTTL
};
