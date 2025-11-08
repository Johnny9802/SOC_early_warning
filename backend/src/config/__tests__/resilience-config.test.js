/**
 * Resilience Configuration Tests
 * Tests for resilience configuration management
 */

const {
  serviceConfigs,
  globalDefaults,
  getServiceConfig,
  getAllConfigs,
  updateServiceConfig,
  isCircuitBreakerEnabled,
  isCacheEnabled,
  getCacheTTL
} = require('../resilience-config');

describe('Resilience Configuration', () => {
  describe('getServiceConfig', () => {
    test('should return DefectDojo configuration', () => {
      const config = getServiceConfig('defectdojo');

      expect(config).toBeDefined();
      expect(config.circuitBreaker).toBeDefined();
      expect(config.retry).toBeDefined();
      expect(config.timeout).toBeDefined();
      expect(config.fallback).toBeDefined();
      expect(config.axiosRetry).toBeDefined();
    });

    test('should return CVEMap configuration', () => {
      const config = getServiceConfig('cvemap');

      expect(config).toBeDefined();
      expect(config.circuitBreaker.enabled).toBe(true);
      expect(config.timeout.default).toBe(60000);
      expect(config.timeout.search).toBe(90000);
      expect(config.timeout.bulk).toBe(120000);
    });

    test('should return global defaults for unknown service', () => {
      const config = getServiceConfig('unknown-service');

      expect(config).toEqual(globalDefaults);
    });

    test('should be case insensitive', () => {
      const config1 = getServiceConfig('DefectDojo');
      const config2 = getServiceConfig('DEFECTDOJO');
      const config3 = getServiceConfig('defectdojo');

      expect(config1.circuitBreaker.name).toBe('defectdojo-circuit');
      expect(config2.circuitBreaker.name).toBe('defectdojo-circuit');
      expect(config3.circuitBreaker.name).toBe('defectdojo-circuit');
    });
  });

  describe('Service-specific configurations', () => {
    test('DefectDojo should have correct circuit breaker settings', () => {
      const config = getServiceConfig('defectdojo');

      expect(config.circuitBreaker.enabled).toBe(true);
      expect(config.circuitBreaker.timeout).toBe(30000);
      expect(config.circuitBreaker.errorThresholdPercentage).toBe(60);
      expect(config.circuitBreaker.resetTimeout).toBe(60000);
      expect(config.circuitBreaker.name).toBe('defectdojo-circuit');
    });

    test('DefectDojo should have correct retry settings', () => {
      const config = getServiceConfig('defectdojo');

      expect(config.retry.retries).toBe(4);
      expect(config.retry.factor).toBe(2);
      expect(config.retry.minTimeout).toBe(2000);
      expect(config.retry.maxTimeout).toBe(15000);
      expect(config.retry.randomize).toBe(true);
    });

    test('DefectDojo should have axios retry configuration', () => {
      const config = getServiceConfig('defectdojo');

      expect(config.axiosRetry).toBeDefined();
      expect(config.axiosRetry.retries).toBe(4);
      expect(typeof config.axiosRetry.retryDelay).toBe('function');
      expect(typeof config.axiosRetry.retryCondition).toBe('function');
    });

    test('CVEMap should have different timeouts for operations', () => {
      const config = getServiceConfig('cvemap');

      expect(config.timeout.default).toBe(60000);
      expect(config.timeout.search).toBe(90000);
      expect(config.timeout.bulk).toBe(120000);
    });

    test('CVEMap should have cache enabled with long TTL', () => {
      const config = getServiceConfig('cvemap');

      expect(config.fallback.cacheEnabled).toBe(true);
      expect(config.fallback.cacheTTL).toBe(3600000); // 1 hour
      expect(config.fallback.returnStaleData).toBe(true);
    });
  });

  describe('Axios retry delay function', () => {
    test('DefectDojo retry delay should use exponential backoff', () => {
      const config = getServiceConfig('defectdojo');
      const retryDelay = config.axiosRetry.retryDelay;

      expect(retryDelay(1)).toBe(2000); // 1000 * 2^1
      expect(retryDelay(2)).toBe(4000); // 1000 * 2^2
      expect(retryDelay(3)).toBe(8000); // 1000 * 2^3
      expect(retryDelay(4)).toBe(15000); // Capped at max
    });

    test('DefectDojo retry condition should retry on network errors', () => {
      const config = getServiceConfig('defectdojo');
      const retryCondition = config.axiosRetry.retryCondition;

      // No response = network error
      const networkError = { response: null };
      expect(retryCondition(networkError)).toBe(true);
    });

    test('DefectDojo retry condition should retry on 5xx errors', () => {
      const config = getServiceConfig('defectdojo');
      const retryCondition = config.axiosRetry.retryCondition;

      const serverError = { response: { status: 500 } };
      expect(retryCondition(serverError)).toBe(true);

      const badGateway = { response: { status: 502 } };
      expect(retryCondition(badGateway)).toBe(true);
    });

    test('DefectDojo retry condition should retry on rate limit', () => {
      const config = getServiceConfig('defectdojo');
      const retryCondition = config.axiosRetry.retryCondition;

      const rateLimitError = { response: { status: 429 } };
      expect(retryCondition(rateLimitError)).toBe(true);
    });

    test('DefectDojo retry condition should not retry on 4xx client errors', () => {
      const config = getServiceConfig('defectdojo');
      const retryCondition = config.axiosRetry.retryCondition;

      const notFound = { response: { status: 404 } };
      expect(retryCondition(notFound)).toBe(false);

      const unauthorized = { response: { status: 401 } };
      expect(retryCondition(unauthorized)).toBe(false);
    });
  });

  describe('getAllConfigs', () => {
    test('should return all service configurations', () => {
      const configs = getAllConfigs();

      expect(configs).toBeDefined();
      expect(configs.defectdojo).toBeDefined();
      expect(configs.cvemap).toBeDefined();
      expect(configs.virustotal).toBeDefined();
      expect(configs.abuseipdb).toBeDefined();
    });
  });

  describe('updateServiceConfig', () => {
    test('should update existing service configuration', () => {
      const originalConfig = getServiceConfig('defectdojo');
      const originalTimeout = originalConfig.circuitBreaker.timeout;

      updateServiceConfig('defectdojo', {
        circuitBreaker: {
          timeout: 50000
        }
      });

      const updatedConfig = getServiceConfig('defectdojo');
      expect(updatedConfig.circuitBreaker.timeout).toBe(50000);
      expect(updatedConfig.circuitBreaker.timeout).not.toBe(originalTimeout);

      // Reset for other tests
      updateServiceConfig('defectdojo', {
        circuitBreaker: {
          timeout: originalTimeout
        }
      });
    });

    test('should create configuration for new service', () => {
      updateServiceConfig('new-service', {
        circuitBreaker: {
          timeout: 20000
        }
      });

      const config = getServiceConfig('new-service');
      expect(config.circuitBreaker.timeout).toBe(20000);
    });

    test('should merge configurations correctly', () => {
      updateServiceConfig('test-service', {
        retry: {
          retries: 5
        }
      });

      const config = getServiceConfig('test-service');
      expect(config.retry.retries).toBe(5);
      // Other retry settings should use defaults
      expect(config.retry.factor).toBe(globalDefaults.retry.factor);
    });
  });

  describe('Helper functions', () => {
    test('isCircuitBreakerEnabled should return correct value', () => {
      expect(isCircuitBreakerEnabled('defectdojo')).toBe(true);
      expect(isCircuitBreakerEnabled('cvemap')).toBe(true);
    });

    test('isCacheEnabled should return correct value', () => {
      expect(isCacheEnabled('defectdojo')).toBe(true);
      expect(isCacheEnabled('cvemap')).toBe(true);
    });

    test('getCacheTTL should return correct value', () => {
      const defectDojoTTL = getCacheTTL('defectdojo');
      expect(defectDojoTTL).toBe(600000); // 10 minutes

      const cvemapTTL = getCacheTTL('cvemap');
      expect(cvemapTTL).toBe(3600000); // 1 hour
    });

    test('getCacheTTL should return default for unknown service', () => {
      const ttl = getCacheTTL('unknown-service');
      expect(ttl).toBe(globalDefaults.fallback.cacheTTL);
    });
  });

  describe('Fallback strategies', () => {
    test('DefectDojo should have fallback enabled', () => {
      const config = getServiceConfig('defectdojo');

      expect(config.fallback.enabled).toBe(true);
      expect(config.fallback.cacheEnabled).toBe(true);
      expect(config.fallback.returnStaleData).toBe(true);
      expect(config.fallback.defaultResponse).toBeDefined();
    });

    test('CVEMap should have appropriate default response', () => {
      const config = getServiceConfig('cvemap');

      expect(config.fallback.defaultResponse).toEqual({
        success: false,
        error: 'CVEMap service unavailable',
        data: [],
        count: 0
      });
    });
  });

  describe('Global defaults', () => {
    test('should have sensible default values', () => {
      expect(globalDefaults.circuitBreaker.timeout).toBe(15000);
      expect(globalDefaults.circuitBreaker.errorThresholdPercentage).toBe(50);
      expect(globalDefaults.circuitBreaker.resetTimeout).toBe(30000);

      expect(globalDefaults.retry.retries).toBe(3);
      expect(globalDefaults.retry.factor).toBe(2);

      expect(globalDefaults.timeout.default).toBe(15000);

      expect(globalDefaults.fallback.enabled).toBe(true);
      expect(globalDefaults.fallback.cacheEnabled).toBe(false);
    });
  });
});
