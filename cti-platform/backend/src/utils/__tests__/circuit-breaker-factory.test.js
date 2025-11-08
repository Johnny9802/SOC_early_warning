/**
 * Circuit Breaker Factory Tests
 * Tests for circuit breaker creation, caching, and management
 */

const {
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
} = require('../circuit-breaker-factory');

describe('Circuit Breaker Factory', () => {
  beforeEach(() => {
    // Clear all circuit breakers and cache before each test
    const allBreakers = getAllCircuitBreakers();
    allBreakers.forEach((breaker) => {
      breaker.shutdown();
    });
    allBreakers.clear();
    responseCache.clear();
  });

  describe('createCircuitBreaker', () => {
    test('should create a circuit breaker with default configuration', async () => {
      const mockFunction = jest.fn().mockResolvedValue('success');
      const breaker = createCircuitBreaker('test-service', 'test-method', mockFunction);

      expect(breaker).toBeDefined();
      expect(breaker.name).toBe('test-service-test-method');

      const result = await breaker.fire();
      expect(result).toBe('success');
      expect(mockFunction).toHaveBeenCalledTimes(1);
    });

    test('should reuse existing circuit breaker', () => {
      const mockFunction1 = jest.fn().mockResolvedValue('success1');
      const mockFunction2 = jest.fn().mockResolvedValue('success2');

      const breaker1 = createCircuitBreaker('test-service', 'test-method', mockFunction1);
      const breaker2 = createCircuitBreaker('test-service', 'test-method', mockFunction2);

      expect(breaker1).toBe(breaker2);
    });

    test('should handle circuit breaker timeout', async () => {
      const slowFunction = jest.fn(
        () => new Promise((resolve) => setTimeout(() => resolve('done'), 200))
      );

      const breaker = createCircuitBreaker('test-service', 'slow-method', slowFunction, {
        timeout: 100
      });

      await expect(breaker.fire()).rejects.toThrow();
    }, 10000);

    test('should open circuit after multiple failures', async () => {
      let callCount = 0;
      const failingFunction = jest.fn(() => {
        callCount++;
        return Promise.reject(new Error('Service error'));
      });

      const breaker = createCircuitBreaker('test-service', 'failing-method', failingFunction, {
        errorThresholdPercentage: 50,
        resetTimeout: 1000,
        volumeThreshold: 2
      });

      // Make multiple failing calls
      for (let i = 0; i < 5; i++) {
        try {
          await breaker.fire();
        } catch (error) {
          // Expected to fail
        }
      }

      expect(breaker.opened).toBe(true);
    }, 10000);
  });

  describe('createCachedCircuitBreaker', () => {
    test('should cache successful responses', async () => {
      let callCount = 0;
      const mockFunction = jest.fn(async (arg) => {
        callCount++;
        return { success: true, data: `result-${arg}`, count: callCount };
      });

      const cachedBreaker = createCachedCircuitBreaker(
        'test-service',
        'cached-method',
        mockFunction
      );

      const result1 = await cachedBreaker('test-arg');
      expect(result1.data).toBe('result-test-arg');
      expect(callCount).toBe(1);

      // Second call should return cached result
      const result2 = await cachedBreaker('test-arg');
      expect(result2.cached).toBe(true);
      expect(callCount).toBe(1); // Should not increment
    }, 10000);

    test('should not cache failed responses', async () => {
      let callCount = 0;
      const mockFunction = jest.fn(async () => {
        callCount++;
        if (callCount === 1) {
          throw new Error('First call fails');
        }
        return { success: true, data: 'success' };
      });

      const cachedBreaker = createCachedCircuitBreaker(
        'test-service',
        'fail-then-success',
        mockFunction
      );

      // First call should fail
      await expect(cachedBreaker('arg')).rejects.toThrow('First call fails');
      expect(callCount).toBe(1);

      // Second call should succeed and not use cache
      const result = await cachedBreaker('arg');
      expect(result.data).toBe('success');
      expect(result.cached).toBeFalsy();
      expect(callCount).toBe(2);
    }, 10000);
  });

  describe('Circuit Breaker Management', () => {
    test('should retrieve circuit breaker by name', () => {
      const mockFunction = jest.fn().mockResolvedValue('success');
      createCircuitBreaker('service1', 'method1', mockFunction);

      const breaker = getCircuitBreaker('service1', 'method1');
      expect(breaker).toBeDefined();
      expect(breaker.name).toBe('service1-method1');
    });

    test('should return null for non-existent circuit breaker', () => {
      const breaker = getCircuitBreaker('non-existent', 'method');
      expect(breaker).toBeNull();
    });

    test('should get statistics for circuit breaker', async () => {
      const mockFunction = jest.fn().mockResolvedValue('success');
      const breaker = createCircuitBreaker('service1', 'stats-method', mockFunction);

      await breaker.fire();
      await breaker.fire();

      const stats = getCircuitBreakerStats('service1', 'stats-method');
      expect(stats).toBeDefined();
      expect(stats.name).toBe('service1-stats-method');
      expect(stats.state).toBe('CLOSED');
      expect(stats.stats).toBeDefined();
    });

    test('should get all statistics for a service', async () => {
      const mockFunction = jest.fn().mockResolvedValue('success');
      createCircuitBreaker('service1', 'method1', mockFunction);
      createCircuitBreaker('service1', 'method2', mockFunction);

      const stats = getCircuitBreakerStats('service1');
      expect(Object.keys(stats).length).toBe(2);
      expect(stats['service1-method1']).toBeDefined();
      expect(stats['service1-method2']).toBeDefined();
    });

    test('should reset circuit breaker', async () => {
      const failingFunction = jest.fn(() => Promise.reject(new Error('Error')));
      const breaker = createCircuitBreaker('service1', 'reset-method', failingFunction, {
        errorThresholdPercentage: 50,
        volumeThreshold: 2
      });

      // Force circuit to open
      for (let i = 0; i < 5; i++) {
        try {
          await breaker.fire();
        } catch (error) {
          // Expected
        }
      }

      expect(breaker.opened).toBe(true);

      // Reset circuit breaker
      const result = resetCircuitBreaker('service1', 'reset-method');
      expect(result).toBe(true);
      expect(breaker.opened).toBe(false);
    }, 10000);

    test('should reset all circuit breakers for a service', () => {
      const mockFunction = jest.fn().mockResolvedValue('success');
      createCircuitBreaker('service1', 'method1', mockFunction);
      createCircuitBreaker('service1', 'method2', mockFunction);
      createCircuitBreaker('service2', 'method1', mockFunction);

      const count = resetServiceCircuitBreakers('service1');
      expect(count).toBe(2);
    });
  });

  describe('Cache Management', () => {
    test('should get cache statistics', async () => {
      const mockFunction = jest.fn().mockResolvedValue({ success: true });
      const cachedBreaker = createCachedCircuitBreaker(
        'service1',
        'cached-method',
        mockFunction
      );

      await cachedBreaker('arg1');
      await cachedBreaker('arg2');

      const stats = getCacheStats();
      expect(stats).toBeDefined();
      expect(stats.size).toBeGreaterThan(0);
    }, 10000);

    test('should clear service cache', async () => {
      const mockFunction = jest.fn().mockResolvedValue({ success: true });
      const cachedBreaker = createCachedCircuitBreaker(
        'service1',
        'cached-method',
        mockFunction
      );

      await cachedBreaker('arg1');
      expect(responseCache.size()).toBeGreaterThan(0);

      clearServiceCache('service1');
      expect(responseCache.size()).toBe(0);
    }, 10000);
  });

  describe('Health Check', () => {
    test('should return healthy status when all circuits are closed', () => {
      const mockFunction = jest.fn().mockResolvedValue('success');
      createCircuitBreaker('service1', 'method1', mockFunction);
      createCircuitBreaker('service1', 'method2', mockFunction);

      const health = healthCheck();
      expect(health.healthy).toBe(true);
      expect(health.summary.total).toBe(2);
      expect(health.summary.closed).toBe(2);
      expect(health.summary.open).toBe(0);
    });

    test('should return unhealthy status when circuit is open', async () => {
      const failingFunction = jest.fn(() => Promise.reject(new Error('Error')));
      const breaker = createCircuitBreaker('service1', 'failing-method', failingFunction, {
        errorThresholdPercentage: 50,
        volumeThreshold: 2
      });

      // Force circuit to open
      for (let i = 0; i < 5; i++) {
        try {
          await breaker.fire();
        } catch (error) {
          // Expected
        }
      }

      const health = healthCheck();
      expect(health.healthy).toBe(false);
      expect(health.summary.open).toBeGreaterThan(0);
    }, 10000);
  });
});
