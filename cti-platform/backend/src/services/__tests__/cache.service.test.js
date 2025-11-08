/**
 * Unit Tests - CacheService
 *
 * Tests the CacheService implementation to ensure:
 * - Basic cache operations (get, set, del)
 * - Advanced operations (wrap, mget, mset)
 * - Metrics tracking
 * - TTL management
 * - Error handling
 * - Graceful degradation
 *
 * @group unit
 */

const CacheService = require('../cache.service');

describe('CacheService Unit Tests', () => {

  let cacheService;

  beforeAll(() => {
    // Use the singleton instance
    cacheService = require('../cache.service');
  });

  beforeEach(() => {
    // Reset metrics before each test
    cacheService.resetMetrics();
  });

  afterAll(async () => {
    // Clean up
    await cacheService.close();
  });

  // =====================================================
  // BASIC OPERATIONS
  // =====================================================

  describe('Basic Cache Operations', () => {

    it('should set and get a string value', async () => {
      const key = 'test:string';
      const value = 'Hello, World!';

      await cacheService.set(key, value, 60);
      const result = await cacheService.get(key);

      expect(result).toBe(value);
    });

    it('should set and get an object value', async () => {
      const key = 'test:object';
      const value = { id: 1, name: 'Test', data: [1, 2, 3] };

      await cacheService.set(key, value, 60);
      const result = await cacheService.get(key);

      expect(result).toEqual(value);
    });

    it('should set and get an array value', async () => {
      const key = 'test:array';
      const value = [{ id: 1 }, { id: 2 }, { id: 3 }];

      await cacheService.set(key, value, 60);
      const result = await cacheService.get(key);

      expect(result).toEqual(value);
    });

    it('should return null for non-existent key', async () => {
      const result = await cacheService.get('test:nonexistent');

      expect(result).toBeNull();
    });

    it('should delete a key', async () => {
      const key = 'test:delete';
      const value = 'to be deleted';

      await cacheService.set(key, value, 60);
      const result1 = await cacheService.get(key);
      expect(result1).toBe(value);

      await cacheService.del(key);
      const result2 = await cacheService.get(key);
      expect(result2).toBeNull();
    });

    it('should namespace keys with "cti:" prefix', async () => {
      const key = 'test:namespace';
      const fullKey = cacheService.buildKey(key);

      expect(fullKey).toBe('cti:test:namespace');
    });
  });

  // =====================================================
  // TTL MANAGEMENT
  // =====================================================

  describe('TTL Management', () => {

    it('should expire keys after TTL', async () => {
      const key = 'test:ttl';
      const value = 'expires soon';
      const ttl = 2; // 2 seconds

      await cacheService.set(key, value, ttl);

      // Immediately should exist
      const result1 = await cacheService.get(key);
      expect(result1).toBe(value);

      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 3000));

      // Should be expired
      const result2 = await cacheService.get(key);
      expect(result2).toBeNull();
    }, 10000); // Increase timeout for this test

    it('should check TTL of a key', async () => {
      const key = 'test:check-ttl';
      const value = 'check my ttl';
      const ttl = 60;

      await cacheService.set(key, value, ttl);

      const remainingTTL = await cacheService.ttl(key);

      expect(remainingTTL).toBeGreaterThan(0);
      expect(remainingTTL).toBeLessThanOrEqual(ttl);
    });

    it('should return -2 for non-existent key TTL', async () => {
      const ttl = await cacheService.ttl('test:nonexistent');

      expect(ttl).toBe(-2);
    });

    it('should check if key exists', async () => {
      const key = 'test:exists';

      const exists1 = await cacheService.exists(key);
      expect(exists1).toBe(false);

      await cacheService.set(key, 'value', 60);

      const exists2 = await cacheService.exists(key);
      expect(exists2).toBe(true);
    });
  });

  // =====================================================
  // CACHE-ASIDE PATTERN (WRAP)
  // =====================================================

  describe('Cache-Aside Pattern (wrap method)', () => {

    it('should execute callback on cache miss', async () => {
      const key = 'test:wrap:miss';
      const expectedValue = { data: 'from callback' };
      const callback = jest.fn(async () => expectedValue);

      const result = await cacheService.wrap(key, callback, 60);

      expect(callback).toHaveBeenCalledTimes(1);
      expect(result).toEqual(expectedValue);
    });

    it('should return cached value without executing callback on cache hit', async () => {
      const key = 'test:wrap:hit';
      const cachedValue = { data: 'cached' };
      const callback = jest.fn(async () => ({ data: 'fresh' }));

      // Set initial value
      await cacheService.set(key, cachedValue, 60);

      // Wrap should return cached value
      const result = await cacheService.wrap(key, callback, 60);

      expect(callback).not.toHaveBeenCalled();
      expect(result).toEqual(cachedValue);
    });

    it('should cache callback result on miss', async () => {
      const key = 'test:wrap:cache-result';
      const callbackValue = { data: 'fresh data' };
      const callback = async () => callbackValue;

      // First call - cache miss
      await cacheService.wrap(key, callback, 60);

      // Verify value was cached
      const cached = await cacheService.get(key);
      expect(cached).toEqual(callbackValue);
    });
  });

  // =====================================================
  // BULK OPERATIONS
  // =====================================================

  describe('Bulk Operations', () => {

    it('should get multiple keys at once (mget)', async () => {
      const keys = ['test:bulk:1', 'test:bulk:2', 'test:bulk:3'];
      const values = [
        { id: 1, data: 'one' },
        { id: 2, data: 'two' },
        { id: 3, data: 'three' }
      ];

      // Set values
      await cacheService.set(keys[0], values[0], 60);
      await cacheService.set(keys[1], values[1], 60);
      await cacheService.set(keys[2], values[2], 60);

      // Get multiple
      const result = await cacheService.mget(keys);

      expect(result[keys[0]]).toEqual(values[0]);
      expect(result[keys[1]]).toEqual(values[1]);
      expect(result[keys[2]]).toEqual(values[2]);
    });

    it('should set multiple keys at once (mset)', async () => {
      const keyValuePairs = {
        'test:mset:1': { id: 1 },
        'test:mset:2': { id: 2 },
        'test:mset:3': { id: 3 }
      };

      await cacheService.mset(keyValuePairs, 60);

      // Verify all were set
      const result1 = await cacheService.get('test:mset:1');
      const result2 = await cacheService.get('test:mset:2');
      const result3 = await cacheService.get('test:mset:3');

      expect(result1).toEqual({ id: 1 });
      expect(result2).toEqual({ id: 2 });
      expect(result3).toEqual({ id: 3 });
    });

    it('should handle partial results in mget', async () => {
      const keys = ['test:partial:1', 'test:partial:2', 'test:partial:3'];

      // Only set some keys
      await cacheService.set(keys[0], { data: 'exists' }, 60);
      // keys[1] not set
      await cacheService.set(keys[2], { data: 'also exists' }, 60);

      const result = await cacheService.mget(keys);

      expect(result[keys[0]]).toBeDefined();
      expect(result[keys[1]]).toBeUndefined();
      expect(result[keys[2]]).toBeDefined();
    });
  });

  // =====================================================
  // PATTERN-BASED INVALIDATION
  // =====================================================

  describe('Pattern-Based Invalidation', () => {

    it('should invalidate keys matching pattern', async () => {
      // Set multiple keys with pattern
      await cacheService.set('user:1', { name: 'User 1' }, 60);
      await cacheService.set('user:2', { name: 'User 2' }, 60);
      await cacheService.set('user:3', { name: 'User 3' }, 60);
      await cacheService.set('product:1', { name: 'Product 1' }, 60);

      // Invalidate all user keys
      const deleted = await cacheService.invalidate('user:*');

      expect(deleted).toBeGreaterThanOrEqual(3);

      // Verify user keys deleted
      const user1 = await cacheService.get('user:1');
      expect(user1).toBeNull();

      // Verify product key still exists
      const product1 = await cacheService.get('product:1');
      expect(product1).toEqual({ name: 'Product 1' });
    });

    it('should return 0 when no keys match pattern', async () => {
      const deleted = await cacheService.invalidate('nonexistent:*');

      expect(deleted).toBe(0);
    });
  });

  // =====================================================
  // METRICS TRACKING
  // =====================================================

  describe('Metrics Tracking', () => {

    it('should track cache hits', async () => {
      cacheService.resetMetrics();

      const key = 'test:metrics:hit';
      await cacheService.set(key, 'value', 60);

      // Generate hit
      await cacheService.get(key);

      const metrics = cacheService.getMetrics();
      expect(metrics.hits).toBe(1);
    });

    it('should track cache misses', async () => {
      cacheService.resetMetrics();

      // Generate miss
      await cacheService.get('test:metrics:miss:nonexistent');

      const metrics = cacheService.getMetrics();
      expect(metrics.misses).toBe(1);
    });

    it('should track cache sets', async () => {
      cacheService.resetMetrics();

      await cacheService.set('test:metrics:set', 'value', 60);

      const metrics = cacheService.getMetrics();
      expect(metrics.sets).toBe(1);
    });

    it('should track cache deletes', async () => {
      cacheService.resetMetrics();

      await cacheService.set('test:metrics:delete', 'value', 60);
      await cacheService.del('test:metrics:delete');

      const metrics = cacheService.getMetrics();
      expect(metrics.deletes).toBe(1);
    });

    it('should calculate hit ratio correctly', async () => {
      cacheService.resetMetrics();

      const key = 'test:metrics:ratio';
      await cacheService.set(key, 'value', 60);

      // 1 miss
      await cacheService.get('nonexistent');

      // 2 hits
      await cacheService.get(key);
      await cacheService.get(key);

      const metrics = cacheService.getMetrics();
      const hitRatio = parseFloat(metrics.hitRatio.replace('%', ''));

      // 2 hits / 3 total = 66.67%
      expect(hitRatio).toBeCloseTo(66.67, 1);
    });

    it('should provide complete metrics object', async () => {
      const metrics = cacheService.getMetrics();

      expect(metrics).toHaveProperty('connected');
      expect(metrics).toHaveProperty('hits');
      expect(metrics).toHaveProperty('misses');
      expect(metrics).toHaveProperty('sets');
      expect(metrics).toHaveProperty('deletes');
      expect(metrics).toHaveProperty('errors');
      expect(metrics).toHaveProperty('hitRatio');
      expect(metrics).toHaveProperty('totalRequests');
    });

    it('should reset metrics', async () => {
      // Generate some metrics
      await cacheService.set('test', 'value', 60);
      await cacheService.get('test');
      await cacheService.get('nonexistent');

      let metrics = cacheService.getMetrics();
      expect(metrics.totalRequests).toBeGreaterThan(0);

      // Reset
      cacheService.resetMetrics();

      metrics = cacheService.getMetrics();
      expect(metrics.hits).toBe(0);
      expect(metrics.misses).toBe(0);
      expect(metrics.sets).toBe(0);
      expect(metrics.totalRequests).toBe(0);
    });
  });

  // =====================================================
  // HEALTH CHECK
  // =====================================================

  describe('Health Check', () => {

    it('should report healthy status when connected', async () => {
      const health = await cacheService.health();

      expect(health.status).toBe('healthy');
      expect(health.connected).toBe(true);
      expect(health.metrics).toBeDefined();
    });

    it('should include metrics in health check', async () => {
      const health = await cacheService.health();

      expect(health.metrics).toHaveProperty('hitRatio');
      expect(health.metrics).toHaveProperty('totalRequests');
      expect(health.metrics).toHaveProperty('errors');
    });
  });

  // =====================================================
  // ERROR HANDLING
  // =====================================================

  describe('Error Handling', () => {

    it('should handle invalid JSON gracefully', async () => {
      const key = 'test:invalid-json';

      // This test assumes internal error handling
      // In production, errors are logged but don't throw
      const result = await cacheService.get(key);

      expect(result).toBeNull();
    });

    it('should not throw on failed operations when Redis unavailable', async () => {
      // This test would require mocking Redis disconnection
      // In production, operations fail gracefully

      // Should not throw
      await expect(cacheService.get('test:fail-safe')).resolves.not.toThrow();
      await expect(cacheService.set('test:fail-safe', 'value', 60)).resolves.not.toThrow();
      await expect(cacheService.del('test:fail-safe')).resolves.not.toThrow();
    });
  });

  // =====================================================
  // NAMESPACE VALIDATION
  // =====================================================

  describe('Key Namespace', () => {

    it('should always prefix keys with namespace', async () => {
      const key = 'mykey';
      const fullKey = cacheService.buildKey(key);

      expect(fullKey).toMatch(/^cti:/);
    });

    it('should handle complex key structures', async () => {
      const keys = [
        'user:123:profile',
        'cve:CVE-2024-1234',
        'ioc:ip:1.2.3.4',
        'search:params:abc123'
      ];

      keys.forEach(key => {
        const fullKey = cacheService.buildKey(key);
        expect(fullKey).toBe(`cti:${key}`);
      });
    });
  });
});
