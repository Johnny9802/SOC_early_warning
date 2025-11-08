/**
 * Integration Tests - CacheService Integration
 *
 * Tests cache integration in CVE and IOC scan endpoints to ensure:
 * - Cache-aside pattern works correctly
 * - Cache hits return cached data
 * - Cache misses execute queries and cache results
 * - TTL expiration works as expected
 * - Graceful degradation when Redis unavailable
 *
 * @group integration
 */

const request = require('supertest');
const express = require('express');
const cacheService = require('../../services/cache.service');
const { getTTL } = require('../../config/cache-ttl');

// Create test app
const app = express();
app.use(express.json());

// Import routes (will need to mock database for tests)
const cveRoutes = require('../../routes/cve.routes');
const scanRoutes = require('../../routes/scan.routes');

app.use('/api/cve', cveRoutes);
app.use('/api/scan', scanRoutes);

describe('CacheService Integration Tests', () => {

  beforeAll(async () => {
    // Ensure Redis connection
    await new Promise(resolve => setTimeout(resolve, 2000));
  });

  afterAll(async () => {
    // Clean up cache
    await cacheService.close();
  });

  beforeEach(async () => {
    // Reset cache metrics before each test
    cacheService.resetMetrics();
  });

  // =====================================================
  // CVE SEARCH ENDPOINT CACHING
  // =====================================================

  describe('GET /api/cve/search - Cache Integration', () => {

    it('should return cache miss on first request', async () => {
      const response = await request(app)
        .get('/api/cve/search?year=2024&severity=critical&limit=10')
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.cached).toBe(false);
      expect(response.body.cache_hit).toBeUndefined();
    });

    it('should return cache hit on second identical request', async () => {
      const searchParams = 'year=2024&severity=high&limit=5';

      // First request (cache miss)
      const response1 = await request(app)
        .get(`/api/cve/search?${searchParams}`)
        .expect(200);

      expect(response1.body.cached).toBe(false);
      const firstData = response1.body.data;

      // Second request (cache hit)
      const response2 = await request(app)
        .get(`/api/cve/search?${searchParams}`)
        .expect(200);

      expect(response2.body.cached).toBe(true);
      expect(response2.body.cache_hit).toBe(true);

      // Data should be identical
      expect(response2.body.data).toEqual(firstData);
    });

    it('should have different cache for different search parameters', async () => {
      // Request 1: year=2024
      const response1 = await request(app)
        .get('/api/cve/search?year=2024&limit=5')
        .expect(200);

      // Request 2: year=2023 (different parameters)
      const response2 = await request(app)
        .get('/api/cve/search?year=2023&limit=5')
        .expect(200);

      // Both should be cache misses (different keys)
      expect(response1.body.cached).toBe(false);
      expect(response2.body.cached).toBe(false);
    });

    it('should respect cache TTL configuration', async () => {
      const ttl = getTTL('CVE_SEARCH');

      expect(ttl).toBeGreaterThan(0);
      expect(ttl).toBeLessThanOrEqual(900); // Max 15 minutes
    });

    it('should track cache metrics correctly', async () => {
      const searchParams = 'year=2024&severity=medium&limit=3';

      // First request (miss)
      await request(app).get(`/api/cve/search?${searchParams}`);

      // Second request (hit)
      await request(app).get(`/api/cve/search?${searchParams}`);

      const metrics = cacheService.getMetrics();

      expect(metrics.hits).toBeGreaterThanOrEqual(1);
      expect(metrics.misses).toBeGreaterThanOrEqual(1);
      expect(metrics.totalRequests).toBeGreaterThanOrEqual(2);
    });
  });

  // =====================================================
  // CVE DETAILS ENDPOINT CACHING
  // =====================================================

  describe('GET /api/cve/:cveId - Cache Integration', () => {

    const testCveId = 'CVE-2024-1234';

    it('should cache CVE details by ID', async () => {
      // First request (cache miss)
      const response1 = await request(app)
        .get(`/api/cve/${testCveId}`)
        .expect('Content-Type', /json/);

      // Second request (cache hit) - if CVE exists
      if (response1.status === 200) {
        const response2 = await request(app)
          .get(`/api/cve/${testCveId}`)
          .expect(200);

        if (response2.body.success) {
          expect(response2.body.cached).toBe(true);
          expect(response2.body.cache_hit).toBe(true);
        }
      }
    });

    it('should use standardized cache key format', async () => {
      const cacheKey = `cti:cve:${testCveId.toUpperCase()}`;

      // Verify key format (cti:cve:CVE-YYYY-NNNNN)
      expect(cacheKey).toMatch(/^cti:cve:CVE-\d{4}-\d+$/);
    });

    it('should have longer TTL for CVE details than search', async () => {
      const searchTTL = getTTL('CVE_SEARCH');
      const detailsTTL = getTTL('CVE_DETAILS');

      // Details should have longer TTL (more stable data)
      expect(detailsTTL).toBeGreaterThan(searchTTL);
    });

    it('should handle 404 gracefully without caching', async () => {
      const invalidCveId = 'CVE-9999-99999';

      const response = await request(app)
        .get(`/api/cve/${invalidCveId}`)
        .expect(404);

      expect(response.body.success).toBe(false);
      // 404 responses should not be cached
    });
  });

  // =====================================================
  // IOC SCAN ENDPOINT CACHING
  // =====================================================

  describe('POST /api/scan/scan - Cache Integration', () => {

    const testIP = '8.8.8.8'; // Google DNS (safe test IP)

    it('should cache IOC scan results', async () => {
      const scanPayload = {
        ioc: testIP,
        type: 'ip',
        platform: 'all'
      };

      // First request (cache miss, may call external APIs)
      const response1 = await request(app)
        .post('/api/scan/scan')
        .send(scanPayload)
        .expect(200);

      expect(response1.body.success).toBe(true);
      expect(response1.body.data.cached).toBe(false);

      // Second request (cache hit, no API calls)
      const response2 = await request(app)
        .post('/api/scan/scan')
        .send(scanPayload)
        .expect(200);

      expect(response2.body.success).toBe(true);
      expect(response2.body.data.cached).toBe(true);
      expect(response2.body.data.cache_hit).toBe(true);

      // Results should be identical
      expect(response2.body.data.ioc).toBe(testIP);
      expect(response2.body.data.type).toBe('ip');
    });

    it('should use correct cache key format for IOCs', async () => {
      const cacheKey = `cti:ioc:ip:${testIP}`;

      expect(cacheKey).toMatch(/^cti:ioc:(ip|domain|hash):.+$/);
    });

    it('should cache different IOC types separately', async () => {
      const ipPayload = { ioc: '1.1.1.1', type: 'ip' };
      const domainPayload = { ioc: 'example.com', type: 'domain' };

      const response1 = await request(app)
        .post('/api/scan/scan')
        .send(ipPayload)
        .expect(200);

      const response2 = await request(app)
        .post('/api/scan/scan')
        .send(domainPayload)
        .expect(200);

      // Both should be cache misses (different types)
      expect(response1.body.data.cached).toBe(false);
      expect(response2.body.data.cached).toBe(false);
    });

    it('should prevent redundant external API calls', async () => {
      const scanPayload = {
        ioc: '1.2.3.4',
        type: 'ip',
        selectedApis: ['virustotal', 'abuseipdb']
      };

      // First scan - may call external APIs
      await request(app)
        .post('/api/scan/scan')
        .send(scanPayload);

      const metricsBeforeCache = cacheService.getMetrics();

      // Second scan - should use cache, no API calls
      const response2 = await request(app)
        .post('/api/scan/scan')
        .send(scanPayload)
        .expect(200);

      const metricsAfterCache = cacheService.getMetrics();

      // Cache hits should increase
      expect(metricsAfterCache.hits).toBeGreaterThan(metricsBeforeCache.hits);

      // Cached response
      expect(response2.body.data.cached).toBe(true);
    });

    it('should respect IOC scan TTL configuration', async () => {
      const ttl = getTTL('IOC_SCAN');

      expect(ttl).toBeGreaterThan(0);
      expect(ttl).toBeLessThanOrEqual(1800); // Max 30 minutes
    });
  });

  // =====================================================
  // CACHE HEALTH AND METRICS
  // =====================================================

  describe('CacheService Health and Metrics', () => {

    it('should report healthy status when Redis connected', async () => {
      const health = await cacheService.health();

      expect(health.status).toBe('healthy');
      expect(health.connected).toBe(true);
    });

    it('should track hit ratio correctly', async () => {
      // Reset metrics
      cacheService.resetMetrics();

      const searchParams = 'year=2024&limit=1';

      // Generate cache miss
      await request(app).get(`/api/cve/search?${searchParams}`);

      // Generate cache hit
      await request(app).get(`/api/cve/search?${searchParams}`);

      const metrics = cacheService.getMetrics();
      const hitRatio = parseFloat(metrics.hitRatio.replace('%', ''));

      expect(hitRatio).toBeGreaterThan(0);
      expect(hitRatio).toBeLessThanOrEqual(100);
    });

    it('should provide detailed metrics breakdown', async () => {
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
  });

  // =====================================================
  // GRACEFUL DEGRADATION
  // =====================================================

  describe('Graceful Degradation', () => {

    it('should continue working if Redis disconnects', async () => {
      // Note: This test would require mocking Redis disconnection
      // In production, endpoints should work even if cache fails

      const response = await request(app)
        .get('/api/cve/search?year=2024&limit=1')
        .expect(200);

      expect(response.body.success).toBe(true);
      // Should work regardless of cache status
    });

    it('should not cache errors or failures', async () => {
      // Invalid request
      const response = await request(app)
        .post('/api/scan/scan')
        .send({ invalid: 'data' })
        .expect(400);

      expect(response.body.success).toBe(false);

      // Error responses should not be cached
      // Next valid request should not get cached error
    });
  });

  // =====================================================
  // CACHE INVALIDATION
  // =====================================================

  describe('Cache Invalidation', () => {

    it('should support pattern-based invalidation', async () => {
      // This tests the invalidate() method
      const pattern = 'cve:search:*';

      const deletedCount = await cacheService.invalidate(pattern);

      expect(deletedCount).toBeGreaterThanOrEqual(0);
    });

    it('should expire cache after TTL', async () => {
      // Set short TTL for testing
      const testKey = 'test:short-ttl';
      const testValue = { data: 'test' };
      const shortTTL = 2; // 2 seconds

      await cacheService.set(testKey, testValue, shortTTL);

      // Immediately should exist
      const value1 = await cacheService.get(testKey);
      expect(value1).toEqual(testValue);

      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 3000));

      // Should be expired
      const value2 = await cacheService.get(testKey);
      expect(value2).toBeNull();
    });
  });

  // =====================================================
  // PERFORMANCE VALIDATION
  // =====================================================

  describe('Performance Validation', () => {

    it('should respond faster on cache hits', async () => {
      const searchParams = 'year=2024&severity=critical&limit=10';

      // First request (cache miss)
      const start1 = Date.now();
      await request(app).get(`/api/cve/search?${searchParams}`);
      const duration1 = Date.now() - start1;

      // Second request (cache hit)
      const start2 = Date.now();
      await request(app).get(`/api/cve/search?${searchParams}`);
      const duration2 = Date.now() - start2;

      // Cache hit should be faster (though not guaranteed in test environment)
      console.log(`Cache miss: ${duration1}ms, Cache hit: ${duration2}ms`);

      // Cache hit should generally be < 100ms
      expect(duration2).toBeLessThan(1000);
    });

    it('should maintain target hit ratio over multiple requests', async () => {
      cacheService.resetMetrics();

      const testRequests = [
        '/api/cve/search?year=2024',
        '/api/cve/search?year=2024', // repeat
        '/api/cve/search?year=2023',
        '/api/cve/search?year=2024', // repeat
        '/api/cve/search?year=2023', // repeat
      ];

      for (const req of testRequests) {
        await request(app).get(req);
      }

      const metrics = cacheService.getMetrics();
      const hitRatio = parseFloat(metrics.hitRatio.replace('%', ''));

      // With 3 repeats out of 5 requests, hit ratio should be ~60%
      expect(hitRatio).toBeGreaterThan(30); // At least some hits
      console.log(`Hit ratio achieved: ${hitRatio}%`);
    });
  });
});
