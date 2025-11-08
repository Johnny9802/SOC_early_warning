/**
 * Integration Test: Redis Rate Limiter
 * Tests the distributed rate limiting functionality
 */

const { getInstance } = require('../../utils/redis-rate-limiter');
const { createRateLimitMiddleware } = require('../../middleware/redisRateLimit');
const express = require('express');
const request = require('supertest');

describe('Redis Rate Limiter Integration Tests', () => {
  let rateLimiter;
  let testIdentifier = 'test-client-123';

  beforeAll(async () => {
    rateLimiter = getInstance();
    // Wait for Redis connection
    await new Promise(resolve => setTimeout(resolve, 1000));
  });

  afterEach(async () => {
    // Clean up test data after each test
    await rateLimiter.reset(testIdentifier, 'general');
    await rateLimiter.reset(testIdentifier, 'strict');
  });

  afterAll(async () => {
    await rateLimiter.close();
  });

  describe('Basic Rate Limiting', () => {
    it('should allow requests within limit', async () => {
      const result = await rateLimiter.consume(testIdentifier, 'general');

      expect(result.allowed).toBe(true);
      expect(result.remaining).toBeLessThanOrEqual(100);
      expect(result.current).toBe(1);
    });

    it('should block requests exceeding limit', async () => {
      // Consume all points
      const tierConfig = rateLimiter.tiers.strict; // 10 points

      for (let i = 0; i < tierConfig.points; i++) {
        await rateLimiter.consume(testIdentifier, 'strict');
      }

      // Next request should be blocked
      const result = await rateLimiter.consume(testIdentifier, 'strict');

      expect(result.allowed).toBe(false);
      expect(result.remaining).toBe(0);
      expect(result.blocked).toBe(true);
    });

    it('should track remaining points correctly', async () => {
      const result1 = await rateLimiter.consume(testIdentifier, 'strict');
      expect(result1.remaining).toBe(9); // 10 - 1

      const result2 = await rateLimiter.consume(testIdentifier, 'strict');
      expect(result2.remaining).toBe(8); // 10 - 2

      const result3 = await rateLimiter.consume(testIdentifier, 'strict');
      expect(result3.remaining).toBe(7); // 10 - 3
    });

    it('should reset rate limit for identifier', async () => {
      // Consume some points
      await rateLimiter.consume(testIdentifier, 'general');
      await rateLimiter.consume(testIdentifier, 'general');

      // Reset
      await rateLimiter.reset(testIdentifier, 'general');

      // Check status
      const status = await rateLimiter.getStatus(testIdentifier, 'general');
      expect(status.current).toBe(0);
      expect(status.remaining).toBe(100);
    });
  });

  describe('Sliding Window', () => {
    it('should implement sliding window correctly', async () => {
      // Consume some points
      await rateLimiter.consume(testIdentifier, 'strict');
      await rateLimiter.consume(testIdentifier, 'strict');

      const status1 = await rateLimiter.getStatus(testIdentifier, 'strict');
      expect(status1.current).toBe(2);

      // Wait for window to slide (strict tier has 60s window)
      await new Promise(resolve => setTimeout(resolve, 2000));

      // Old requests should still count
      const status2 = await rateLimiter.getStatus(testIdentifier, 'strict');
      expect(status2.current).toBe(2);
    });
  });

  describe('Multiple Tiers', () => {
    it('should handle different tiers independently', async () => {
      // Consume on general tier
      await rateLimiter.consume(testIdentifier, 'general');
      await rateLimiter.consume(testIdentifier, 'general');

      // Consume on strict tier
      await rateLimiter.consume(testIdentifier, 'strict');

      const generalStatus = await rateLimiter.getStatus(testIdentifier, 'general');
      const strictStatus = await rateLimiter.getStatus(testIdentifier, 'strict');

      expect(generalStatus.current).toBe(2);
      expect(strictStatus.current).toBe(1);
    });
  });

  describe('Middleware Integration', () => {
    let app;

    beforeEach(() => {
      app = express();

      const limiter = createRateLimitMiddleware({
        tier: 'strict',
        keyGenerator: (req) => req.headers['x-test-id'] || req.ip
      });

      app.use(limiter);
      app.get('/test', (req, res) => {
        res.json({ success: true });
      });
    });

    it('should allow requests within limit via middleware', async () => {
      const response = await request(app)
        .get('/test')
        .set('X-Test-Id', 'middleware-test-1')
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.headers).toHaveProperty('x-ratelimit-limit');
      expect(response.headers).toHaveProperty('x-ratelimit-remaining');
    });

    it('should block requests exceeding limit via middleware', async () => {
      const testId = 'middleware-test-2';

      // Make requests up to the limit
      for (let i = 0; i < 10; i++) {
        await request(app)
          .get('/test')
          .set('X-Test-Id', testId);
      }

      // Next request should be rate limited
      const response = await request(app)
        .get('/test')
        .set('X-Test-Id', testId)
        .expect(429);

      expect(response.body.success).toBe(false);
      expect(response.body.error).toContain('Too many requests');
      expect(response.headers).toHaveProperty('retry-after');
    });

    it('should set correct rate limit headers', async () => {
      const response = await request(app)
        .get('/test')
        .set('X-Test-Id', 'middleware-test-3')
        .expect(200);

      expect(response.headers['x-ratelimit-limit']).toBeDefined();
      expect(response.headers['x-ratelimit-remaining']).toBeDefined();
      expect(response.headers['x-ratelimit-reset']).toBeDefined();
    });
  });

  describe('Statistics', () => {
    it('should return accurate statistics', async () => {
      // Create some activity
      await rateLimiter.consume('user-1', 'general');
      await rateLimiter.consume('user-2', 'general');
      await rateLimiter.consume('user-3', 'strict');

      const stats = await rateLimiter.getStats();

      expect(stats).toBeDefined();
      expect(stats.general).toBeDefined();
      expect(stats.strict).toBeDefined();
      expect(stats.general.activeIdentifiers).toBeGreaterThan(0);
    });
  });

  describe('Cleanup', () => {
    it('should cleanup expired keys', async () => {
      // Create some rate limit entries
      await rateLimiter.consume('cleanup-test-1', 'general');
      await rateLimiter.consume('cleanup-test-2', 'general');

      // Run cleanup
      await rateLimiter.cleanup();

      // Cleanup should complete without errors
      // Actual expiry happens via Redis TTL
    });
  });

  describe('Error Handling', () => {
    it('should fail open when Redis is unavailable', async () => {
      // Close Redis connection temporarily
      await rateLimiter.redis.disconnect();

      const result = await rateLimiter.consume(testIdentifier, 'general');

      // Should allow request despite Redis being down
      expect(result.allowed).toBe(true);
      expect(result.error).toBe(true);

      // Reconnect
      rateLimiter.redis.connect();
    });
  });
});
