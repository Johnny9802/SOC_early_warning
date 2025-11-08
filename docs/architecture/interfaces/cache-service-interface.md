# Cache Service Interface Specification

**Version:** 1.0.0
**Date:** 2025-11-02
**Owner:** Performance Agent

---

## Overview

This document defines the interface contract for the CacheService class, which provides a centralized Redis-based caching layer for the CTI Platform. The interface ensures consistent caching patterns across all services and enables shared cache across multiple backend instances.

---

## Core Interface

### CacheService Class

**File:** `backend/src/services/cache.service.js`

```javascript
const Redis = require('ioredis');

class CacheService {
  constructor();
  async get(key: string): Promise<any | null>;
  async set(key: string, value: any, ttlSeconds?: number): Promise<boolean>;
  async del(key: string): Promise<boolean>;
  async wrap(key: string, fn: Function, ttl?: number): Promise<any>;
  async invalidate(pattern: string): Promise<number>;
  getMetrics(): Object;
  resetMetrics(): void;
  async close(): Promise<void>;
}

module.exports = new CacheService(); // Singleton export
```

---

## Method Specifications

### 1. get()

Retrieve a value from the cache.

**Signature:**
```javascript
async get(key: string): Promise<any | null>
```

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| key | string | Yes | Cache key (format: `service:entity:identifier`) |

**Returns:**
- `any` - Deserialized cached value if found
- `null` - If key doesn't exist or error occurred

**Side Effects:**
- Increments `metrics.hits` if value found
- Increments `metrics.misses` if value not found
- Increments `metrics.errors` if Redis error

**Error Handling:**
- Returns `null` on error (graceful degradation)
- Logs error with `logger.error()`

**Example:**
```javascript
const cacheService = require('./services/cache.service');

const cveData = await cacheService.get('nvd:cve:CVE-2024-1234');
if (cveData) {
  console.log('Cache hit:', cveData);
} else {
  console.log('Cache miss, fetching from API');
}
```

**Performance:**
- Target: <5ms (p95)
- Includes: Network round-trip + JSON parsing

---

### 2. set()

Store a value in the cache with TTL.

**Signature:**
```javascript
async set(key: string, value: any, ttlSeconds?: number): Promise<boolean>
```

**Parameters:**
| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| key | string | Yes | - | Cache key |
| value | any | Yes | - | Value to cache (will be JSON stringified) |
| ttlSeconds | number | No | 300 | Time to live in seconds (5 min default) |

**Returns:**
- `true` - Value cached successfully
- `false` - Cache operation failed

**Side Effects:**
- Increments `metrics.sets` on success
- Increments `metrics.errors` on failure
- Key auto-expires after TTL

**Error Handling:**
- Returns `false` on error (graceful degradation)
- Logs error with `logger.error()`

**Constraints:**
- `value` must be JSON-serializable
- `ttlSeconds` must be positive integer
- Maximum value size: 512MB (Redis limit)

**Example:**
```javascript
const { CVE_DETAILS } = require('../config/cache-ttl');

const cveData = { cve_id: 'CVE-2024-1234', severity: 'critical' };
const success = await cacheService.set('nvd:cve:CVE-2024-1234', cveData, CVE_DETAILS);

if (success) {
  console.log('Cached CVE data for 1 hour');
}
```

**Performance:**
- Target: <5ms (p95)
- Includes: Network round-trip + JSON serialization

---

### 3. del()

Delete a key from the cache.

**Signature:**
```javascript
async del(key: string): Promise<boolean>
```

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| key | string | Yes | Cache key to delete |

**Returns:**
- `true` - Key deleted successfully (or didn't exist)
- `false` - Delete operation failed

**Side Effects:**
- Increments `metrics.deletes` on success
- Increments `metrics.errors` on failure

**Error Handling:**
- Returns `false` on error
- Logs error with `logger.error()`

**Example:**
```javascript
// Invalidate specific CVE cache
await cacheService.del('nvd:cve:CVE-2024-1234');

// Delete on update
async function updateCVE(cveId, data) {
  await db.update('vulnerabilities', data);
  await cacheService.del(`nvd:cve:${cveId}`); // Invalidate cache
}
```

**Performance:**
- Target: <5ms (p95)

---

### 4. wrap()

Cache-aside pattern helper. Get from cache or execute function and cache result.

**Signature:**
```javascript
async wrap(key: string, fn: Function, ttl?: number): Promise<any>
```

**Parameters:**
| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| key | string | Yes | - | Cache key |
| fn | Function | Yes | - | Async function to execute on cache miss |
| ttl | number | No | 300 | TTL in seconds if caching result |

**Returns:**
- Cached value if exists
- Result of `fn()` if cache miss (and caches it)

**Behavior:**
1. Check cache with `get(key)`
2. If cache hit: return cached value
3. If cache miss: execute `fn()`
4. Cache result with `set(key, result, ttl)`
5. Return result

**Side Effects:**
- Updates cache metrics (hits/misses)
- Caches function result on miss
- Does NOT cache `null` or `undefined` results

**Error Handling:**
- If `fn()` throws: error propagates to caller (cache not updated)
- If `set()` fails: function result still returned (warning logged)

**Example:**
```javascript
const { THREAT_ACTORS } = require('../config/cache-ttl');

async function getThreatActors(limit = 100) {
  const cacheKey = `opencti:threat_actors:limit_${limit}`;

  return await cacheService.wrap(cacheKey, async () => {
    // Expensive API call
    logger.info('Fetching threat actors from OpenCTI API');
    const response = await openCTIClient.get('/threat-actors', { params: { limit } });
    return response.data;
  }, THREAT_ACTORS); // 2 hour TTL
}

// First call: cache miss, executes function, caches result
const actors1 = await getThreatActors(100); // ~3 seconds

// Second call: cache hit, returns immediately
const actors2 = await getThreatActors(100); // ~5ms
```

**Performance:**
- Cache hit: <5ms
- Cache miss: fn() execution time + <5ms cache overhead

---

### 5. invalidate()

Delete multiple keys matching a pattern (use sparingly - O(N) operation).

**Signature:**
```javascript
async invalidate(pattern: string): Promise<number>
```

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| pattern | string | Yes | Redis key pattern (supports `*` and `?` wildcards) |

**Returns:**
- Number of keys deleted (0 if none matched)

**Side Effects:**
- Deletes all matching keys
- Logs invalidation with count

**Performance Warning:**
- Uses `KEYS` command (O(N) complexity)
- Blocks Redis server during scan
- Use only in low-traffic scenarios or off-peak hours

**Alternatives:**
- Prefer versioning keys: `nvd:cve:v2:CVE-2024-1234`
- Use tags/sets for grouped invalidation

**Example:**
```javascript
// Invalidate all threat actor caches
const deleted = await cacheService.invalidate('opencti:threat_actors:*');
console.log(`Invalidated ${deleted} threat actor caches`);

// Invalidate all caches for a service
await cacheService.invalidate('nvd:*');

// Invalidate specific subset
await cacheService.invalidate('device:user:123e4567-*');
```

**Performance:**
- Time: O(N) where N = total keys in Redis
- Avoid in high-frequency operations

---

### 6. getMetrics()

Get cache performance metrics.

**Signature:**
```javascript
getMetrics(): Object
```

**Returns:**
```javascript
{
  hits: number,          // Total cache hits
  misses: number,        // Total cache misses
  errors: number,        // Total cache errors
  sets: number,          // Total cache writes
  deletes: number,       // Total cache deletes
  hitRatio: string       // Hit ratio percentage (e.g., "72.45")
}
```

**Side Effects:**
- None (read-only)

**Example:**
```javascript
const metrics = cacheService.getMetrics();
console.log(`Cache hit ratio: ${metrics.hitRatio}%`);
console.log(`Total operations: ${metrics.hits + metrics.misses}`);

// Expose to Prometheus
app.get('/metrics', (req, res) => {
  const cacheMetrics = cacheService.getMetrics();
  // ... export to Prometheus format
});
```

**Performance:**
- O(1) operation (simple object return)

---

### 7. resetMetrics()

Reset all cache metrics to zero (for testing).

**Signature:**
```javascript
resetMetrics(): void
```

**Side Effects:**
- Sets all metric counters to 0

**Example:**
```javascript
// In test setup
beforeEach(() => {
  cacheService.resetMetrics();
});

test('cache hit increments counter', async () => {
  await cacheService.set('test:key', 'value', 60);
  await cacheService.get('test:key');

  const metrics = cacheService.getMetrics();
  expect(metrics.hits).toBe(1);
});
```

---

### 8. close()

Gracefully close Redis connection.

**Signature:**
```javascript
async close(): Promise<void>
```

**Side Effects:**
- Closes Redis connection
- Flushes pending commands
- No further cache operations allowed

**Example:**
```javascript
// In application shutdown
process.on('SIGTERM', async () => {
  logger.info('Shutting down gracefully');
  await cacheService.close();
  await db.close();
  process.exit(0);
});
```

---

## Cache Key Naming Convention

### Pattern
```
<service>:<entity>:<identifier>[:<sub-entity>]
```

### Examples

| Key | Description | TTL |
|-----|-------------|-----|
| `opencti:threat_actors:limit_100` | OpenCTI threat actors (limit 100) | 2 hours |
| `opencti:attack_patterns:all` | All attack patterns | 6 hours |
| `nvd:cve:CVE-2024-1234` | NVD CVE details | 1 hour |
| `vendor:cisco:cves` | Cisco vendor CVE feed | 30 min |
| `ncscc:active_attacks:latest` | NCSCC active attacks | 5 min |
| `device:123e4567-e89b-12d3-a456-426614174000` | Device configuration | 15 min |
| `scan:ip:1.1.1.1:virustotal` | VirusTotal IP scan result | 10 min |
| `auth:blacklist:eyJhbGci...` | Blacklisted JWT token | 15 min |
| `csrf:session:abc123` | CSRF token | 15 min |
| `ratelimit:ip:192.168.1.1:general` | Rate limit counter | 15 min |

### Naming Rules
1. **Use colons** to separate components
2. **Start with service name** (lowercase)
3. **Include entity type** (singular form)
4. **Add unique identifier** (ID, hash, etc.)
5. **Append sub-entity** if needed (optional)
6. **Avoid special characters** except `:`, `-`, `_`

---

## TTL Configuration

**File:** `backend/src/config/cache-ttl.js`

```javascript
module.exports = {
  // Threat Intelligence (slow-changing data)
  THREAT_ACTORS: 2 * 60 * 60,      // 2 hours (7200s)
  ATTACK_PATTERNS: 6 * 60 * 60,    // 6 hours (21600s)

  // CVE Data (moderate change frequency)
  CVE_DETAILS: 60 * 60,            // 1 hour (3600s)
  VENDOR_FEEDS: 30 * 60,           // 30 minutes (1800s)

  // Real-time Data (high change frequency)
  ACTIVE_ATTACKS: 5 * 60,          // 5 minutes (300s)
  IOC_SCAN: 10 * 60,               // 10 minutes (600s)

  // User Data
  DEVICE_CONFIG: 15 * 60,          // 15 minutes (900s)
  USER_PROFILE: 10 * 60,           // 10 minutes (600s)

  // Security Tokens (match token lifetime)
  AUTH_BLACKLIST: 15 * 60,         // 15 minutes (900s)
  CSRF_TOKEN: 15 * 60,             // 15 minutes (900s)
  RATE_LIMIT: 15 * 60              // 15 minutes (900s)
};
```

---

## Error Handling & Graceful Degradation

### Principle: Fail Open

If Redis is unavailable, the application should continue to function (without caching).

```javascript
async get(key) {
  try {
    const value = await this.redis.get(key);
    // ... normal flow
  } catch (error) {
    // Graceful degradation: return null, don't crash
    logger.error('Cache get error', { key, error: error.message });
    this.metrics.errors++;
    return null; // Treat as cache miss
  }
}
```

### Redis Connection Events

```javascript
this.redis.on('connect', () => {
  logger.info('Redis cache connected');
});

this.redis.on('ready', () => {
  logger.info('Redis cache ready');
});

this.redis.on('error', (err) => {
  logger.error('Redis cache error', { error: err.message });
  this.metrics.errors++;
});

this.redis.on('close', () => {
  logger.warn('Redis cache connection closed');
});

this.redis.on('reconnecting', () => {
  logger.info('Redis cache reconnecting');
});
```

---

## Testing Interface

### Unit Tests

```javascript
// backend/src/services/__tests__/cache.service.test.js
const cacheService = require('../cache.service');

describe('CacheService', () => {
  beforeEach(() => {
    cacheService.resetMetrics();
  });

  afterAll(async () => {
    await cacheService.close();
  });

  describe('get/set', () => {
    it('should store and retrieve values', async () => {
      await cacheService.set('test:key', { foo: 'bar' }, 60);
      const value = await cacheService.get('test:key');

      expect(value).toEqual({ foo: 'bar' });
    });

    it('should return null for non-existent keys', async () => {
      const value = await cacheService.get('test:nonexistent');
      expect(value).toBeNull();
    });

    it('should respect TTL', async () => {
      await cacheService.set('test:ttl', 'value', 1); // 1 second TTL
      await new Promise(resolve => setTimeout(resolve, 1500)); // Wait 1.5s

      const value = await cacheService.get('test:ttl');
      expect(value).toBeNull(); // Should have expired
    });
  });

  describe('wrap', () => {
    it('should execute function on cache miss', async () => {
      const fn = jest.fn().mockResolvedValue('result');

      const result = await cacheService.wrap('test:wrap', fn, 60);

      expect(result).toBe('result');
      expect(fn).toHaveBeenCalledTimes(1);
    });

    it('should return cached value on cache hit', async () => {
      const fn = jest.fn().mockResolvedValue('result');

      await cacheService.wrap('test:wrap2', fn, 60);
      const result = await cacheService.wrap('test:wrap2', fn, 60);

      expect(result).toBe('result');
      expect(fn).toHaveBeenCalledTimes(1); // Only called once
    });
  });

  describe('metrics', () => {
    it('should track cache hits and misses', async () => {
      await cacheService.set('test:metrics', 'value', 60);

      await cacheService.get('test:metrics');  // hit
      await cacheService.get('test:missing');  // miss

      const metrics = cacheService.getMetrics();
      expect(metrics.hits).toBe(1);
      expect(metrics.misses).toBe(1);
      expect(metrics.hitRatio).toBe('50.00');
    });
  });
});
```

### Integration Tests

```javascript
// backend/src/__tests__/integration/cache-integration.test.js
describe('Cache Integration', () => {
  it('should cache OpenCTI threat actors', async () => {
    const service = new OpenCTIService();

    // First call - cache miss
    const start1 = Date.now();
    const actors1 = await service.getThreatActors(100);
    const time1 = Date.now() - start1;

    // Second call - cache hit
    const start2 = Date.now();
    const actors2 = await service.getThreatActors(100);
    const time2 = Date.now() - start2;

    expect(actors1).toEqual(actors2);
    expect(time2).toBeLessThan(time1 / 10); // Cache should be 10x faster
  });
});
```

---

## Performance Monitoring

### Prometheus Metrics

```javascript
// backend/src/utils/metrics.js
const promClient = require('prom-client');

const cacheOperations = new promClient.Counter({
  name: 'cache_operations_total',
  help: 'Total cache operations',
  labelNames: ['operation', 'result']
});

const cacheLatency = new promClient.Histogram({
  name: 'cache_operation_duration_seconds',
  help: 'Cache operation latency',
  labelNames: ['operation'],
  buckets: [0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1]
});

// Instrument CacheService methods
async get(key) {
  const start = Date.now();
  try {
    const value = await this.redis.get(key);

    cacheOperations.inc({ operation: 'get', result: value ? 'hit' : 'miss' });
    cacheLatency.observe({ operation: 'get' }, (Date.now() - start) / 1000);

    // ... rest of logic
  } catch (error) {
    cacheOperations.inc({ operation: 'get', result: 'error' });
    // ... error handling
  }
}
```

### Grafana Queries

```promql
# Cache hit ratio
(
  sum(rate(cache_operations_total{result="hit"}[5m]))
  /
  sum(rate(cache_operations_total[5m]))
) * 100

# Cache latency (p95)
histogram_quantile(0.95, rate(cache_operation_duration_seconds_bucket[5m]))

# Cache error rate
rate(cache_operations_total{result="error"}[5m])
```

---

## Best Practices

### DO ✅
1. **Use `wrap()` for cache-aside pattern** - Simplest and most reliable
2. **Set appropriate TTLs** - Balance freshness vs cache hit ratio
3. **Handle cache failures gracefully** - Return `null`, don't crash
4. **Use descriptive cache keys** - Follow naming convention
5. **Invalidate on updates** - Delete cache when data changes
6. **Monitor cache metrics** - Track hit ratio and latency
7. **Serialize complex objects** - Use JSON for simplicity

### DON'T ❌
1. **Don't cache sensitive data unencrypted** - Passwords, tokens, PII
2. **Don't use `invalidate()` in hot paths** - O(N) operation blocks Redis
3. **Don't cache large objects** - >1MB per key (consider compression)
4. **Don't rely solely on cache** - Always have fallback logic
5. **Don't set TTL too low** - <30s defeats purpose of caching
6. **Don't cache `null` or `undefined`** - Results in misleading hit ratio
7. **Don't forget to test TTL expiration** - Ensure stale data is purged

---

## Migration Checklist

### Service Integration Steps

1. **Import CacheService**
   ```javascript
   const cacheService = require('./services/cache.service');
   const { THREAT_ACTORS } = require('../config/cache-ttl');
   ```

2. **Replace in-memory cache**
   ```javascript
   // BEFORE
   this.cache = new Map();

   // AFTER
   // Delete in-memory cache, use cacheService.wrap()
   ```

3. **Update methods to use wrap()**
   ```javascript
   async getThreatActors(limit = 100) {
     const cacheKey = `opencti:threat_actors:limit_${limit}`;

     return await cacheService.wrap(cacheKey, async () => {
       return await this.fetchFromAPI(limit);
     }, THREAT_ACTORS);
   }
   ```

4. **Add cache invalidation on updates**
   ```javascript
   async updateThreatActor(id, data) {
     await this.api.update(id, data);
     await cacheService.invalidate(`opencti:threat_actors:*`);
   }
   ```

5. **Test cache behavior**
   - Verify cache hits on repeated calls
   - Confirm TTL expiration
   - Test graceful degradation if Redis down

---

## Changelog

| Version | Date | Changes |
|---------|------|---------|
| 1.0.0 | 2025-11-02 | Initial interface specification |

---

## Approval

**Lead Architect:** _____________________________ Date: ___________

**Performance Lead:** _____________________________ Date: ___________

**Development Lead:** _____________________________ Date: ___________
