# ADR-003: Redis Caching Strategy

**Status:** Proposed
**Date:** 2025-11-02
**Decision Makers:** Lead Architect, Performance Agent
**Stakeholders:** Development Team, DevOps Team

---

## Context and Problem Statement

The CTI Platform currently uses **in-memory caching** (JavaScript `Map` objects) scattered across multiple services:

**Current State (from codebase analysis):**
```javascript
// backend/src/services/ncscc/ncscc.service.js (line 36)
this.cache = {
  activeAttacks: null,
  aptGroups: null,
  attackPatterns: null,
  campaigns: null,
  threats: null,
  lastUpdate: null,
  ttl: 2 * 60 * 1000  // 2 minutes
};

// backend/src/services/cvefeed/cvefeed.service.js (line 20)
const cache = new Map();
```

**Problems with Current Approach:**

1. **Not shared across instances** - Each backend instance has its own cache
   - Cache invalidation inconsistencies
   - Wasted memory (duplicate data)
   - Lower cache hit ratios

2. **No persistence** - Cache lost on server restart
   - Cold start performance degradation
   - Thundering herd problem (all instances fetch simultaneously)

3. **No eviction policy** - Memory leaks possible
   - Unbounded cache growth
   - No LRU/LFU eviction

4. **No monitoring** - Cannot measure cache effectiveness
   - No hit/miss ratio metrics
   - No visibility into cache size

5. **Inconsistent TTL strategies** - Different TTLs per service
   - No unified caching policy
   - Hard to reason about data freshness

**Performance Impact:**
- **OpenCTI API calls:** 1-3 seconds per request (rate limited)
- **NVD API calls:** 2-5 seconds per request (rate limited)
- **PostgreSQL queries:** 50-500ms for complex joins
- **External threat intel APIs:** 500ms-3s per request

We need a **centralized caching strategy** that:
- Shares cache across all backend instances
- Persists data to survive restarts
- Implements smart eviction policies
- Provides cache metrics and monitoring
- Supports different TTL strategies per use case
- Gracefully degrades if Redis fails

---

## Decision Drivers

### Performance Requirements
- **Reduce API latency** - 40% improvement target (800ms → 480ms)
- **Cache hit ratio** - Target 70%+ for frequently accessed data
- **Fast cache operations** - < 5ms for get/set operations
- **Support high throughput** - 1000+ requests/second

### Scalability Requirements
- **Horizontal scaling** - Shared cache across multiple backend instances
- **Memory efficiency** - Evict stale data automatically
- **Persistence** - Survive server restarts without cold start penalty

### Operational Requirements
- **Monitoring** - Metrics for hit/miss ratio, eviction rate, memory usage
- **Graceful degradation** - Continue operation if Redis fails
- **Configuration** - Tunable TTLs per use case
- **Debugging** - Ability to inspect and flush cache

---

## Considered Options

### Option 1: In-Memory Cache (Current State)

**Pattern:** JavaScript `Map` or `Object` in Node.js process memory

**Pros:**
- ✅ Simple implementation
- ✅ No external dependencies
- ✅ Fast access (< 1ms)

**Cons:**
- ❌ Not shared across instances
- ❌ Lost on restart
- ❌ No eviction policy (memory leak risk)
- ❌ No monitoring

**Verdict:** ❌ Not suitable for production with multiple instances

---

### Option 2: Redis with ioredis (Recommended)

**Pattern:** Centralized cache with Redis + ioredis client library

**Pros:**
- ✅ **Shared across instances** - Single source of truth
- ✅ **Persistent** - Survives restarts (with AOF/RDB)
- ✅ **Built-in eviction** - LRU, LFU, TTL-based expiration
- ✅ **Monitoring** - Built-in INFO commands for metrics
- ✅ **Battle-tested** - Proven at scale (Twitter, GitHub, StackOverflow)
- ✅ **Rich data structures** - Strings, hashes, sets, sorted sets
- ✅ **Atomic operations** - INCR, DECR for counters
- ✅ **Already deployed** - Redis already in docker-compose.yml

**Cons:**
- ⚠️ **Network overhead** - ~2-5ms vs <1ms for in-memory
- ⚠️ **External dependency** - Requires Redis server
- ⚠️ **Serialization cost** - JSON.stringify/parse for objects

**Performance:**
- GET: ~2ms (localhost)
- SET: ~2ms (localhost)
- Throughput: 100,000+ ops/sec (single instance)

**Verdict:** ✅ **Best choice for production**

---

### Option 3: Memcached

**Pattern:** Distributed memory caching system

**Pros:**
- ✅ Simple key-value store
- ✅ Multi-threaded (better CPU utilization)
- ✅ Slightly faster than Redis for pure caching

**Cons:**
- ❌ No persistence (cache always lost on restart)
- ❌ No data structures (only strings)
- ❌ Less feature-rich than Redis
- ❌ Would require new infrastructure (Redis already deployed)

**Verdict:** ❌ Redis already deployed, no reason to add Memcached

---

### Option 4: Node-cache with Clustering

**Pattern:** In-memory cache with cluster synchronization

**Pros:**
- ✅ No external dependency

**Cons:**
- ❌ Complex synchronization logic
- ❌ Not truly shared (each instance still has copy)
- ❌ Eventual consistency issues
- ❌ More complex than Redis

**Verdict:** ❌ Over-engineered, Redis is simpler

---

## Decision Outcome

**Chosen Option:** **Option 2 - Redis with ioredis**

### Rationale

1. **Already deployed:**
   - Redis already in `docker-compose.yml`
   - Currently used for rate limiting
   - No new infrastructure needed

2. **Performance benefits:**
   - Cache hit reduces API calls from 1-3s to 2-5ms (600x faster)
   - Target 70%+ hit ratio = 70% of requests avoid slow APIs
   - Shared cache improves hit ratio across instances

3. **Operational benefits:**
   - Built-in monitoring (INFO commands)
   - Persistence with AOF/RDB
   - Battle-tested at massive scale

4. **Developer experience:**
   - Simple API (get, set, del, ttl)
   - Well-documented library (ioredis)
   - Easy to test locally

---

## Implementation Details

### Cache Service Architecture

```javascript
// backend/src/services/cache.service.js
const Redis = require('ioredis');
const logger = require('../utils/logger');

class CacheService {
  constructor() {
    this.redis = new Redis(process.env.REDIS_URL, {
      enableOfflineQueue: false,  // Fail fast if Redis down
      maxRetriesPerRequest: 3,
      retryStrategy: (times) => {
        const delay = Math.min(times * 50, 2000);
        return delay; // Exponential backoff
      },
      reconnectOnError: (err) => {
        const targetError = 'READONLY';
        if (err.message.includes(targetError)) {
          return true; // Reconnect if Redis is read-only
        }
        return false;
      }
    });

    // Metrics
    this.metrics = {
      hits: 0,
      misses: 0,
      errors: 0,
      sets: 0,
      deletes: 0
    };

    // Event handlers
    this.redis.on('connect', () => {
      logger.info('Redis cache connected');
    });

    this.redis.on('error', (err) => {
      logger.error('Redis cache error', { error: err.message });
      this.metrics.errors++;
    });

    this.redis.on('close', () => {
      logger.warn('Redis cache connection closed');
    });
  }

  /**
   * Get value from cache
   * @param {string} key
   * @returns {Promise<any|null>}
   */
  async get(key) {
    try {
      const value = await this.redis.get(key);

      if (value) {
        this.metrics.hits++;
        logger.debug('Cache hit', { key });
        return JSON.parse(value);
      }

      this.metrics.misses++;
      logger.debug('Cache miss', { key });
      return null;
    } catch (error) {
      this.metrics.errors++;
      logger.error('Cache get error', { key, error: error.message });
      return null; // Fail gracefully
    }
  }

  /**
   * Set value in cache with TTL
   * @param {string} key
   * @param {any} value
   * @param {number} ttlSeconds - Time to live in seconds
   * @returns {Promise<boolean>}
   */
  async set(key, value, ttlSeconds = 300) {
    try {
      await this.redis.setex(
        key,
        ttlSeconds,
        JSON.stringify(value)
      );
      this.metrics.sets++;
      logger.debug('Cache set', { key, ttl: ttlSeconds });
      return true;
    } catch (error) {
      this.metrics.errors++;
      logger.error('Cache set error', { key, error: error.message });
      return false;
    }
  }

  /**
   * Delete key from cache
   * @param {string} key
   * @returns {Promise<boolean>}
   */
  async del(key) {
    try {
      await this.redis.del(key);
      this.metrics.deletes++;
      logger.debug('Cache delete', { key });
      return true;
    } catch (error) {
      this.metrics.errors++;
      logger.error('Cache delete error', { key, error: error.message });
      return false;
    }
  }

  /**
   * Cache-aside pattern: Get from cache or execute function
   * @param {string} key
   * @param {Function} fn - Async function to execute on cache miss
   * @param {number} ttl - Time to live in seconds
   * @returns {Promise<any>}
   */
  async wrap(key, fn, ttl = 300) {
    // Try cache first
    const cached = await this.get(key);
    if (cached !== null) {
      return cached;
    }

    // Execute function and cache result
    try {
      const result = await fn();

      // Only cache non-null/undefined results
      if (result !== null && result !== undefined) {
        await this.set(key, result, ttl);
      }

      return result;
    } catch (error) {
      logger.error('Cache wrap function error', { key, error: error.message });
      throw error; // Propagate original error
    }
  }

  /**
   * Invalidate cache by pattern (use sparingly - O(N) operation)
   * @param {string} pattern - Redis key pattern (e.g., "user:*")
   * @returns {Promise<number>} - Number of keys deleted
   */
  async invalidate(pattern) {
    try {
      const keys = await this.redis.keys(pattern);
      if (keys.length > 0) {
        const deleted = await this.redis.del(...keys);
        logger.info('Cache invalidated', { pattern, count: deleted });
        return deleted;
      }
      return 0;
    } catch (error) {
      logger.error('Cache invalidation error', { pattern, error: error.message });
      return 0;
    }
  }

  /**
   * Get cache metrics
   * @returns {Object}
   */
  getMetrics() {
    const total = this.metrics.hits + this.metrics.misses;
    return {
      ...this.metrics,
      hitRatio: total > 0 ? ((this.metrics.hits / total) * 100).toFixed(2) : 0
    };
  }

  /**
   * Reset metrics (for testing)
   */
  resetMetrics() {
    this.metrics = {
      hits: 0,
      misses: 0,
      errors: 0,
      sets: 0,
      deletes: 0
    };
  }

  /**
   * Close Redis connection
   */
  async close() {
    await this.redis.quit();
  }
}

// Singleton instance
module.exports = new CacheService();
```

### TTL Strategy

Different TTL values for different data types:

| Data Type | TTL | Rationale |
|-----------|-----|-----------|
| **OpenCTI threat actors** | 2 hours (7200s) | Slow-changing data, expensive API |
| **OpenCTI attack patterns** | 6 hours (21600s) | Very stable data |
| **NVD CVE details** | 1 hour (3600s) | Updates daily, moderate frequency |
| **Vendor CVE feeds** | 30 minutes (1800s) | Updates hourly |
| **NCSCC active attacks** | 5 minutes (300s) | Real-time threat data |
| **Device configurations** | 15 minutes (900s) | User-modified data |
| **IOC scan results** | 10 minutes (600s) | Third-party API results |
| **Authentication tokens (blacklist)** | Token lifetime (900s) | Exact match to token expiration |
| **CSRF tokens** | 15 minutes (900s) | Match cookie lifetime |
| **Rate limit counters** | Window size (900s) | Match rate limit window |

```javascript
// backend/src/config/cache-ttl.js
module.exports = {
  THREAT_ACTORS: 2 * 60 * 60,      // 2 hours
  ATTACK_PATTERNS: 6 * 60 * 60,    // 6 hours
  CVE_DETAILS: 60 * 60,            // 1 hour
  VENDOR_FEEDS: 30 * 60,           // 30 minutes
  ACTIVE_ATTACKS: 5 * 60,          // 5 minutes
  DEVICE_CONFIG: 15 * 60,          // 15 minutes
  IOC_SCAN: 10 * 60,               // 10 minutes
  AUTH_BLACKLIST: 15 * 60,         // 15 minutes (match access token)
  CSRF_TOKEN: 15 * 60,             // 15 minutes
  RATE_LIMIT: 15 * 60              // 15 minutes
};
```

### Cache Key Naming Convention

```javascript
// Pattern: <service>:<entity>:<identifier>[:<sub-entity>]

// Examples:
'opencti:threat_actor:apt29'
'opencti:attack_patterns:all'
'nvd:cve:CVE-2024-1234'
'vendor:cisco:cves'
'ncscc:active_attacks:2024-11-02'
'device:123e4567-e89b-12d3-a456-426614174000'
'scan:ip:1.1.1.1:virustotal'
'auth:blacklist:eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...'
'csrf:session:abc123'
'ratelimit:ip:192.168.1.1:general'
```

### Service Integration Examples

#### Example 1: OpenCTI Service

```javascript
// backend/src/services/opencti/opencti.service.js
const cacheService = require('../cache.service');
const { THREAT_ACTORS, ATTACK_PATTERNS } = require('../../config/cache-ttl');

class OpenCTIService {
  async getThreatActors(limit = 100) {
    const cacheKey = `opencti:threat_actors:limit_${limit}`;

    return await cacheService.wrap(cacheKey, async () => {
      logger.info('Fetching threat actors from OpenCTI API');
      const response = await this.client.get('/threat-actors', { params: { limit } });
      return response.data;
    }, THREAT_ACTORS);
  }

  async getAttackPatterns(limit = 100) {
    const cacheKey = `opencti:attack_patterns:limit_${limit}`;

    return await cacheService.wrap(cacheKey, async () => {
      logger.info('Fetching attack patterns from OpenCTI API');
      const response = await this.client.get('/attack-patterns', { params: { limit } });
      return response.data;
    }, ATTACK_PATTERNS);
  }

  // Cache invalidation on update
  async updateThreatActor(id, data) {
    const result = await this.client.put(`/threat-actors/${id}`, data);

    // Invalidate all threat actor caches
    await cacheService.invalidate('opencti:threat_actors:*');

    return result.data;
  }
}
```

#### Example 2: CVE Service

```javascript
// backend/src/services/cve.service.js
const cacheService = require('./cache.service');
const { CVE_DETAILS } = require('../config/cache-ttl');

class CVEService {
  async getCVEById(cveId) {
    const cacheKey = `nvd:cve:${cveId}`;

    return await cacheService.wrap(cacheKey, async () => {
      logger.info('Fetching CVE from NVD API', { cveId });
      const response = await this.nvdClient.get(`/cves/${cveId}`);
      return response.data;
    }, CVE_DETAILS);
  }

  async searchCVEs(filters) {
    // Don't cache complex searches (too many permutations)
    logger.info('Searching CVEs in database', { filters });
    return await this.database.search(filters);
  }
}
```

#### Example 3: NCSCC Service (Replace Existing Cache)

```javascript
// BEFORE (in-memory cache)
this.cache = {
  activeAttacks: null,
  aptGroups: null,
  lastUpdate: null,
  ttl: 2 * 60 * 1000
};

if (this.cache.activeAttacks && Date.now() - this.cache.lastUpdate < this.cache.ttl) {
  return this.cache.activeAttacks;
}

// AFTER (Redis cache)
const cacheService = require('../cache.service');
const { ACTIVE_ATTACKS } = require('../../config/cache-ttl');

async getActiveAttacks() {
  const cacheKey = 'ncscc:active_attacks:latest';

  return await cacheService.wrap(cacheKey, async () => {
    logger.info('Fetching active attacks from NCSCC API');
    const response = await this.client.get('/active-attacks');
    return response.data;
  }, ACTIVE_ATTACKS);
}
```

### Redis Configuration

```yaml
# docker-compose.yml
redis:
  image: redis:7-alpine
  container_name: cti-redis
  restart: unless-stopped
  command: >
    redis-server
    --maxmemory 1gb
    --maxmemory-policy allkeys-lru
    --appendonly yes
    --appendfsync everysec
    --save 900 1
    --save 300 10
    --save 60 10000
  ports:
    - "6379:6379"
  volumes:
    - redis_data:/data
  healthcheck:
    test: ["CMD", "redis-cli", "ping"]
    interval: 15s
    retries: 5
    start_period: 10s
  deploy:
    resources:
      limits:
        memory: 1G
        cpus: '1.0'
      reservations:
        memory: 256M
        cpus: '0.25'
```

**Configuration Explained:**
- `maxmemory 1gb` - Limit Redis memory usage
- `maxmemory-policy allkeys-lru` - Evict least recently used keys when full
- `appendonly yes` - Enable AOF persistence (durability)
- `appendfsync everysec` - Sync to disk every second (balance performance/durability)
- `save 900 1` - RDB snapshot if 1 key changed in 15 min
- `save 300 10` - RDB snapshot if 10 keys changed in 5 min
- `save 60 10000` - RDB snapshot if 10,000 keys changed in 1 min

---

## Consequences

### Positive

1. **Performance improvements:**
   - ✅ API latency reduced by 40% (800ms → 480ms target)
   - ✅ Cache hit ratio 70%+ = 70% of requests avoid slow APIs
   - ✅ Reduced load on external APIs (rate limit compliance)
   - ✅ Reduced PostgreSQL query load

2. **Scalability:**
   - ✅ Shared cache across all backend instances
   - ✅ Higher effective cache hit ratio (no duplicate fetches)
   - ✅ Horizontal scaling without cache duplication

3. **Operational benefits:**
   - ✅ Persistence survives server restarts (no cold start penalty)
   - ✅ Built-in monitoring (INFO commands, metrics)
   - ✅ Graceful degradation if Redis fails
   - ✅ Easy to debug (redis-cli inspect keys)

4. **Developer experience:**
   - ✅ Simple API (`wrap` method handles cache-aside pattern)
   - ✅ Centralized cache logic (no scattered `Map` objects)
   - ✅ Easy to test (mock CacheService)

### Negative

1. **Network overhead:**
   - ⚠️ ~2-5ms per cache operation (vs <1ms in-memory)
   - ⚠️ Serialization cost (JSON.stringify/parse)

2. **Operational complexity:**
   - ⚠️ Redis server management (monitoring, backups)
   - ⚠️ Potential single point of failure (mitigated by graceful degradation)

3. **Memory usage:**
   - ⚠️ Redis memory consumption (1GB configured)
   - ⚠️ Need to monitor eviction rate

4. **Development effort:**
   - ⚠️ Replace all in-memory caches (~10 services)
   - ⚠️ Test cache invalidation logic
   - ⚠️ ~20 hours of development effort

---

## Migration Plan

### Phase 1: CacheService Implementation (Week 1, Day 1-2)
- [ ] Implement `CacheService` class
- [ ] Add Prometheus metrics integration
- [ ] Write unit tests (90%+ coverage)
- [ ] Document cache key naming convention

### Phase 2: High-Impact Services (Week 1, Day 3-4)
- [ ] Replace NCSCC in-memory cache
- [ ] Replace CVEFeed in-memory cache
- [ ] Replace OpenCTI service cache
- [ ] Test cache hit ratios

### Phase 3: Remaining Services (Week 2, Day 1-2)
- [ ] Integrate with authentication (token blacklist)
- [ ] Integrate with CSRF protection
- [ ] Integrate with rate limiting (already using Redis)
- [ ] Integrate with device service
- [ ] Integrate with vendor services

### Phase 4: Monitoring & Optimization (Week 2, Day 3-5)
- [ ] Set up Grafana dashboard for cache metrics
- [ ] Tune TTL values based on hit ratio data
- [ ] Implement cache warming for critical data
- [ ] Load test with caching enabled
- [ ] Document cache strategy

---

## Monitoring & Alerting

### Prometheus Metrics

```javascript
// backend/src/utils/metrics.js
const promClient = require('prom-client');

// Cache hit/miss counter
const cacheOperations = new promClient.Counter({
  name: 'cache_operations_total',
  help: 'Total cache operations',
  labelNames: ['operation', 'result'] // operation: get/set/del, result: hit/miss/error
});

// Cache operation duration
const cacheLatency = new promClient.Histogram({
  name: 'cache_operation_duration_seconds',
  help: 'Cache operation latency',
  labelNames: ['operation'],
  buckets: [0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1]
});

// Update in CacheService methods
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

### Grafana Dashboard

**Metrics to Display:**
1. **Cache Hit Ratio** - `cache_operations_total{result="hit"} / cache_operations_total`
2. **Cache Latency (p95)** - `histogram_quantile(0.95, cache_operation_duration_seconds)`
3. **Redis Memory Usage** - `redis_memory_used_bytes`
4. **Eviction Rate** - `redis_evicted_keys_total`
5. **Cache Operations/sec** - `rate(cache_operations_total[1m])`

**Alerts:**
- Cache hit ratio < 50% (warning)
- Cache hit ratio < 30% (critical)
- Redis memory > 90% (warning)
- Cache latency p95 > 50ms (warning)
- Redis connection errors (critical)

---

## Validation Criteria

### Functional Testing
- [ ] CacheService `get()` retrieves cached values
- [ ] CacheService `set()` stores values with TTL
- [ ] CacheService `wrap()` implements cache-aside pattern
- [ ] CacheService `invalidate()` deletes keys by pattern
- [ ] TTL expiration works correctly
- [ ] Graceful degradation if Redis unavailable

### Performance Testing
- [ ] Cache GET operation < 5ms (p95)
- [ ] Cache SET operation < 5ms (p95)
- [ ] Cache hit ratio > 70% after warm-up
- [ ] API response time reduced by 40%
- [ ] Handles 1000 concurrent requests

### Integration Testing
- [ ] Works with all migrated services
- [ ] Cache invalidation works correctly
- [ ] No data corruption from serialization
- [ ] Metrics exported to Prometheus

### Operational Testing
- [ ] Redis persistence survives server restart
- [ ] Cache warm-up on startup
- [ ] Monitoring dashboard functional
- [ ] Alerts trigger correctly

---

## References

- [Redis Documentation](https://redis.io/documentation)
- [ioredis Client Library](https://github.com/luin/ioredis)
- [Cache-Aside Pattern](https://docs.microsoft.com/en-us/azure/architecture/patterns/cache-aside)
- [Redis Best Practices](https://redis.io/docs/manual/patterns/)

---

## Approval

**Lead Architect:** _____________________________ Date: ___________

**Performance Lead:** _____________________________ Date: ___________

**DevOps Lead:** _____________________________ Date: ___________
