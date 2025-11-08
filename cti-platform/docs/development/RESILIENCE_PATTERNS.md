# Resilience Patterns Documentation

## Overview

This document describes the resilience patterns implemented in the CTI Platform backend services to ensure high availability, fault tolerance, and graceful degradation when external services fail or experience issues.

## Table of Contents

1. [Architecture Overview](#architecture-overview)
2. [Resilience Patterns](#resilience-patterns)
3. [Configuration](#configuration)
4. [Service Implementation](#service-implementation)
5. [Monitoring and Management](#monitoring-and-management)
6. [Best Practices](#best-practices)
7. [Troubleshooting](#troubleshooting)

## Architecture Overview

The resilience implementation consists of three main components:

### 1. Resilience Configuration (`/config/resilience-config.js`)
Centralized configuration for all resilience patterns including:
- Circuit breaker settings
- Retry policies
- Timeout configurations
- Fallback strategies
- Cache settings

### 2. Circuit Breaker Factory (`/utils/circuit-breaker-factory.js`)
Reusable factory for creating and managing circuit breakers with:
- Automatic circuit breaker creation
- Response caching
- Event monitoring
- Health checks
- Statistics collection

### 3. Service Integration
Enhanced services with resilience patterns:
- DefectDojo Service
- CVEMap Service
- (Future: VirusTotal, AbuseIPDB, etc.)

## Resilience Patterns

### 1. Circuit Breaker Pattern

The circuit breaker prevents cascading failures by monitoring service calls and "opening" the circuit when failures exceed a threshold.

**States:**
- **CLOSED**: Normal operation, requests pass through
- **OPEN**: Too many failures, requests are rejected immediately
- **HALF-OPEN**: Testing if service has recovered

**Configuration Example:**
```javascript
{
  circuitBreaker: {
    enabled: true,
    timeout: 30000,                    // Request timeout (30s)
    errorThresholdPercentage: 60,      // Open after 60% failures
    resetTimeout: 60000,               // Try recovery after 60s
    rollingCountTimeout: 30000,        // Measure over 30s window
    rollingCountBuckets: 10,           // Number of measurement buckets
    volumeThreshold: 5                 // Min requests before tripping
  }
}
```

**Benefits:**
- Prevents cascading failures
- Fast failure detection
- Automatic recovery testing
- Reduces load on failing services

### 2. Retry Pattern with Exponential Backoff

Automatically retries failed requests with increasing delays to handle transient failures.

**Configuration Example:**
```javascript
{
  retry: {
    retries: 4,                        // Number of retry attempts
    factor: 2,                         // Exponential backoff factor
    minTimeout: 2000,                  // Initial delay (2s)
    maxTimeout: 15000,                 // Maximum delay (15s)
    randomize: true                    // Add jitter to prevent thundering herd
  }
}
```

**Retry Delays:**
- Attempt 1: 2s
- Attempt 2: 4s
- Attempt 3: 8s
- Attempt 4: 15s (capped)

**What Gets Retried:**
- Network errors (ECONNREFUSED, ETIMEDOUT, etc.)
- Server errors (5xx status codes)
- Rate limiting errors (429)
- Request timeouts (408)

**What Doesn't Get Retried:**
- Client errors (4xx except 429, 408)
- Authentication failures (401, 403)
- Not found errors (404)

### 3. Timeout Handling

Multiple timeout configurations for different operation types:

**DefectDojo Timeouts:**
```javascript
{
  timeout: {
    default: 30000,      // General API calls
    connection: 10000,   // Connection timeout
    read: 25000,         // Read timeout
    write: 20000         // Write timeout
  }
}
```

**CVEMap Timeouts:**
```javascript
{
  timeout: {
    default: 60000,      // General CLI operations
    search: 90000,       // Search operations
    bulk: 120000         // Bulk operations
  }
}
```

### 4. Response Caching

Caches successful responses to reduce load and provide fallback data.

**Configuration:**
```javascript
{
  fallback: {
    enabled: true,
    cacheEnabled: true,
    cacheTTL: 600000,              // Cache for 10 minutes
    returnStaleData: true,         // Return stale cache on failure
    defaultResponse: {             // Default fallback response
      success: false,
      error: 'Service unavailable'
    }
  }
}
```

**Cache Behavior:**
- Only successful responses are cached
- Cache keys are generated from method name and arguments
- Stale data can be returned when circuit is open
- Cache can be cleared manually or expires based on TTL

### 5. Fallback Strategies

When all retries fail and circuit is open, fallback strategies provide graceful degradation:

1. **Cached Data**: Return previously cached successful response
2. **Stale Data**: Return expired cache data with warning
3. **Default Response**: Return pre-configured default response
4. **Partial Data**: Return partial results from successful calls

## Configuration

### Service-Specific Configuration

#### DefectDojo Configuration

```javascript
const defectDojoConfig = {
  circuitBreaker: {
    timeout: 30000,
    errorThresholdPercentage: 60,
    resetTimeout: 60000,
    volumeThreshold: 5
  },
  retry: {
    retries: 4,
    minTimeout: 2000,
    maxTimeout: 15000
  },
  fallback: {
    cacheEnabled: true,
    cacheTTL: 600000  // 10 minutes
  }
};
```

**Rationale:**
- Higher error threshold (60%) due to DefectDojo's intermittent nature
- More retries (4) to handle temporary issues
- Shorter cache TTL for vulnerability data freshness

#### CVEMap Configuration

```javascript
const cvemapConfig = {
  circuitBreaker: {
    timeout: 60000,  // CLI operations take longer
    errorThresholdPercentage: 50
  },
  timeout: {
    default: 60000,
    search: 90000,   // Search operations need more time
    bulk: 120000     // Bulk operations need even more
  },
  fallback: {
    cacheEnabled: true,
    cacheTTL: 3600000  // 1 hour - CVE data doesn't change frequently
  }
};
```

**Rationale:**
- Longer timeouts for CLI operations
- Different timeouts for different operation types
- Longer cache TTL for relatively static CVE data

### Runtime Configuration Updates

Update configuration at runtime:

```javascript
const { updateServiceConfig } = require('./config/resilience-config');

updateServiceConfig('defectdojo', {
  circuitBreaker: {
    timeout: 45000,
    errorThresholdPercentage: 70
  }
});
```

## Service Implementation

### DefectDojo Service

#### Circuit Breaker Usage

```javascript
// Initialize circuit breakers in constructor
initializeCircuitBreakers() {
  this.getWithCircuitBreaker = createCachedCircuitBreaker(
    'defectdojo',
    'get',
    async (url, options) => {
      const response = await this.client.get(url, options);
      return response.data;
    }
  );
}

// Use circuit breaker in methods
async getProducts(params = {}) {
  try {
    const data = await this.getWithCircuitBreaker('/api/v2/products/', { params });

    if (data.fallback) {
      return data;  // Return fallback response
    }

    return {
      success: true,
      data: data.results || [],
      cached: data.cached || false
    };
  } catch (error) {
    logger.error('Failed to get products:', error.message);
    return { success: false, error: error.message };
  }
}
```

#### Axios Retry Configuration

```javascript
createResilientClient() {
  const client = axios.create({
    baseURL: this.baseUrl,
    timeout: this.config.timeout.default
  });

  axiosRetry(client, {
    retries: this.config.axiosRetry.retries,
    retryDelay: (retryCount) => {
      return Math.min(1000 * Math.pow(2, retryCount), 15000);
    },
    retryCondition: (error) => {
      if (!error.response) return true;  // Network error
      const status = error.response.status;
      return status >= 500 || status === 429 || status === 408;
    }
  });

  return client;
}
```

### CVEMap Service

#### Multiple Circuit Breakers

CVEMap uses different circuit breakers for different operation types:

```javascript
initializeCircuitBreakers() {
  // General operations
  this.executeCommandWithCircuitBreaker = createCachedCircuitBreaker(
    'cvemap',
    'executeCommand',
    async (args, parseJson) => this._executeCommandInternal(args, parseJson)
  );

  // Search operations (longer timeout)
  this.searchWithCircuitBreaker = createCachedCircuitBreaker(
    'cvemap',
    'search',
    async (args, parseJson) => this._executeCommandInternal(args, parseJson, 90000),
    { timeout: 90000 }
  );

  // Bulk operations (even longer timeout)
  this.bulkOperationWithCircuitBreaker = createCachedCircuitBreaker(
    'cvemap',
    'bulk',
    async (args, parseJson) => this._executeCommandInternal(args, parseJson, 120000),
    { timeout: 120000 }
  );
}
```

#### Retry Logic for Bulk Operations

```javascript
async getMultipleDevicesCVEs(devices, options = {}) {
  const results = [];
  const errors = [];

  for (const device of devices) {
    try {
      const result = await withRetry(
        async () => this.getDeviceCVEs(device, options),
        {
          retries: this.config.retry.retries,
          onFailedAttempt: (error) => {
            logger.warn(`Retry for device ${device.id}`, {
              attempt: error.attemptNumber,
              retriesLeft: error.retriesLeft
            });
          }
        }
      );

      if (result.success) {
        results.push({
          deviceId: device.id,
          cves: result.data,
          cached: result.cached || false
        });
      }
    } catch (error) {
      errors.push({ deviceId: device.id, error: error.message });
    }
  }

  return { success: true, results, errors };
}
```

## Monitoring and Management

### Health Checks

Check service health including circuit breaker status:

```javascript
// DefectDojo
const health = await defectDojoService.getServiceHealth();
console.log(health);
// {
//   healthy: true,
//   enabled: true,
//   baseUrl: 'https://defectdojo.example.com',
//   circuitBreakers: {
//     'defectdojo-get': { state: 'CLOSED', stats: {...} }
//   }
// }

// CVEMap
const health = await cvemapService.getServiceHealth();
```

### Circuit Breaker Statistics

Get detailed statistics for monitoring:

```javascript
const { getCircuitBreakerStats } = require('./utils/circuit-breaker-factory');

// Get stats for all circuit breakers of a service
const stats = getCircuitBreakerStats('defectdojo');

// Get stats for specific circuit breaker
const getStats = getCircuitBreakerStats('defectdojo', 'get');
console.log(getStats);
// {
//   name: 'defectdojo-get',
//   state: 'CLOSED',
//   stats: {
//     fires: 150,
//     failures: 5,
//     successes: 145,
//     rejects: 0,
//     timeouts: 2,
//     ...
//   }
// }
```

### Global Health Check

Check all circuit breakers across all services:

```javascript
const { healthCheck } = require('./utils/circuit-breaker-factory');

const health = healthCheck();
console.log(health);
// {
//   healthy: true,
//   services: {
//     'defectdojo-get': { state: 'CLOSED', healthy: true },
//     'cvemap-search': { state: 'CLOSED', healthy: true }
//   },
//   summary: {
//     total: 5,
//     open: 0,
//     halfOpen: 0,
//     closed: 5
//   }
// }
```

### Cache Management

Monitor and manage response cache:

```javascript
const { getCacheStats, clearServiceCache } = require('./utils/circuit-breaker-factory');

// Get cache statistics
const cacheStats = getCacheStats();
console.log(cacheStats);
// { size: 42, expired: 5, active: 37 }

// Clear cache for a service
clearServiceCache('defectdojo');

// Or use service method
defectDojoService.clearCache();
```

### Reset Circuit Breakers

Manually reset circuit breakers when needed:

```javascript
const { resetCircuitBreaker, resetServiceCircuitBreakers } = require('./utils/circuit-breaker-factory');

// Reset specific circuit breaker
resetCircuitBreaker('defectdojo', 'get');

// Reset all circuit breakers for a service
resetServiceCircuitBreakers('defectdojo');

// Or use service method
defectDojoService.resetCircuitBreakers();
```

## Best Practices

### 1. Circuit Breaker Configuration

**Do:**
- Set appropriate timeout values based on service SLAs
- Use lower error thresholds (30-50%) for critical services
- Set volumeThreshold to avoid premature circuit opening
- Monitor circuit breaker state changes

**Don't:**
- Set timeout too low (causes false positives)
- Use 100% error threshold (defeats the purpose)
- Ignore HALF-OPEN state (indicates recurring issues)
- Open circuits manually without investigation

### 2. Retry Strategy

**Do:**
- Use exponential backoff to reduce load
- Add randomization (jitter) to prevent thundering herd
- Set appropriate max retry counts (3-5)
- Log retry attempts for debugging

**Don't:**
- Retry indefinitely (causes resource exhaustion)
- Use fixed delay (can cause synchronized retries)
- Retry non-idempotent operations without safeguards
- Retry all errors (some are permanent)

### 3. Caching

**Do:**
- Cache only successful responses
- Set TTL based on data volatility
- Return stale data with clear indication
- Implement cache invalidation strategy

**Don't:**
- Cache error responses
- Use infinite TTL
- Return stale data without notification
- Cache sensitive data without encryption

### 4. Fallback Strategies

**Do:**
- Provide meaningful default responses
- Return partial data when possible
- Log fallback usage for monitoring
- Document fallback behavior

**Don't:**
- Return empty/null without context
- Hide that fallback was used
- Use fallback for critical operations without notification
- Ignore repeated fallback usage

### 5. Monitoring

**Do:**
- Monitor circuit breaker state changes
- Track retry attempts and success rates
- Alert on persistent OPEN circuits
- Log all resilience events

**Don't:**
- Ignore warning signs (frequent retries)
- React only to complete failures
- Overlook patterns in failures
- Disable monitoring in production

## Troubleshooting

### Circuit Breaker Frequently Opening

**Symptoms:**
- Circuit breaker state frequently changes to OPEN
- Many requests being rejected
- Fallback responses being returned

**Possible Causes:**
1. External service is actually down or degraded
2. Timeout is too aggressive
3. Error threshold is too low
4. Network issues

**Solutions:**
1. Check external service health
2. Review and adjust timeout configuration:
   ```javascript
   updateServiceConfig('defectdojo', {
     circuitBreaker: { timeout: 45000 }  // Increase timeout
   });
   ```
3. Increase error threshold if appropriate:
   ```javascript
   updateServiceConfig('defectdojo', {
     circuitBreaker: { errorThresholdPercentage: 70 }
   });
   ```
4. Check network connectivity and latency

### Excessive Retries

**Symptoms:**
- High retry counts in logs
- Increased response times
- Resource exhaustion

**Possible Causes:**
1. Service is consistently failing
2. Retry condition is too broad
3. Max retries is too high

**Solutions:**
1. Check if service is healthy
2. Review retry condition logic
3. Reduce max retries:
   ```javascript
   updateServiceConfig('defectdojo', {
     retry: { retries: 2 }  // Reduce retries
   });
   ```

### Stale Cache Data

**Symptoms:**
- Old data being returned
- Cache hit rate very high
- Data inconsistencies

**Possible Causes:**
1. TTL is too long
2. Circuit is OPEN, forcing cache usage
3. Cache not being invalidated

**Solutions:**
1. Reduce cache TTL:
   ```javascript
   updateServiceConfig('defectdojo', {
     fallback: { cacheTTL: 300000 }  // 5 minutes
   });
   ```
2. Clear cache manually:
   ```javascript
   defectDojoService.clearCache();
   ```
3. Implement cache invalidation on updates

### Service Timeouts

**Symptoms:**
- Frequent timeout errors
- Circuit breaker opening due to timeouts
- Slow response times

**Possible Causes:**
1. Timeout is too aggressive
2. External service is slow
3. Large data transfers
4. Network latency

**Solutions:**
1. Increase timeout for specific operations:
   ```javascript
   updateServiceConfig('cvemap', {
     timeout: { search: 120000 }  // Increase search timeout
   });
   ```
2. Optimize queries/requests
3. Use pagination for large datasets
4. Consider async processing for long operations

## Event Monitoring

Circuit breakers emit events that can be monitored:

```javascript
const breaker = getCircuitBreaker('defectdojo', 'get');

breaker.on('open', () => {
  logger.error('Circuit opened - service degraded');
  // Alert operations team
});

breaker.on('halfOpen', () => {
  logger.warn('Circuit half-open - testing recovery');
});

breaker.on('close', () => {
  logger.info('Circuit closed - service recovered');
});

breaker.on('fallback', (result) => {
  logger.info('Fallback executed', { cached: result.cached });
});
```

## Performance Impact

### Expected Overhead

- Circuit breaker check: < 1ms
- Cache lookup: < 1ms
- Retry logic: Adds delay only on failures
- Event logging: < 1ms per event

### Optimization Tips

1. Use caching aggressively for read-heavy operations
2. Configure appropriate timeouts (not too high, not too low)
3. Limit retry attempts for bulk operations
4. Use connection pooling for HTTP clients
5. Monitor and tune based on actual performance metrics

## Future Enhancements

- [ ] Rate limiting integration
- [ ] Bulkhead pattern for resource isolation
- [ ] Adaptive timeout based on historical data
- [ ] Distributed circuit breaker state (Redis)
- [ ] Advanced caching with Redis
- [ ] Metrics export to Prometheus
- [ ] Dashboard for circuit breaker visualization
- [ ] Automated circuit breaker tuning

## References

- [Opossum Circuit Breaker](https://nodeshift.dev/opossum/)
- [axios-retry](https://github.com/softonic/axios-retry)
- [p-retry](https://github.com/sindresorhus/p-retry)
- [Circuit Breaker Pattern - Martin Fowler](https://martinfowler.com/bliki/CircuitBreaker.html)
- [Release It! - Michael Nygard](https://pragprog.com/titles/mnee2/release-it-second-edition/)
