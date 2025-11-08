# CTI Platform - Grafana Monitoring Setup

This directory contains Grafana and Prometheus configuration for monitoring the CTI Platform.

## Quick Start

### 1. Start Monitoring Stack

```bash
# From the grafana/ directory
docker-compose -f docker-compose.monitoring.yml up -d
```

### 2. Access Dashboards

- **Grafana**: http://localhost:3002
  - Username: `admin`
  - Password: `admin` (change after first login!)

- **Prometheus**: http://localhost:9090

### 3. Import Dashboard

The dashboard is automatically provisioned from `dashboards/cti-platform-overview.json`.

Alternatively, manually import:
1. Go to Grafana → Dashboards → Import
2. Upload `dashboards/cti-platform-overview.json`
3. Select "Prometheus" as datasource

---

## Architecture

```
┌─────────────────┐
│  CTI Backend    │
│  (Port 3001)    │
│                 │
│  /api/metrics   │ ◄────┐
└─────────────────┘      │
                         │ Scrapes every 15s
                    ┌────┴────────┐
                    │  Prometheus │
                    │  (Port 9090)│
                    └────┬────────┘
                         │ Query
                    ┌────┴────────┐
                    │   Grafana   │
                    │  (Port 3002)│
                    └─────────────┘
```

---

## Metrics Overview

### PostgreSQL Pool Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `cti_platform_pg_pool_total_connections` | Gauge | Total connections in pool |
| `cti_platform_pg_pool_idle_connections` | Gauge | Idle connections |
| `cti_platform_pg_pool_active_connections` | Gauge | Active connections |
| `cti_platform_pg_pool_waiting_clients` | Gauge | Clients waiting for connection |
| `cti_platform_pg_pool_usage_percent` | Gauge | Pool usage percentage |
| `cti_platform_pg_pool_connect_total` | Counter | Total connections created |
| `cti_platform_pg_pool_acquire_total` | Counter | Total acquisitions |
| `cti_platform_pg_pool_error_total` | Counter | Total errors |
| `cti_platform_pg_pool_pressure_warnings_total` | Counter | Pressure warnings (>80%) |

### Redis Cache Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `cti_platform_cache_hits_total` | Counter | Total cache hits |
| `cti_platform_cache_misses_total` | Counter | Total cache misses |
| `cti_platform_cache_sets_total` | Counter | Total cache sets |
| `cti_platform_cache_deletes_total` | Counter | Total cache deletes |
| `cti_platform_cache_errors_total` | Counter | Total cache errors |
| `cti_platform_cache_hit_ratio` | Gauge | Cache hit ratio (%) |
| `cti_platform_cache_connected` | Gauge | Connection status (1/0) |

### HTTP Request Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `cti_platform_http_request_duration_seconds` | Histogram | Request duration (buckets) |
| `cti_platform_http_requests_total` | Counter | Total requests (by method, route, status) |

### System Metrics (Default)

- `process_cpu_seconds_total` - CPU usage
- `process_resident_memory_bytes` - Memory usage
- `nodejs_eventloop_lag_seconds` - Event loop lag
- `nodejs_heap_size_total_bytes` - Heap size
- And more...

---

## Useful PromQL Queries

### Cache Hit Ratio
```promql
cti_platform_cache_hit_ratio
```

### PostgreSQL Pool Usage
```promql
cti_platform_pg_pool_usage_percent
```

### Request Rate (per second)
```promql
rate(cti_platform_http_requests_total[5m])
```

### Request Rate by Status Code
```promql
sum by(status_code) (rate(cti_platform_http_requests_total[5m]))
```

### p95 Latency
```promql
histogram_quantile(0.95, rate(cti_platform_http_request_duration_seconds_bucket[5m]))
```

### p99 Latency
```promql
histogram_quantile(0.99, rate(cti_platform_http_request_duration_seconds_bucket[5m]))
```

### Cache Hits vs Misses (per second)
```promql
rate(cti_platform_cache_hits_total[5m])
rate(cti_platform_cache_misses_total[5m])
```

### Pool Pressure Warnings
```promql
rate(cti_platform_pg_pool_pressure_warnings_total[5m])
```

### Active Connections Trend
```promql
cti_platform_pg_pool_active_connections
```

---

## Dashboard Panels

The provided dashboard includes:

1. **PostgreSQL Pool Usage** (Gauge) - Shows pool capacity usage with thresholds
2. **Cache Hit Ratio** (Gauge) - Shows cache efficiency (target: 70%+)
3. **PostgreSQL Pool Status** (Time Series) - Total, active, idle, waiting connections
4. **Cache Performance** (Time Series) - Hits vs misses over time
5. **HTTP Request Latency** (Time Series) - p50, p95, p99 latencies
6. **HTTP Requests by Status** (Time Series) - Request rate by status code
7. **Cache Operations** (Time Series) - Sets, deletes, errors
8. **PostgreSQL Errors** (Stat) - Total pool errors
9. **Redis Status** (Stat) - Connection status
10. **Cache Errors** (Stat) - Total cache errors

---

## Alerts (Optional)

You can configure Prometheus alerts in `alerts/` directory:

**Example Alert - High Pool Usage:**
```yaml
groups:
  - name: cti_platform_alerts
    interval: 30s
    rules:
      - alert: HighPostgreSQLPoolUsage
        expr: cti_platform_pg_pool_usage_percent > 85
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "High PostgreSQL pool usage"
          description: "Pool usage is {{ $value }}% (threshold: 85%)"

      - alert: LowCacheHitRatio
        expr: cti_platform_cache_hit_ratio < 50
        for: 10m
        labels:
          severity: warning
        annotations:
          summary: "Low cache hit ratio"
          description: "Cache hit ratio is {{ $value }}% (target: 70%+)"

      - alert: HighRequestLatency
        expr: histogram_quantile(0.95, rate(cti_platform_http_request_duration_seconds_bucket[5m])) > 1
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "High HTTP request latency"
          description: "p95 latency is {{ $value }}s (threshold: 1s)"
```

---

## Troubleshooting

### Prometheus Cannot Scrape Backend

**Problem:** Prometheus shows "Down" for cti-platform-backend

**Solutions:**
1. Ensure backend is running: `docker-compose ps cti-backend`
2. Check network connectivity: `docker network inspect cti-platform_default`
3. Verify metrics endpoint: `curl http://localhost:3001/api/metrics`
4. Check Prometheus config: `docker-compose -f docker-compose.monitoring.yml exec prometheus cat /etc/prometheus/prometheus.yml`

### Grafana Dashboard Shows "No Data"

**Solutions:**
1. Check Prometheus datasource: Grafana → Configuration → Data Sources
2. Test datasource connection (should show "Data source is working")
3. Verify Prometheus has data: http://localhost:9090/targets
4. Check query in dashboard panel settings

### Metrics Not Updating

**Solutions:**
1. Check Prometheus scrape interval (default: 15s)
2. Verify backend is generating metrics: `curl http://localhost:3001/api/metrics/json`
3. Check Grafana refresh rate (top-right corner, default: 10s)

---

## Production Recommendations

1. **Security:**
   - Change default Grafana password
   - Enable HTTPS for Grafana and Prometheus
   - Use authentication for Prometheus (basic auth or OAuth)
   - Restrict network access (firewall rules)

2. **Data Retention:**
   - Configure Prometheus retention: `--storage.tsdb.retention.time=30d`
   - Set up remote storage (e.g., Thanos, Cortex) for long-term metrics

3. **High Availability:**
   - Run multiple Prometheus instances
   - Use Grafana clustering
   - Set up Alertmanager clustering

4. **Backup:**
   - Backup Grafana dashboards (export JSON)
   - Backup Prometheus data (`prometheus-data` volume)
   - Version control dashboard configurations

---

## References

- [Prometheus Documentation](https://prometheus.io/docs/)
- [Grafana Documentation](https://grafana.com/docs/)
- [PromQL Basics](https://prometheus.io/docs/prometheus/latest/querying/basics/)
- [Grafana Dashboard Best Practices](https://grafana.com/docs/grafana/latest/best-practices/)
