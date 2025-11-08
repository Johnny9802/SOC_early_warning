# CTI Platform - Monitoring Stack Setup

## Overview

The CTI Platform includes a comprehensive monitoring stack powered by **Prometheus** and **Grafana**, with pre-configured dashboards for real-time visibility into system performance, API metrics, and infrastructure health.

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    Grafana (Port 3002)                   │
│              Visualization & Dashboards                  │
└────────────────────┬────────────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────────────┐
│                 Prometheus (Port 9090)                   │
│               Metrics Collection & Storage               │
└────┬──────┬──────┬──────┬──────┬──────┬──────┬─────────┘
     │      │      │      │      │      │      │
     ▼      ▼      ▼      ▼      ▼      ▼      ▼
┌─────┐  ┌───┐  ┌────┐  ┌────┐  ┌────┐  ┌────┐  ┌────┐
│ CTI │  │Node│  │Post│  │Redis│  │ ES │  │OCT │  │...│
│ API │  │Exp │  │Exp │  │ Exp │  │    │  │ I  │  │   │
└─────┘  └───┘  └────┘  └────┘  └────┘  └────┘  └────┘
:3001    :9100   :9187   :9121   :9200   :8080
```

## Components

### 1. Prometheus (Port 9090)
- **Image**: `prom/prometheus:v2.48.0`
- **Purpose**: Time-series database for metrics collection
- **Retention**: 30 days
- **Scrape Interval**: 10-30s depending on service
- **Configuration**: `prometheus.yml`

### 2. Grafana (Port 3002)
- **Image**: `grafana/grafana:10.2.2`
- **Purpose**: Metrics visualization and dashboarding
- **Default Credentials**:
  - Username: `admin`
  - Password: `admin` (change via `GRAFANA_ADMIN_PASSWORD`)
- **Persistence**: PostgreSQL database
- **Dashboards**: Pre-configured in `grafana/dashboards/`

### 3. Exporters

#### Node Exporter (Port 9100)
- System metrics (CPU, memory, disk, network)
- Host filesystem monitoring
- Process statistics

#### Postgres Exporter (Port 9187)
- Database connection pool metrics
- Query performance statistics
- Table sizes and growth
- Transaction rates

#### Redis Exporter (Port 9121)
- Cache hit/miss rates
- Memory usage
- Connection statistics
- Key space metrics

## Quick Start

### 1. Start with Monitoring Profile

```bash
# Start all services including monitoring stack
COMPOSE_PROFILES=monitoring docker-compose up -d

# Or start only specific services with monitoring
COMPOSE_PROFILES=essential,monitoring docker-compose up -d
```

### 2. Access Dashboards

**Grafana**: http://localhost:3002
- Login with admin credentials
- Navigate to **Dashboards** → **CTI Platform**
- Available dashboards:
  - **CTI Platform Overview**: System-wide metrics
  - **External APIs**: Third-party API performance

**Prometheus**: http://localhost:9090
- Query interface for raw metrics
- Alerts configuration
- Service discovery status

### 3. Configure Environment Variables

Add to your `.env` file:

```bash
# Grafana Configuration
GRAFANA_PORT=3002
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=your_secure_password_here
GRAFANA_ROOT_URL=http://localhost:3002

# Prometheus Configuration
PROMETHEUS_PORT=9090
```

## Pre-Configured Dashboards

### 1. CTI Platform Overview
**Location**: `grafana/dashboards/cti-platform-overview.json`

**Metrics Included**:
- 📊 **API Performance**
  - Request rate (req/s)
  - Response time (p50, p95, p99)
  - Error rate
  - HTTP status code distribution

- 💾 **Database Metrics**
  - Connection pool utilization
  - Query execution time
  - Active connections
  - Transaction rate
  - Table sizes

- 🗃️ **Redis Cache**
  - Hit/miss ratio
  - Memory usage
  - Eviction rate
  - Key count by namespace

- 🖥️ **System Resources**
  - CPU utilization (per core + total)
  - Memory usage (used/available)
  - Disk I/O
  - Network traffic

- 🔍 **OpenCTI Integration**
  - OpenCTI API response times
  - GraphQL query performance
  - Connector status

### 2. External APIs Dashboard
**Location**: `grafana/dashboards/external-apis.json`

**Tracks Performance of**:
- VirusTotal API
- AbuseIPDB API
- GreyNoise API
- Shodan API
- CVE Feeds (NVD, CIRCL, CVE.ORG)
- OTX (AlienVault)

**Metrics**:
- Request latency by provider
- Rate limit consumption
- Error rates by API
- Quota usage tracking

## Available Metrics

### CTI Backend Metrics (Port 3001/metrics)

```prometheus
# HTTP Metrics
http_request_duration_seconds{method, route, status}
http_requests_total{method, route, status}
http_request_size_bytes{method, route}
http_response_size_bytes{method, route}

# API Rate Limiting
rate_limit_hits_total{limiter}
rate_limit_exceeded_total{limiter}

# CVE Feed Metrics
cve_feed_requests_total{provider, status}
cve_feed_cache_hits_total
cve_feed_cache_misses_total
cve_feed_provider_cooldown{provider}

# OpenCTI Metrics
opencti_graphql_duration_seconds{query}
opencti_graphql_errors_total{query}

# Database Query Metrics
db_query_duration_seconds{operation}
db_pool_connections_total
db_pool_connections_idle
```

### System Metrics (Node Exporter)

```prometheus
# CPU
node_cpu_seconds_total{mode}
node_load1, node_load5, node_load15

# Memory
node_memory_MemTotal_bytes
node_memory_MemAvailable_bytes
node_memory_Cached_bytes
node_memory_Buffers_bytes

# Disk
node_filesystem_size_bytes{mountpoint}
node_filesystem_avail_bytes{mountpoint}
node_disk_io_time_seconds_total{device}

# Network
node_network_receive_bytes_total{device}
node_network_transmit_bytes_total{device}
```

### Database Metrics (Postgres Exporter)

```prometheus
# Connections
pg_stat_database_numbackends
pg_settings_max_connections

# Performance
pg_stat_database_tup_fetched
pg_stat_database_tup_inserted
pg_stat_database_tup_updated
pg_stat_database_tup_deleted
pg_stat_database_xact_commit
pg_stat_database_xact_rollback

# Size
pg_database_size_bytes
pg_stat_user_tables_n_live_tup
```

### Cache Metrics (Redis Exporter)

```prometheus
# Memory
redis_memory_used_bytes
redis_memory_max_bytes

# Performance
redis_keyspace_hits_total
redis_keyspace_misses_total
redis_commands_processed_total
redis_commands_duration_seconds_sum

# Connections
redis_connected_clients
redis_blocked_clients
```

## Custom Dashboards

### Creating a New Dashboard

1. **Via UI** (Recommended):
   ```bash
   # Access Grafana
   open http://localhost:3002

   # Navigate to: Dashboards → New Dashboard
   # Add panels with Prometheus queries
   # Save dashboard
   ```

2. **Via JSON Export**:
   - Create dashboard in Grafana UI
   - Click **Dashboard Settings** → **JSON Model**
   - Copy JSON to `grafana/dashboards/your-dashboard.json`
   - Restart Grafana: `docker-compose restart grafana`

### Example Panel Query

```prometheus
# Average response time by route
rate(http_request_duration_seconds_sum[5m])
/
rate(http_request_duration_seconds_count[5m])

# Error rate percentage
100 * (
  sum(rate(http_requests_total{status=~"5.."}[5m]))
  /
  sum(rate(http_requests_total[5m]))
)

# Database connection pool utilization
100 * (
  pg_stat_database_numbackends
  /
  pg_settings_max_connections
)
```

## Alerting (Optional)

### Configure Alertmanager

1. Create `alertmanager.yml`:
```yaml
global:
  resolve_timeout: 5m

route:
  receiver: 'email-notifications'
  group_by: ['alertname', 'severity']
  group_wait: 10s
  group_interval: 10s
  repeat_interval: 12h

receivers:
  - name: 'email-notifications'
    email_configs:
      - to: 'alerts@example.com'
        from: 'prometheus@cti-platform.local'
        smarthost: 'smtp.gmail.com:587'
        auth_username: 'your-email@gmail.com'
        auth_password: 'your-app-password'
```

2. Add alert rules in `prometheus/alerts/`:
```yaml
# prometheus/alerts/api.yml
groups:
  - name: api_alerts
    interval: 30s
    rules:
      - alert: HighErrorRate
        expr: |
          100 * (
            sum(rate(http_requests_total{status=~"5.."}[5m]))
            /
            sum(rate(http_requests_total[5m]))
          ) > 5
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "High API error rate (>5%)"
          description: "Error rate is {{ $value }}% for the last 5 minutes"

      - alert: APIDown
        expr: up{job="cti-backend"} == 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "CTI Backend API is down"
```

## Troubleshooting

### Grafana Not Loading Dashboards

**Problem**: Dashboards folder empty after starting Grafana

**Solution**:
```bash
# Check provisioning configuration
docker-compose exec grafana cat /etc/grafana/provisioning/dashboards/dashboard.yml

# Verify dashboard files are mounted
docker-compose exec grafana ls -la /etc/grafana/provisioning/dashboards/

# Check Grafana logs
docker-compose logs grafana | grep -i "dashboard"

# Restart with force recreate
docker-compose up -d --force-recreate grafana
```

### Prometheus Not Scraping Targets

**Problem**: Targets showing as "DOWN" in Prometheus

**Solution**:
```bash
# Check Prometheus configuration
docker-compose exec prometheus cat /etc/prometheus/prometheus.yml

# Check target health in Prometheus UI
open http://localhost:9090/targets

# Test connectivity from Prometheus container
docker-compose exec prometheus wget -O- http://backend:3001/metrics
docker-compose exec prometheus wget -O- http://node-exporter:9100/metrics

# Check service healthchecks
docker-compose ps
```

### No Metrics from Backend

**Problem**: Backend metrics endpoint returning 404

**Solution**:
```bash
# Verify metrics endpoint is accessible
curl http://localhost:3001/metrics

# Check if prom-client is initialized
docker-compose logs backend | grep -i "metrics"

# Restart backend
docker-compose restart backend
```

### Exporters Not Starting

**Problem**: postgres-exporter or redis-exporter failing

**Solution**:
```bash
# Check connection strings
docker-compose exec postgres-exporter env | grep DATA_SOURCE

# Test database connectivity
docker-compose exec postgres-exporter psql "$DATA_SOURCE_NAME" -c "SELECT 1"

# Check exporter logs
docker-compose logs postgres-exporter
docker-compose logs redis-exporter
```

## Performance Tuning

### Reduce Scrape Frequency (Lower Resource Usage)

Edit `prometheus.yml`:
```yaml
global:
  scrape_interval: 30s  # Increase from 15s
  evaluation_interval: 30s

scrape_configs:
  - job_name: 'cti-backend'
    scrape_interval: 60s  # Less frequent for less critical metrics
```

### Increase Retention (More Historical Data)

Edit `docker-compose.yml`:
```yaml
prometheus:
  command:
    - '--storage.tsdb.retention.time=90d'  # Increase from 30d
```

**Note**: This will increase disk usage significantly.

### Optimize Grafana Queries

- Use recording rules in Prometheus for expensive queries
- Set appropriate time ranges on panels
- Use downsampling for long-term dashboards
- Limit the number of series per panel

## Security Best Practices

### 1. Change Default Credentials
```bash
# In .env file
GRAFANA_ADMIN_PASSWORD=your_very_secure_password_123!
```

### 2. Enable HTTPS
```yaml
# Add reverse proxy (e.g., Traefik, Nginx)
grafana:
  labels:
    - "traefik.enable=true"
    - "traefik.http.routers.grafana.rule=Host(`grafana.yourdomain.com`)"
    - "traefik.http.routers.grafana.tls=true"
    - "traefik.http.routers.grafana.tls.certresolver=letsencrypt"
```

### 3. Restrict Network Access
```yaml
# Only expose on localhost in production
ports:
  - "127.0.0.1:3002:3000"  # Grafana
  - "127.0.0.1:9090:9090"  # Prometheus
```

### 4. Enable Grafana Authentication
```yaml
environment:
  - GF_AUTH_ANONYMOUS_ENABLED=false
  - GF_AUTH_DISABLE_LOGIN_FORM=false
  - GF_AUTH_LDAP_ENABLED=true  # Optional: LDAP integration
```

## Monitoring Best Practices

### 1. Set Up Alerts Early
- Configure critical alerts (API down, disk full, high error rate)
- Use escalation policies (warning → critical)
- Test alerts regularly

### 2. Create Runbooks
- Document what each alert means
- Include troubleshooting steps
- Link to relevant dashboards

### 3. Regular Review
- Weekly: Review dashboard for anomalies
- Monthly: Analyze performance trends
- Quarterly: Update thresholds based on growth

### 4. Capacity Planning
- Monitor growth trends (disk, memory, connections)
- Set alerts before limits are reached
- Plan scaling actions in advance

## Resources

- [Prometheus Documentation](https://prometheus.io/docs/)
- [Grafana Documentation](https://grafana.com/docs/)
- [Prometheus Best Practices](https://prometheus.io/docs/practices/)
- [Grafana Dashboard Best Practices](https://grafana.com/docs/grafana/latest/best-practices/)

## Support

For issues or questions:
1. Check logs: `docker-compose logs prometheus grafana`
2. Review this documentation
3. Check Prometheus targets: http://localhost:9090/targets
4. Verify Grafana datasources: http://localhost:3002/datasources

---

**Last Updated**: 2025-10-28
**Version**: 1.0.0
