# CTI Platform - Docker Setup Guide

Complete guide for deploying and managing the CTI Platform using Docker Compose.

## Table of Contents

1. [System Requirements](#system-requirements)
2. [Quick Start](#quick-start)
3. [Architecture Overview](#architecture-overview)
4. [Configuration](#configuration)
5. [Deployment Options](#deployment-options)
6. [Service Management](#service-management)
7. [Monitoring & Health Checks](#monitoring--health-checks)
8. [Troubleshooting](#troubleshooting)
9. [Production Deployment](#production-deployment)
10. [Backup & Recovery](#backup--recovery)

---

## System Requirements

### Minimum Requirements

- **CPU**: 4 cores
- **RAM**: 16 GB
- **Disk**: 50 GB free space (SSD recommended)
- **OS**: Linux, macOS, or Windows with WSL2
- **Docker**: 20.10+
- **Docker Compose**: 2.0+

### Recommended for Production

- **CPU**: 8+ cores
- **RAM**: 32 GB
- **Disk**: 100 GB+ SSD
- **Network**: 1 Gbps

---

## Quick Start

### Automated Setup (Recommended)

```bash
# 1. Clone or navigate to the project
cd cti-platform

# 2. Make setup script executable
chmod +x setup.sh healthcheck.sh

# 3. Run automated setup
./setup.sh
```

The script will:
- Check prerequisites
- Generate secure credentials
- Pull and build Docker images
- Start all services
- Display credentials and access URLs

### Manual Setup

```bash
# 1. Copy environment template
cp .env.example .env

# 2. Edit .env and configure credentials
nano .env

# 3. Generate secure passwords
openssl rand -base64 32

# 4. Generate UUIDs for OpenCTI
uuidgen

# 5. Start services
docker compose up -d

# 6. Check health
./healthcheck.sh
```

---

## Architecture Overview

### Services Stack

```
┌─────────────────────────────────────────────────────────┐
│                    CTI PLATFORM                         │
├─────────────────────────────────────────────────────────┤
│  Frontend (Next.js)          Backend (Node.js/Express)  │
│  Port: 3000                  Port: 3001                 │
└─────────────────────────────────────────────────────────┘
                            │
        ┌───────────────────┼───────────────────┐
        │                   │                   │
┌───────▼──────┐   ┌────────▼──────┐   ┌───────▼────────┐
│   OpenCTI    │   │  PostgreSQL   │   │      Redis     │
│  Port: 8080  │   │  Port: 5432   │   │   Port: 6379   │
└──────────────┘   └───────────────┘   └────────────────┘
        │
┌───────┴────────────────────────────────────┐
│  Elasticsearch   MinIO      RabbitMQ       │
│  Port: 9200      9000/9001  5672/15672     │
└────────────────────────────────────────────┘
        │
┌───────┴────────────────────────────────────┐
│         OpenCTI Workers & Connectors       │
│  - Worker 1, Worker 2                      │
│  - MITRE ATT&CK, CVE, Datasets             │
│  - AlienVault OTX, AbuseIPDB (optional)    │
└────────────────────────────────────────────┘
```

### Network Configuration

- **Network**: `cti-platform-network`
- **Subnet**: `172.28.0.0/16`
- **Gateway**: `172.28.0.1`
- **Driver**: bridge

### Volume Management

```bash
# List all volumes
docker volume ls | grep cti_

# Volumes created:
cti_postgres_data          # PostgreSQL data
cti_redis_data            # Redis persistence
cti_elasticsearch_data    # Elasticsearch indices
cti_minio_data           # Object storage
cti_rabbitmq_data        # Message queue
cti_opencti_data         # OpenCTI platform data
cti_backend_logs         # Application logs
```

---

## Configuration

### Environment Variables

All configuration is managed through `.env` file.

#### Critical Variables (Must Configure)

```bash
# Database
POSTGRES_PASSWORD=<strong-password>

# Redis
REDIS_PASSWORD=<strong-password>

# MinIO
MINIO_ROOT_USER=<username>
MINIO_ROOT_PASSWORD=<strong-password>

# RabbitMQ
RABBITMQ_USER=<username>
RABBITMQ_PASSWORD=<strong-password>

# OpenCTI
OPENCTI_ADMIN_PASSWORD=<strong-password>
OPENCTI_ADMIN_TOKEN=<uuid-v4>
OPENCTI_HEALTH_ACCESS_KEY=<random-string>
```

#### Generate Secure Credentials

```bash
# Generate strong passwords
openssl rand -base64 32

# Generate UUIDs
uuidgen

# Generate random strings
openssl rand -hex 16
```

#### API Keys (Optional but Recommended)

```bash
OTX_KEY=              # AlienVault OTX
GREYNOISE_KEY=        # GreyNoise
SHODAN_KEY=           # Shodan
VT_API_KEY=           # VirusTotal
ABUSEIPDB_API_KEY=    # AbuseIPDB
NVD_API_KEY=          # NIST NVD
```

### Resource Allocation

Edit `docker-compose.yml` to adjust resource limits:

```yaml
deploy:
  resources:
    limits:
      memory: 8G
      cpus: '4.0'
    reservations:
      memory: 2G
      cpus: '1.0'
```

---

## Deployment Options

### Development Mode (Default)

```bash
# Start all core services
docker compose up -d

# View logs
docker compose logs -f
```

### With Essential Connectors

```bash
# Start with MITRE, CVE, and Datasets connectors
docker compose --profile essential up -d
```

### With All Connectors

```bash
# Start with all connectors including optional ones
docker compose --profile connectors up -d
```

### With Monitoring Tools

```bash
# Start with Kibana for Elasticsearch visualization
docker compose --profile monitoring up -d

# Access Kibana at http://localhost:5601
```

### Production Mode

```bash
# Update .env
NODE_ENV=production

# Build for production
docker compose build --no-cache

# Start services
docker compose up -d

# Verify
./healthcheck.sh
```

---

## Service Management

### Starting Services

```bash
# Start all services
docker compose up -d

# Start specific service
docker compose up -d backend

# Start with rebuild
docker compose up -d --build
```

### Stopping Services

```bash
# Stop all services
docker compose stop

# Stop specific service
docker compose stop frontend

# Stop and remove containers
docker compose down

# Stop and remove with volumes (⚠️ DATA LOSS)
docker compose down -v
```

### Restarting Services

```bash
# Restart all
docker compose restart

# Restart specific service
docker compose restart opencti

# Restart with logs
docker compose restart backend && docker compose logs -f backend
```

### Viewing Logs

```bash
# All services
docker compose logs -f

# Specific service
docker compose logs -f opencti

# Last 100 lines
docker compose logs --tail=100 backend

# Since timestamp
docker compose logs --since=1h elasticsearch
```

### Executing Commands

```bash
# Enter container shell
docker compose exec backend sh

# Run command
docker compose exec postgres psql -U cti_user -d cti_platform

# Run as root
docker compose exec -u root backend sh
```

---

## Monitoring & Health Checks

### Automated Health Check

```bash
# Run health check script
./healthcheck.sh
```

Output example:
```
========================================
CTI PLATFORM - HEALTH CHECK
========================================

=== Container Status ===

Checking cti-postgres container... ✓ Running
Checking cti-redis container... ✓ Running
Checking cti-elasticsearch container... ✓ Running
...

=== Service Health Endpoints ===

PostgreSQL... ✓ Ready
Redis... ✓ Responding
Elasticsearch... ✓ Healthy
...

========================================
SUMMARY
========================================
Total Checks: 18
Healthy: 18
Unhealthy: 0

✓ All services are healthy!
```

### Manual Health Checks

```bash
# Backend API
curl http://localhost:3001/api/health

# OpenCTI
curl http://localhost:8080/health?health_access_key=<your-key>

# Elasticsearch
curl http://localhost:9200/_cluster/health

# PostgreSQL
docker exec cti-postgres pg_isready -U cti_user

# Redis
docker exec cti-redis redis-cli ping
```

### Monitoring Dashboards

- **Frontend**: http://localhost:3000
- **Backend API**: http://localhost:3001/api/health
- **OpenCTI**: http://localhost:8080
- **MinIO Console**: http://localhost:9001
- **RabbitMQ Management**: http://localhost:15672
- **Kibana** (if enabled): http://localhost:5601

### Resource Usage

```bash
# Check resource usage
docker stats

# Specific container
docker stats cti-opencti

# All CTI containers
docker stats $(docker ps --filter "name=cti-" -q)
```

---

## Troubleshooting

### Common Issues

#### Services Won't Start

```bash
# Check Docker daemon
docker info

# Check logs
docker compose logs

# Check disk space
df -h

# Check memory
free -h
```

#### OpenCTI Not Accessible

```bash
# Wait for initialization (can take 3-5 minutes)
docker compose logs -f opencti

# Check dependencies
docker compose ps

# Verify health
curl http://localhost:8080/health?health_access_key=<key>
```

#### Database Connection Errors

```bash
# Check PostgreSQL
docker exec cti-postgres pg_isready -U cti_user

# Check credentials in .env
grep POSTGRES .env

# Reset database (⚠️ DATA LOSS)
docker compose down postgres
docker volume rm cti_postgres_data
docker compose up -d postgres
```

#### Out of Memory

```bash
# Check memory usage
docker stats

# Reduce resource limits in docker-compose.yml
# Or increase system memory

# Restart with new limits
docker compose up -d --force-recreate
```

#### Elasticsearch Yellow/Red Status

```bash
# Check cluster health
curl http://localhost:9200/_cluster/health?pretty

# Check disk space
curl http://localhost:9200/_cat/allocation?v

# Increase heap size in docker-compose.yml
ES_JAVA_OPTS=-Xms4g -Xmx4g
```

### Debugging

```bash
# Container inspection
docker inspect cti-backend

# Network inspection
docker network inspect cti-platform-network

# Volume inspection
docker volume inspect cti_postgres_data

# Process list in container
docker compose exec backend ps aux

# Environment variables
docker compose exec backend env
```

### Log Analysis

```bash
# Search logs for errors
docker compose logs | grep -i error

# Export logs
docker compose logs > platform-logs.txt

# Logs with timestamps
docker compose logs --timestamps backend
```

---

## Production Deployment

### Security Hardening

1. **Change Default Credentials**
```bash
# Generate new credentials
POSTGRES_PASSWORD=$(openssl rand -base64 32)
REDIS_PASSWORD=$(openssl rand -base64 32)
OPENCTI_ADMIN_TOKEN=$(uuidgen)
```

2. **Enable Elasticsearch Security**
```yaml
# In docker-compose.yml
elasticsearch:
  environment:
    - xpack.security.enabled=true
    - ELASTIC_PASSWORD=<strong-password>
```

3. **Configure SSL/TLS**
```yaml
# Add reverse proxy with SSL
# Use Nginx or Traefik with Let's Encrypt
```

4. **Restrict Network Access**
```yaml
# Remove exposed ports for internal services
# Only expose frontend/backend through reverse proxy
```

5. **Enable Firewall**
```bash
# Allow only necessary ports
ufw allow 80/tcp
ufw allow 443/tcp
ufw enable
```

### Performance Optimization

1. **Increase Resources**
```yaml
deploy:
  resources:
    limits:
      memory: 16G
      cpus: '8.0'
```

2. **Enable Redis AOF Persistence**
```yaml
redis:
  command: >
    redis-server
    --appendonly yes
    --appendfsync everysec
```

3. **Optimize Elasticsearch**
```yaml
elasticsearch:
  environment:
    - "ES_JAVA_OPTS=-Xms8g -Xmx8g"
    - indices.memory.index_buffer_size=30%
```

4. **Scale Workers**
```bash
# Add more workers
docker compose up -d --scale opencti-worker=4
```

### Backup Strategy

```bash
# Create backup script
cat > backup.sh << 'EOF'
#!/bin/bash
BACKUP_DIR=/backups/$(date +%Y%m%d)
mkdir -p $BACKUP_DIR

# Backup PostgreSQL
docker exec cti-postgres pg_dump -U cti_user cti_platform > $BACKUP_DIR/postgres.sql

# Backup volumes
docker run --rm -v cti_minio_data:/data -v $BACKUP_DIR:/backup alpine tar czf /backup/minio.tar.gz /data
EOF

chmod +x backup.sh

# Schedule daily backups
crontab -e
# Add: 0 2 * * * /path/to/backup.sh
```

### Monitoring Setup

```bash
# Add Prometheus & Grafana
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d
```

---

## Backup & Recovery

### Manual Backup

```bash
# Stop services
docker compose stop

# Backup all volumes
docker run --rm \
  -v cti_postgres_data:/data/postgres \
  -v cti_minio_data:/data/minio \
  -v cti_elasticsearch_data:/data/elasticsearch \
  -v $(pwd)/backups:/backup \
  alpine tar czf /backup/cti-backup-$(date +%Y%m%d).tar.gz /data

# Restart services
docker compose start
```

### Restore from Backup

```bash
# Stop services
docker compose down

# Remove old volumes
docker volume rm cti_postgres_data cti_minio_data cti_elasticsearch_data

# Restore from backup
docker run --rm \
  -v cti_postgres_data:/data/postgres \
  -v cti_minio_data:/data/minio \
  -v cti_elasticsearch_data:/data/elasticsearch \
  -v $(pwd)/backups:/backup \
  alpine tar xzf /backup/cti-backup-YYYYMMDD.tar.gz -C /

# Start services
docker compose up -d
```

### Database Backup

```bash
# PostgreSQL
docker exec cti-postgres pg_dump -U cti_user cti_platform > backup.sql

# Restore
docker exec -i cti-postgres psql -U cti_user cti_platform < backup.sql
```

---

## Useful Commands Cheat Sheet

```bash
# Quick status
docker compose ps

# Full restart
docker compose restart

# Rebuild and restart
docker compose up -d --build --force-recreate

# View resource usage
docker stats --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"

# Clean up
docker compose down
docker system prune -a --volumes

# Export/Import images
docker save cti-platform-backend:latest | gzip > backend.tar.gz
gunzip -c backend.tar.gz | docker load

# Update images
docker compose pull
docker compose up -d --remove-orphans

# Check connectivity
docker compose exec backend ping -c 3 postgres
```

---

## Support & Resources

- **Documentation**: [Main README](README.md)
- **Issues**: Check logs with `docker compose logs`
- **OpenCTI Docs**: https://docs.opencti.io/
- **Docker Docs**: https://docs.docker.com/

---

## Version History

- **v2.1** (2025-01-10): Fixed docker-compose, added health checks, security improvements
- **v2.0**: Initial production-ready configuration
- **v1.0**: Development configuration

---

**Note**: Always test in development environment before deploying to production!
