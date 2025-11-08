#!/bin/bash
# =====================================================
# CTI PLATFORM - HEALTH CHECK SCRIPT
# =====================================================
# Usage: ./healthcheck.sh
# Description: Checks health status of all platform services
# =====================================================

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
TIMEOUT=5
OPENCTI_HEALTH_KEY="${OPENCTI_HEALTH_ACCESS_KEY:-changeme}"

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}CTI PLATFORM - HEALTH CHECK${NC}"
echo -e "${BLUE}========================================${NC}\n"

# Function to check service health
check_service() {
    local service_name=$1
    local url=$2
    local expected_code=${3:-200}

    echo -n "Checking $service_name... "

    if curl -sf -m $TIMEOUT -o /dev/null -w "%{http_code}" "$url" | grep -q "$expected_code"; then
        echo -e "${GREEN}✓ Healthy${NC}"
        return 0
    else
        echo -e "${RED}✗ Unhealthy${NC}"
        return 1
    fi
}

# Function to check docker container
check_container() {
    local container_name=$1
    echo -n "Checking $container_name container... "

    if docker ps --filter "name=$container_name" --filter "status=running" | grep -q "$container_name"; then
        echo -e "${GREEN}✓ Running${NC}"
        return 0
    else
        echo -e "${RED}✗ Not Running${NC}"
        return 1
    fi
}

# Counter for health checks
TOTAL=0
HEALTHY=0

echo -e "${YELLOW}=== Container Status ===${NC}\n"

# Check all containers
CONTAINERS=(
    "cti-postgres"
    "cti-redis"
    "cti-elasticsearch"
    "cti-minio"
    "cti-rabbitmq"
    "cti-opencti"
    "cti-worker-1"
    "cti-worker-2"
    "cti-backend"
    "cti-frontend"
)

for container in "${CONTAINERS[@]}"; do
    TOTAL=$((TOTAL + 1))
    if check_container "$container"; then
        HEALTHY=$((HEALTHY + 1))
    fi
done

echo -e "\n${YELLOW}=== Service Health Endpoints ===${NC}\n"

# Check PostgreSQL
TOTAL=$((TOTAL + 1))
if docker exec cti-postgres pg_isready -U cti_user > /dev/null 2>&1; then
    echo -e "PostgreSQL... ${GREEN}✓ Ready${NC}"
    HEALTHY=$((HEALTHY + 1))
else
    echo -e "PostgreSQL... ${RED}✗ Not Ready${NC}"
fi

# Check Redis
TOTAL=$((TOTAL + 1))
if docker exec cti-redis redis-cli --no-auth-warning ping > /dev/null 2>&1; then
    echo -e "Redis... ${GREEN}✓ Responding${NC}"
    HEALTHY=$((HEALTHY + 1))
else
    echo -e "Redis... ${RED}✗ Not Responding${NC}"
fi

# Check Elasticsearch
TOTAL=$((TOTAL + 1))
if check_service "Elasticsearch" "http://localhost:9200/_cluster/health" "200"; then
    HEALTHY=$((HEALTHY + 1))
fi

# Check MinIO
TOTAL=$((TOTAL + 1))
if check_service "MinIO" "http://localhost:9000/minio/health/live" "200"; then
    HEALTHY=$((HEALTHY + 1))
fi

# Check RabbitMQ
TOTAL=$((TOTAL + 1))
if check_service "RabbitMQ" "http://localhost:15672/api/health/checks/alarms" "200"; then
    HEALTHY=$((HEALTHY + 1))
fi

# Check OpenCTI
TOTAL=$((TOTAL + 1))
if check_service "OpenCTI" "http://localhost:8080/health?health_access_key=$OPENCTI_HEALTH_KEY" "200"; then
    HEALTHY=$((HEALTHY + 1))
fi

# Check Backend
TOTAL=$((TOTAL + 1))
if check_service "Backend API" "http://localhost:3001/api/health" "200"; then
    HEALTHY=$((HEALTHY + 1))
fi

# Check Frontend
TOTAL=$((TOTAL + 1))
if check_service "Frontend" "http://localhost:3000" "200"; then
    HEALTHY=$((HEALTHY + 1))
fi

# Summary
echo -e "\n${BLUE}========================================${NC}"
echo -e "${BLUE}SUMMARY${NC}"
echo -e "${BLUE}========================================${NC}"
echo -e "Total Checks: $TOTAL"
echo -e "Healthy: ${GREEN}$HEALTHY${NC}"
echo -e "Unhealthy: ${RED}$((TOTAL - HEALTHY))${NC}"

if [ $HEALTHY -eq $TOTAL ]; then
    echo -e "\n${GREEN}✓ All services are healthy!${NC}\n"
    exit 0
else
    echo -e "\n${RED}✗ Some services are unhealthy. Check logs with:${NC}"
    echo -e "  docker-compose logs [service-name]\n"
    exit 1
fi
