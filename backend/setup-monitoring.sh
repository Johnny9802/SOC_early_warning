#!/bin/bash

# CTI Platform Monitoring Setup Script
# This script sets up Prometheus and Grafana for monitoring the CTI Platform backend

set -e

echo "=========================================="
echo "CTI Platform Monitoring Setup"
echo "=========================================="
echo ""

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

# Check if Docker is installed
if ! command -v docker &> /dev/null; then
    echo -e "${RED}Error: Docker is not installed${NC}"
    echo "Please install Docker from https://docs.docker.com/get-docker/"
    exit 1
fi

echo -e "${GREEN}✓ Docker is installed${NC}"

# Check if docker-compose is available
if ! command -v docker-compose &> /dev/null && ! docker compose version &> /dev/null; then
    echo -e "${RED}Error: docker-compose is not available${NC}"
    echo "Please install docker-compose or use Docker with Compose plugin"
    exit 1
fi

echo -e "${GREEN}✓ docker-compose is available${NC}"
echo ""

# Create monitoring directory structure
echo "Creating monitoring directory structure..."
mkdir -p monitoring/prometheus
mkdir -p monitoring/grafana/provisioning/datasources
mkdir -p monitoring/grafana/provisioning/dashboards
mkdir -p monitoring/data/prometheus
mkdir -p monitoring/data/grafana

echo -e "${GREEN}✓ Directories created${NC}"
echo ""

# Copy Prometheus configuration
echo "Copying Prometheus configuration..."
cp prometheus.yml monitoring/prometheus/prometheus.yml

echo -e "${GREEN}✓ Prometheus config copied${NC}"

# Copy Grafana dashboard
echo "Copying Grafana dashboard..."
cp grafana-dashboard.json monitoring/grafana/provisioning/dashboards/cti-platform.json

# Create Grafana datasource configuration
echo "Creating Grafana datasource configuration..."
cat > monitoring/grafana/provisioning/datasources/prometheus.yml <<EOF
apiVersion: 1

datasources:
  - name: Prometheus
    type: prometheus
    access: proxy
    url: http://prometheus:9090
    isDefault: true
    editable: true
EOF

echo -e "${GREEN}✓ Grafana datasource configured${NC}"

# Create dashboard provisioning configuration
echo "Creating Grafana dashboard provisioning configuration..."
cat > monitoring/grafana/provisioning/dashboards/dashboards.yml <<EOF
apiVersion: 1

providers:
  - name: 'CTI Platform'
    orgId: 1
    folder: ''
    type: file
    disableDeletion: false
    updateIntervalSeconds: 10
    allowUiUpdates: true
    options:
      path: /etc/grafana/provisioning/dashboards
EOF

echo -e "${GREEN}✓ Grafana dashboard provisioning configured${NC}"

# Create docker-compose.yml
echo "Creating docker-compose.yml..."
cat > monitoring/docker-compose.yml <<EOF
version: '3.8'

services:
  prometheus:
    image: prom/prometheus:latest
    container_name: cti-prometheus
    command:
      - '--config.file=/etc/prometheus/prometheus.yml'
      - '--storage.tsdb.path=/prometheus'
      - '--storage.tsdb.retention.time=30d'
      - '--web.console.libraries=/usr/share/prometheus/console_libraries'
      - '--web.console.templates=/usr/share/prometheus/consoles'
    ports:
      - "9090:9090"
    volumes:
      - ./prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - ./data/prometheus:/prometheus
    networks:
      - monitoring
    restart: unless-stopped

  grafana:
    image: grafana/grafana:latest
    container_name: cti-grafana
    ports:
      - "3000:3000"
    environment:
      - GF_SECURITY_ADMIN_USER=admin
      - GF_SECURITY_ADMIN_PASSWORD=admin
      - GF_INSTALL_PLUGINS=
    volumes:
      - ./data/grafana:/var/lib/grafana
      - ./grafana/provisioning:/etc/grafana/provisioning
    networks:
      - monitoring
    restart: unless-stopped
    depends_on:
      - prometheus

networks:
  monitoring:
    driver: bridge
EOF

echo -e "${GREEN}✓ docker-compose.yml created${NC}"
echo ""

# Update Prometheus config to use host.docker.internal for backend
if [[ "$OSTYPE" == "darwin"* ]] || [[ "$OSTYPE" == "msys" ]] || [[ "$OSTYPE" == "win32" ]]; then
    echo "Updating Prometheus config for Docker Desktop (Mac/Windows)..."
    sed -i.bak 's/localhost:3001/host.docker.internal:3001/g' monitoring/prometheus/prometheus.yml
    rm -f monitoring/prometheus/prometheus.yml.bak
    echo -e "${GREEN}✓ Prometheus config updated for Docker Desktop${NC}"
fi

echo ""
echo "=========================================="
echo "Setup Complete!"
echo "=========================================="
echo ""
echo "Next steps:"
echo ""
echo "1. Start the CTI Platform backend:"
echo -e "   ${YELLOW}npm install && npm start${NC}"
echo ""
echo "2. Start monitoring stack:"
echo -e "   ${YELLOW}cd monitoring && docker-compose up -d${NC}"
echo ""
echo "3. Access the dashboards:"
echo -e "   ${GREEN}Prometheus:${NC} http://localhost:9090"
echo -e "   ${GREEN}Grafana:${NC}    http://localhost:3000 (admin/admin)"
echo ""
echo "4. Verify metrics are being scraped:"
echo -e "   ${YELLOW}curl http://localhost:3001/metrics${NC}"
echo ""
echo "For detailed documentation, see MONITORING_GUIDE.md"
echo ""
