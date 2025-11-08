#!/bin/bash
# =====================================================
# CTI PLATFORM - AUTOMATED SETUP SCRIPT
# =====================================================
# Usage: ./setup.sh
# Description: Automated setup for CTI Platform
# =====================================================

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

# Functions
print_header() {
    echo -e "\n${BLUE}========================================${NC}"
    echo -e "${BLUE}$1${NC}"
    echo -e "${BLUE}========================================${NC}\n"
}

print_success() {
    echo -e "${GREEN}✓ $1${NC}"
}

print_error() {
    echo -e "${RED}✗ $1${NC}"
}

print_warning() {
    echo -e "${YELLOW}⚠ $1${NC}"
}

print_info() {
    echo -e "${CYAN}ℹ $1${NC}"
}

# Generate random password
generate_password() {
    openssl rand -base64 32 | tr -d "=+/" | cut -c1-32
}

# Generate UUID
generate_uuid() {
    if command -v uuidgen &> /dev/null; then
        uuidgen | tr '[:upper:]' '[:lower:]'
    else
        cat /proc/sys/kernel/random/uuid 2>/dev/null || echo "$(openssl rand -hex 16 | sed 's/\(..\)/\1-/g; s/.\{8\}/&-/; s/.\{13\}/&-/; s/.\{18\}/&-/; s/-$//')"
    fi
}

# Check prerequisites
check_prerequisites() {
    print_header "Checking Prerequisites"

    local missing=0

    # Check Docker
    if command -v docker &> /dev/null; then
        print_success "Docker: $(docker --version)"
    else
        print_error "Docker is not installed"
        missing=1
    fi

    # Check Docker Compose
    if docker compose version &> /dev/null 2>&1; then
        print_success "Docker Compose: $(docker compose version)"
    elif command -v docker-compose &> /dev/null; then
        print_success "Docker Compose: $(docker-compose --version)"
    else
        print_error "Docker Compose is not installed"
        missing=1
    fi

    # Check Docker daemon
    if docker info &> /dev/null; then
        print_success "Docker daemon is running"
    else
        print_error "Docker daemon is not running"
        missing=1
    fi

    # Check available disk space (minimum 20GB)
    available_space=$(df -BG . | awk 'NR==2 {print $4}' | sed 's/G//')
    if [ "$available_space" -ge 20 ]; then
        print_success "Disk space: ${available_space}GB available"
    else
        print_warning "Low disk space: ${available_space}GB (Recommended: 20GB+)"
    fi

    if [ $missing -eq 1 ]; then
        print_error "Missing required prerequisites. Please install them first."
        exit 1
    fi
}

# Generate .env file
generate_env() {
    print_header "Generating Environment Configuration"

    if [ -f .env ]; then
        print_warning ".env file already exists"
        read -p "Do you want to backup and regenerate it? (y/N): " -n 1 -r
        echo
        if [[ $REPLY =~ ^[Yy]$ ]]; then
            mv .env .env.backup.$(date +%Y%m%d_%H%M%S)
            print_success "Backed up existing .env file"
        else
            print_info "Keeping existing .env file"
            return
        fi
    fi

    print_info "Generating secure random credentials..."

    cat > .env << EOF
# =====================================================
# CTI PLATFORM - ENVIRONMENT CONFIGURATION
# Auto-generated on $(date)
# =====================================================

# Application
NODE_ENV=development
BACKEND_PORT=3001
FRONTEND_PORT=3000

# PostgreSQL
POSTGRES_DB=cti_platform
POSTGRES_USER=cti_user
POSTGRES_PASSWORD=$(generate_password)
POSTGRES_PORT=5432

# Redis
REDIS_PASSWORD=$(generate_password)
REDIS_PORT=6379

# Elasticsearch
ELASTICSEARCH_PORT=9200
ELASTICSEARCH_URL=http://elasticsearch:9200

# MinIO
MINIO_ROOT_USER=opencti_minio
MINIO_ROOT_PASSWORD=$(generate_password)
MINIO_PORT=9000
MINIO_CONSOLE_PORT=9001

# RabbitMQ
RABBITMQ_USER=opencti
RABBITMQ_PASSWORD=$(generate_password)
RABBITMQ_PORT=5672
RABBITMQ_MANAGEMENT_PORT=15672

# OpenCTI
OPENCTI_PORT=8080
OPENCTI_BASE_URL=http://localhost:8080
OPENCTI_ADMIN_EMAIL=admin@opencti.local
OPENCTI_ADMIN_PASSWORD=$(generate_password)
OPENCTI_ADMIN_TOKEN=$(generate_uuid)
OPENCTI_HEALTH_ACCESS_KEY=$(openssl rand -hex 16)
OPENCTI_LOG_LEVEL=info
WORKER_LOG_LEVEL=info

# OpenCTI Connectors
MITRE_CONNECTOR_ID=$(generate_uuid)
CVE_CONNECTOR_ID=$(generate_uuid)
OPENCTI_DATASETS_CONNECTOR_ID=$(generate_uuid)
OTX_CONNECTOR_ID=$(generate_uuid)
ABUSEIPDB_CONNECTOR_ID=$(generate_uuid)

# Threat Intelligence API Keys (Replace with your actual keys)
OTX_KEY=
GREYNOISE_KEY=
SHODAN_KEY=
ABUSECH_KEY=
VULNERS_KEY=
IPINFO_KEY=
WHOISXMLAPI_KEY=
L8GT_KEY=
VT_API_KEY=
ABUSEIPDB_API_KEY=
NVD_API_KEY=

# AI/ML API Keys
OPENAI_API_KEY=
GROQ_API_KEY=
GEMINI_API_KEY=

# Frontend
NEXT_PUBLIC_API_URL=http://localhost:3001
NEXT_PUBLIC_OPENCTI_URL=http://localhost:8080
EOF

    chmod 600 .env
    print_success "Generated .env file with secure credentials"
    print_warning "Remember to add your API keys to the .env file!"
}

# Create required directories
create_directories() {
    print_header "Creating Required Directories"

    mkdir -p backend/logs
    mkdir -p backend/database/migrations

    print_success "Created required directories"
}

# Pull Docker images
pull_images() {
    print_header "Pulling Docker Images"

    print_info "This may take several minutes depending on your connection..."

    if docker compose pull; then
        print_success "Successfully pulled all Docker images"
    else
        print_error "Failed to pull Docker images"
        exit 1
    fi
}

# Build custom images
build_images() {
    print_header "Building Custom Images"

    if docker compose build --no-cache; then
        print_success "Successfully built custom images"
    else
        print_error "Failed to build custom images"
        exit 1
    fi
}

# Start services
start_services() {
    print_header "Starting Services"

    print_info "Starting infrastructure services first..."

    # Start infrastructure services
    docker compose up -d postgres redis elasticsearch minio rabbitmq

    print_info "Waiting for services to be healthy (60 seconds)..."
    sleep 60

    # Start OpenCTI
    print_info "Starting OpenCTI platform..."
    docker compose up -d opencti opencti-worker-1 opencti-worker-2

    print_info "Waiting for OpenCTI to initialize (120 seconds)..."
    sleep 120

    # Start application services
    print_info "Starting backend and frontend..."
    docker compose up -d backend frontend

    print_success "All services started!"
}

# Display credentials
display_credentials() {
    print_header "Important Information"

    if [ -f .env ]; then
        OPENCTI_EMAIL=$(grep OPENCTI_ADMIN_EMAIL .env | cut -d '=' -f2)
        OPENCTI_PASSWORD=$(grep OPENCTI_ADMIN_PASSWORD .env | cut -d '=' -f2)
        OPENCTI_TOKEN=$(grep OPENCTI_ADMIN_TOKEN .env | cut -d '=' -f2)

        echo -e "${CYAN}OpenCTI Admin Credentials:${NC}"
        echo -e "  URL: http://localhost:8080"
        echo -e "  Email: $OPENCTI_EMAIL"
        echo -e "  Password: $OPENCTI_PASSWORD"
        echo -e ""
        echo -e "${CYAN}CTI Platform:${NC}"
        echo -e "  Frontend: http://localhost:3000"
        echo -e "  Backend API: http://localhost:3001"
        echo -e ""
        echo -e "${CYAN}Management Interfaces:${NC}"
        echo -e "  MinIO Console: http://localhost:9001"
        echo -e "  RabbitMQ Management: http://localhost:15672"
        echo -e "  Elasticsearch: http://localhost:9200"
        echo -e ""
        echo -e "${YELLOW}⚠ IMPORTANT:${NC}"
        echo -e "  1. Save these credentials securely"
        echo -e "  2. Add your API keys to .env file"
        echo -e "  3. Run ./healthcheck.sh to verify all services"
        echo -e ""
        echo -e "${CYAN}OpenCTI Connectors:${NC}"
        echo -e "  To start essential connectors:"
        echo -e "  ${GREEN}docker compose --profile essential up -d${NC}"
        echo -e ""
        echo -e "  To start all connectors:"
        echo -e "  ${GREEN}docker compose --profile connectors up -d${NC}"
        echo -e ""
    fi
}

# Main execution
main() {
    print_header "CTI Platform - Automated Setup"

    check_prerequisites
    generate_env
    create_directories
    pull_images
    build_images
    start_services

    print_header "Setup Complete!"

    display_credentials

    print_info "Waiting 30 seconds before running health check..."
    sleep 30

    if [ -f healthcheck.sh ]; then
        chmod +x healthcheck.sh
        ./healthcheck.sh
    fi

    print_success "Setup completed successfully!"
    echo -e "\n${CYAN}Next steps:${NC}"
    echo -e "  1. Edit .env file and add your API keys"
    echo -e "  2. Start connectors: docker compose --profile essential up -d"
    echo -e "  3. Access OpenCTI at http://localhost:8080"
    echo -e "  4. Access CTI Platform at http://localhost:3000\n"
}

# Run main function
main
