# CTI Platform - Cyber Threat Intelligence

Advanced Cyber Threat Intelligence platform with real-time threat analysis, IOC scanning, and AI-powered insights.

## Features

- **IOC Scanner**: Scan IPs, domains, and file hashes using VirusTotal and AbuseIPDB
- **CVE Tracker**: Track Windows vulnerabilities with rate-limited CVEFeed API (30 req/hour)
- **Geographic Threat Map**: 3D globe visualization and Italy regional threat map
- **Threat Actors & Malware**: Threat intelligence data (OpenCTI integration available)
- **AI Assistant**: ChatGPT-powered threat analysis assistant
- **Export Rules**: Generate YARA, Sigma, and Trellix Expert Rules
- **Analytics & Trends**: Historical analysis and pattern detection

## Tech Stack

### Backend
- Node.js + Express
- SQLite (better-sqlite3)
- Rate limiting with express-rate-limit
- CORS, Helmet, Compression

### Frontend
- Next.js 14
- React
- TailwindCSS
- react-globe.gl (3D visualization)
- Recharts (analytics)

## Prerequisites

- Node.js 18+
- npm or yarn
- API Keys (see Configuration)

## Installation

### Option 1: Manual Setup

1. **Clone the repository**
```bash
cd cti-platform
```

2. **Backend Setup**
```bash
cd backend
npm install
```

3. **Frontend Setup**
```bash
cd ../frontend
npm install
```

### Option 2: Docker Setup

```bash
docker-compose up -d
```

## Configuration

### Backend (.env)

Create a `.env` file in the root directory based on `.env.example`:

```bash
cp .env.example .env
```

Then configure your API keys:

```env
# Required API Keys - Get free tier keys from:
# VirusTotal: https://www.virustotal.com/gui/user/YOUR_USERNAME/apikey
VT_API_KEY=your_virustotal_api_key_here

# AbuseIPDB: https://www.abuseipdb.com/account/api
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here

# NVD: https://nvd.nist.gov/developers/request-an-api-key
NVD_API_KEY=your_nvd_api_key_here

# AlienVault OTX: https://otx.alienvault.com/api
OTX_KEY=your_otx_api_key_here

# Optional: AI Integration
GROQ_API_KEY=your_groq_api_key_here
OPENAI_API_KEY=your_openai_api_key_here
```

**Important Security Notes:**
- Never commit the `.env` file to version control
- Use strong, unique passwords for all services
- Rotate API keys regularly (recommended: every 90 days)
- See [SECRET_ROTATION_POLICY.md](docs/security/SECRET_ROTATION_POLICY.md) for details

### Frontend (.env.local)

```env
NEXT_PUBLIC_API_URL=http://localhost:3001
```

## Running the Application

### Development Mode

**Backend:**
```bash
cd backend
npm run dev
```

**Frontend:**
```bash
cd frontend
npm run dev
```

**Access:**
- Frontend: http://localhost:3000
- Backend API: http://localhost:3001

### Production Mode

**Backend:**
```bash
cd backend
npm start
```

**Frontend:**
```bash
cd frontend
npm run build
npm start
```

## API Endpoints

### Scan Routes
- `POST /api/scan/scan` - Scan IOC (IP/Domain/Hash)
- `GET /api/scan/history` - Get scan history
- `GET /api/scan/:id` - Get scan by ID

### Threat Routes
- `GET /api/threat/cve/windows` - Get Windows CVEs (rate limited: 30/hour)
- `GET /api/threat/cve/:cveId` - Get CVE details
- `GET /api/threat/actors` - Get threat actors data
- `GET /api/threat/malware` - Get malware families data
- `GET /api/threat/analytics` - Get threat analytics
- `POST /api/threat/export` - Export detection rules (YARA/Sigma/Trellix)

### Chat Routes
- `POST /api/chat/message` - Send message to AI assistant
- `GET /api/chat/history/:conversationId` - Get conversation history
- `GET /api/chat/conversations` - Get all conversations

## Rate Limits

- **CVEFeed API**: Maximum 30 requests per hour (enforced by application)
- **General API**: 100 requests per 15 minutes per IP

## Database

SQLite database is automatically created at `backend/database/cti_platform.db` with tables:
- `scans` - IOC scan results
- `cve_cache` - Cached CVE data (1 hour TTL)
- `cve_rate_limit` - CVE API rate limit tracking
- `chat_messages` - AI chat history

## Features Overview

### 1. Overview Tab
- Real-time statistics dashboard
- Scan type distribution (Pie chart)
- Top threat origins (Bar chart)
- Recent scans table

### 2. Detection Tab
- IOC scanner (IP/Domain/Hash)
- Vendor breakdown (10 vendors)
- Export to YARA, Sigma, Trellix formats
- Detailed threat information

### 3. Geographic Tab
- 3D interactive globe with threat distribution
- Italy regional map (6 regions)
- Risk level indicators
- Regional threat breakdown

### 4. CVE Tab
- Windows CVE tracker
- CVSS scoring and severity
- Rate-limited API access
- CVE details modal

### 5. Threat Actors Tab
- Known threat actors database
- Malware families information
- APT group tracking
- Sophistication levels

### 6. Trends Tab
- Time series analysis
- Activity trends
- Detection rate trends
- Daily statistics table

### 7. AI Assistant
- Context-aware chat
- Threat analysis
- Query recent scans
- Security recommendations

### 8. Monitoring & Observability (Optional)
- **Prometheus**: Real-time metrics collection
- **Grafana**: Pre-configured dashboards
- **Exporters**: System, database, and cache metrics
- **See**: [MONITORING_SETUP.md](MONITORING_SETUP.md) for details

## Monitoring Stack

The platform includes an optional monitoring stack with Prometheus and Grafana for comprehensive observability.

### Quick Start with Monitoring

```bash
# Start platform with monitoring enabled
COMPOSE_PROFILES=monitoring docker-compose up -d
```

### Access Monitoring Services

- **Grafana Dashboards**: http://localhost:3002
  - Username: `admin`
  - Password: `admin` (change via `GRAFANA_ADMIN_PASSWORD` in `.env`)

- **Prometheus Metrics**: http://localhost:9090

### Pre-Configured Dashboards

1. **CTI Platform Overview**: System-wide performance metrics
2. **External APIs**: Third-party API performance tracking

### Available Metrics

- **API Performance**: Request rates, response times, error rates
- **Database**: Connection pool, query performance, table sizes
- **Cache**: Hit/miss ratios, memory usage, eviction rates
- **System**: CPU, memory, disk, network utilization
- **External APIs**: VirusTotal, AbuseIPDB, CVE feeds latency

For detailed monitoring setup and configuration, see **[MONITORING_SETUP.md](docs/development/MONITORING_SETUP.md)**

## Documentation

Comprehensive documentation is available in the `/docs` folder:

### Setup & Getting Started
- **[QUICKSTART.md](docs/setup/QUICKSTART.md)** - Quick setup guide for getting started
- **[DOCKER_SETUP_GUIDE.md](docs/setup/DOCKER_SETUP_GUIDE.md)** - Complete Docker deployment guide with health checks

### Architecture & Design
- **[ARCHITECTURE_OVERVIEW.md](docs/architecture/ARCHITECTURE_OVERVIEW.md)** - Complete system architecture documentation (25 routes, 81 services, technology stack)

### API Documentation
- **[API_EXAMPLES.md](docs/api/API_EXAMPLES.md)** - API usage examples and integration guides

### Security
- **[SECURITY_CHECKLIST.md](docs/security/SECURITY_CHECKLIST.md)** - Pre-deployment security checklist
- **[SECRET_MANAGEMENT_README.md](docs/security/SECRET_MANAGEMENT_README.md)** - Secret management best practices
- **[SECRET_ROTATION_POLICY.md](docs/security/SECRET_ROTATION_POLICY.md)** - Secret rotation schedules and procedures
- **[DOCKER_SECRETS_GUIDE.md](docs/security/DOCKER_SECRETS_GUIDE.md)** - Production-ready Docker secrets setup

### Development
- **[TESTING_GUIDE.md](docs/development/TESTING_GUIDE.md)** - Testing framework and best practices
- **[MONITORING_SETUP.md](docs/development/MONITORING_SETUP.md)** - Prometheus & Grafana monitoring setup
- **[RESILIENCE_PATTERNS.md](docs/development/RESILIENCE_PATTERNS.md)** - Circuit breakers, retries, and resilience patterns

### User Guides
- **[CTI_PLATFORM_GUIDE.md](docs/guides/CTI_PLATFORM_GUIDE.md)** - Complete platform user guide
- **[SOC_GUIDE.md](docs/guides/SOC_GUIDE.md)** - SOC analyst workflow guide

## Vendor Breakdown

Detection results include analysis from:
- Kaspersky
- McAfee
- Sophos
- ESET
- Bitdefender
- Avast
- AVG
- Norton
- Trend Micro
- Fortinet

## Security Features

- Rate limiting on all endpoints
- CORS protection
- Helmet security headers
- Input validation
- API key management
- Secure database storage

## Troubleshooting

### Backend won't start
- Check if port 3001 is available
- Verify API keys in .env file
- Run `npm install` again

### Frontend won't start
- Check if port 3000 is available
- Verify NEXT_PUBLIC_API_URL in .env.local
- Clear .next folder: `rm -rf .next`

### CVE API rate limit exceeded
- Wait 1 hour for rate limit reset
- Check `cve_rate_limit` table in database
- Cached CVEs are available for 1 hour

### Need External Threat Intelligence Integration?
The platform can be extended with **[OpenCTI](https://www.opencti.io/)** - an open-source threat intelligence platform:
- STIX/TAXII compliant
- Real-time threat actor tracking
- Malware family database
- APT group information

OpenCTI is a separate platform that can be integrated but is not required for core functionality.

### AI Assistant not responding
- Verify OPENAI_API_KEY is set
- Check OpenAI API quota
- System provides fallback responses without OpenAI

## License

MIT License

## Support

For issues and questions, please open an issue on the repository.

---

**Built with ❤️ for the cybersecurity community**
