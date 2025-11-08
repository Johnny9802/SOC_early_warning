# CTI Platform - Cyber Threat Intelligence Platform

> Advanced full-stack platform for real-time threat intelligence analysis, vulnerability management, and IOC scanning.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Docker](https://img.shields.io/badge/Docker-Ready-blue.svg)](https://www.docker.com/)
[![Node.js](https://img.shields.io/badge/Node.js-18+-green.svg)](https://nodejs.org/)

---

## 🎯 Overview

CTI Platform è una piattaforma completa di Cyber Threat Intelligence progettata per Security Operations Centers (SOC), Threat Intelligence Teams e Security Engineers. Combina analisi IOC multi-vendor, vulnerability management, threat intelligence aggregation e AI-powered analysis in un'unica interfaccia.

### Key Features

- **🔍 IOC Scanner**: Analisi multi-vendor di IP, domini e hash con 15+ integrazioni API
- **🛡️ CVE Management**: Tracking e prioritizzazione di 200,000+ vulnerabilità
- **🌍 Geographic Visualization**: Mappatura 3D delle minacce globali
- **🤖 AI-Powered Analysis**: Assistente AI per threat intelligence
- **📊 Network Device Management**: Gestione asset e CVE mapping
- **🔗 OpenCTI Integration**: Piattaforma STIX/TAXII compliant
- **📈 Advanced Analytics**: Dashboard e reporting in tempo reale

---

## 🏗️ Architecture

### Tech Stack

**Backend**
- Node.js 18+ & Express
- PostgreSQL (structured data)
- Redis (caching & rate limiting)
- Elasticsearch (full-text search)
- RabbitMQ (message queue)
- MinIO (object storage)

**Frontend**
- Next.js 14 (React 18)
- TailwindCSS
- Recharts & Globe.gl

**Infrastructure**
- Docker & Docker Compose
- OpenCTI Platform
- Prometheus & Grafana (monitoring)

### System Design

```
┌──────────────────────────────────────────────────────┐
│          Frontend (Next.js) :3000                    │
└───────────────────┬──────────────────────────────────┘
                    │
                    ▼
┌──────────────────────────────────────────────────────┐
│          Backend API (Express) :3001                 │
│  ┌────────────┬──────────────┬───────────────────┐  │
│  │ IOC Scanner│ CVE Tracker  │ Threat Intel      │  │
│  └────────────┴──────────────┴───────────────────┘  │
└───────┬────────┬────────┬─────────┬────────┬────────┘
        │        │        │         │        │
    ┌───▼──┐ ┌──▼──┐ ┌───▼───┐ ┌──▼───┐ ┌──▼─────┐
    │PG SQL│ │Redis│ │ MinIO │ │RabbitMQ│OpenCTI│
    └──────┘ └─────┘ └───────┘ └───────┘ └───────┘
```

---

## 🚀 Quick Start

### Prerequisites

- Docker & Docker Compose
- 8GB+ RAM
- Node.js 18+ (for local development)

### Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/YOUR_USERNAME/cti-platform.git
   cd cti-platform
   ```

2. **Configure environment**
   ```bash
   cp .env.example .env
   # Edit .env and add your API keys
   nano .env
   ```

3. **Start with Docker**
   ```bash
   docker-compose up -d
   ```

4. **Access the platform**
   - Frontend: http://localhost:3000
   - Backend API: http://localhost:3001
   - OpenCTI: http://localhost:8080

### Quick Start (Local Development)

```bash
# Backend
cd cti-platform/backend
npm install
npm run dev

# Frontend (in another terminal)
cd cti-platform/frontend
npm install
npm run dev
```

---

## 📋 Documentation

Comprehensive documentation is available:

- **[PROJECT_OVERVIEW.md](PROJECT_OVERVIEW.md)** - Complete project overview, architecture, and features
- **[SECURITY_REVIEW.md](SECURITY_REVIEW.md)** - Security audit and best practices
- **[QUICK_START_GITHUB.md](QUICK_START_GITHUB.md)** - Quick deployment guide
- **[TODO_GITHUB.md](TODO_GITHUB.md)** - Deployment checklist

Inside `cti-platform/docs/`:
- Setup guides (Docker, OpenCTI configuration)
- Architecture documentation
- API examples
- Security guidelines
- Testing & monitoring setup

---

## 🔑 Configuration

### Required API Keys

Get free tier API keys from these providers:

| Service | URL | Free Tier |
|---------|-----|-----------|
| VirusTotal | https://www.virustotal.com/gui/user/YOUR_USERNAME/apikey | 4 req/min, 500/day |
| AbuseIPDB | https://www.abuseipdb.com/account/api | 1,000 req/day |
| AlienVault OTX | https://otx.alienvault.com/api | 10,000 req/day |
| NVD (NIST) | https://nvd.nist.gov/developers/request-an-api-key | 50 req/30s |
| GreyNoise | https://www.greynoise.io/ | 50 req/day |
| Shodan | https://account.shodan.io/ | 100 results/month |

### Environment Configuration

See `.env.example` for all configuration options. Key variables:

```bash
# Database
POSTGRES_PASSWORD=your_secure_password
DATABASE_URL=postgresql://cti_user:password@postgres:5432/cti_platform

# API Keys
VT_API_KEY=your_virustotal_key
ABUSEIPDB_API_KEY=your_abuseipdb_key
NVD_API_KEY=your_nvd_key
OTX_KEY=your_otx_key

# OpenCTI
OPENCTI_URL=http://localhost:8080
OPENCTI_TOKEN=your_opencti_token

# Optional: AI
GROQ_API_KEY=your_groq_key
OPENAI_API_KEY=your_openai_key
```

---

## 🎓 Features Showcase

### 1. IOC Scanner & Detection
- Multi-vendor analysis (VirusTotal, AbuseIPDB, OTX, GreyNoise, Shodan)
- Automatic correlation of results
- Export to YARA, Sigma, Trellix rules
- Historical scan tracking

### 2. Vulnerability Management
- 200,000+ CVE database
- CISA KEV integration
- EPSS scoring for exploit prediction
- Device-to-CVE mapping
- Automated alerting

### 3. Threat Intelligence
- OpenCTI integration
- MITRE ATT&CK mapping
- APT & threat actor tracking
- Malware family database
- Real-time OSINT feeds

### 4. Network Asset Management
- Device inventory
- Automated vulnerability assessment
- Risk scoring & prioritization
- Network topology visualization
- DefectDojo integration

### 5. AI-Powered Features
- ChatGPT/Groq/Gemini integration
- Threat hunting assistance
- IOC enrichment
- Automated report summarization

### 6. Analytics & Visualization
- Real-time dashboard
- 3D geographic threat map
- Trend analysis
- Custom reporting

---

## 📊 Project Metrics

- **50,000+** lines of code
- **80+** API endpoints
- **200,000+** CVE records indexed
- **15+** external API integrations
- **8** Docker microservices
- **25** backend services
- **50+** React components

---

## 🔒 Security

- ✅ Rate limiting on all endpoints
- ✅ CORS & Helmet security headers
- ✅ Input validation & sanitization
- ✅ Secure secret management
- ✅ API key rotation policy
- ✅ SQL injection prevention
- ✅ XSS protection

See [SECURITY_REVIEW.md](SECURITY_REVIEW.md) for complete security audit.

---

## 🧪 Testing

```bash
# Backend tests
cd backend
npm test

# Frontend tests
cd frontend
npm test
```

---

## 📈 Monitoring (Optional)

Enable Prometheus & Grafana monitoring:

```bash
COMPOSE_PROFILES=monitoring docker-compose up -d
```

Access:
- Grafana: http://localhost:3002 (admin/admin)
- Prometheus: http://localhost:9090

---

## 🤝 Use Cases

### For SOC Analysts
- Rapid IOC triage
- CVE prioritization
- Threat hunting
- Incident response

### For Security Engineers
- Vulnerability management
- Network security assessment
- Detection rule generation
- SIEM/SOAR integration

### For Threat Intelligence Teams
- IOC enrichment
- APT tracking
- Campaign analysis
- Intelligence sharing (STIX/TAXII)

---

## 🛠️ Troubleshooting

### Common Issues

**Backend won't start**
- Check port 3001 availability
- Verify API keys in .env
- Run `npm install` again

**OpenCTI connection failed**
- Ensure OpenCTI is running: `docker-compose ps`
- Verify OPENCTI_TOKEN is correct
- Platform works without OpenCTI (degraded mode)

**Rate limit exceeded**
- Check API quotas in provider dashboards
- Wait for rate limit window reset
- Cached results available during cooldown

---

## 📝 Roadmap

- [ ] JWT authentication & RBAC
- [ ] GraphQL API
- [ ] Machine Learning anomaly detection
- [ ] SOAR playbook automation
- [ ] MISP integration
- [ ] Advanced threat hunting workflows

---

## 📄 License

MIT License - See [LICENSE](LICENSE) for details

---

## 👨‍💻 Author

Developed as a portfolio project demonstrating:
- Full-Stack Development
- Security Engineering
- Threat Intelligence
- System Architecture
- DevOps & Cloud Infrastructure

**Ideal for positions**: Security Engineer, Full Stack Developer, SOC Analyst, Threat Intelligence Analyst, DevSecOps Engineer

---

## 🌟 Acknowledgments

- [OpenCTI](https://www.opencti.io/) - Threat Intelligence Platform
- [MITRE ATT&CK](https://attack.mitre.org/) - Adversary tactics framework
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) - Known Exploited Vulnerabilities
- All threat intelligence API providers

---

**Built with passion for the cybersecurity community** 🛡️
