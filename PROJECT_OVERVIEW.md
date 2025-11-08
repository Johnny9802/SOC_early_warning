# CTI Platform - Project Overview

## 📋 Sintesi del Progetto

**Nome Progetto**: CTI Platform (Cyber Threat Intelligence Platform)

**Descrizione**: Piattaforma avanzata di Cyber Threat Intelligence per l'analisi in tempo reale di minacce informatiche, scansione IOC (Indicators of Compromise), tracking di vulnerabilità CVE e analisi geografica delle minacce con supporto AI.

**Ruolo**: Full Stack Developer & Security Engineer

**Periodo di Sviluppo**: 2024-2025

**Tecnologie**: Node.js, Express, Next.js 14, React, PostgreSQL, Redis, Elasticsearch, Docker, OpenCTI

---

## 🎯 Obiettivi del Progetto

Il progetto nasce dall'esigenza di creare una piattaforma centralizzata per:

1. **Analisi IOC**: Scansione e correlazione di Indicators of Compromise (IP, domini, hash)
2. **CVE Management**: Tracking e prioritizzazione delle vulnerabilità software
3. **Threat Intelligence**: Integrazione con fonti di intelligence aperte (OSINT)
4. **Visualizzazione Geografica**: Mappatura delle minacce su scala globale e nazionale
5. **AI-Powered Analysis**: Analisi automatizzata delle minacce tramite LLM

---

## 🏗️ Architettura del Sistema

### Stack Tecnologico

#### Backend
- **Runtime**: Node.js 18+
- **Framework**: Express.js
- **Database**:
  - PostgreSQL (dati strutturati)
  - SQLite (cache locale)
  - Redis (caching, rate limiting)
  - Elasticsearch (ricerca full-text)
- **Message Queue**: RabbitMQ
- **Object Storage**: MinIO

#### Frontend
- **Framework**: Next.js 14 (React 18)
- **Styling**: TailwindCSS
- **Data Visualization**:
  - Recharts (grafici e analytics)
  - react-globe.gl (visualizzazione 3D)
- **State Management**: React Hooks + Context API

#### Infrastructure
- **Containerization**: Docker + Docker Compose
- **Orchestration**: Docker Compose con profili multi-ambiente
- **Monitoring**: Prometheus + Grafana
- **Threat Intelligence**: OpenCTI Platform

### Microservices Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      Frontend (Next.js)                      │
│                    http://localhost:3000                     │
└────────────────────────────┬────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────┐
│                   Backend API (Express)                      │
│                    http://localhost:3001                     │
│  ┌──────────────┬───────────────┬──────────────────────┐   │
│  │ IOC Scanner  │ CVE Tracker   │ Threat Intelligence  │   │
│  │ Services     │ Services      │ Services             │   │
│  └──────────────┴───────────────┴──────────────────────┘   │
└────────┬──────────┬──────────┬─────────┬──────────┬────────┘
         │          │          │         │          │
    ┌────▼────┐ ┌──▼───┐  ┌───▼────┐ ┌─▼─────┐ ┌──▼────┐
    │PostgreSQL│ │Redis │  │MinIO   │ │RabbitMQ│ │OpenCTI│
    └─────────┘ └──────┘  └────────┘ └────────┘ └───────┘
```

---

## 🚀 Funzionalità Principali

### 1. IOC Scanner & Detection
- **Scansione multi-vendor**: Integrazione con 10+ servizi di threat intelligence
  - VirusTotal
  - AbuseIPDB
  - AlienVault OTX
  - GreyNoise
  - Shodan
  - IPInfo
  - Vulners
- **Analisi automatica**: Correlazione automatica dei risultati
- **Esportazione regole**: Generazione automatica di regole di detection (YARA, Sigma, Trellix)
- **Storico scansioni**: Tracking completo delle analisi effettuate

### 2. CVE Management & Vulnerability Tracking
- **Database CVE**: Oltre 200,000+ CVE indicizzate
- **Fonti multiple**:
  - NVD (National Vulnerability Database)
  - CISA KEV (Known Exploited Vulnerabilities)
  - FleetDM feed (aggiornamenti biorari)
  - OpenCTI intelligence
- **Prioritizzazione intelligente**: Sistema di scoring basato su:
  - CVSS scores
  - EPSS (Exploit Prediction Scoring System)
  - KEV status
  - Asset exposure
- **Device mapping**: Associazione CVE a device di rete specifici
- **Alerting**: Notifiche per CVE critiche

### 3. Threat Intelligence Integration
- **OpenCTI Integration**: Piattaforma STIX/TAXII compliant
- **MITRE ATT&CK**: Mapping a tattiche e tecniche
- **Threat Actors DB**: Database di gruppi APT e attori delle minacce
- **Malware Intelligence**: Tracking famiglie malware e campagne
- **Real-time feeds**: Aggiornamenti in tempo reale da fonti OSINT

### 4. Geographic Threat Visualization
- **Mappa 3D interattiva**: Globe.gl per visualizzazione globale
- **Heatmap nazionale**: Focus su Italia con breakdown regionale
- **IP Geolocation**: Localizzazione precisa delle minacce
- **Trend analysis**: Analisi temporale delle minacce per area geografica

### 5. Network Device Management
- **Device inventory**: Gestione asset di rete
- **CVE mapping**: Associazione automatica CVE → Device
- **Risk scoring**: Calcolo del rischio per singolo dispositivo
- **Topology visualization**: Rappresentazione grafica della rete
- **Integration**: Export verso DefectDojo e altri SIEM

### 6. AI-Powered Features
- **Chat Assistant**: Chatbot per analisi threat intelligence
- **Providers supportati**:
  - OpenAI (GPT-4)
  - Groq (Mixtral)
  - Google Gemini
- **Capabilities**:
  - Analisi CVE
  - Threat hunting assistance
  - IOC enrichment
  - Report summarization

### 7. Analytics & Reporting
- **Dashboard Overview**: Metriche in tempo reale
- **Trend Analysis**: Analisi storica delle minacce
- **Custom Reports**: Report personalizzabili
- **Export capabilities**: JSON, CSV, PDF

---

## 🔧 Implementazioni Tecniche Avanzate

### Performance & Scalability

1. **Caching Multi-Layer**
   - Redis per risultati API (TTL: 1-24h)
   - In-memory caching con node-cache
   - PostgreSQL materialized views per analytics

2. **Rate Limiting Distribuito**
   - Rate limiter basato su Redis
   - Quotas per API esterne
   - Circuit breaker pattern per fault tolerance

3. **Async Processing**
   - Queue-based processing con RabbitMQ
   - Background jobs per import CVE
   - Scheduled tasks per data synchronization

### Security Implementations

1. **API Security**
   - Helmet.js per security headers
   - CORS configuration
   - Input validation con Joi
   - SQL injection prevention
   - XSS protection

2. **Authentication & Authorization** (Ready for implementation)
   - JWT-based authentication structure
   - Role-based access control (RBAC)
   - API key management

3. **Secret Management**
   - Environment-based configuration
   - Docker secrets support
   - Rotation policy documentata

### Data Management

1. **Database Design**
   - Normalized PostgreSQL schema
   - Indexes ottimizzati per performance
   - Partitioning per tabelle CVE (200k+ records)
   - Archival strategy per dati storici

2. **Data Pipelines**
   - ETL processes per CVE import
   - Data enrichment workflows
   - Deduplication e data quality checks

---

## 📊 Metriche del Progetto

### Codebase Statistics
- **Total Lines of Code**: ~50,000+
- **Backend Services**: 25 servizi distinti
- **API Endpoints**: 80+ routes
- **Database Tables**: 15+ tabelle
- **CVE Records**: 200,000+ vulnerabilità indicizzate

### Architecture Components
- **Microservices**: 8 servizi Docker
- **External APIs**: 15+ integrazioni
- **Frontend Components**: 50+ componenti React
- **Test Coverage**: Unit tests per servizi critici

### Performance Metrics
- **API Response Time**: < 200ms (cached)
- **Database Queries**: < 50ms (indexed)
- **CVE Search**: < 100ms (Elasticsearch)
- **Concurrent Users**: 100+ supported

---

## 🎓 Competenze Dimostrate

### Backend Development
- ✅ Architettura microservices scalabile
- ✅ RESTful API design e implementation
- ✅ Database design e ottimizzazione (PostgreSQL, Redis)
- ✅ Async processing e queue management
- ✅ Integration con API esterne (15+ servizi)
- ✅ Error handling e resilience patterns

### Frontend Development
- ✅ Modern React con Next.js 14
- ✅ State management complesso
- ✅ Data visualization avanzata
- ✅ Responsive design
- ✅ Performance optimization

### DevOps & Infrastructure
- ✅ Docker containerization
- ✅ Docker Compose orchestration
- ✅ Multi-environment configuration
- ✅ Monitoring e observability (Prometheus/Grafana)
- ✅ CI/CD ready structure

### Security Engineering
- ✅ Secure coding practices
- ✅ API security implementation
- ✅ Secret management
- ✅ Vulnerability assessment
- ✅ Threat intelligence correlation

### System Design
- ✅ Scalable architecture design
- ✅ Database schema design
- ✅ Caching strategies
- ✅ Rate limiting implementations
- ✅ Integration patterns

---

## 🚀 Come Eseguire il Progetto

### Prerequisiti
```bash
- Docker & Docker Compose
- Node.js 18+ (per sviluppo locale)
- 8GB+ RAM disponibile
```

### Quick Start con Docker

1. **Clone del repository**
```bash
git clone <repository-url>
cd cti-platform
```

2. **Configurazione**
```bash
# Copia il template di configurazione
cp .env.example .env

# Modifica .env con le tue API keys
nano .env
```

3. **Avvio dei servizi**
```bash
# Avvio completo (tutti i servizi)
docker-compose up -d

# Avvio con monitoring
COMPOSE_PROFILES=monitoring docker-compose up -d
```

4. **Accesso alla piattaforma**
- **Frontend**: http://localhost:3000
- **Backend API**: http://localhost:3001
- **OpenCTI**: http://localhost:8080
- **Grafana**: http://localhost:3002 (se monitoring attivo)

### Sviluppo Locale

```bash
# Backend
cd backend
npm install
npm run dev

# Frontend (in un altro terminale)
cd frontend
npm install
npm run dev
```

---

## 📚 Documentazione

Il progetto include documentazione estesa:

### Setup & Configuration
- [QUICKSTART.md](cti-platform/docs/setup/QUICKSTART.md) - Guida rapida
- [DOCKER_SETUP_GUIDE.md](cti-platform/docs/setup/DOCKER_SETUP_GUIDE.md) - Setup Docker
- [OPENCTI_TOKEN_SETUP.md](cti-platform/docs/setup/OPENCTI_TOKEN_SETUP.md) - Configurazione OpenCTI

### Architecture
- [ARCHITECTURE_OVERVIEW.md](cti-platform/docs/architecture/ARCHITECTURE_OVERVIEW.md) - Architettura completa

### Security
- [SECURITY_CHECKLIST.md](cti-platform/docs/security/SECURITY_CHECKLIST.md) - Checklist sicurezza
- [SECRET_ROTATION_POLICY.md](cti-platform/docs/security/SECRET_ROTATION_POLICY.md) - Policy credenziali

### Development
- [TESTING_GUIDE.md](cti-platform/docs/development/TESTING_GUIDE.md) - Testing
- [MONITORING_SETUP.md](cti-platform/docs/development/MONITORING_SETUP.md) - Monitoring

---

## 🎯 Use Cases Pratici

### Per SOC Analysts
1. **Triage IOC**: Analisi rapida di IP/domini sospetti
2. **CVE Prioritization**: Identificazione CVE critiche da patchare
3. **Threat Hunting**: Ricerca proattiva di minacce
4. **Report Generation**: Creazione report per management

### Per Security Engineers
1. **Vulnerability Management**: Tracking completo vulnerabilità
2. **Network Security**: Valutazione rischio asset di rete
3. **Detection Engineering**: Generazione regole detection
4. **Integration**: Export dati verso SIEM/SOAR

### Per Threat Intelligence Teams
1. **IOC Enrichment**: Arricchimento automatico degli indicatori
2. **Actor Tracking**: Monitoraggio gruppi APT
3. **Campaign Analysis**: Analisi campagne malevole
4. **Intel Sharing**: Condivisione intelligence (STIX/TAXII)

---

## 🔮 Sviluppi Futuri

### Roadmap Tecnica
- [ ] Implementazione autenticazione JWT completa
- [ ] RBAC (Role-Based Access Control)
- [ ] API GraphQL per query complesse
- [ ] Machine Learning per anomaly detection
- [ ] SOAR playbook automation

### Feature Roadmap
- [ ] Threat hunting workflows
- [ ] Automated incident response
- [ ] Integration con MISP
- [ ] Custom rule builder
- [ ] Advanced reporting engine

---

## 📞 Informazioni di Contatto

**Questo progetto è stato sviluppato come portfolio project per dimostrare competenze in:**
- Full Stack Development
- Security Engineering
- Threat Intelligence
- System Architecture
- DevOps

**Ideale per posizioni**:
- Security Engineer
- Full Stack Developer
- SOC Analyst/Engineer
- Threat Intelligence Analyst
- DevSecOps Engineer

---

## 📄 Licenza

MIT License - Libero per uso personale e commerciale

---

**Nota**: Questo progetto dimostra competenze pratiche in cybersecurity, sviluppo full-stack e system design. Tutto il codice è stato sviluppato seguendo best practices di sicurezza e industry standards.
