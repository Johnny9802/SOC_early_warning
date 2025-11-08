# CTI Platform - Architecture Overview

**Last Updated:** 2025-10-30
**Platform Version:** 1.0.0

## Architecture Summary

### Backend Architecture

- **Routes:** 25 API route modules
- **Services:** 81 service modules
- **Middleware:** 5 middleware modules (error handling, rate limiting, metrics, logging)
- **Database:** PostgreSQL (migrated from SQLite)
- **Cache:** Redis
- **Message Queue:** RabbitMQ
- **Monitoring:** Prometheus + Grafana

### Frontend Architecture

- **Framework:** Next.js 14.2.33
- **UI Library:** React 18.2.0
- **Components:** 80+ JSX components
- **PropTypes Coverage:** 70.5% (43/61 components)
- **Styling:** TailwindCSS
- **Visualization:** D3.js, Recharts, react-simple-maps

## Backend Routes (25)

Located in `/backend/src/routes/`:

1. **chat.routes.js** - AI-powered chat assistant
2. **connectors.routes.js** - External API connector management
3. **cve.intelligence.routes.js** - CVE intelligence enrichment
4. **cve.routes.js** - CVE data management
5. **cvemaps.routes.js** - CVE device mapping
6. **dataIngestion.routes.js** - Data ingestion workflows
7. **detection.routes.js** - Threat detection rules
8. **device.routes.js** - Device management
9. **enhanced.ncscc.routes.js** - Enhanced NCSCC integration
10. **epssPrediction.routes.js** - EPSS vulnerability prediction
11. **fleetdm.routes.js** - FleetDM integration
12. **geographic.enhanced.routes.js** - Enhanced geographic threat data
13. **geographic.routes.js** - Geographic threat visualization
14. **health.routes.js** - System health checks
15. **kev.routes.js** - Known Exploited Vulnerabilities
16. **nationalsecurity.routes.js** - National security threats
17. **ncscc.routes.js** - NCSCC threat intelligence
18. **opencti.routes.js** - OpenCTI integration
19. **rate-limit.routes.js** - Rate limiting configuration
20. **scan.routes.js** - IOC scanning (IP, domain, hash)
21. **threat-intel.routes.js** - Threat intelligence aggregation
22. **threat.routes.js** - General threat data
23. **threatactors.routes.js** - Threat actor profiles
24. **vendor.routes.js** - Vendor management
25. **vulnerability.routes.js** - Vulnerability management

## Backend Services (81)

Located in `/backend/src/services/`:

### Core Services (15)
- API integration services (abuseipdb, virustotal, shodan, etc.)
- Database services (postgres, redis)
- Cache and queue services
- Logger and monitoring services
- Circuit breaker and resilience services

### Domain Services (26)
- CVE services (cve.service.js, cve.intelligence.service.js, etc.)
- Threat intelligence services
- Device management services
- Geographic services
- Detection services
- NCSCC services (10+ modules in /services/ncscc/)

### Specialized Services (40)
- Enrichment services (osv, epss, kev)
- Export services (yara, sigma, trellix)
- Analysis services
- Prediction services
- Monitoring and metrics services
- Connector services

## Middleware Layers (5)

1. **errorHandler.js** - Centralized error handling with custom error classes
2. **rateLimit.js** - Basic rate limiting per endpoint
3. **redisRateLimit.js** - Redis-based distributed rate limiting
4. **metrics.js** - Prometheus metrics collection
5. **logger.js** - Winston structured logging with sanitization

## Frontend Components (80+)

### Main Tabs (12)
- OverviewTab, CVETab, ThreatActorsTab, MalwareTab
- GeographicTab, DetectionTab, SettingsTab
- NationalSecurityTab, IntelligenceGraphTab
- CVEPredictionTab, OpenCTIFeedTab, RealTimeThreatTab

### Core UI Components (25)
- Sidebar, Toast, Tooltip, ErrorBoundary
- DataSourceStatus, EmptyState, CopyButton
- FilterBar, CountryFilter, DateRangeFilter, VendorFilter
- SortControls, StateFilter, VulnerabilityFilters
- ApiSelector, ActivityPanel, AlertPanel

### Modals and Panels (10)
- CVEDetailModal, ThreatDetailModal, ThreatActorDetailModal
- DeviceManagementModal, WelcomeModal
- EnhancedCrossReferencePanel, CriticalCVEPanel

### Specialized Components (25)
- ThreatMap, ThreatIntelligenceGraph, NetworkTopologyViewer
- CVEImportControl, OpenCTISyncButton, OSVEnrichButton
- ConnectorStatusIndicator, DataFreshnessIndicator
- NetworkDeviceManager, CVEMapsTab

### UI Library (8)
- InfoPanel, ActiveFiltersPills, SkeletonLoader
- LoadingSkeleton, ExportButtons

## Technology Stack

### Backend
- **Runtime:** Node.js 18+
- **Framework:** Express 4.18.2
- **Database:** PostgreSQL (pg@8.16.3)
- **Cache:** Redis
- **Queue:** RabbitMQ
- **Logging:** Winston 3.18.3
- **Monitoring:** Prometheus (prom-client@15.1.0)
- **Resilience:** Opossum 8.5.0 (Circuit Breaker)
- **HTTP Client:** Axios 1.6.2

### Frontend
- **Framework:** Next.js 14.2.33
- **UI Library:** React 18.2.0
- **Styling:** TailwindCSS 3.3.0
- **HTTP Client:** Axios 1.6.2
- **Validation:** PropTypes 15.8.1
- **Visualization:**
  - D3.js (d3-geo@3.1.0, d3-scale@4.0.2)
  - Recharts 2.10.3
  - react-simple-maps 3.0.0
  - force-graph 1.51.0
  - vis-network 10.0.2

### Infrastructure
- **Containers:** Docker + Docker Compose
- **Reverse Proxy:** Nginx (planned)
- **Monitoring:** Grafana
- **Metrics:** Prometheus
- **Object Storage:** MinIO

## External Integrations (13 APIs)

1. **VirusTotal** - File/URL scanning
2. **AbuseIPDB** - IP reputation
3. **Shodan** - Internet-connected device search
4. **GreyNoise** - Internet noise intelligence
5. **AlienVault OTX** - Threat intelligence
6. **WHOIS XML API** - Domain information
7. **IPInfo** - IP geolocation
8. **Vulners** - Vulnerability database
9. **AbuseIPCH** - Abuse reporting
10. **CVEFeed** - CVE data feed
11. **NVD API** - National Vulnerability Database
12. **OpenCTI** - Threat intelligence platform
13. **Groq API** - AI/ML inference

## Security Features

### Implemented
- Rate limiting (per-endpoint and Redis-based)
- Input validation and sanitization
- Error handling middleware
- Structured logging with sensitive data masking
- Circuit breakers for external API resilience
- CORS configuration
- Helmet security headers

### Missing (Critical)
- ⚠️ **No authentication/authorization** - All endpoints publicly accessible
- ⚠️ **Exposed API keys** - 22 secrets in .env files
- ⚠️ **Weak default passwords** - Predictable database/service passwords
- ⚠️ **No secrets management** - Need Docker Secrets or Vault integration

## Monitoring & Observability

### Metrics Collection
- Prometheus metrics endpoint
- Request duration tracking
- Error rate monitoring
- Circuit breaker state tracking
- Database connection pool metrics

### Logging
- Structured JSON logging via Winston
- Log levels: error, warn, info, debug
- Sensitive data sanitization
- Correlation IDs for request tracking

### Dashboards
- Grafana dashboards configured
- System health monitoring
- API performance metrics
- Error tracking

## Testing Status

### Backend
- **Test Coverage:** 0%
- **Test Files:** 16 test files created but not executed
- **Testing Framework:** Jest + Supertest configured

### Frontend
- **Test Coverage:** 0%
- **Test Files:** None
- **Testing Framework:** Not configured

## Database Schema

### PostgreSQL Tables
- cves
- devices
- threat_actors
- malware
- indicators (IOCs)
- detections
- geographic_threats
- vulnerabilities
- device_vulnerabilities

### Redis Keys
- Rate limiting counters
- API response cache
- Session data (planned)

## API Rate Limits

### External APIs
- CVEFeed: 30 requests/hour
- VirusTotal: 4 requests/minute (free tier)
- AbuseIPDB: 1000 requests/day (free tier)

### Internal Rate Limits
- Default: 100 requests/15 minutes per IP
- CVE endpoint: 30 requests/hour
- Scan endpoint: 10 requests/minute

## Deployment Architecture

### Current (Development)
```
┌─────────────────┐     ┌─────────────────┐
│  Frontend       │────▶│  Backend        │
│  Next.js:3000   │     │  Express:3001   │
└─────────────────┘     └─────────────────┘
                              │
                              ├─────▶ PostgreSQL:5432
                              ├─────▶ Redis:6379
                              ├─────▶ RabbitMQ:5672
                              └─────▶ OpenCTI:8080
```

### Planned (Production)
```
┌──────────┐
│  Nginx   │ (Reverse Proxy)
└────┬─────┘
     │
     ├─────▶ Frontend (Next.js) :3000
     └─────▶ Backend (Express) :3001
               │
               ├─────▶ PostgreSQL (Primary + Replica)
               ├─────▶ Redis Cluster
               ├─────▶ RabbitMQ Cluster
               └─────▶ MinIO Object Storage
```

## File Structure

```
cti-platform/
├── backend/
│   ├── src/
│   │   ├── routes/          (25 route modules)
│   │   ├── services/        (81 service modules)
│   │   ├── middleware/      (5 middleware modules)
│   │   ├── utils/           (Helper utilities)
│   │   ├── database/        (PostgreSQL client)
│   │   ├── config/          (Configuration files)
│   │   └── __tests__/       (Test files - 0% coverage)
│   ├── .env                 (⚠️ Contains exposed secrets)
│   └── package.json
│
├── frontend/
│   ├── src/
│   │   ├── app/             (Next.js app directory)
│   │   ├── components/      (80+ React components)
│   │   ├── services/        (API client services)
│   │   └── styles/          (CSS/Tailwind)
│   └── package.json
│
├── docker-compose.yml
├── prometheus.yml
├── grafana-dashboard.json
└── README.md
```

## Performance Optimizations

- Circuit breakers prevent cascade failures
- Redis caching for frequently accessed data
- Database connection pooling
- Rate limiting prevents API abuse
- Prometheus metrics for performance monitoring

## Known Issues

1. **Critical Security Issues**
   - No authentication on API endpoints
   - 22 API keys exposed in .env files
   - Weak default passwords

2. **Testing Gaps**
   - 0% backend test coverage
   - 0% frontend test coverage
   - No integration tests running

3. **Documentation Issues**
   - 2,035+ markdown files (duplication)
   - Inconsistent documentation

4. **Code Quality**
   - PropTypes coverage at 70.5% (improved from ~6%)
   - Console.log statements removed from source code
   - Large component files (83KB NationalSecurityTab.jsx)

## Remediation Roadmap

### Phase 1: Security (Week 1-2)
- Implement JWT authentication
- Migrate to Docker Secrets/Vault
- Rotate all exposed API keys
- Update all default passwords

### Phase 2: Testing (Week 3-4)
- Achieve 40% backend test coverage
- Add frontend testing framework
- Implement integration tests

### Phase 3: Code Quality (Week 5-6)
- Complete PropTypes coverage (100%)
- Refactor large components
- Clean up documentation duplication

### Phase 4: Production Readiness (Week 7-8)
- Security audit
- Performance testing
- Production deployment setup
- Monitoring and alerting

---

**Note:** This architecture document reflects the current state of the codebase as of 2025-10-30. Numbers are based on actual file counts and code analysis.
