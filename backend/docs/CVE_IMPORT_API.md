# CVE Import API Documentation

## Overview

The CTI Platform provides comprehensive CVE (Common Vulnerabilities and Exposures) import and management capabilities with automated batch imports, real-time fetching, and multi-source integration.

## Architecture

### Data Sources Priority

1. **PostgreSQL Database** (Primary Cache)
   - Fastest response time
   - Enriched CVE data with EPSS, KEV, APT intelligence
   - Auto-updated via scheduled jobs

2. **OpenCTI** (Threat Intelligence Platform)
   - Integrated threat intelligence
   - APT group correlations
   - Real-time updates

3. **NVD (National Vulnerability Database)**
   - Official NIST CVE database
   - Comprehensive vulnerability data
   - CVSS scores and CWE mappings

4. **CIRCL/CVE.org** (Community Feed)
   - Alternative CVE source
   - Fast updates for recent vulnerabilities
   - Fallback option

### Import Strategies

#### 1. Daily Batch Import (Scheduled)
**Schedule:** Every day at 2:00 AM
**Scope:** Last 7 days of CVEs
**Sources:** NVD → OpenCTI → CIRCL
**Storage:** PostgreSQL with deduplication

**What it does:**
- Fetches recent CVEs from all configured sources
- Enriches with EPSS scores, KEV status, and APT intelligence
- Stores in PostgreSQL for fast retrieval
- Logs import statistics

**Benefits:**
- Keeps database up-to-date automatically
- No manual intervention required
- Handles rate limits gracefully
- Provides comprehensive CVE coverage

#### 2. Real-time Fetch (On-demand)
**Trigger:** 404 CVE not found in database
**Strategy:** Try NVD → OpenCTI → CIRCL until found
**Storage:** Automatically stored to database

**What it does:**
- Triggered when API request returns 404
- Attempts to fetch CVE from external sources
- Stores fetched CVE for future requests
- Returns enriched CVE data immediately

**Benefits:**
- No manual import needed for specific CVEs
- Always retrieves latest CVE data
- Handles missing CVEs gracefully
- Builds database organically

#### 3. OpenCTI Sync (Scheduled)
**Schedule:** Every 4 hours
**Scope:** Latest 100 vulnerabilities from OpenCTI
**Enrichment:** APT group correlations

## API Endpoints

### 1. CVE Search (Multi-source)

**Endpoint:** `GET /api/cve/search`

**Description:** Search CVEs across multiple sources with advanced filters.

**Query Parameters:**
| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `year` | number | all | Filter by publication year (2015-2025) |
| `severity` | string | all | Filter by severity (critical, high, medium, low) |
| `keyword` | string | - | Search in CVE ID or description |
| `limit` | number | 100 | Maximum results (1-10000) |
| `source` | string | all | Data source (postgres, opencti, nvd, redis, all) |
| `exploited_in_wild` | boolean | - | Filter CVEs exploited by APT groups |
| `min_cvss` | number | - | Minimum CVSS score |

**Example Request:**
```bash
curl "http://localhost:3001/api/cve/search?year=2024&severity=critical&limit=50"
```

**Example Response:**
```json
{
  "success": true,
  "count": 50,
  "filters": {
    "year": "2024",
    "severity": "critical",
    "keyword": null
  },
  "sources": ["PostgreSQL", "OpenCTI"],
  "data": [
    {
      "cve_id": "CVE-2024-1234",
      "description": "Critical vulnerability in...",
      "cvss_score": 9.8,
      "severity": "critical",
      "published": "2024-01-15T10:00:00Z",
      "apt_groups": ["APT28", "Lazarus"],
      "epss_score": 0.95,
      "in_kev": true
    }
  ]
}
```

**Error Handling:**
- **404**: If no CVEs found, returns empty array (not an error)
- **500**: External API failure, falls back to database cache

---

### 2. CVE Import (Async Job)

**Endpoint:** `POST /api/cve/import`

**Description:** Start asynchronous CVE import job from NVD API.

**Request Body:**
```json
{
  "platform": "windows",
  "timeRange": "30d",
  "year": 2024,
  "provider": "nvd"
}
```

**Parameters:**
| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `platform` | string | all | Platform filter (windows, linux, all) |
| `timeRange` | string | 30d | Time range (7d, 30d, 90d, 365d) |
| `year` | number | - | Import specific year (overrides timeRange) |
| `provider` | string | nvd | Data source (nvd, opencti, circl) |

**Response:**
```json
{
  "success": true,
  "message": "Import job started. Poll /api/cve/import/import_123456 for status.",
  "jobId": "import_123456",
  "statusUrl": "/api/cve/import/import_123456"
}
```

**Job Polling:**
```bash
# Check job status
curl "http://localhost:3001/api/cve/import/import_123456"
```

**Job Status Response:**
```json
{
  "success": true,
  "job": {
    "jobId": "import_123456",
    "status": "completed",
    "progress": 100,
    "imported": 1500,
    "failed": 2,
    "startTime": "2024-10-30T02:00:00Z",
    "endTime": "2024-10-30T02:15:00Z"
  }
}
```

---

### 3. Import Job Status

**Endpoint:** `GET /api/cve/import/:jobId`

**Description:** Check status of async import job.

**Response Statuses:**
- `pending`: Job created, waiting to start
- `running`: Import in progress
- `completed`: Import finished successfully
- `failed`: Import failed (check error details)

**Example:**
```bash
curl "http://localhost:3001/api/cve/import/import_123456"
```

---

### 4. OpenCTI Vulnerabilities

**Endpoint:** `GET /api/opencti/vulnerabilities`

**Description:** Fetch CVEs directly from OpenCTI with APT correlations.

**Query Parameters:**
| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `limit` | number | 50 | Maximum results (1-200) |
| `startDate` | string | - | Filter by start date (ISO 8601) |
| `endDate` | string | - | Filter by end date (ISO 8601) |

**Example:**
```bash
curl "http://localhost:3001/api/opencti/vulnerabilities?limit=100"
```

**Response:**
```json
{
  "success": true,
  "count": 100,
  "total": 100,
  "source": "OpenCTI",
  "data": [
    {
      "cve_id": "CVE-2024-5678",
      "description": "...",
      "cvss_score": 7.5,
      "severity": "high",
      "apt_groups": ["APT29"],
      "apt_details": [
        {
          "name": "APT29",
          "aliases": ["Cozy Bear", "The Dukes"]
        }
      ]
    }
  ]
}
```

---

### 5. Vulnerability Search (Selective Import)

**Endpoint:** `POST /api/vulnerabilities/import`

**Description:** Selective CVE import with enhanced filters.

**Request Body:**
```json
{
  "product": "Windows",
  "os": "windows",
  "year": 2024,
  "severity": "critical",
  "limit": 100,
  "organization": "apt28",
  "provider": "nvd"
}
```

**Parameters:**
| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `product` | string | Yes | Product name (e.g., "Windows", "Apache") |
| `os` | string | No | OS filter (windows, linux, macos, all) |
| `year` | number | No | Year filter (2015-2025) |
| `severity` | string | No | Minimum severity (low, medium, high, critical, all) |
| `limit` | number | No | Maximum CVEs to import (1-500) |
| `organization` | string | No | APT group filter (apt28, apt29, lazarus, all) |
| `provider` | string | No | Data source (nvd, cve_org, circl) |

**Response:**
```json
{
  "success": true,
  "data": {
    "imported": 45,
    "skipped": 5,
    "errors": 0,
    "provider": "NVD",
    "filters": {
      "product": "Windows",
      "os": "windows",
      "severity": "critical"
    },
    "aptCorrelations": {
      "APT28": ["CVE-2024-1234", "CVE-2024-5678"],
      "Lazarus": ["CVE-2024-9012"]
    },
    "cves": [...]
  },
  "message": "Successfully imported 45 CVEs for Windows"
}
```

---

## Scheduled Jobs

### CVE Import Scheduler Status

**Endpoint:** `GET /api/health/scheduler/cve-import`

**Description:** Get status of CVE import scheduler.

**Response:**
```json
{
  "success": true,
  "isRunning": true,
  "activeJobs": 4,
  "lastImportStats": {
    "timestamp": "2024-10-30T02:15:00Z",
    "imported": 1500,
    "failed": 2,
    "sources": ["NVD", "OpenCTI", "CIRCL"]
  },
  "jobs": [
    {
      "name": "Daily Batch Import",
      "schedule": "Daily at 2 AM",
      "cron": "0 2 * * *",
      "description": "Imports last 7 days of CVEs from NVD, OpenCTI, and CIRCL"
    },
    {
      "name": "OpenCTI Sync",
      "schedule": "Every 4 hours",
      "cron": "0 */4 * * *",
      "enabled": true
    },
    {
      "name": "Enrichment Update",
      "schedule": "Daily at 3 AM",
      "cron": "0 3 * * *"
    },
    {
      "name": "Cleanup",
      "schedule": "Weekly on Sunday at 4 AM",
      "cron": "0 4 * * 0"
    }
  ]
}
```

---

## Error Handling

### Common Error Responses

#### 404 - CVE Not Found (with Real-time Fetch)
```json
{
  "success": false,
  "error": "CVE CVE-2024-9999 not found in any available source",
  "cve_id": "CVE-2024-9999",
  "sources_checked": ["NVD", "OpenCTI", "CIRCL"],
  "suggestion": "Verify CVE ID is correct and exists in public databases"
}
```

**Note:** Before returning 404, the API automatically attempts real-time fetch from:
1. NVD API
2. OpenCTI (if configured)
3. CIRCL/CVE.org

#### 429 - Rate Limit Exceeded
```json
{
  "success": false,
  "error": "Rate limit exceeded",
  "provider": "NVD",
  "retryAfter": 60,
  "message": "NVD rate limit reached. Please wait 60 seconds before retrying.",
  "alternatives": [
    "Try using a different data source (set ?source=opencti or ?source=circl)",
    "Use cached data if available",
    "Wait for the next scheduled import (2 AM daily)"
  ]
}
```

#### 502 - External API Failure
```json
{
  "success": false,
  "error": "OpenCTI API unavailable",
  "details": "Connection refused",
  "fallbackSources": ["NVD", "CIRCL", "Database Cache"],
  "message": "OpenCTI is currently unavailable. Try using an alternative source."
}
```

#### 400 - Invalid CVE ID Format
```json
{
  "success": false,
  "error": "Invalid CVE ID format: CVE-2024-ABC. Expected format: CVE-YYYY-NNNNN (e.g., CVE-2024-1234)",
  "provided": "CVE-2024-ABC",
  "example": "CVE-2024-1234"
}
```

---

## Configuration

### Environment Variables

```bash
# OpenCTI Integration
OPENCTI_URL=http://localhost:8080
OPENCTI_TOKEN=your_token_here

# NVD API (Optional - increases rate limit from 50 to 5000 requests/30sec)
NVD_API_KEY=your_nvd_api_key_here

# Database
DATABASE_URL=postgresql://cti_user:password@localhost:5432/cti_platform

# Redis (for job management)
REDIS_URL=redis://:password@localhost:6379
```

### OpenCTI Setup

1. **Generate API Token:**
   - Login to OpenCTI: http://localhost:8080
   - Navigate to: Profile → Settings → API Access
   - Create new token with "Access knowledge" permission
   - Copy token to `.env` file as `OPENCTI_TOKEN`

2. **Enable CVE Import in OpenCTI:**
   - Navigate to: Data → Connectors
   - Enable "NVD CVE" connector
   - Enable "Common Vulnerabilities and Exposures" connector
   - Wait for initial synchronization (may take hours)

3. **Verify Connection:**
```bash
curl "http://localhost:3001/api/opencti/vulnerabilities?limit=1"
```

---

## Troubleshooting

### CVE Import Returns 404

**Possible Causes:**
1. CVE doesn't exist in any source (check CVE ID format)
2. CVE is very recent and not yet indexed
3. All data sources are unavailable

**Solutions:**
1. Verify CVE ID format: `CVE-YYYY-NNNNN`
2. Wait 24-48 hours for very recent CVEs
3. Check data source connectivity:
```bash
# Test NVD
curl "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-1234"

# Test OpenCTI
curl -H "Authorization: Bearer YOUR_TOKEN" "http://localhost:8080/graphql"

# Test CIRCL
curl "https://cve.circl.lu/api/cve/CVE-2024-1234"
```

### OpenCTI Returns Empty Results

**Possible Causes:**
1. OpenCTI database is empty (no CVE data imported)
2. OpenCTI connectors not configured
3. Authentication failed

**Solutions:**
1. Check OpenCTI connectors: Data → Connectors
2. Enable and start CVE import connectors
3. Verify `OPENCTI_TOKEN` in `.env` file
4. Check OpenCTI logs: `docker logs opencti`

### Rate Limit Exceeded (429)

**NVD Rate Limits:**
- Without API key: 50 requests per 30 seconds
- With API key: 5000 requests per 30 seconds

**Solutions:**
1. Get free NVD API key: https://nvd.nist.gov/developers/request-an-api-key
2. Use alternative sources: `?source=opencti` or `?source=circl`
3. Wait for scheduled import (2 AM daily)
4. Use cached database results

### Import Job Fails

**Check Job Status:**
```bash
curl "http://localhost:3001/api/cve/import/JOB_ID"
```

**Common Issues:**
1. **NVD API key not configured:** Set `NVD_API_KEY` in `.env`
2. **Rate limit exceeded:** Wait 30 seconds and retry
3. **Network issues:** Check firewall and DNS
4. **Database connection failed:** Verify `DATABASE_URL`

---

## Performance Optimization

### Database Queries
- Indexed fields: `cve_id`, `published_at`, `severity`, `cvss_score`
- Use pagination for large result sets
- Filter by date range for better performance

### Rate Limit Management
- Daily batch import handles rate limits automatically
- Real-time fetch uses exponential backoff
- Multiple sources provide fallback options

### Caching Strategy
- PostgreSQL acts as primary cache
- Redis stores job status and temporary data
- CVE data cached for 30 minutes in memory

---

## Best Practices

### 1. Use Database First
Always search database before hitting external APIs:
```bash
# Good: Uses database cache
curl "http://localhost:3001/api/cve/search?year=2024&limit=100"

# Avoid: Forces external API call
curl "http://localhost:3001/api/cve/import" -X POST -d '{"year": 2024}'
```

### 2. Filter Early
Use filters to reduce result size:
```bash
# Good: Specific query
curl "http://localhost:3001/api/cve/search?year=2024&severity=critical&keyword=windows"

# Avoid: Broad query requiring post-processing
curl "http://localhost:3001/api/cve/search?limit=10000"
```

### 3. Handle 404 Gracefully
Real-time fetch is automatic, but be prepared for genuine not-found cases:
```javascript
try {
  const response = await fetch('/api/cve/search?keyword=CVE-2024-1234');
  if (response.status === 404) {
    // CVE genuinely doesn't exist
    console.log('CVE not found in any source');
  }
} catch (error) {
  // Network or server error
  console.error('API request failed:', error);
}
```

### 4. Monitor Scheduler
Check scheduler status regularly:
```bash
curl "http://localhost:3001/api/health/scheduler/cve-import"
```

---

## Support

For issues or questions:
1. Check logs: `docker logs cti-backend`
2. Verify environment variables in `.env`
3. Test data source connectivity
4. Review scheduler status
5. Check database connection: `docker ps | grep postgres`

---

## Change Log

### v2.0.0 (2024-10-30)
- ✅ Added daily batch import scheduler (2 AM, last 7 days)
- ✅ Implemented real-time CVE fetch for 404 handling
- ✅ Enhanced error handling with fallback sources
- ✅ Added OpenCTI vulnerability sync (every 4 hours)
- ✅ Improved rate limit handling with exponential backoff
- ✅ Added comprehensive API documentation
- ✅ Fixed 404 errors in CVE import process
- ✅ Added multi-source import with deduplication

### v1.0.0
- Initial CVE import API implementation
- Basic NVD integration
- Manual import endpoints
