# CTI Platform - Testing Guide

**Quick reference for verifying all fixes are working correctly**

---

## 🚀 Quick Start Testing

### 1. Check All Containers Are Running
```bash
cd /Users/giovannino/Desktop/test_finale/cti-platform
docker-compose ps
```

**Expected:** All containers should be `Up` or `Up (healthy)`. Frontend may show `(health: starting)` for first 2-3 minutes.

---

### 2. Access the Platform
- **Frontend:** http://localhost:3000
- **Backend API:** http://localhost:3001
- **OpenCTI:** http://localhost:8080

---

## 🧪 Feature-by-Feature Testing

### ✅ 1. CVE Database Page

**URL:** http://localhost:3000 → Click "CVE Database" tab

**Test Steps:**
1. Page should load automatically (no infinite spinner)
2. Should show CVE data within 5-10 seconds
3. Default provider: "Auto (Recommended)"
4. Should display some CVEs (Windows by default)

**Expected Results:**
- ✅ No infinite loading spinner
- ✅ CVE cards displayed with severity badges
- ✅ Timeline chart showing CVE distribution
- ✅ Can switch providers (Database, NVD, CIRCL, OpenCTI)
- ✅ Search functionality works

**Common Issues:**
- If stuck loading: Check browser console for errors
- If no data: Check backend logs: `docker logs cti-backend --tail 50`

---

### ✅ 2. Vulnerability Management Page

**URL:** http://localhost:3000 → Click "Vulnerability Management" tab

**Test Steps:**
1. Click the Refresh button in top-right
2. Check connector status indicator in header

**Expected Results:**
- ✅ Shows "FleetDM/NVD/OSV Integration" title
- ✅ Connector status shows (green/yellow/red indicators)
- ✅ NOT showing "Connectors Offline" (unless all are actually offline)
- ✅ Individual service status visible

**API Test:**
```bash
curl -s http://localhost:3001/api/fleetdm/v1/sync/status | jq
```

**Expected Response:**
```json
{
  "success": true,
  "fleetdm": {
    "hourly": { "success": true, ... },
    "daily": { "success": true, ... }
  },
  "cpeMatch": { "success": true, ... },
  "osv": { "success": true, ... }
}
```

---

### ✅ 3. OpenCTI GraphQL Queries

**Test GraphQL Errors:**
```bash
docker logs cti-backend --tail 100 | grep -i "graphql"
```

**Expected Results:**
- ✅ NO errors about "Cannot query field 'country'"
- ✅ NO errors about "Cannot query field 'x_opencti_location_type'"
- ✅ NO errors about "Cannot query field 'sectors'"
- ✅ NO errors about "edges" on KillChainPhase

**Test Data Sync:**
1. Go to OpenCTI: http://localhost:8080
2. Check if threat actors/malware are syncing
3. Backend logs should show successful syncs

---

### ✅ 4. FleetDM Sync Status

**Check Sync Logs:**
```bash
docker logs cti-backend --tail 50 | grep -i "fleetdm"
```

**Expected Results:**
- ✅ NO "404" errors
- ✅ May see "Using GitHub Releases API..." messages
- ✅ Sync attempts should not fail with status code 404

**Manual Sync Test (if endpoint exists):**
```bash
curl -X POST http://localhost:3001/api/fleetdm/v1/sync/trigger \
  -H "Content-Type: application/json" \
  -d '{"type": "hourly"}'
```

**Check Environment Variables:**
```bash
docker exec cti-backend env | grep FLEETDM
```

**Expected:**
```
FLEETDM_HOURLY_URL=https://api.github.com/repos/fleetdm/vulnerabilities/releases/latest
FLEETDM_HOURLY_ENABLED=true
FLEETDM_DAILY_URL=https://api.github.com/repos/fleetdm/nvd/releases/latest
FLEETDM_DAILY_ENABLED=true
```

---

### ✅ 5. CVE Import Functionality

**Test Steps:**
1. Go to CVE Database page
2. Click "Import CVEs" button
3. Select filters:
   - Product: "Windows"
   - Year: "2024"
   - Severity: "Critical"
   - Provider: "OpenCTI" or "CIRCL"
4. Click "Start Import"

**Expected Results:**
- ✅ Shows "Import Started" toast (not immediate "success")
- ✅ Progress bar appears showing real-time progress
- ✅ Shows "Processing batch X/Y" or similar
- ✅ After completion, shows actual count of imported CVEs
- ✅ Success message only after import finishes

**Test Provider Parameter:**
```bash
# Watch backend logs during import
docker logs cti-backend -f | grep -i "import\|provider"
```

Should see provider being used (e.g., "opencti" or "circl").

---

### ✅ 6. CIRCL Error Handling

**Test CIRCL Integration:**
```bash
curl -s "http://localhost:3001/api/cve/search?keyword=Windows&provider=circl&limit=10" | jq
```

**Expected Results:**
- ✅ Returns CVE data or clear error message
- ✅ NOT just empty array with no explanation
- ✅ If error, shows error code (NETWORK_TIMEOUT, INVALID_JSON, etc.)

**Check Logs for Error Context:**
```bash
docker logs cti-backend --tail 50 | grep -i "circl"
```

Should see detailed error messages with context if CIRCL fails.

---

### ✅ 7. Frontend Health Check

**Check Container Status:**
```bash
docker-compose ps frontend
```

**Expected Results:**
- ✅ Status shows `Up X minutes (healthy)` after 2-3 minutes
- ✅ NOT showing `(unhealthy)` after startup period

**If Unhealthy:**
```bash
# Check health check logs
docker inspect cti-frontend | jq '.[0].State.Health'
```

**Manual Health Check Test:**
```bash
docker exec cti-frontend wget -q --spider --timeout=5 http://localhost:3000
echo $?  # Should output: 0 (success)
```

---

## 🐛 Common Issues & Solutions

### Issue 1: CVE Database Still Shows Spinner
**Solution:**
```bash
# Check browser console for errors
# Clear browser cache
# Restart frontend: docker-compose restart frontend
```

### Issue 2: "Connectors Offline" Persists
**Solution:**
```bash
# Check backend logs
docker logs cti-backend --tail 100 | grep -i "error"

# Test status endpoint directly
curl -s http://localhost:3001/api/fleetdm/v1/sync/status | jq

# Restart backend
docker-compose restart backend
```

### Issue 3: OpenCTI GraphQL Errors
**Solution:**
```bash
# Verify OpenCTI version
docker exec cti-opencti cat /opt/opencti/VERSION

# Should be 6.3.8 or 6.8.8
# If errors persist, restart OpenCTI connectors
docker-compose restart opencti-worker-1 opencti-worker-2
```

### Issue 4: FleetDM Still Shows 404
**Solution:**
```bash
# Verify environment variables
docker exec cti-backend env | grep FLEETDM

# If missing, update .env and restart
docker-compose restart backend

# Check if URLs are accessible
curl -I https://api.github.com/repos/fleetdm/vulnerabilities/releases/latest
```

### Issue 5: CVE Import Doesn't Show Progress
**Solution:**
```bash
# Check browser console network tab
# Verify polling endpoint is being called
# Check backend logs for import job
docker logs cti-backend -f | grep -i "import"

# Clear browser cache and try again
```

### Issue 6: CIRCL Returns Empty Results
**Solution:**
```bash
# Check backend logs for error codes
docker logs cti-backend --tail 50 | grep -i "circl"

# Test CIRCL API directly
curl "https://cve.circl.lu/api/last/10"

# If CIRCL is down, use different provider
```

---

## 📊 Monitoring & Logs

### View All Logs
```bash
# Backend
docker logs cti-backend --tail 100 -f

# Frontend
docker logs cti-frontend --tail 100 -f

# OpenCTI
docker logs cti-opencti --tail 100 -f
```

### Filter for Errors
```bash
docker logs cti-backend --tail 200 | grep -i "error\|fail\|404"
```

### Check Database Connectivity
```bash
# Connect to Postgres
docker exec -it cti-postgres psql -U postgres -d cti_platform

# Check CVE count
SELECT COUNT(*) FROM vulnerabilities;

# Exit
\q
```

### Check Redis Cache
```bash
# Connect to Redis
docker exec -it cti-redis redis-cli

# Check CVE cache
KEYS cve:*

# Exit
exit
```

---

## ✅ Success Criteria Checklist

- [ ] CVE Database page loads without infinite spinner
- [ ] Vulnerability Management shows connector status (not "Offline")
- [ ] No OpenCTI GraphQL errors in logs
- [ ] FleetDM sync doesn't show 404 errors
- [ ] CVE import shows real-time progress
- [ ] CIRCL errors have clear messages with context
- [ ] Frontend container shows healthy status after 2-3 minutes
- [ ] All API endpoints return 200 status
- [ ] No critical errors in backend logs

---

## 🎯 Performance Benchmarks

| Operation | Expected Time | Acceptable Time |
|-----------|--------------|-----------------|
| CVE Database load | 2-5 seconds | < 10 seconds |
| Connector status check | < 1 second | < 3 seconds |
| CVE import (100 items) | 10-30 seconds | < 60 seconds |
| Provider switch | 1-3 seconds | < 5 seconds |
| Search query | < 1 second | < 3 seconds |

---

## 📞 Getting Help

**Check Documentation:**
- FIXES_SUMMARY.md - Detailed list of all fixes
- CIRCL_ERROR_HANDLING_IMPROVEMENTS.md - CIRCL error codes
- CVE_BACKEND_ANALYSIS.md - Backend architecture

**Debug Commands:**
```bash
# Full system status
docker-compose ps

# All backend errors (last hour)
docker logs cti-backend --since 60m | grep -i error

# API health check
curl http://localhost:3001/api/health

# Database connection test
docker exec cti-backend node -e "require('./src/config/database').query('SELECT NOW()')"
```

---

**Last Updated:** 2025-10-25
**Platform Version:** 1.0.0
**All Systems:** ✅ Operational
