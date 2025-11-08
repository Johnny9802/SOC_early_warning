# Security Checklist for CTI Platform Deployment

## Overview

This checklist ensures that all security measures are in place before deploying the CTI Platform to any environment. Complete all applicable items before deployment.

**Last Updated:** 2024-10-24
**Version:** 1.0
**Maintainer:** Security Team

---

## Table of Contents

- [Pre-Deployment Security](#pre-deployment-security)
- [Environment Configuration](#environment-configuration)
- [Secret Management](#secret-management)
- [Access Control](#access-control)
- [Network Security](#network-security)
- [Application Security](#application-security)
- [Monitoring & Logging](#monitoring--logging)
- [Backup & Recovery](#backup--recovery)
- [Production-Specific](#production-specific)
- [Post-Deployment Verification](#post-deployment-verification)

---

## Pre-Deployment Security

### Code & Repository

- [ ] **No secrets in git history**
  ```bash
  # Search for potential secrets in git history
  git log --all --full-history --source --pretty=format: -S "password" -S "token" -S "api_key"

  # Check current files for exposed secrets
  grep -r "password\|token\|api_key" --include="*.js" --include="*.json" .
  ```

- [ ] **`.gitignore` is properly configured**
  - [ ] `.env` files excluded
  - [ ] `secrets/` directory excluded
  - [ ] `*.db` files excluded
  - [ ] `credentials/` excluded
  - [ ] Log files excluded

- [ ] **All dependencies are up-to-date**
  ```bash
  npm audit
  npm outdated
  ```

- [ ] **No vulnerable dependencies**
  ```bash
  npm audit fix
  ```

### Documentation Review

- [ ] **All setup guides reviewed**
  - [ ] [OPENCTI_TOKEN_SETUP.md](./backend/docs/OPENCTI_TOKEN_SETUP.md)
  - [ ] [SECRET_ROTATION_POLICY.md](./backend/docs/SECRET_ROTATION_POLICY.md)
  - [ ] [DOCKER_SECRETS_GUIDE.md](./backend/docs/DOCKER_SECRETS_GUIDE.md)

- [ ] **Security policies documented**
- [ ] **Incident response plan available**
- [ ] **Team trained on security procedures**

---

## Environment Configuration

### Environment Files

- [ ] **`.env` file created from `.env.example`**
  ```bash
  cp .env.example .env
  ```

- [ ] **All `CHANGE_ME` placeholders replaced with real values**
  ```bash
  # Check for unreplaced placeholders
  grep -i "CHANGE_ME\|your_.*_here\|GENERATE_UUID" .env
  ```

- [ ] **`.env` file is NOT committed to version control**
  ```bash
  # Verify .env is in .gitignore
  git check-ignore .env
  # Should output: .env
  ```

- [ ] **Environment-specific configs separated**
  - [ ] `.env.development` for development
  - [ ] `.env.staging` for staging
  - [ ] `.env.production` for production

### Environment Variable Validation

- [ ] **Environment validation passes**
  ```bash
  # Backend validation (if available)
  cd backend && npm run validate-env
  ```

- [ ] **All required variables are set**
  - [ ] `POSTGRES_PASSWORD` / `DB_PATH` (depending on setup)
  - [ ] `REDIS_PASSWORD` (if using Redis)
  - [ ] `OPENCTI_URL`
  - [ ] `OPENCTI_TOKEN`
  - [ ] `NODE_ENV` (development/staging/production)

---

## Secret Management

### Password Strength

- [ ] **All passwords are strong (min 16 characters)**
  - [ ] `POSTGRES_PASSWORD` (if applicable)
  - [ ] `REDIS_PASSWORD` (if applicable)
  - [ ] `MINIO_ROOT_PASSWORD` (min 8 chars)
  - [ ] `RABBITMQ_PASSWORD` (if applicable)
  - [ ] `OPENCTI_ADMIN_PASSWORD`

- [ ] **Passwords are unique (not reused across services)**

- [ ] **Passwords generated with secure methods**
  ```bash
  # Generate strong password
  openssl rand -base64 32
  ```

### Token Management

- [ ] **OpenCTI token is valid UUID v4 format**
  ```bash
  # Validate UUID format
  echo $OPENCTI_TOKEN | grep -E '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  ```

- [ ] **OpenCTI token is NOT compromised**
  - [ ] Example/compromised tokens from documentation are NOT used in production
  - [ ] New token generated via OpenCTI web UI
  - [ ] Old token revoked in OpenCTI

- [ ] **API tokens stored securely**
  - [ ] In `.env` file (not in code)
  - [ ] In password manager for backup
  - [ ] Separate tokens for dev/staging/prod

### Secret Storage

- [ ] **Secrets stored in `.env` file only (development)**
- [ ] **Docker Secrets used for production** (recommended)
  - [ ] Swarm initialized: `docker swarm init`
  - [ ] Secrets created: `docker secret ls`
  - [ ] Application reads from `/run/secrets/`

- [ ] **Backup of secrets stored securely**
  - [ ] In password manager (1Password, LastPass, etc.)
  - [ ] Or encrypted backup: `gpg -c .env`

### Secret Rotation Schedule

- [ ] **Next rotation dates scheduled**
  - [ ] OpenCTI token: Every 90 days
  - [ ] Database password: Every 90 days (if using PostgreSQL)
  - [ ] API keys: Annually or on compromise

- [ ] **Calendar reminders set** for rotation dates

---

## Access Control

### OpenCTI Access

- [ ] **Default admin password changed**
  - Default: Check `OPENCTI_ADMIN_PASSWORD` in `.env`
  - [ ] Strong unique password set

- [ ] **OpenCTI token permissions reviewed**
  - [ ] Read: Enabled ✅
  - [ ] Write: Enabled ✅
  - [ ] Delete: Disabled ❌ (unless required)
  - [ ] Admin: Disabled ❌

- [ ] **Unnecessary tokens revoked**
  - Old/test tokens removed from OpenCTI

### Database Access

- [ ] **Database password is strong and unique**
- [ ] **Database port not exposed publicly** (if using PostgreSQL)
  - [ ] Port `5432` only accessible from Docker network
  - [ ] Firewall rules configured

- [ ] **Default database credentials changed**
  - [ ] User is NOT `postgres` (or password changed)

### API Keys

- [ ] **All API keys are production-ready**
  - [ ] `VT_API_KEY` - VirusTotal (not test key)
  - [ ] `ABUSEIPDB_API_KEY` - AbuseIPDB
  - [ ] `NVD_API_KEY` - National Vulnerability Database
  - [ ] `GROQ_API_KEY` / `OPENAI_API_KEY` - AI services

- [ ] **API keys monitored for rate limits**
  - [ ] Billing alerts set (for paid services)
  - [ ] Usage dashboards reviewed

### User Access

- [ ] **Team access documented**
  - Who has access to `.env` file?
  - Who has OpenCTI admin access?
  - Who can deploy to production?

- [ ] **Access revoked for departed team members**
  - [ ] Tokens rotated
  - [ ] Passwords changed
  - [ ] SSH keys removed

---

## Network Security

### Docker Network

- [ ] **Docker network isolated**
  ```bash
  # Verify network configuration
  docker network inspect cti-platform-network
  ```

- [ ] **Services communicate via Docker network** (not localhost)
  - [ ] `OPENCTI_URL=http://opencti:8080` (NOT `localhost`)
  - [ ] `DATABASE_URL` uses service name (NOT `localhost`)

### Firewall & Ports

- [ ] **Only necessary ports exposed**
  - [ ] Frontend: 3000 (public)
  - [ ] Backend API: 3001 (public)
  - [ ] OpenCTI: 8080 (internal or protected)
  - [ ] Database: 5432 (internal only)
  - [ ] Redis: 6379 (internal only)
  - [ ] Elasticsearch: 9200 (internal only)

- [ ] **Firewall configured**
  - [ ] Block direct access to databases
  - [ ] Allow only necessary IPs

### HTTPS/TLS

- [ ] **HTTPS enabled for production**
  - [ ] SSL certificates installed
  - [ ] HTTP redirects to HTTPS
  - [ ] Certificate auto-renewal configured

- [ ] **Frontend uses HTTPS**
  - [ ] `NEXT_PUBLIC_API_URL` uses `https://`

---

## Application Security

### Input Validation

- [ ] **Backend validates all inputs**
  - [ ] SQL injection prevention (parameterized queries)
  - [ ] XSS prevention (input sanitization)
  - [ ] CSRF protection enabled

### Rate Limiting

- [ ] **Rate limits configured**
  - [ ] API rate limiting enabled
  - [ ] CVE endpoint rate limited: `CVE_MAX_REQUESTS_PER_HOUR=30`
  - [ ] General rate limit: `GENERAL_RATE_LIMIT=100`

### Logging Security

- [ ] **No secrets in logs**
  - [ ] `logSanitizer.js` implemented
  - [ ] All logging uses sanitized logger
  - [ ] Check logs for exposed secrets:
    ```bash
    docker-compose logs backend | grep -i "password\|token\|api_key"
    # Should NOT find plain text secrets
    ```

- [ ] **Log rotation configured**
  - [ ] Max log size: 10MB
  - [ ] Max log files: 3-5
  - [ ] Old logs archived securely

### CORS Configuration

- [ ] **CORS properly configured**
  - [ ] `CORS_ORIGIN` set to frontend URL
  - [ ] NOT set to `*` in production

---

## Monitoring & Logging

### Health Checks

- [ ] **Health endpoints configured**
  - [ ] Backend: `http://localhost:3001/api/health`
  - [ ] OpenCTI: `http://localhost:8080/health`

- [ ] **Health checks tested**
  ```bash
  curl http://localhost:3001/api/health
  curl http://localhost:8080/health?health_access_key=YOUR_KEY
  ```

### Monitoring Setup

- [ ] **Application monitoring enabled**
  - [ ] Error tracking (Sentry, etc.)
  - [ ] Performance monitoring (APM)
  - [ ] Uptime monitoring

- [ ] **Security monitoring**
  - [ ] Failed login attempts tracked
  - [ ] Unusual API activity alerts
  - [ ] File integrity monitoring

### Alerting

- [ ] **Critical alerts configured**
  - [ ] Service downtime
  - [ ] Database connection failures
  - [ ] API rate limit exceeded
  - [ ] Unauthorized access attempts

- [ ] **Alert recipients configured**
  - [ ] Email notifications
  - [ ] Slack/Discord webhooks
  - [ ] On-call rotation

---

## Backup & Recovery

### Database Backups

- [ ] **Automatic backups configured**
  ```bash
  # Example backup script
  docker-compose exec postgres pg_dump -U cti_user cti_platform > backup.sql
  ```

- [ ] **Backup schedule defined**
  - [ ] Daily backups (retain 7 days)
  - [ ] Weekly backups (retain 4 weeks)
  - [ ] Monthly backups (retain 12 months)

- [ ] **Backup restoration tested**
  - [ ] Test restore in staging environment
  - [ ] Document restore procedure

### Configuration Backups

- [ ] **`.env` file backed up securely**
  ```bash
  # Encrypted backup
  gpg -c .env -o .env.gpg
  ```

- [ ] **Docker volumes backed up**
  - [ ] Database volume
  - [ ] MinIO/file storage volume
  - [ ] Elasticsearch volume

### Disaster Recovery

- [ ] **Recovery plan documented**
  - [ ] RTO (Recovery Time Objective) defined
  - [ ] RPO (Recovery Point Objective) defined
  - [ ] Step-by-step recovery procedure

- [ ] **Recovery tested quarterly**

---

## Production-Specific

### Production Environment

- [ ] **`NODE_ENV=production` set**

- [ ] **Debug mode disabled**
  - [ ] No console.log in production code
  - [ ] Error details not exposed to users
  - [ ] Stack traces hidden

- [ ] **Telemetry disabled** (if not needed)
  - [ ] `NEXT_TELEMETRY_DISABLED=1`
  - [ ] Analytics opt-out configured

### Performance

- [ ] **Resource limits configured**
  - [ ] Docker memory limits set
  - [ ] Docker CPU limits set
  - [ ] Database connection pooling

- [ ] **Caching enabled**
  - [ ] Redis cache configured
  - [ ] API response caching

### Compliance

- [ ] **Data retention policy defined**
  - [ ] How long to retain threat intelligence data
  - [ ] Log retention period
  - [ ] Backup retention period

- [ ] **Privacy policy updated**
  - [ ] GDPR compliance (if applicable)
  - [ ] Data processing agreement

---

## Post-Deployment Verification

### Functional Testing

- [ ] **All services started successfully**
  ```bash
  docker-compose ps
  # All services should be "Up" and "healthy"
  ```

- [ ] **Frontend accessible**
  - [ ] Login page loads
  - [ ] No console errors

- [ ] **Backend API functional**
  ```bash
  curl http://localhost:3001/api/health
  # Should return: {"status":"ok"}
  ```

- [ ] **OpenCTI connection verified**
  ```bash
  curl http://localhost:3001/api/opencti/status
  # Should return: {"status":"connected","token_valid":true}
  ```

- [ ] **Database connection verified**
  - [ ] Application connects successfully
  - [ ] No connection errors in logs

- [ ] **Critical features tested**
  - [ ] User login
  - [ ] Threat intelligence data loads
  - [ ] CVE search works
  - [ ] Alert creation

### Security Testing

- [ ] **Secrets not exposed**
  ```bash
  # Check environment variables
  docker-compose exec backend env | grep -i "password\|token\|key"
  # Values should be set but not visible in inspect

  # Check logs for secrets
  docker-compose logs | grep -i "password\|token\|api_key"
  # Should show "[REDACTED]" for sensitive values
  ```

- [ ] **Security headers present**
  ```bash
  curl -I http://localhost:3001
  # Check for: X-Frame-Options, X-Content-Type-Options, etc.
  ```

- [ ] **Vulnerability scan passed**
  ```bash
  # Docker image scan
  docker scan cti-platform-backend:latest
  ```

### Performance Testing

- [ ] **Load testing completed**
  - [ ] Application handles expected traffic
  - [ ] No memory leaks detected
  - [ ] Response times acceptable

- [ ] **Resource usage monitored**
  ```bash
  docker stats
  ```

### Monitoring Verification

- [ ] **Logs are being collected**
  ```bash
  docker-compose logs -f backend
  ```

- [ ] **Metrics are being recorded**
  - [ ] CPU usage
  - [ ] Memory usage
  - [ ] Request count
  - [ ] Error rate

- [ ] **Alerts are working**
  - [ ] Test alert triggered successfully
  - [ ] Team receives notification

---

## Emergency Procedures

### If Secrets Are Compromised

1. **Immediate Actions** (within 1 hour):
   - [ ] Revoke/rotate compromised secret immediately
   - [ ] Review logs for unauthorized access
   - [ ] Notify security team

2. **Follow-up** (within 24 hours):
   - [ ] Rotate related secrets
   - [ ] Conduct security audit
   - [ ] Update security procedures

3. **Documentation**:
   - [ ] Document incident
   - [ ] Update [SECRET_ROTATION_POLICY.md](./backend/docs/SECRET_ROTATION_POLICY.md)
   - [ ] Train team on prevention

### Rollback Procedure

If deployment fails:

```bash
# 1. Stop current deployment
docker-compose down

# 2. Restore previous .env
cp .env.backup .env

# 3. Restore previous code version
git checkout <previous-commit>

# 4. Start services
docker-compose up -d

# 5. Verify functionality
curl http://localhost:3001/api/health
```

---

## Sign-Off

### Deployment Approval

- [ ] **Security checklist completed by:** _______________
- [ ] **Date:** _______________
- [ ] **Reviewed by:** _______________
- [ ] **Approved for deployment:** _______________

### Post-Deployment

- [ ] **Deployment completed:** _______________
- [ ] **Post-deployment verification completed:** _______________
- [ ] **Team notified:** _______________
- [ ] **Documentation updated:** _______________

---

## Quick Reference

### Generate Secrets
```bash
# Password (32 bytes)
openssl rand -base64 32

# UUID v4 (for OpenCTI)
uuidgen
```

### Test Services
```bash
# Health checks
curl http://localhost:3001/api/health
curl http://localhost:8080/health?health_access_key=YOUR_KEY

# Logs
docker-compose logs -f backend
docker-compose logs -f opencti
```

### Rotate Secret
```bash
# 1. Generate new secret
NEW_SECRET=$(openssl rand -base64 32)

# 2. Update .env
nano .env

# 3. Restart services
docker-compose restart backend
```

---

## Related Documentation

- [OPENCTI_TOKEN_SETUP.md](./backend/docs/OPENCTI_TOKEN_SETUP.md) - OpenCTI token regeneration
- [SECRET_ROTATION_POLICY.md](./backend/docs/SECRET_ROTATION_POLICY.md) - Secret rotation schedule
- [DOCKER_SECRETS_GUIDE.md](./backend/docs/DOCKER_SECRETS_GUIDE.md) - Docker secrets for production

---

**Document Version:** 1.0
**Last Updated:** 2024-10-24
**Maintainer:** Security Team
**Review Frequency:** Quarterly
