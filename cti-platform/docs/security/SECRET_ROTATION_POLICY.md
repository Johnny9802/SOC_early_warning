# Secret Rotation Policy

## Table of Contents
- [Overview](#overview)
- [Rotation Schedule](#rotation-schedule)
- [Secrets Inventory](#secrets-inventory)
- [Rotation Procedures](#rotation-procedures)
- [Emergency Rotation](#emergency-rotation)
- [Compliance & Auditing](#compliance--auditing)
- [Automation](#automation)

---

## Overview

This document defines the security policy for rotating secrets, credentials, and API keys used by the CTI Platform. Regular secret rotation is a critical security practice that:

- **Limits exposure window** - Compromised credentials have limited validity
- **Meets compliance** - Satisfies security frameworks (NIST, ISO 27001, SOC 2)
- **Reduces risk** - Prevents long-term unauthorized access
- **Enforces hygiene** - Encourages regular security reviews

**Scope:** All secrets, tokens, passwords, and API keys used in development, staging, and production environments.

---

## Rotation Schedule

### Critical Secrets (90-day rotation)

These secrets protect core platform functionality and must be rotated every **90 days**:

| Secret Type | Variable Name | Rotation Frequency | Impact if Compromised |
|-------------|---------------|-------------------|----------------------|
| **OpenCTI Token** | `OPENCTI_TOKEN`, `OPENCTI_ADMIN_TOKEN` | **90 days** | CRITICAL - Full threat intel access |
| **Database Password** | `POSTGRES_PASSWORD` | **90 days** | CRITICAL - All data compromised |
| **Redis Password** | `REDIS_PASSWORD` | **90 days** | HIGH - Cache poisoning, session hijacking |
| **MinIO Password** | `MINIO_ROOT_PASSWORD` | **90 days** | HIGH - File storage access, malware samples |
| **RabbitMQ Password** | `RABBITMQ_PASSWORD` | **90 days** | HIGH - Message queue manipulation |

**Next Rotation Due:** Calculate from deployment date + 90 days

### Standard Secrets (180-day rotation)

These secrets should be rotated every **180 days**:

| Secret Type | Variable Name | Rotation Frequency | Impact if Compromised |
|-------------|---------------|-------------------|----------------------|
| **Session Secrets** | `SESSION_SECRET` (if used) | **180 days** | MEDIUM - User session hijacking |
| **Health Check Key** | `OPENCTI_HEALTH_ACCESS_KEY` | **180 days** | LOW - Health endpoint access |
| **SMTP Password** | `SMTP_PASSWORD` | **180 days** | MEDIUM - Email spoofing |

### API Keys (Based on usage)

External API keys should be rotated based on provider recommendations and usage patterns:

| Service | Variable Name | Rotation Frequency | Notes |
|---------|---------------|-------------------|-------|
| **VirusTotal** | `VT_API_KEY` | **365 days** or on breach | Monitor rate limits |
| **AlienVault OTX** | `OTX_KEY` | **365 days** or on breach | Free tier key |
| **AbuseIPDB** | `ABUSEIPDB_API_KEY` | **365 days** or on breach | Monitor quota usage |
| **GreyNoise** | `GREYNOISE_KEY` | **365 days** or on breach | Limited free tier |
| **Shodan** | `SHODAN_KEY` | **365 days** or on breach | Pay-per-use key |
| **NVD API** | `NVD_API_KEY` | **365 days** or on breach | Free NVD key |
| **OpenAI** | `OPENAI_API_KEY` | **180 days** or on breach | CRITICAL - Can be expensive |
| **Groq** | `GROQ_API_KEY` | **365 days** or on breach | Free tier key |
| **Gemini** | `GEMINI_API_KEY` | **365 days** or on breach | Free tier key |

---

## Secrets Inventory

### Current Secrets Status

Maintain this checklist for each environment (dev, staging, production):

#### Infrastructure Secrets

- [ ] **PostgreSQL Database**
  - Last rotated: ___________
  - Next rotation: ___________
  - Responsibility: DevOps Team

- [ ] **Redis Cache**
  - Last rotated: ___________
  - Next rotation: ___________
  - Responsibility: DevOps Team

- [ ] **MinIO Object Storage**
  - Last rotated: ___________
  - Next rotation: ___________
  - Responsibility: DevOps Team

- [ ] **RabbitMQ Message Queue**
  - Last rotated: ___________
  - Next rotation: ___________
  - Responsibility: DevOps Team

#### Application Secrets

- [ ] **OpenCTI API Token**
  - Last rotated: ___________
  - Next rotation: ___________
  - Responsibility: Security Team
  - Guide: [OPENCTI_TOKEN_SETUP.md](./OPENCTI_TOKEN_SETUP.md)

- [ ] **OpenCTI Admin Password**
  - Last rotated: ___________
  - Next rotation: ___________
  - Responsibility: Security Team

#### Third-Party API Keys

Track all external API keys in your password manager with rotation dates.

---

## Rotation Procedures

### Pre-Rotation Checklist

Before rotating any secret:

- [ ] **Schedule maintenance window** (if downtime expected)
- [ ] **Notify team members** of upcoming rotation
- [ ] **Backup current configuration** (`.env` file)
- [ ] **Review access logs** for unusual activity
- [ ] **Test rotation in staging** environment first
- [ ] **Prepare rollback plan** (keep old credentials temporarily)

### General Rotation Procedure

1. **Generate New Secret**
   ```bash
   # For passwords (24 bytes = 32 base64 chars)
   openssl rand -base64 24

   # For tokens (32 bytes = 43 base64 chars)
   openssl rand -base64 32

   # For UUIDs (OpenCTI tokens)
   uuidgen
   ```

2. **Update in Primary System**
   - Update in the source system (database, OpenCTI, etc.)
   - Keep old credential active temporarily

3. **Update Application Configuration**
   ```bash
   # Edit .env file
   nano /Users/giovannino/Desktop/test_finale/cti-platform/.env

   # Update the secret
   # OLD: SECRET=old_value
   # NEW: SECRET=new_value
   ```

4. **Test Configuration**
   ```bash
   # Validate environment variables
   npm run validate-env  # (if available)

   # Or start in test mode
   docker-compose up backend
   ```

5. **Deploy Changes**
   ```bash
   # Restart affected services
   docker-compose restart backend
   docker-compose restart opencti

   # Or full restart
   docker-compose down && docker-compose up -d
   ```

6. **Verify Functionality**
   - Check health endpoints
   - Test critical features
   - Review application logs
   - Monitor for errors

7. **Revoke Old Secret**
   - Delete old credential from source system
   - Update backup/recovery documentation

8. **Document Rotation**
   - Update rotation date in this policy
   - Record in audit log
   - Update password manager

### Service-Specific Procedures

#### PostgreSQL Password Rotation

```bash
# 1. Generate new password
NEW_PASSWORD=$(openssl rand -base64 32)

# 2. Update in PostgreSQL
docker-compose exec postgres psql -U postgres -c \
  "ALTER USER cti_user WITH PASSWORD '$NEW_PASSWORD';"

# 3. Update .env
sed -i '' "s/POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$NEW_PASSWORD/" .env

# 4. Update DATABASE_URL
# Manually update the connection string with new password

# 5. Restart backend
docker-compose restart backend
```

#### Redis Password Rotation

```bash
# 1. Generate new password
NEW_PASSWORD=$(openssl rand -base64 24)

# 2. Update .env
sed -i '' "s/REDIS_PASSWORD=.*/REDIS_PASSWORD=$NEW_PASSWORD/" .env

# 3. Restart Redis and backend (Redis loads password from env)
docker-compose restart redis backend
```

#### OpenCTI Token Rotation

See detailed guide: [OPENCTI_TOKEN_SETUP.md](./OPENCTI_TOKEN_SETUP.md)

Quick steps:
1. Log in to OpenCTI web UI
2. Settings → API Access → Revoke old token
3. Generate new token with Read/Write permissions
4. Update `OPENCTI_TOKEN` in `.env`
5. Restart backend service

#### MinIO Password Rotation

```bash
# 1. Generate new password (min 8 chars)
NEW_PASSWORD=$(openssl rand -base64 16)

# 2. Update .env
sed -i '' "s/MINIO_ROOT_PASSWORD=.*/MINIO_ROOT_PASSWORD=$NEW_PASSWORD/" .env

# 3. Restart MinIO and OpenCTI (MinIO loads password from env)
docker-compose restart minio opencti backend
```

---

## Emergency Rotation

Rotate secrets **immediately** if:

1. **Confirmed compromise** - Secret exposed in logs, version control, or public forum
2. **Suspected breach** - Unusual API activity, unauthorized access attempts
3. **Insider threat** - Team member departure with access
4. **Compliance violation** - Secret shared via insecure channel
5. **Security audit finding** - Weak or default credentials discovered

### Emergency Procedure

1. **Immediate Actions** (within 1 hour):
   - [ ] Revoke/disable compromised secret in source system
   - [ ] Review access logs for unauthorized activity
   - [ ] Notify security team and management
   - [ ] Generate new secret immediately

2. **Short-term Actions** (within 24 hours):
   - [ ] Update all affected applications
   - [ ] Force restart of all services
   - [ ] Review and rotate related secrets
   - [ ] Document incident timeline

3. **Long-term Actions** (within 1 week):
   - [ ] Conduct root cause analysis
   - [ ] Implement preventive measures
   - [ ] Update security training
   - [ ] Review and improve rotation procedures

### Breach Response Checklist

If OpenCTI token is compromised:

- [ ] Revoke token in OpenCTI web UI
- [ ] Review OpenCTI audit logs for unauthorized access
- [ ] Check for unauthorized data exports
- [ ] Generate new token with different permissions
- [ ] Review all threat intelligence data for tampering
- [ ] Rotate related secrets (database, API keys)
- [ ] Notify stakeholders if data was accessed

---

## Compliance & Auditing

### Audit Trail

Maintain a rotation log for compliance:

```
Rotation Log Template:
---------------------
Date: YYYY-MM-DD
Secret Type: [e.g., OpenCTI Token]
Environment: [Dev/Staging/Production]
Rotated By: [Name]
Reason: [Scheduled/Emergency/Compliance]
Previous Rotation: YYYY-MM-DD
Next Scheduled: YYYY-MM-DD
Verification: [Success/Failed]
Notes: [Any issues encountered]
```

### Compliance Frameworks

This rotation policy supports:

- **NIST 800-53** - AC-2(1), IA-5(1)
- **ISO 27001** - A.9.2.4, A.9.4.3
- **SOC 2** - CC6.1, CC6.2
- **PCI DSS** - Requirement 8.2.4
- **GDPR** - Article 32 (Security of processing)

### Annual Review

Review and update this policy annually:

- [ ] Review rotation frequencies
- [ ] Update secrets inventory
- [ ] Assess new threats/risks
- [ ] Update procedures based on lessons learned
- [ ] Train team on updated policy

---

## Automation

### Automated Rotation (Future)

Consider implementing automated rotation for:

1. **Database passwords** - Using AWS RDS automatic rotation
2. **API tokens** - Using secret management services
3. **Notifications** - Calendar reminders for manual rotations

### Scripts

Save this script as `rotate-secret.sh` for assisted rotation:

```bash
#!/bin/bash
# rotate-secret.sh - Helper script for secret rotation

set -e

SECRET_NAME=$1
SECRET_TYPE=${2:-password}  # password or uuid

if [ -z "$SECRET_NAME" ]; then
  echo "Usage: ./rotate-secret.sh SECRET_NAME [password|uuid]"
  exit 1
fi

echo "Rotating: $SECRET_NAME"
echo "Type: $SECRET_TYPE"
echo ""

# Generate new secret
if [ "$SECRET_TYPE" == "uuid" ]; then
  NEW_SECRET=$(uuidgen)
else
  NEW_SECRET=$(openssl rand -base64 32)
fi

echo "New secret generated (not shown for security)"
echo ""
echo "Next steps:"
echo "1. Update $SECRET_NAME in the source system"
echo "2. Update .env file"
echo "3. Restart affected services"
echo "4. Verify functionality"
echo "5. Revoke old secret"
echo ""
echo "Copy new secret to clipboard? (y/N)"
read -r COPY

if [ "$COPY" == "y" ]; then
  echo "$NEW_SECRET" | pbcopy  # macOS
  echo "✓ Copied to clipboard"
fi
```

### Monitoring

Set up monitoring for:

- **Expiring secrets** - Alert 30 days before rotation due
- **Failed authentication** - Detect use of old credentials
- **Unusual API activity** - Potential compromise indicator

---

## Quick Reference

### Rotation Frequency

- **90 days:** OpenCTI tokens, database passwords, infrastructure secrets
- **180 days:** Session secrets, health check keys
- **365 days:** External API keys
- **Immediately:** On compromise or suspicious activity

### Generate Secrets

```bash
# Password (24 bytes)
openssl rand -base64 24

# Token (32 bytes)
openssl rand -base64 32

# UUID v4 (for OpenCTI)
uuidgen
```

### Update .env

```bash
# Backup current config
cp .env .env.backup

# Edit .env
nano .env

# Restart services
docker-compose restart backend
```

### Verify

```bash
# Test backend health
curl http://localhost:3001/api/health

# Check logs
docker-compose logs -f backend
```

---

## Related Documentation

- [OPENCTI_TOKEN_SETUP.md](./OPENCTI_TOKEN_SETUP.md) - OpenCTI token regeneration guide
- [DOCKER_SECRETS_GUIDE.md](./DOCKER_SECRETS_GUIDE.md) - Docker secrets for production
- [SECRET_MANAGEMENT_REPORT.md](./SECRET_MANAGEMENT_REPORT.md) - Current secrets audit

---

**Policy Version:** 1.0
**Effective Date:** 2024-10-24
**Review Frequency:** Annual
**Policy Owner:** Security Team
**Approved By:** CTI Platform Security Lead
