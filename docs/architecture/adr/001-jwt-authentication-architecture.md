# ADR-001: JWT Authentication Architecture

**Status:** Proposed
**Date:** 2025-11-02
**Decision Makers:** Lead Architect, Security Agent
**Stakeholders:** Development Team, Security Team

---

## Context and Problem Statement

The CTI Platform currently operates without user authentication, relying only on CSRF protection and rate limiting. This poses significant security risks:

1. **No user accountability** - All actions are anonymous
2. **No access control** - All users have equal privileges
3. **No audit trail** - Cannot track who performed sensitive operations
4. **Compliance gaps** - Cannot meet SOC2/ISO27001 requirements
5. **Lab environment** - API keys exposed in environment variables (acceptable for now)

We need to implement a robust authentication system that:
- Provides user identity verification
- Supports role-based access control (RBAC)
- Enables audit logging
- Scales across multiple backend instances
- Works with existing Redis infrastructure
- Maintains backward compatibility during migration

---

## Decision Drivers

### Security Requirements
- **Strong authentication** - Cryptographically secure token generation
- **Token expiration** - Short-lived access tokens to limit exposure
- **Token revocation** - Ability to blacklist compromised tokens
- **Session management** - Support for logout and token refresh
- **Brute force protection** - Rate limiting on authentication endpoints

### Technical Requirements
- **Stateless authentication** - No server-side session storage (scales horizontally)
- **Redis integration** - Leverage existing Redis for token blacklist
- **Performance** - Token validation must be fast (<10ms)
- **Compatibility** - Work with existing CORS and CSRF protection
- **Testability** - Easy to test with automated test suites

### Operational Requirements
- **Zero downtime deployment** - Gradual rollout capability
- **Monitoring** - Authentication metrics and alerts
- **Recovery** - Graceful degradation if Redis fails
- **Documentation** - Clear migration guide for API consumers

---

## Considered Options

### Option 1: Session-Based Authentication (Cookie Sessions)
**Pattern:** Store session data in Redis, use secure cookies for session ID

**Pros:**
- Server-side session control (immediate revocation)
- Familiar pattern for web applications
- Easy to implement logout
- No token expiration management

**Cons:**
- Requires server-side session storage (Redis dependency)
- Scalability issues with large user bases
- CSRF protection required (already implemented)
- Not suitable for mobile apps or third-party integrations
- Stateful architecture (harder to scale horizontally)

### Option 2: JWT with Refresh Tokens (Recommended)
**Pattern:** Short-lived JWT access tokens + long-lived refresh tokens

**Pros:**
- **Stateless authentication** - No database lookup on every request
- **Scalable** - Works across multiple backend instances
- **Standards-based** - RFC 7519 (JWT) and RFC 6749 (OAuth 2.0)
- **Mobile-friendly** - Works for web, mobile, and API clients
- **Fine-grained control** - Access tokens expire quickly (15 min)
- **Revocation support** - Blacklist tokens in Redis when needed
- **Audit trail** - Token payload includes user context

**Cons:**
- More complex implementation (access + refresh tokens)
- Requires Redis for token blacklist
- Token size larger than session ID (120-250 bytes)
- Cannot revoke access tokens before expiration (unless blacklisted)

### Option 3: OAuth 2.0 with External Provider (e.g., Auth0, Okta)
**Pattern:** Delegate authentication to third-party service

**Pros:**
- Production-ready with enterprise features
- No password storage responsibility
- Built-in MFA, SSO, and social login
- Compliance certifications (SOC2, ISO27001)

**Cons:**
- **External dependency** - Service outage affects authentication
- **Cost** - Monthly fees per user ($0.02-$0.10/user)
- **Data privacy** - User data sent to third party
- **Lab environment** - Overkill for development/research platform
- **Network latency** - External API calls on every login

### Option 4: API Keys with HMAC Signatures
**Pattern:** Generate long-lived API keys with request signing

**Pros:**
- Simple implementation
- No expiration management
- Good for service-to-service authentication

**Cons:**
- Not user-centric (machine credentials)
- No built-in user context
- Key rotation is manual
- Not suitable for interactive web applications

---

## Decision Outcome

**Chosen Option:** **Option 2 - JWT with Refresh Tokens**

### Rationale

1. **Best fit for lab environment:**
   - No external dependencies or costs
   - Full control over implementation
   - Easy to customize for research needs

2. **Technical alignment:**
   - Leverages existing Redis infrastructure
   - Stateless design supports horizontal scaling
   - Works with existing CORS and CSRF protection

3. **Security posture:**
   - Short-lived access tokens (15 min) limit exposure
   - Refresh tokens enable controlled long-term access
   - Redis blacklist provides revocation capability
   - JWT standards are well-vetted and secure

4. **Developer experience:**
   - Simple to test with tools like Postman
   - Clear token lifecycle (issue, refresh, revoke)
   - Easy to debug with JWT debugger tools

---

## Implementation Details

### Token Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    JWT Authentication Flow                   │
└─────────────────────────────────────────────────────────────┘

1. LOGIN REQUEST
   POST /api/auth/login
   { username, password }
                  │
                  ▼
   ┌──────────────────────────────┐
   │  Validate Credentials        │
   │  (bcrypt.compare)            │
   └──────────────────────────────┘
                  │
                  ▼
   ┌──────────────────────────────────────────────────────────┐
   │  Generate Tokens                                          │
   │  ┌─────────────────────────────────────────────────────┐ │
   │  │ ACCESS TOKEN (JWT)                                  │ │
   │  │ - Expiry: 15 minutes                                │ │
   │  │ - Payload: { userId, username, role, permissions }  │ │
   │  │ - Algorithm: HS256                                  │ │
   │  │ - Secret: process.env.JWT_SECRET                    │ │
   │  └─────────────────────────────────────────────────────┘ │
   │                                                            │
   │  ┌─────────────────────────────────────────────────────┐ │
   │  │ REFRESH TOKEN (Opaque)                              │ │
   │  │ - Expiry: 7 days                                    │ │
   │  │ - Stored in Redis: refresh:<token> → userId         │ │
   │  │ - HttpOnly cookie: true                             │ │
   │  │ - Secure: true                                      │ │
   │  │ - SameSite: strict                                  │ │
   │  └─────────────────────────────────────────────────────┘ │
   └──────────────────────────────────────────────────────────┘
                  │
                  ▼
   RESPONSE: { accessToken, expiresIn: 900 }
   SET-COOKIE: refreshToken=<token>; HttpOnly; Secure; SameSite=Strict

2. AUTHENTICATED REQUEST
   GET /api/vulnerabilities
   Authorization: Bearer <accessToken>
                  │
                  ▼
   ┌──────────────────────────────┐
   │  Auth Middleware             │
   │  1. Extract token from header│
   │  2. Check Redis blacklist    │
   │  3. Verify JWT signature     │
   │  4. Check expiration         │
   │  5. Attach user to req.user  │
   └──────────────────────────────┘
                  │
                  ▼
   ┌──────────────────────────────┐
   │  RBAC Middleware             │
   │  - Check user.role           │
   │  - Check user.permissions    │
   └──────────────────────────────┘
                  │
                  ▼
   Route Handler (req.user available)

3. TOKEN REFRESH
   POST /api/auth/refresh
   Cookie: refreshToken=<token>
                  │
                  ▼
   ┌──────────────────────────────────────────┐
   │  Validate Refresh Token                  │
   │  1. Check if token exists in Redis       │
   │  2. Verify token not blacklisted         │
   │  3. Get userId from Redis                │
   │  4. Check user still active              │
   └──────────────────────────────────────────┘
                  │
                  ▼
   ┌──────────────────────────────────────────┐
   │  Token Rotation                          │
   │  1. Blacklist old refresh token          │
   │  2. Generate new access token            │
   │  3. Generate new refresh token           │
   │  4. Update Redis with new token          │
   └──────────────────────────────────────────┘
                  │
                  ▼
   RESPONSE: { accessToken, expiresIn: 900 }
   SET-COOKIE: refreshToken=<newToken>

4. LOGOUT
   POST /api/auth/logout
   Authorization: Bearer <accessToken>
   Cookie: refreshToken=<token>
                  │
                  ▼
   ┌──────────────────────────────────────────┐
   │  Token Revocation                        │
   │  1. Blacklist access token in Redis      │
   │     Key: blacklist:<token>               │
   │     TTL: remaining token lifetime        │
   │  2. Delete refresh token from Redis      │
   │  3. Clear refresh token cookie           │
   └──────────────────────────────────────────┘
                  │
                  ▼
   RESPONSE: { success: true }
   SET-COOKIE: refreshToken=; Max-Age=0
```

### JWT Payload Structure

```javascript
// Access Token Payload
{
  "iss": "cti-platform",              // Issuer
  "sub": "user-uuid",                 // Subject (user ID)
  "iat": 1699012345,                  // Issued at (Unix timestamp)
  "exp": 1699013245,                  // Expiration (iat + 15 min)
  "jti": "token-uuid",                // JWT ID (for blacklist tracking)
  "username": "analyst@example.com",
  "role": "analyst",                  // RBAC role
  "permissions": [                     // Granular permissions
    "vulnerabilities:read",
    "devices:read",
    "devices:write",
    "scans:create"
  ]
}
```

### Token Lifetimes

| Token Type | Lifetime | Storage | Purpose |
|------------|----------|---------|---------|
| **Access Token** | 15 minutes | Client memory | API authentication |
| **Refresh Token** | 7 days | HttpOnly cookie + Redis | Token renewal |
| **Blacklisted Token** | Remaining TTL | Redis | Revoked token tracking |

### Redis Schema

```javascript
// Refresh Token Storage
Key:   `refresh:<refreshToken>`
Value: `{ userId, username, createdAt, lastUsed }`
TTL:   604800 (7 days)

// Blacklisted Access Token
Key:   `blacklist:<accessToken>`
Value: `{ userId, revokedAt, reason }`
TTL:   Remaining token lifetime (0-900 seconds)

// Blacklisted Refresh Token (after logout)
Key:   `blacklist:refresh:<refreshToken>`
Value: `{ userId, revokedAt }`
TTL:   604800 (7 days)
```

### Database Schema

```sql
-- User Management Table
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  username VARCHAR(50) UNIQUE NOT NULL,
  email VARCHAR(255) UNIQUE NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  role VARCHAR(50) NOT NULL DEFAULT 'viewer',
  permissions TEXT[] DEFAULT '{}',
  is_active BOOLEAN DEFAULT true,
  failed_login_attempts INTEGER DEFAULT 0,
  locked_until TIMESTAMP,
  last_login TIMESTAMP,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

  -- Constraints
  CONSTRAINT valid_role CHECK (role IN ('admin', 'analyst', 'viewer')),
  CONSTRAINT valid_email CHECK (email ~* '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}$')
);

-- Indexes
CREATE INDEX idx_users_username ON users(username);
CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_role ON users(role);
CREATE INDEX idx_users_is_active ON users(is_active);

-- Audit Log for Authentication Events
CREATE TABLE IF NOT EXISTS auth_audit_log (
  id BIGSERIAL PRIMARY KEY,
  user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  username VARCHAR(50),
  event_type VARCHAR(50) NOT NULL,
  ip_address INET,
  user_agent TEXT,
  success BOOLEAN NOT NULL,
  failure_reason TEXT,
  metadata JSONB,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_auth_audit_user_id ON auth_audit_log(user_id);
CREATE INDEX idx_auth_audit_event_type ON auth_audit_log(event_type);
CREATE INDEX idx_auth_audit_created_at ON auth_audit_log(created_at);
CREATE INDEX idx_auth_audit_success ON auth_audit_log(success);
```

### Role-Based Access Control (RBAC)

```javascript
// Role Definitions
const ROLES = {
  admin: {
    name: 'admin',
    permissions: ['*'], // All permissions
    description: 'Full system access'
  },
  analyst: {
    name: 'analyst',
    permissions: [
      'vulnerabilities:read',
      'vulnerabilities:write',
      'devices:read',
      'devices:write',
      'scans:create',
      'scans:read',
      'threats:read',
      'reports:create',
      'reports:read'
    ],
    description: 'Security analyst with write access'
  },
  viewer: {
    name: 'viewer',
    permissions: [
      'vulnerabilities:read',
      'devices:read',
      'scans:read',
      'threats:read',
      'reports:read'
    ],
    description: 'Read-only access'
  }
};

// Permission Hierarchy
const PERMISSIONS = {
  // Vulnerability Management
  'vulnerabilities:read': 'View vulnerability data',
  'vulnerabilities:write': 'Create/update vulnerabilities',
  'vulnerabilities:delete': 'Delete vulnerabilities (admin only)',

  // Device Management
  'devices:read': 'View device configurations',
  'devices:write': 'Create/update devices',
  'devices:delete': 'Delete devices (admin only)',

  // Scanning Operations
  'scans:create': 'Initiate IOC scans',
  'scans:read': 'View scan results',

  // Threat Intelligence
  'threats:read': 'View threat actor data',

  // User Management
  'users:read': 'View user list (admin only)',
  'users:write': 'Create/update users (admin only)',
  'users:delete': 'Delete users (admin only)',

  // System Administration
  'system:settings': 'Modify system settings (admin only)',
  'system:logs': 'View audit logs (admin only)'
};
```

### Security Considerations

1. **Secret Management**
   ```javascript
   // .env
   JWT_SECRET=<256-bit random hex string>
   JWT_REFRESH_SECRET=<separate 256-bit random hex string>

   // Generation command
   // node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```

2. **Password Hashing**
   ```javascript
   const bcrypt = require('bcrypt');
   const SALT_ROUNDS = 12; // 2^12 iterations

   // Registration
   const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

   // Login
   const isValid = await bcrypt.compare(password, user.password_hash);
   ```

3. **Brute Force Protection**
   ```javascript
   // Account lockout after 5 failed attempts
   const MAX_FAILED_ATTEMPTS = 5;
   const LOCKOUT_DURATION_MS = 15 * 60 * 1000; // 15 minutes

   // Exponential backoff on login endpoint
   const loginRateLimit = rateLimit({
     windowMs: 15 * 60 * 1000,
     max: 10,
     skipSuccessfulRequests: true
   });
   ```

4. **Token Security**
   - Access tokens: Short lifetime (15 min) limits exposure window
   - Refresh tokens: HttpOnly cookies prevent XSS theft
   - Blacklist: Redis TTL auto-expires revoked tokens
   - JTI claim: Unique token ID for precise revocation

5. **Redis Failover**
   ```javascript
   // Graceful degradation if Redis unavailable
   if (!redis.isConnected()) {
     logger.warn('Redis unavailable, skipping blacklist check');
     // Continue with JWT signature validation only
     // Tokens can't be revoked until Redis recovers
   }
   ```

---

## Consequences

### Positive

1. **Security improvements:**
   - User accountability and audit trail
   - Fine-grained access control with RBAC
   - Token revocation capability
   - Protection against token replay attacks

2. **Scalability:**
   - Stateless authentication scales horizontally
   - No session database bottleneck
   - Redis-only dependency for blacklist

3. **Developer experience:**
   - Standard JWT workflow (widely understood)
   - Easy to test with curl/Postman
   - Clear separation of concerns (auth middleware)

4. **Operational:**
   - Gradual rollout with feature flags
   - Backward compatibility during migration
   - Monitoring via Prometheus metrics

### Negative

1. **Complexity:**
   - Two token types to manage (access + refresh)
   - Redis dependency for blacklist
   - More code to test and maintain

2. **Performance:**
   - JWT validation on every request (~5-10ms)
   - Redis lookup for blacklist check (~2-5ms)
   - Total overhead: ~10-15ms per request

3. **Security trade-offs:**
   - Access tokens cannot be immediately revoked (15 min window)
   - Requires secure secret management
   - Refresh token theft risk (mitigated by HttpOnly cookies)

---

## Migration Strategy

### Phase 1: Implementation (Week 1-2)
- Implement JWT middleware and RBAC
- Create user management endpoints
- Deploy with feature flag disabled

### Phase 2: Testing (Week 3)
- Enable feature flag in staging environment
- Run integration tests
- Load test with authentication overhead
- Security audit

### Phase 3: Gradual Rollout (Week 4)
- Enable authentication for admin endpoints only
- Monitor performance and error rates
- Expand to analyst endpoints
- Finally enforce on all endpoints

### Phase 4: Full Enforcement (Week 5)
- Remove feature flag
- Enforce authentication on all routes
- Deprecate unauthenticated access
- Update API documentation

---

## Validation Criteria

### Functional Testing
- [ ] User registration creates account with hashed password
- [ ] Login returns access token and sets refresh cookie
- [ ] Access token grants access to protected endpoints
- [ ] Expired access token returns 401 Unauthorized
- [ ] Refresh token generates new access token
- [ ] Logout blacklists tokens and clears cookies
- [ ] Blacklisted tokens return 403 Forbidden
- [ ] RBAC middleware enforces role restrictions
- [ ] Account locks after 5 failed login attempts

### Security Testing
- [ ] Passwords hashed with bcrypt (12 rounds)
- [ ] JWT secrets are 256-bit random values
- [ ] Refresh tokens stored in HttpOnly cookies
- [ ] CSRF protection works with authentication
- [ ] Rate limiting on login endpoint (10 req/15min)
- [ ] SQL injection tests pass on auth endpoints
- [ ] XSS tests pass on username/email fields
- [ ] Token payload does not contain sensitive data

### Performance Testing
- [ ] JWT validation < 10ms (p95)
- [ ] Redis blacklist lookup < 5ms (p95)
- [ ] Login endpoint < 500ms (p95)
- [ ] No performance degradation on protected endpoints
- [ ] Handles 1000 concurrent authenticated requests

### Operational Testing
- [ ] Prometheus metrics track authentication events
- [ ] Audit log records all login attempts
- [ ] Graceful degradation if Redis unavailable
- [ ] Zero downtime deployment with feature flag
- [ ] Documentation updated with auth flow

---

## References

- [RFC 7519 - JSON Web Token (JWT)](https://tools.ietf.org/html/rfc7519)
- [RFC 6749 - OAuth 2.0 Authorization Framework](https://tools.ietf.org/html/rfc6749)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP JWT Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- [bcrypt Password Hashing](https://github.com/kelektiv/node.bcrypt.js)

---

## Approval

**Lead Architect:** _____________________________ Date: ___________

**Security Lead:** _____________________________ Date: ___________

**Technical Lead:** _____________________________ Date: ___________
