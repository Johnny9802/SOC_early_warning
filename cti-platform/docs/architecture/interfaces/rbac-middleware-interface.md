# RBAC Middleware Interface Specification

**Version:** 1.0.0
**Date:** 2025-11-02
**Owner:** Security Agent

---

## Overview

This document defines the interface contracts for the Role-Based Access Control (RBAC) middleware components in the CTI Platform. These interfaces ensure consistent authorization enforcement across all API endpoints.

---

## Core Concepts

### Roles

The platform supports three built-in roles with hierarchical permissions:

| Role | Description | Use Case |
|------|-------------|----------|
| **admin** | Full system access | System administrators, security leads |
| **analyst** | Read/write access to threats and vulnerabilities | Security analysts, threat researchers |
| **viewer** | Read-only access | Management, auditors, external stakeholders |

### Permissions

Fine-grained permissions follow the pattern: `<resource>:<action>`

**Resource categories:**
- `vulnerabilities` - CVE and vulnerability data
- `devices` - Device configurations and management
- `scans` - IOC scanning operations
- `threats` - Threat actor and intelligence data
- `users` - User management (admin only)
- `system` - System settings and logs (admin only)
- `reports` - Report generation

**Actions:**
- `read` - View resource data
- `write` - Create or update resources
- `delete` - Delete resources
- `execute` - Perform actions (e.g., scans)

**Wildcard:** `*` grants all permissions (admin role only)

---

## Middleware Interface

### 1. Authentication Middleware

**File:** `backend/src/middleware/auth.js`

```javascript
/**
 * Authentication middleware - Verify JWT and attach user to request
 * @middleware
 * @param {Object} req - Express request object
 * @param {Object} res - Express response object
 * @param {Function} next - Express next function
 * @returns {void}
 *
 * @modifies req.user - Attaches decoded JWT payload
 *
 * @example
 * router.get('/api/vulnerabilities', authMiddleware, vulnerabilityController.list);
 */
async function authMiddleware(req, res, next) {
  // Interface contract:
  // Input: Authorization header "Bearer <token>"
  // Output: req.user = { userId, username, role, permissions, iat, exp }
  // Error: 401 if token missing/invalid, 403 if token blacklisted
}

module.exports = authMiddleware;
```

**Request modifications:**
```javascript
// Before middleware
req.user = undefined

// After successful authentication
req.user = {
  userId: '123e4567-e89b-12d3-a456-426614174000',  // UUID
  username: 'analyst1',                             // string
  role: 'analyst',                                  // 'admin' | 'analyst' | 'viewer'
  permissions: [                                    // string[]
    'vulnerabilities:read',
    'vulnerabilities:write',
    'devices:read',
    'devices:write'
  ],
  iat: 1699012345,                                  // Issued at (Unix timestamp)
  exp: 1699013245,                                  // Expiration (Unix timestamp)
  jti: 'token-uuid'                                 // JWT ID (for blacklist tracking)
}
```

**Error responses:**
```javascript
// Missing token
{
  success: false,
  error: 'Authentication required',
  code: 'AUTH_MISSING_TOKEN'
}

// Invalid token
{
  success: false,
  error: 'Invalid or expired token',
  code: 'AUTH_INVALID_TOKEN'
}

// Blacklisted token
{
  success: false,
  error: 'Token revoked',
  code: 'AUTH_TOKEN_REVOKED'
}
```

---

### 2. Role-Based Middleware

**File:** `backend/src/middleware/rbac.js`

```javascript
/**
 * Require specific role(s) to access endpoint
 * @middleware
 * @param {...string} roles - One or more role names
 * @returns {Function} Express middleware
 *
 * @example
 * // Single role
 * router.delete('/api/users/:id', authMiddleware, requireRole('admin'), userController.delete);
 *
 * // Multiple roles (OR logic)
 * router.post('/api/devices', authMiddleware, requireRole('admin', 'analyst'), deviceController.create);
 */
function requireRole(...roles) {
  return (req, res, next) => {
    // Interface contract:
    // Input: req.user (from authMiddleware)
    // Validation: req.user.role in roles
    // Error: 403 if role not authorized
  };
}

/**
 * Require specific permission(s) to access endpoint
 * @middleware
 * @param {...string} permissions - One or more permission strings
 * @returns {Function} Express middleware
 *
 * @example
 * // Single permission
 * router.get('/api/vulnerabilities', authMiddleware, requirePermission('vulnerabilities:read'), cveController.list);
 *
 * // Multiple permissions (OR logic)
 * router.post('/api/scans', authMiddleware, requirePermission('scans:create', 'scans:execute'), scanController.create);
 */
function requirePermission(...permissions) {
  return (req, res, next) => {
    // Interface contract:
    // Input: req.user.permissions (string[]) or req.user.permissions === ['*']
    // Validation: ANY permission in permissions array matches user permissions OR user has '*'
    // Error: 403 if no permission match
  };
}

/**
 * Require ALL specified permissions (AND logic)
 * @middleware
 * @param {...string} permissions - All required permissions
 * @returns {Function} Express middleware
 *
 * @example
 * router.post('/api/reports', authMiddleware, requireAllPermissions('vulnerabilities:read', 'reports:create'), reportController.generate);
 */
function requireAllPermissions(...permissions) {
  return (req, res, next) => {
    // Interface contract:
    // Input: req.user.permissions
    // Validation: ALL permissions in array exist in user permissions OR user has '*'
    // Error: 403 if ANY permission missing
  };
}

/**
 * Allow owner or admin access (resource ownership check)
 * @middleware
 * @param {string} resourceIdParam - Name of route parameter containing resource ID
 * @param {Function} ownerCheckFn - Async function to check ownership: (userId, resourceId) => boolean
 * @returns {Function} Express middleware
 *
 * @example
 * const checkDeviceOwnership = async (userId, deviceId) => {
 *   const device = await db.query('SELECT user_id FROM devices WHERE id = $1', [deviceId]);
 *   return device.user_id === userId;
 * };
 *
 * router.put('/api/devices/:id', authMiddleware, requireOwnerOrAdmin('id', checkDeviceOwnership), deviceController.update);
 */
function requireOwnerOrAdmin(resourceIdParam, ownerCheckFn) {
  return async (req, res, next) => {
    // Interface contract:
    // Input: req.user.role, req.user.userId, req.params[resourceIdParam]
    // Validation: req.user.role === 'admin' OR ownerCheckFn(userId, resourceId) === true
    // Error: 403 if not owner and not admin
  };
}

module.exports = {
  requireRole,
  requirePermission,
  requireAllPermissions,
  requireOwnerOrAdmin
};
```

**Error responses:**
```javascript
// Missing authentication (must use authMiddleware first)
{
  success: false,
  error: 'Authentication required',
  code: 'RBAC_NO_AUTH'
}

// Insufficient role
{
  success: false,
  error: 'Insufficient permissions. Required role: admin',
  code: 'RBAC_INSUFFICIENT_ROLE',
  required_roles: ['admin']
}

// Missing permission
{
  success: false,
  error: 'Missing required permission',
  code: 'RBAC_MISSING_PERMISSION',
  required_permissions: ['vulnerabilities:write'],
  user_permissions: ['vulnerabilities:read', 'devices:read']
}

// Not owner or admin
{
  success: false,
  error: 'Access denied. You can only modify your own resources.',
  code: 'RBAC_NOT_OWNER'
}
```

---

## Usage Examples

### Example 1: Public Endpoint (No Authentication)

```javascript
// Health check - no authentication required
router.get('/api/health', healthController.check);
```

### Example 2: Authenticated Endpoint (Any Role)

```javascript
// Any authenticated user can view vulnerabilities
router.get('/api/vulnerabilities',
  authMiddleware,
  cveController.list
);
```

### Example 3: Role-Based Access (Single Role)

```javascript
// Only admins can delete users
router.delete('/api/users/:id',
  authMiddleware,
  requireRole('admin'),
  userController.delete
);
```

### Example 4: Role-Based Access (Multiple Roles)

```javascript
// Admins and analysts can create devices
router.post('/api/devices',
  authMiddleware,
  requireRole('admin', 'analyst'),
  deviceController.create
);
```

### Example 5: Permission-Based Access (Single Permission)

```javascript
// Requires specific permission (not tied to role)
router.post('/api/scans',
  authMiddleware,
  requirePermission('scans:create'),
  scanController.create
);
```

### Example 6: Permission-Based Access (Multiple Permissions - OR)

```javascript
// User needs ANY of these permissions
router.get('/api/reports',
  authMiddleware,
  requirePermission('reports:read', 'vulnerabilities:read'),
  reportController.list
);
```

### Example 7: Permission-Based Access (Multiple Permissions - AND)

```javascript
// User needs ALL of these permissions
router.post('/api/reports/generate',
  authMiddleware,
  requireAllPermissions('vulnerabilities:read', 'reports:create'),
  reportController.generate
);
```

### Example 8: Owner or Admin Access

```javascript
const checkDeviceOwnership = async (userId, deviceId) => {
  const device = await db.query(
    'SELECT user_id FROM devices WHERE id = $1',
    [deviceId]
  );
  return device?.user_id === userId;
};

// User can only update their own devices (unless admin)
router.put('/api/devices/:id',
  authMiddleware,
  requireOwnerOrAdmin('id', checkDeviceOwnership),
  deviceController.update
);
```

### Example 9: Complex Authorization

```javascript
// Combination of middlewares
router.post('/api/admin/bulk-import',
  authMiddleware,                                  // Must be authenticated
  requireRole('admin'),                            // Must be admin
  requirePermission('vulnerabilities:write'),     // Must have write permission
  validate(schemas.bulkImport),                    // Must pass validation
  vulnerabilityController.bulkImport
);
```

---

## Permission Matrix

### Admin Role

| Resource | read | write | delete | execute |
|----------|------|-------|--------|---------|
| vulnerabilities | ✅ | ✅ | ✅ | - |
| devices | ✅ | ✅ | ✅ | - |
| scans | ✅ | ✅ | ✅ | ✅ |
| threats | ✅ | ✅ | ✅ | - |
| users | ✅ | ✅ | ✅ | - |
| system | ✅ | ✅ | - | ✅ |
| reports | ✅ | ✅ | ✅ | ✅ |

**Wildcard:** `*` (all permissions)

### Analyst Role

| Resource | read | write | delete | execute |
|----------|------|-------|--------|---------|
| vulnerabilities | ✅ | ✅ | ❌ | - |
| devices | ✅ | ✅ | ❌ | - |
| scans | ✅ | ✅ | ❌ | ✅ |
| threats | ✅ | ✅ | ❌ | - |
| users | ❌ | ❌ | ❌ | - |
| system | ❌ | ❌ | ❌ | ❌ |
| reports | ✅ | ✅ | ❌ | ✅ |

**Permissions:**
```javascript
[
  'vulnerabilities:read',
  'vulnerabilities:write',
  'devices:read',
  'devices:write',
  'scans:read',
  'scans:create',
  'scans:execute',
  'threats:read',
  'threats:write',
  'reports:read',
  'reports:create'
]
```

### Viewer Role

| Resource | read | write | delete | execute |
|----------|------|-------|--------|---------|
| vulnerabilities | ✅ | ❌ | ❌ | - |
| devices | ✅ | ❌ | ❌ | - |
| scans | ✅ | ❌ | ❌ | ❌ |
| threats | ✅ | ❌ | ❌ | - |
| users | ❌ | ❌ | ❌ | - |
| system | ❌ | ❌ | ❌ | ❌ |
| reports | ✅ | ❌ | ❌ | ❌ |

**Permissions:**
```javascript
[
  'vulnerabilities:read',
  'devices:read',
  'scans:read',
  'threats:read',
  'reports:read'
]
```

---

## Testing Interface

### Unit Test Structure

```javascript
// backend/src/middleware/__tests__/rbac.test.js
const { requireRole, requirePermission } = require('../rbac');

describe('RBAC Middleware', () => {
  describe('requireRole', () => {
    it('should allow access if user has required role', () => {
      const req = { user: { role: 'admin' } };
      const res = {};
      const next = jest.fn();

      const middleware = requireRole('admin');
      middleware(req, res, next);

      expect(next).toHaveBeenCalled();
    });

    it('should deny access if user lacks required role', () => {
      const req = { user: { role: 'viewer' } };
      const res = { status: jest.fn().mockReturnThis(), json: jest.fn() };
      const next = jest.fn();

      const middleware = requireRole('admin');
      middleware(req, res, next);

      expect(res.status).toHaveBeenCalledWith(403);
      expect(next).not.toHaveBeenCalled();
    });
  });

  describe('requirePermission', () => {
    it('should allow access if user has required permission', () => {
      const req = {
        user: {
          permissions: ['vulnerabilities:read', 'vulnerabilities:write']
        }
      };
      const res = {};
      const next = jest.fn();

      const middleware = requirePermission('vulnerabilities:read');
      middleware(req, res, next);

      expect(next).toHaveBeenCalled();
    });

    it('should allow access if user has wildcard permission', () => {
      const req = { user: { permissions: ['*'] } };
      const res = {};
      const next = jest.fn();

      const middleware = requirePermission('any:permission');
      middleware(req, res, next);

      expect(next).toHaveBeenCalled();
    });
  });
});
```

---

## Audit Logging

All authorization decisions should be logged for security auditing:

```javascript
// Log successful authorization
logger.info('Authorization granted', {
  userId: req.user.userId,
  username: req.user.username,
  role: req.user.role,
  endpoint: req.path,
  method: req.method,
  requiredRoles: roles,
  ip: req.ip
});

// Log denied authorization
logger.warn('Authorization denied', {
  userId: req.user?.userId,
  username: req.user?.username,
  role: req.user?.role,
  endpoint: req.path,
  method: req.method,
  requiredRoles: roles,
  reason: 'Insufficient permissions',
  ip: req.ip
});
```

---

## Performance Considerations

### Middleware Overhead

- **authMiddleware:** ~5-10ms (JWT verification + Redis blacklist check)
- **requireRole:** <1ms (simple array check)
- **requirePermission:** <1ms (array search)
- **requireOwnerOrAdmin:** ~10-50ms (database query for ownership check)

### Optimization Tips

1. **Cache permission checks** for the duration of a request
2. **Use role-based middleware when possible** (faster than permission checks)
3. **Avoid database lookups in hot paths** (use requireOwnerOrAdmin sparingly)
4. **Combine middleware efficiently** (don't redundantly check authentication)

---

## Security Considerations

### Attack Scenarios & Mitigations

| Attack | Mitigation |
|--------|------------|
| **Token replay** | JWT expiration (15 min), token blacklist on logout |
| **Privilege escalation** | Server-side permission enforcement, no client-side role checks |
| **Permission bypass** | Deny by default, explicit permission grants only |
| **IDOR (Insecure Direct Object Reference)** | requireOwnerOrAdmin middleware |
| **JWT tampering** | HMAC-SHA256 signature verification |

### Best Practices

1. ✅ **Always use authMiddleware before RBAC middleware**
2. ✅ **Deny by default** - Only grant permissions explicitly
3. ✅ **Server-side enforcement** - Never trust client-side role/permission data
4. ✅ **Audit all authorization decisions** - Log denied access attempts
5. ✅ **Principle of least privilege** - Grant minimum required permissions
6. ✅ **Regular permission audits** - Review and update permission matrix quarterly

---

## Migration Guide

### Phase 1: Add Authentication (Week 1)
1. Implement authMiddleware
2. Add to high-security endpoints first (user management, system config)
3. Monitor authentication failures

### Phase 2: Add RBAC (Week 2)
1. Implement requireRole middleware
2. Apply to admin-only endpoints
3. Test with different user roles

### Phase 3: Fine-Grained Permissions (Week 3)
1. Implement requirePermission middleware
2. Migrate from role-based to permission-based where needed
3. Update permission matrix

### Phase 4: Full Enforcement (Week 4)
1. Apply authentication to all endpoints (except health checks)
2. Remove feature flags
3. Final security audit

---

## Changelog

| Version | Date | Changes |
|---------|------|---------|
| 1.0.0 | 2025-11-02 | Initial interface specification |

---

## Approval

**Lead Architect:** _____________________________ Date: ___________

**Security Lead:** _____________________________ Date: ___________

**Development Lead:** _____________________________ Date: ___________
