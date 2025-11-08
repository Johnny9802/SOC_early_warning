/**
 * Role-Based Access Control (RBAC) Middleware
 *
 * Provides middleware functions for enforcing role-based and permission-based
 * access control on API endpoints.
 *
 * @module middleware/rbac
 */

const logger = require('../utils/logger');

/**
 * Require specific role(s) to access endpoint
 *
 * Checks if authenticated user has one of the specified roles.
 * Uses OR logic - user needs ANY of the specified roles.
 *
 * @param {...string} roles - One or more role names (admin, analyst, viewer)
 * @returns {Function} Express middleware
 *
 * @example
 * // Single role
 * router.delete('/api/users/:id', authMiddleware, requireRole('admin'), userController.delete);
 *
 * @example
 * // Multiple roles (OR logic)
 * router.post('/api/devices', authMiddleware, requireRole('admin', 'analyst'), deviceController.create);
 */
function requireRole(...roles) {
  return (req, res, next) => {
    // Ensure user is authenticated
    if (!req.user) {
      logger.warn('RBAC: Authentication required', {
        path: req.path,
        method: req.method,
        ip: req.ip
      });

      return res.status(401).json({
        success: false,
        error: 'Authentication required',
        code: 'RBAC_NO_AUTH'
      });
    }

    // Check if user has required role
    if (!roles.includes(req.user.role)) {
      logger.warn('RBAC: Insufficient role', {
        userId: req.user.userId,
        username: req.user.username,
        userRole: req.user.role,
        requiredRoles: roles,
        path: req.path,
        method: req.method,
        ip: req.ip
      });

      return res.status(403).json({
        success: false,
        error: `Insufficient permissions. Required role: ${roles.join(' or ')}`,
        code: 'RBAC_INSUFFICIENT_ROLE',
        required_roles: roles
      });
    }

    // Log successful authorization
    logger.debug('RBAC: Role check passed', {
      userId: req.user.userId,
      username: req.user.username,
      role: req.user.role,
      path: req.path,
      method: req.method
    });

    next();
  };
}

/**
 * Require specific permission(s) to access endpoint
 *
 * Checks if authenticated user has one of the specified permissions.
 * Uses OR logic - user needs ANY of the specified permissions.
 * Admin wildcard permission '*' grants access to everything.
 *
 * @param {...string} permissions - One or more permission strings (e.g., 'vulnerabilities:read')
 * @returns {Function} Express middleware
 *
 * @example
 * // Single permission
 * router.get('/api/vulnerabilities', authMiddleware, requirePermission('vulnerabilities:read'), cveController.list);
 *
 * @example
 * // Multiple permissions (OR logic)
 * router.post('/api/scans', authMiddleware, requirePermission('scans:create', 'scans:execute'), scanController.create);
 */
function requirePermission(...permissions) {
  return (req, res, next) => {
    // Ensure user is authenticated
    if (!req.user) {
      logger.warn('RBAC: Authentication required', {
        path: req.path,
        method: req.method,
        ip: req.ip
      });

      return res.status(401).json({
        success: false,
        error: 'Authentication required',
        code: 'RBAC_NO_AUTH'
      });
    }

    // Check if user has permissions array
    if (!req.user.permissions || !Array.isArray(req.user.permissions)) {
      logger.warn('RBAC: No permissions in user object', {
        userId: req.user.userId,
        username: req.user.username,
        path: req.path,
        method: req.method
      });

      return res.status(403).json({
        success: false,
        error: 'No permissions assigned',
        code: 'RBAC_NO_PERMISSIONS'
      });
    }

    // Check for wildcard permission (admin)
    if (req.user.permissions.includes('*')) {
      logger.debug('RBAC: Wildcard permission granted', {
        userId: req.user.userId,
        username: req.user.username,
        role: req.user.role,
        path: req.path,
        method: req.method
      });
      return next();
    }

    // Check if user has ANY of the required permissions
    const hasPermission = permissions.some(permission =>
      req.user.permissions.includes(permission)
    );

    if (!hasPermission) {
      logger.warn('RBAC: Missing required permission', {
        userId: req.user.userId,
        username: req.user.username,
        userPermissions: req.user.permissions,
        requiredPermissions: permissions,
        path: req.path,
        method: req.method,
        ip: req.ip
      });

      return res.status(403).json({
        success: false,
        error: 'Missing required permission',
        code: 'RBAC_MISSING_PERMISSION',
        required_permissions: permissions,
        user_permissions: req.user.permissions
      });
    }

    // Log successful authorization
    logger.debug('RBAC: Permission check passed', {
      userId: req.user.userId,
      username: req.user.username,
      matchedPermission: permissions.find(p => req.user.permissions.includes(p)),
      path: req.path,
      method: req.method
    });

    next();
  };
}

/**
 * Require ALL specified permissions (AND logic)
 *
 * Checks if authenticated user has ALL of the specified permissions.
 * More restrictive than requirePermission (which uses OR logic).
 *
 * @param {...string} permissions - All required permissions
 * @returns {Function} Express middleware
 *
 * @example
 * router.post('/api/reports', authMiddleware, requireAllPermissions('vulnerabilities:read', 'reports:create'), reportController.generate);
 */
function requireAllPermissions(...permissions) {
  return (req, res, next) => {
    // Ensure user is authenticated
    if (!req.user) {
      logger.warn('RBAC: Authentication required', {
        path: req.path,
        method: req.method,
        ip: req.ip
      });

      return res.status(401).json({
        success: false,
        error: 'Authentication required',
        code: 'RBAC_NO_AUTH'
      });
    }

    // Check if user has permissions array
    if (!req.user.permissions || !Array.isArray(req.user.permissions)) {
      return res.status(403).json({
        success: false,
        error: 'No permissions assigned',
        code: 'RBAC_NO_PERMISSIONS'
      });
    }

    // Check for wildcard permission (admin)
    if (req.user.permissions.includes('*')) {
      logger.debug('RBAC: Wildcard permission granted (all permissions)', {
        userId: req.user.userId,
        username: req.user.username,
        path: req.path
      });
      return next();
    }

    // Check if user has ALL required permissions
    const missingPermissions = permissions.filter(
      permission => !req.user.permissions.includes(permission)
    );

    if (missingPermissions.length > 0) {
      logger.warn('RBAC: Missing some required permissions', {
        userId: req.user.userId,
        username: req.user.username,
        userPermissions: req.user.permissions,
        missingPermissions: missingPermissions,
        path: req.path,
        method: req.method,
        ip: req.ip
      });

      return res.status(403).json({
        success: false,
        error: 'Missing required permissions',
        code: 'RBAC_MISSING_ALL_PERMISSIONS',
        required_permissions: permissions,
        missing_permissions: missingPermissions
      });
    }

    // Log successful authorization
    logger.debug('RBAC: All permissions check passed', {
      userId: req.user.userId,
      username: req.user.username,
      permissions: permissions,
      path: req.path,
      method: req.method
    });

    next();
  };
}

/**
 * Allow owner or admin access (resource ownership check)
 *
 * Checks if user is either:
 * 1. Admin role (bypass ownership check)
 * 2. Owner of the resource (determined by ownerCheckFn)
 *
 * @param {string} resourceIdParam - Name of route parameter containing resource ID
 * @param {Function} ownerCheckFn - Async function to check ownership: (userId, resourceId) => boolean
 * @returns {Function} Express middleware
 *
 * @example
 * const checkDeviceOwnership = async (userId, deviceId) => {
 *   const device = await db.query('SELECT user_id FROM devices WHERE id = $1', [deviceId]);
 *   return device?.user_id === userId;
 * };
 *
 * router.put('/api/devices/:id', authMiddleware, requireOwnerOrAdmin('id', checkDeviceOwnership), deviceController.update);
 */
function requireOwnerOrAdmin(resourceIdParam, ownerCheckFn) {
  return async (req, res, next) => {
    // Ensure user is authenticated
    if (!req.user) {
      logger.warn('RBAC: Authentication required', {
        path: req.path,
        method: req.method,
        ip: req.ip
      });

      return res.status(401).json({
        success: false,
        error: 'Authentication required',
        code: 'RBAC_NO_AUTH'
      });
    }

    // Admins bypass ownership check
    if (req.user.role === 'admin') {
      logger.debug('RBAC: Admin access granted (bypass ownership check)', {
        userId: req.user.userId,
        username: req.user.username,
        path: req.path
      });
      return next();
    }

    // Extract resource ID from route params
    const resourceId = req.params[resourceIdParam];

    if (!resourceId) {
      logger.error('RBAC: Resource ID parameter not found', {
        resourceIdParam: resourceIdParam,
        params: req.params,
        path: req.path
      });

      return res.status(400).json({
        success: false,
        error: 'Resource ID not provided',
        code: 'RBAC_MISSING_RESOURCE_ID'
      });
    }

    // Check ownership
    try {
      const isOwner = await ownerCheckFn(req.user.userId, resourceId);

      if (!isOwner) {
        logger.warn('RBAC: Access denied - not owner', {
          userId: req.user.userId,
          username: req.user.username,
          resourceId: resourceId,
          path: req.path,
          method: req.method,
          ip: req.ip
        });

        return res.status(403).json({
          success: false,
          error: 'Access denied. You can only modify your own resources.',
          code: 'RBAC_NOT_OWNER'
        });
      }

      // Log successful authorization
      logger.debug('RBAC: Ownership check passed', {
        userId: req.user.userId,
        username: req.user.username,
        resourceId: resourceId,
        path: req.path,
        method: req.method
      });

      next();
    } catch (error) {
      logger.error('RBAC: Ownership check error', {
        error: error.message,
        stack: error.stack,
        userId: req.user.userId,
        resourceId: resourceId,
        path: req.path
      });

      return res.status(500).json({
        success: false,
        error: 'Ownership verification failed',
        code: 'RBAC_OWNERSHIP_CHECK_ERROR'
      });
    }
  };
}

module.exports = {
  requireRole,
  requirePermission,
  requireAllPermissions,
  requireOwnerOrAdmin
};
