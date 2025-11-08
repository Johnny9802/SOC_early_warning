/**
 * ✅ FIXED HIGH #9: CSRF Protection Middleware
 * Implements token-based CSRF protection for POST, PUT, PATCH, and DELETE requests
 * Uses double-submit cookie pattern for stateless CSRF protection
 */

const crypto = require('crypto');
const logger = require('../utils/logger');

/**
 * Generate a CSRF token
 */
function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * CSRF Token Generation Middleware
 * Sets a CSRF token cookie on GET requests
 */
function csrfTokenMiddleware(req, res, next) {
  // Only set token on safe methods or if token doesn't exist
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    // Check if token already exists in cookie
    const existingToken = req.cookies?.['XSRF-TOKEN'];

    if (!existingToken) {
      const token = generateToken();
      // Set cookie with secure options
      res.cookie('XSRF-TOKEN', token, {
        httpOnly: false, // Allow JavaScript to read for sending in headers
        secure: process.env.NODE_ENV === 'production', // HTTPS only in production
        sameSite: process.env.NODE_ENV === 'production' ? 'strict' : 'lax', // Lax in dev for cross-port
        maxAge: 24 * 60 * 60 * 1000 // 24 hours
      });
    }
  }

  next();
}

/**
 * CSRF Validation Middleware
 * Validates CSRF token on POST, PUT, PATCH, DELETE requests
 */
function csrfProtection(req, res, next) {
  // Skip validation for safe methods
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    return next();
  }

  // Skip validation for health check endpoints
  if (req.path === '/health' || req.path === '/api/health' || req.path.startsWith('/metrics')) {
    return next();
  }

  // Get token from cookie
  const cookieToken = req.cookies?.['XSRF-TOKEN'];

  // Get token from header (common for AJAX requests)
  const headerToken = req.headers['x-xsrf-token'] || req.headers['x-csrf-token'];

  // Get token from body (fallback for form submissions)
  const bodyToken = req.body?._csrf;

  // Token must exist in both cookie and request
  if (!cookieToken) {
    logger.warn(`CSRF: Missing token in cookie for ${req.method} ${req.path}`);
    return res.status(403).json({
      success: false,
      error: 'CSRF token missing. Please refresh the page.',
      code: 'CSRF_MISSING_TOKEN'
    });
  }

  const requestToken = headerToken || bodyToken;

  if (!requestToken) {
    logger.warn(`CSRF: Missing token in request for ${req.method} ${req.path}`);
    return res.status(403).json({
      success: false,
      error: 'CSRF token not provided in request headers or body.',
      code: 'CSRF_TOKEN_NOT_PROVIDED'
    });
  }

  // Validate token (double-submit cookie pattern)
  if (cookieToken !== requestToken) {
    logger.warn(`CSRF: Token mismatch for ${req.method} ${req.path} - IP: ${req.ip}`);
    return res.status(403).json({
      success: false,
      error: 'Invalid CSRF token. Possible CSRF attack detected.',
      code: 'CSRF_INVALID_TOKEN'
    });
  }

  // Token is valid
  next();
}

/**
 * Middleware to exempt specific routes from CSRF protection
 * Usage: app.post('/api/webhook', csrfExempt, handler)
 */
function csrfExempt(req, res, next) {
  req.csrfExempt = true;
  next();
}

/**
 * Conditional CSRF protection middleware
 * Only applies CSRF protection if route is not exempt
 */
function conditionalCsrfProtection(req, res, next) {
  if (req.csrfExempt) {
    return next();
  }
  return csrfProtection(req, res, next);
}

module.exports = {
  csrfTokenMiddleware,
  csrfProtection,
  csrfExempt,
  conditionalCsrfProtection,
  generateToken
};
