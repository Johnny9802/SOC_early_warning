/**
 * Log Sanitizer Utility
 *
 * Prevents sensitive data (passwords, tokens, API keys) from being logged
 * Automatically redacts secrets from log messages, error objects, and stack traces
 *
 * SECURITY CRITICAL: Use this for ALL logging to prevent credential leakage
 *
 * @module utils/logSanitizer
 */

/**
 * Patterns to identify sensitive data in strings
 * These patterns match common secret formats
 */
const SENSITIVE_PATTERNS = [
  // Generic patterns
  { pattern: /password["\s:=]+[\w\-!@#$%^&*()+=[\]{}|;:,.<>?/\\]+/gi, replacement: 'password=***REDACTED***' },
  { pattern: /token["\s:=]+[\w\-]+/gi, replacement: 'token=***REDACTED***' },
  { pattern: /api[_-]?key["\s:=]+[\w\-]+/gi, replacement: 'api_key=***REDACTED***' },
  { pattern: /secret["\s:=]+[\w\-]+/gi, replacement: 'secret=***REDACTED***' },
  { pattern: /bearer\s+[\w\-._]+/gi, replacement: 'Bearer ***REDACTED***' },

  // UUID tokens (OpenCTI format)
  { pattern: /[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/gi, replacement: '***UUID-REDACTED***' },

  // Base64 encoded secrets (common in API keys)
  { pattern: /[A-Za-z0-9+/]{32,}={0,2}/g, replacement: '***BASE64-REDACTED***' },

  // Connection strings
  { pattern: /postgresql:\/\/[^:]+:[^@]+@/gi, replacement: 'postgresql://***:***@' },
  { pattern: /redis:\/\/:[^@]+@/gi, replacement: 'redis://:***@' },
  { pattern: /mongodb:\/\/[^:]+:[^@]+@/gi, replacement: 'mongodb://***:***@' },

  // Authorization headers
  { pattern: /authorization:\s*["']?bearer\s+[\w\-._]+["']?/gi, replacement: 'Authorization: Bearer ***REDACTED***' },
  { pattern: /authorization:\s*["']?basic\s+[\w\-._=]+["']?/gi, replacement: 'Authorization: Basic ***REDACTED***' },

  // Common API key headers
  { pattern: /x-api-key:\s*["']?[\w\-._]+["']?/gi, replacement: 'X-API-Key: ***REDACTED***' },
];

/**
 * Environment variable names that should be redacted
 */
const SENSITIVE_ENV_VARS = [
  'PASSWORD',
  'TOKEN',
  'SECRET',
  'KEY',
  'APIKEY',
  'API_KEY',
  'ADMIN_PASSWORD',
  'DB_PASSWORD',
  'DATABASE_PASSWORD',
  'POSTGRES_PASSWORD',
  'REDIS_PASSWORD',
  'MINIO_ROOT_PASSWORD',
  'RABBITMQ_PASSWORD',
  'OPENCTI_TOKEN',
  'OPENCTI_ADMIN_TOKEN',
  'VT_API_KEY',
  'ABUSEIPDB_API_KEY',
  'GROQ_API_KEY',
  'OPENAI_API_KEY',
  'GEMINI_API_KEY',
  'NVD_API_KEY',
  'OTX_KEY',
  'GREYNOISE_KEY',
  'SHODAN_KEY',
  'MAXMIND_API_KEY',
];

/**
 * Object keys that indicate sensitive data
 */
const SENSITIVE_KEYS = [
  'password',
  'passwd',
  'pwd',
  'token',
  'secret',
  'apiKey',
  'api_key',
  'apikey',
  'authToken',
  'auth_token',
  'accessToken',
  'access_token',
  'refreshToken',
  'refresh_token',
  'privateKey',
  'private_key',
  'credentials',
  'authorization',
];

/**
 * Check if a key name indicates sensitive data
 * @param {string} key - Object key name
 * @returns {boolean}
 */
function isSensitiveKey(key) {
  if (!key) return false;
  const lowerKey = key.toLowerCase();
  return SENSITIVE_KEYS.some(sensitive => lowerKey.includes(sensitive));
}

/**
 * Check if an environment variable name is sensitive
 * @param {string} varName - Environment variable name
 * @returns {boolean}
 */
function isSensitiveEnvVar(varName) {
  if (!varName) return false;
  const upperName = varName.toUpperCase();
  return SENSITIVE_ENV_VARS.some(sensitive => upperName.includes(sensitive));
}

/**
 * Sanitize a string by redacting sensitive patterns
 * @param {string} str - String to sanitize
 * @returns {string} - Sanitized string with secrets redacted
 */
function sanitizeString(str) {
  if (typeof str !== 'string') return str;

  let sanitized = str;

  // Apply all sensitive patterns
  SENSITIVE_PATTERNS.forEach(({ pattern, replacement }) => {
    sanitized = sanitized.replace(pattern, replacement);
  });

  return sanitized;
}

/**
 * Recursively sanitize an object, redacting sensitive values
 * @param {any} obj - Object to sanitize
 * @param {number} depth - Current recursion depth (prevents infinite loops)
 * @returns {any} - Sanitized object
 */
function sanitizeObject(obj, depth = 0) {
  // Prevent infinite recursion
  if (depth > 10) return '[MAX_DEPTH_REACHED]';

  // Handle null/undefined
  if (obj == null) return obj;

  // Handle primitives
  if (typeof obj !== 'object') {
    return typeof obj === 'string' ? sanitizeString(obj) : obj;
  }

  // Handle Arrays
  if (Array.isArray(obj)) {
    return obj.map(item => sanitizeObject(item, depth + 1));
  }

  // Handle Error objects specially
  if (obj instanceof Error) {
    return {
      name: obj.name,
      message: sanitizeString(obj.message),
      stack: obj.stack ? sanitizeString(obj.stack) : undefined,
      ...sanitizeObject({ ...obj }, depth + 1),
    };
  }

  // Handle regular objects
  const sanitized = {};

  for (const [key, value] of Object.entries(obj)) {
    // Redact sensitive keys
    if (isSensitiveKey(key)) {
      sanitized[key] = '***REDACTED***';
    }
    // Recursively sanitize nested objects
    else if (typeof value === 'object') {
      sanitized[key] = sanitizeObject(value, depth + 1);
    }
    // Sanitize string values
    else if (typeof value === 'string') {
      sanitized[key] = sanitizeString(value);
    }
    // Keep other primitives as-is
    else {
      sanitized[key] = value;
    }
  }

  return sanitized;
}

/**
 * Sanitize HTTP request object for logging
 * Redacts sensitive headers, body fields, and query params
 *
 * @param {object} req - Express request object
 * @returns {object} - Sanitized request info
 */
function sanitizeRequest(req) {
  const sanitized = {
    method: req.method,
    url: sanitizeString(req.originalUrl || req.url),
    path: req.path,
    ip: req.ip,
    userAgent: req.get('user-agent'),
  };

  // Sanitize headers
  if (req.headers) {
    sanitized.headers = {};
    for (const [key, value] of Object.entries(req.headers)) {
      if (isSensitiveKey(key)) {
        sanitized.headers[key] = '***REDACTED***';
      } else {
        sanitized.headers[key] = sanitizeString(String(value));
      }
    }
  }

  // Sanitize query params
  if (req.query && Object.keys(req.query).length > 0) {
    sanitized.query = sanitizeObject(req.query);
  }

  // Sanitize body (be careful with large bodies)
  if (req.body && Object.keys(req.body).length > 0) {
    // Limit body size in logs
    const bodyStr = JSON.stringify(req.body);
    if (bodyStr.length > 1000) {
      sanitized.body = '[BODY_TOO_LARGE - ' + bodyStr.length + ' bytes]';
    } else {
      sanitized.body = sanitizeObject(req.body);
    }
  }

  return sanitized;
}

/**
 * Sanitize HTTP response object for logging
 * @param {object} res - Express response object
 * @returns {object} - Sanitized response info
 */
function sanitizeResponse(res) {
  return {
    statusCode: res.statusCode,
    statusMessage: res.statusMessage,
    headers: sanitizeObject(res.getHeaders()),
  };
}

/**
 * Sanitize environment variables for logging
 * @param {object} env - Environment variables object (default: process.env)
 * @returns {object} - Sanitized env vars
 */
function sanitizeEnv(env = process.env) {
  const sanitized = {};

  for (const [key, value] of Object.entries(env)) {
    if (isSensitiveEnvVar(key)) {
      sanitized[key] = '***REDACTED***';
    } else {
      // Still sanitize the value in case it contains secrets
      sanitized[key] = typeof value === 'string' ? sanitizeString(value) : value;
    }
  }

  return sanitized;
}

/**
 * Create a sanitized logger wrapper
 * Wraps console or any logger to automatically sanitize all output
 *
 * @param {object} logger - Base logger (e.g., console, winston)
 * @returns {object} - Sanitized logger
 */
function createSanitizedLogger(logger = console) {
  return {
    log: (...args) => logger.log(...args.map(arg => sanitizeObject(arg))),
    info: (...args) => logger.info(...args.map(arg => sanitizeObject(arg))),
    warn: (...args) => logger.warn(...args.map(arg => sanitizeObject(arg))),
    error: (...args) => logger.error(...args.map(arg => sanitizeObject(arg))),
    debug: (...args) => logger.debug(...args.map(arg => sanitizeObject(arg))),
  };
}

/**
 * Middleware to sanitize Express request/response logging
 * Use with morgan or custom logging middleware
 *
 * @returns {Function} Express middleware
 */
function sanitizeMiddleware() {
  return (req, res, next) => {
    // Store original functions
    const originalJson = res.json;
    const originalSend = res.send;

    // Override res.json to log sanitized responses
    res.json = function (body) {
      req.sanitizedResponse = sanitizeObject(body);
      return originalJson.call(this, body);
    };

    // Override res.send to log sanitized responses
    res.send = function (body) {
      try {
        req.sanitizedResponse = typeof body === 'string' ? sanitizeString(body) : sanitizeObject(body);
      } catch (e) {
        // Ignore parsing errors
      }
      return originalSend.call(this, body);
    };

    // Add sanitized request to req object for logging
    req.sanitizedRequest = sanitizeRequest(req);

    next();
  };
}

/**
 * Safe JSON stringify with secret redaction
 * @param {any} obj - Object to stringify
 * @param {number} space - Indentation spaces
 * @returns {string} - Sanitized JSON string
 */
function safeStringify(obj, space = 0) {
  try {
    const sanitized = sanitizeObject(obj);
    return JSON.stringify(sanitized, null, space);
  } catch (error) {
    return `[STRINGIFY_ERROR: ${error.message}]`;
  }
}

// Export all functions
module.exports = {
  sanitizeString,
  sanitizeObject,
  sanitizeRequest,
  sanitizeResponse,
  sanitizeEnv,
  createSanitizedLogger,
  sanitizeMiddleware,
  safeStringify,
  isSensitiveKey,
  isSensitiveEnvVar,

  // Expose patterns for testing/customization
  SENSITIVE_PATTERNS,
  SENSITIVE_ENV_VARS,
  SENSITIVE_KEYS,
};
