/**
 * Centralized Error Handling Middleware
 * Provides consistent error logging, formatting, and response
 */

const fs = require('fs').promises;
const path = require('path');
const logger = require('../utils/logger');


/**
 * Error logger class
 */
class ErrorLogger {
  constructor() {
    this.logDir = path.join(__dirname, '../../logs');
    this.ensureLogDir();
  }

  async ensureLogDir() {
    try {
      await fs.mkdir(this.logDir, { recursive: true });
    } catch (error) {
      logger.error('Failed to create log directory:', error.message);
    }
  }

  /**
   * Log error to file
   */
  async logToFile(error, context = {}) {
    const timestamp = new Date().toISOString();
    const logEntry = {
      timestamp,
      level: 'ERROR',
      message: error.message,
      stack: error.stack,
      context,
      error: {
        name: error.name,
        code: error.code,
        status: error.status
      }
    };

    const logLine = JSON.stringify(logEntry) + '\n';
    const logFile = path.join(this.logDir, `error-${new Date().toISOString().split('T')[0]}.log`);

    try {
      await fs.appendFile(logFile, logLine);
    } catch (writeError) {
      logger.error('Failed to write error log:', writeError.message);
    }
  }

  /**
   * Log to console with color
   */
  logToConsole(error, context = {}) {
    logger.error('\n' + '='.repeat(80));
    logger.error(`🔴 ERROR: ${error.message}`);
    logger.error(`📍 Path: ${context.path || 'N/A'}`);
    logger.error(`⏰ Time: ${new Date().toISOString()}`);

    if (context.userId) {
      logger.error(`👤 User: ${context.userId}`);
    }

    if (error.stack) {
      logger.error(`\n📋 Stack Trace:\n${error.stack}`);
    }

    if (Object.keys(context).length > 0) {
      logger.error(`\n📦 Context: ${JSON.stringify(context, null, 2)}`);
    }

    logger.error('='.repeat(80) + '\n');
  }

  /**
   * Log error to external service (e.g., Sentry, DataDog)
   * Note: External monitoring integration pending (see TODO.md #1 for implementation)
   */
  async logToExternalService(error, context = {}) {
    // Placeholder for external error monitoring
    // See TODO.md #1 for Sentry/DataDog integration implementation details
  }
}

const errorLogger = new ErrorLogger();

/**
 * Error types and their HTTP status codes
 */
const ERROR_TYPES = {
  ValidationError: 400,
  AuthenticationError: 401,
  AuthorizationError: 403,
  NotFoundError: 404,
  ConflictError: 409,
  RateLimitError: 429,
  InternalServerError: 500,
  ServiceUnavailableError: 503
};

/**
 * Create custom error classes
 */
class AppError extends Error {
  constructor(message, status = 500, code = 'INTERNAL_ERROR') {
    super(message);
    this.name = this.constructor.name;
    this.status = status;
    this.code = code;
    this.isOperational = true; // Distinguish from programming errors
    Error.captureStackTrace(this, this.constructor);
  }
}

class ValidationError extends AppError {
  constructor(message, details = {}) {
    super(message, 400, 'VALIDATION_ERROR');
    this.details = details;
  }
}

class NotFoundError extends AppError {
  constructor(resource = 'Resource') {
    super(`${resource} not found`, 404, 'NOT_FOUND');
  }
}

class AuthenticationError extends AppError {
  constructor(message = 'Authentication required') {
    super(message, 401, 'AUTHENTICATION_ERROR');
  }
}

class AuthorizationError extends AppError {
  constructor(message = 'Insufficient permissions') {
    super(message, 403, 'AUTHORIZATION_ERROR');
  }
}

class RateLimitError extends AppError {
  constructor(message = 'Rate limit exceeded') {
    super(message, 429, 'RATE_LIMIT_ERROR');
  }
}

class ServiceUnavailableError extends AppError {
  constructor(service = 'Service') {
    super(`${service} is currently unavailable`, 503, 'SERVICE_UNAVAILABLE');
  }
}

/**
 * Async error wrapper
 * Wraps async route handlers to catch errors
 */
function asyncHandler(fn) {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

/**
 * Main error handling middleware
 */
function errorHandler(err, req, res, next) {
  // Default error values
  let error = { ...err };
  error.message = err.message || 'Internal Server Error';
  error.status = err.status || ERROR_TYPES[err.name] || 500;
  error.code = err.code || 'INTERNAL_ERROR';

  // Extract context
  const context = {
    path: req.path,
    method: req.method,
    query: req.query,
    params: req.params,
    ip: req.ip,
    userAgent: req.get('user-agent')
  };

  // Don't log body for security (may contain sensitive data)
  // context.body = req.body;

  // Log the error
  errorLogger.logToConsole(error, context);
  errorLogger.logToFile(error, context);
  errorLogger.logToExternalService(error, context);

  // Prepare response
  const response = {
    success: false,
    error: {
      message: error.message,
      code: error.code
    }
  };

  // Include stack trace in development
  if (process.env.NODE_ENV === 'development') {
    response.error.stack = error.stack;
    response.error.details = error.details;
  }

  // Include validation details if present
  if (error.details) {
    response.error.details = error.details;
  }

  // Send response
  res.status(error.status).json(response);
}

/**
 * 404 Not Found handler
 */
function notFoundHandler(req, res, next) {
  const error = new NotFoundError('Route');
  error.status = 404;
  next(error);
}

/**
 * Unhandled rejection handler
 */
process.on('unhandledRejection', (reason, promise) => {
  logger.error('🔥 UNHANDLED REJECTION at:', promise);
  logger.error('Reason:', reason);

  errorLogger.logToFile(
    new Error(`Unhandled Rejection: ${reason}`),
    { type: 'unhandledRejection' }
  );

  // Don't exit in production, log and continue
  if (process.env.NODE_ENV !== 'production') {
    process.exit(1);
  }
});

/**
 * Uncaught exception handler
 */
process.on('uncaughtException', (error) => {
  logger.error('🔥 UNCAUGHT EXCEPTION:', error);

  errorLogger.logToFile(error, { type: 'uncaughtException' });

  // Exit process on uncaught exceptions
  process.exit(1);
});

module.exports = {
  errorHandler,
  notFoundHandler,
  asyncHandler,
  errorLogger,
  // Export custom error classes
  AppError,
  ValidationError,
  NotFoundError,
  AuthenticationError,
  AuthorizationError,
  RateLimitError,
  ServiceUnavailableError
};
