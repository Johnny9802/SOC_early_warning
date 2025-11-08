/**
 * Validation Middleware
 *
 * Joi-based input validation for request body, query parameters, and route parameters.
 *
 * @module middleware/validate
 */

const logger = require('../utils/logger');

/**
 * Validate request body against Joi schema
 *
 * @param {Object} schema - Joi schema
 * @returns {Function} Express middleware
 */
function validate(schema) {
  return (req, res, next) => {
    const { error, value } = schema.validate(req.body, {
      abortEarly: false,      // Return all errors, not just first
      stripUnknown: process.env.NODE_ENV === 'production', // Security: strip unknown in prod
      convert: true,          // Type coercion (string "123" → number 123)
      allowUnknown: process.env.NODE_ENV !== 'production'  // Strict in production
    });

    if (error) {
      logger.warn('Request validation failed', {
        path: req.path,
        method: req.method,
        errors: error.details.map(d => ({
          field: d.path.join('.'),
          message: d.message,
          type: d.type
        })),
        clientIp: req.ip
      });

      return res.status(400).json({
        success: false,
        error: 'Validation failed',
        details: error.details.map(d => ({
          field: d.path.join('.'),
          message: d.message
        }))
      });
    }

    req.body = value; // Use validated/sanitized data
    next();
  };
}

/**
 * Validate query parameters against Joi schema
 *
 * @param {Object} schema - Joi schema
 * @returns {Function} Express middleware
 */
function validateQuery(schema) {
  return (req, res, next) => {
    const { error, value } = schema.validate(req.query, {
      abortEarly: false,
      stripUnknown: process.env.NODE_ENV === 'production',
      convert: true,
      allowUnknown: process.env.NODE_ENV !== 'production'
    });

    if (error) {
      logger.warn('Query validation failed', {
        path: req.path,
        method: req.method,
        errors: error.details.map(d => ({
          field: d.path.join('.'),
          message: d.message
        })),
        clientIp: req.ip
      });

      return res.status(400).json({
        success: false,
        error: 'Invalid query parameters',
        details: error.details.map(d => ({
          field: d.path.join('.'),
          message: d.message
        }))
      });
    }

    req.query = value;
    next();
  };
}

/**
 * Validate route parameters against Joi schema
 *
 * @param {Object} schema - Joi schema
 * @returns {Function} Express middleware
 */
function validateParams(schema) {
  return (req, res, next) => {
    const { error, value } = schema.validate(req.params, {
      abortEarly: false,
      stripUnknown: true,
      convert: true
    });

    if (error) {
      logger.warn('Parameter validation failed', {
        path: req.path,
        method: req.method,
        errors: error.details.map(d => ({
          field: d.path.join('.'),
          message: d.message
        })),
        clientIp: req.ip
      });

      return res.status(400).json({
        success: false,
        error: 'Invalid URL parameters',
        details: error.details.map(d => ({
          field: d.path.join('.'),
          message: d.message
        }))
      });
    }

    req.params = value;
    next();
  };
}

module.exports = { validate, validateQuery, validateParams };
