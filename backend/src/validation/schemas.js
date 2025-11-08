/**
 * Joi Validation Schemas
 *
 * Centralized validation schemas for all API endpoints.
 *
 * @module validation/schemas
 */

const Joi = require('joi');

const schemas = {
  // =====================================================
  // AUTHENTICATION SCHEMAS
  // =====================================================

  /**
   * User registration schema
   */
  register: Joi.object({
    username: Joi.string()
      .alphanum()
      .min(3)
      .max(50)
      .required()
      .messages({
        'string.alphanum': 'Username must contain only letters and numbers',
        'string.min': 'Username must be at least 3 characters long',
        'string.max': 'Username cannot exceed 50 characters',
        'any.required': 'Username is required'
      }),

    email: Joi.string()
      .email()
      .max(255)
      .required()
      .messages({
        'string.email': 'Must be a valid email address',
        'any.required': 'Email is required'
      }),

    password: Joi.string()
      .min(12)
      .pattern(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/)
      .required()
      .messages({
        'string.min': 'Password must be at least 12 characters long',
        'string.pattern.base': 'Password must include uppercase, lowercase, number, and special character (@$!%*?&)',
        'any.required': 'Password is required'
      }),

    role: Joi.string()
      .valid('admin', 'analyst', 'viewer')
      .default('viewer')
      .messages({
        'any.only': 'Role must be one of: admin, analyst, viewer'
      })
  }),

  /**
   * User login schema
   */
  login: Joi.object({
    username: Joi.string()
      .required()
      .messages({
        'any.required': 'Username is required'
      }),

    password: Joi.string()
      .required()
      .messages({
        'any.required': 'Password is required'
      })
  }),

  /**
   * Change password schema
   */
  changePassword: Joi.object({
    currentPassword: Joi.string()
      .required()
      .messages({
        'any.required': 'Current password is required'
      }),

    newPassword: Joi.string()
      .min(12)
      .pattern(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/)
      .required()
      .messages({
        'string.min': 'New password must be at least 12 characters long',
        'string.pattern.base': 'New password must include uppercase, lowercase, number, and special character (@$!%*?&)',
        'any.required': 'New password is required'
      })
  }),

  // =====================================================
  // CVE / VULNERABILITY SCHEMAS
  // =====================================================

  /**
   * CVE search query schema
   */
  cveSearch: Joi.object({
    keyword: Joi.string()
      .max(200)
      .optional()
      .messages({
        'string.max': 'Keyword cannot exceed 200 characters'
      }),

    severity: Joi.array()
      .items(Joi.string().valid('critical', 'high', 'medium', 'low', 'none', 'unknown'))
      .max(10)
      .optional()
      .messages({
        'array.max': 'Cannot filter by more than 10 severity levels',
        'any.only': 'Severity must be one of: critical, high, medium, low, none, unknown'
      }),

    vendor: Joi.string()
      .max(200)
      .optional(),

    product: Joi.string()
      .max(200)
      .optional(),

    year: Joi.number()
      .integer()
      .min(1999)
      .max(new Date().getFullYear() + 1)
      .optional()
      .messages({
        'number.min': 'Year must be 1999 or later',
        'number.max': 'Year cannot be in the future'
      }),

    limit: Joi.number()
      .integer()
      .min(1)
      .max(1000)
      .default(100)
      .messages({
        'number.min': 'Limit must be at least 1',
        'number.max': 'Limit cannot exceed 1000'
      }),

    offset: Joi.number()
      .integer()
      .min(0)
      .default(0)
      .messages({
        'number.min': 'Offset must be 0 or greater'
      }),

    provider: Joi.string()
      .valid('auto', 'database', 'nvd', 'opencti', 'vendor')
      .default('auto')
      .optional()
  }),

  /**
   * Vulnerability upsert schema
   */
  vulnerabilityUpsert: Joi.object({
    cve_id: Joi.string()
      .pattern(/^CVE-\d{4}-\d{4,}$/)
      .required()
      .messages({
        'string.pattern.base': 'Invalid CVE ID format (expected CVE-YYYY-NNNN)',
        'any.required': 'CVE ID is required'
      }),

    summary: Joi.string()
      .max(2000)
      .optional(),

    severity: Joi.string()
      .valid('critical', 'high', 'medium', 'low', 'none', 'unknown')
      .optional(),

    cvss_score: Joi.number()
      .min(0)
      .max(10)
      .optional()
      .messages({
        'number.min': 'CVSS score must be between 0 and 10',
        'number.max': 'CVSS score must be between 0 and 10'
      }),

    published_at: Joi.date()
      .iso()
      .optional(),

    modified_at: Joi.date()
      .iso()
      .optional(),

    references: Joi.array()
      .items(Joi.string().uri())
      .optional(),

    cwe_ids: Joi.array()
      .items(Joi.string())
      .optional()
  }),

  // =====================================================
  // DEVICE MANAGEMENT SCHEMAS
  // =====================================================

  /**
   * Create device schema
   */
  createDevice: Joi.object({
    name: Joi.string()
      .max(100)
      .required()
      .messages({
        'any.required': 'Device name is required',
        'string.max': 'Device name cannot exceed 100 characters'
      }),

    type: Joi.string()
      .max(50)
      .required()
      .messages({
        'any.required': 'Device type is required'
      }),

    vendor: Joi.string()
      .max(100)
      .required()
      .messages({
        'any.required': 'Vendor is required'
      }),

    model: Joi.string()
      .max(100)
      .required()
      .messages({
        'any.required': 'Model is required'
      }),

    version: Joi.string()
      .max(50)
      .required()
      .messages({
        'any.required': 'Version is required'
      }),

    cpe: Joi.string()
      .max(200)
      .optional(),

    configuration: Joi.object()
      .optional()
  }),

  /**
   * Update device schema
   */
  updateDevice: Joi.object({
    name: Joi.string().max(100).optional(),
    type: Joi.string().max(50).optional(),
    vendor: Joi.string().max(100).optional(),
    model: Joi.string().max(100).optional(),
    version: Joi.string().max(50).optional(),
    cpe: Joi.string().max(200).optional(),
    configuration: Joi.object().optional()
  }).min(1).messages({
    'object.min': 'At least one field must be provided for update'
  }),

  // =====================================================
  // IOC SCANNING SCHEMAS
  // =====================================================

  /**
   * Scan request schema
   */
  scanRequest: Joi.object({
    ioc: Joi.string()
      .trim()
      .max(255)
      .pattern(/^[a-zA-Z0-9._:\/-]+$/)
      .required()
      .messages({
        'string.pattern.base': 'IOC contains invalid characters',
        'any.required': 'IOC is required',
        'string.max': 'IOC cannot exceed 255 characters'
      }),

    type: Joi.string()
      .valid('ip', 'domain', 'url', 'hash')
      .required()
      .messages({
        'any.only': 'Type must be one of: ip, domain, url, hash',
        'any.required': 'Type is required'
      }),

    platform: Joi.string()
      .valid('virustotal', 'abuseipdb', 'all')
      .default('all')
      .optional()
  }),

  // =====================================================
  // SBOM SCHEMAS
  // =====================================================

  /**
   * SBOM metadata schema
   */
  sbomMetadata: Joi.object({
    project: Joi.string()
      .max(200)
      .required()
      .messages({
        'any.required': 'Project name is required'
      }),

    version: Joi.string()
      .max(50)
      .required()
      .messages({
        'any.required': 'Version is required'
      }),

    branch: Joi.string()
      .max(100)
      .optional()
  }),

  // =====================================================
  // THREAT INTELLIGENCE SCHEMAS
  // =====================================================

  /**
   * Threat actor query schema
   */
  threatActorQuery: Joi.object({
    name: Joi.string()
      .max(100)
      .optional(),

    type: Joi.string()
      .valid('apt', 'cybercrime', 'hacktivist', 'nation-state')
      .optional(),

    country: Joi.string()
      .length(2)
      .optional()
      .messages({
        'string.length': 'Country code must be ISO 3166-1 alpha-2 (2 characters)'
      }),

    limit: Joi.number()
      .integer()
      .min(1)
      .max(100)
      .default(50)
  }),

  // =====================================================
  // USER MANAGEMENT SCHEMAS (Admin only)
  // =====================================================

  /**
   * Update user schema (admin)
   */
  updateUser: Joi.object({
    email: Joi.string()
      .email()
      .max(255)
      .optional(),

    role: Joi.string()
      .valid('admin', 'analyst', 'viewer')
      .optional(),

    permissions: Joi.array()
      .items(Joi.string())
      .optional(),

    is_active: Joi.boolean()
      .optional()
  }).min(1).messages({
    'object.min': 'At least one field must be provided for update'
  }),

  /**
   * List users query schema
   */
  listUsers: Joi.object({
    role: Joi.string()
      .valid('admin', 'analyst', 'viewer')
      .optional(),

    is_active: Joi.boolean()
      .optional(),

    limit: Joi.number()
      .integer()
      .min(1)
      .max(100)
      .default(50),

    offset: Joi.number()
      .integer()
      .min(0)
      .default(0)
  })
};

module.exports = schemas;
