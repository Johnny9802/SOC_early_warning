# ADR-002: Input Validation Framework Selection (Joi vs Zod)

**Status:** Proposed
**Date:** 2025-11-02
**Decision Makers:** Lead Architect, Security Agent
**Stakeholders:** Development Team, Security Team

---

## Context and Problem Statement

The CTI Platform currently has **minimal input validation** on API endpoints, leading to several security vulnerabilities:

1. **SQL Injection risks** - Partially mitigated with parameterized queries, but input validation missing
2. **Type coercion issues** - JavaScript's weak typing allows unexpected data types
3. **Missing length constraints** - No maximum input size enforcement
4. **Inconsistent validation** - Ad-hoc validation scattered across route handlers
5. **Poor error messages** - Generic errors don't guide users to fix invalid inputs

**Current State (from codebase analysis):**
```javascript
// Example from postgres.js:388-398 (FIXED but demonstrates the problem)
if (severity && Array.isArray(severity) && severity.length > 0) {
  const validSeverities = ['critical', 'high', 'medium', 'low', 'none', 'unknown'];
  const filteredSeverity = severity.filter(s =>
    validSeverities.includes(String(s).toLowerCase())
  );
  // Manual validation - error-prone and not reusable
}

// No validation on many endpoints
router.post('/api/devices', deviceController.create); // ❌ No validation
router.post('/api/scan', scanController.scan);         // ❌ No validation
```

We need a **centralized validation framework** that:
- Validates all user inputs before processing
- Provides clear, actionable error messages
- Works seamlessly with Express middleware
- Supports TypeScript (future-proofing)
- Has good performance (<5ms overhead per request)
- Integrates with existing error handling

---

## Decision Drivers

### Security Requirements
- **Prevent injection attacks** - Strict type and format validation
- **Deny by default** - Reject unknown fields (no `stripUnknown` in production)
- **Length constraints** - Prevent buffer overflow and DoS attacks
- **Format validation** - Email, URL, UUID, IP address patterns
- **Nested object validation** - Deep validation for complex payloads

### Developer Experience Requirements
- **Clear syntax** - Easy to read and write schemas
- **Good error messages** - Specific field-level errors
- **IDE support** - Autocomplete and type checking
- **Documentation** - Well-documented with examples
- **Community support** - Active maintenance and ecosystem

### Performance Requirements
- **Fast validation** - < 5ms overhead per request
- **Low memory footprint** - Minimal impact on Node.js heap
- **Caching** - Schema compilation and reuse

### Integration Requirements
- **Express middleware** - Easy integration with existing routes
- **TypeScript support** - Type inference from schemas
- **Error handling** - Compatible with existing error middleware
- **Testing** - Easy to test validation logic

---

## Considered Options

### Option 1: Joi (Enterprise Standard)

**Overview:** The most mature and widely adopted validation library for Node.js

**Pros:**
- ✅ **Battle-tested** - Used by millions (Walmart, Hapi.js ecosystem)
- ✅ **Comprehensive** - Supports complex validation rules out of the box
- ✅ **Great error messages** - Detailed, customizable error output
- ✅ **Express middleware** - Easy integration with `express-joi-validation`
- ✅ **Extensive documentation** - Detailed API reference and examples
- ✅ **Object transformation** - `convert: true` for type coercion
- ✅ **Custom validators** - Easy to extend with custom rules
- ✅ **Conditional validation** - `when()` and `alternatives()`
- ✅ **Mature ecosystem** - Plugins, extensions, community support

**Cons:**
- ❌ **No TypeScript inference** - Requires manual type definitions
- ❌ **Larger bundle size** - ~150KB minified (not critical for backend)
- ❌ **Schema-first approach** - Types must be defined separately
- ❌ **Verbose syntax** - More code for complex validations

**Performance:**
- Validation speed: ~0.5-2ms per request (fast)
- Schema compilation: ~5-10ms (one-time cost)
- Memory: ~10-20MB for typical schemas

**Example:**
```javascript
const Joi = require('joi');

const userSchema = Joi.object({
  username: Joi.string()
    .alphanum()
    .min(3)
    .max(30)
    .required(),
  email: Joi.string()
    .email()
    .required(),
  password: Joi.string()
    .min(12)
    .pattern(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])/)
    .required()
    .messages({
      'string.pattern.base': 'Password must include uppercase, lowercase, number, and special character'
    }),
  role: Joi.string()
    .valid('admin', 'analyst', 'viewer')
    .default('viewer')
});

// Middleware integration
const validate = (schema) => {
  return (req, res, next) => {
    const { error, value } = schema.validate(req.body, {
      abortEarly: false,
      stripUnknown: true,
      convert: true
    });

    if (error) {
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
};

// Usage
router.post('/api/users', validate(userSchema), userController.create);
```

### Option 2: Zod (TypeScript-First)

**Overview:** Modern validation library with TypeScript type inference

**Pros:**
- ✅ **TypeScript-first** - Automatic type inference from schemas
- ✅ **Zero dependencies** - Smaller bundle size
- ✅ **Type-safe transforms** - `.transform()` maintains types
- ✅ **Better DX** - Fluent API with chaining
- ✅ **Composable** - Easy schema composition and reuse
- ✅ **Modern syntax** - Uses ES6+ features

**Cons:**
- ❌ **Less mature** - Newer library (2020 vs Joi's 2012)
- ❌ **Smaller ecosystem** - Fewer plugins and integrations
- ❌ **Learning curve** - Different approach than Joi
- ❌ **Less flexible error messages** - Harder to customize
- ❌ **No convert option** - Requires explicit transforms

**Performance:**
- Validation speed: ~0.3-1ms per request (faster than Joi)
- Schema compilation: Instant (no compilation step)
- Memory: ~5-10MB for typical schemas

**Example:**
```javascript
const { z } = require('zod');

const userSchema = z.object({
  username: z.string()
    .min(3)
    .max(30)
    .regex(/^[a-zA-Z0-9]+$/),
  email: z.string().email(),
  password: z.string()
    .min(12)
    .regex(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])/,
      'Password must include uppercase, lowercase, number, and special character'
    ),
  role: z.enum(['admin', 'analyst', 'viewer']).default('viewer')
});

// Type inference (TypeScript)
type User = z.infer<typeof userSchema>;
// { username: string, email: string, password: string, role: 'admin' | 'analyst' | 'viewer' }

// Middleware integration
const validate = (schema) => {
  return (req, res, next) => {
    const result = schema.safeParse(req.body);

    if (!result.success) {
      return res.status(400).json({
        success: false,
        error: 'Validation failed',
        details: result.error.issues.map(issue => ({
          field: issue.path.join('.'),
          message: issue.message
        }))
      });
    }

    req.body = result.data;
    next();
  };
};

// Usage
router.post('/api/users', validate(userSchema), userController.create);
```

### Option 3: express-validator (Minimal)

**Overview:** Lightweight wrapper around validator.js

**Pros:**
- ✅ **Express-native** - Designed specifically for Express
- ✅ **Simple** - Easy to learn
- ✅ **Lightweight** - Small bundle size

**Cons:**
- ❌ **Less powerful** - Limited complex validation support
- ❌ **Imperative syntax** - More verbose, harder to read
- ❌ **No type inference** - Manual TypeScript types
- ❌ **Scattered validation** - Harder to maintain

**Example:**
```javascript
const { body, validationResult } = require('express-validator');

router.post('/api/users',
  body('username').isAlphanumeric().isLength({ min: 3, max: 30 }),
  body('email').isEmail(),
  body('password').isLength({ min: 12 }),
  body('role').isIn(['admin', 'analyst', 'viewer']).default('viewer'),
  (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }
    // Handle request
  }
);
```

### Option 4: class-validator (OOP Approach)

**Overview:** Decorator-based validation for TypeScript classes

**Pros:**
- ✅ **TypeScript decorators** - Clean syntax
- ✅ **Class-based** - Good for OOP codebases

**Cons:**
- ❌ **Requires TypeScript** - Not suitable for pure JavaScript
- ❌ **Runtime overhead** - Reflection and decorators
- ❌ **Less flexible** - Tied to class structure
- ❌ **Migration cost** - Requires refactoring to classes

**Example:**
```typescript
import { IsString, IsEmail, MinLength, MaxLength, IsIn } from 'class-validator';

class CreateUserDto {
  @IsString()
  @MinLength(3)
  @MaxLength(30)
  username: string;

  @IsEmail()
  email: string;

  @IsString()
  @MinLength(12)
  password: string;

  @IsIn(['admin', 'analyst', 'viewer'])
  role: string = 'viewer';
}
```

---

## Decision Outcome

**Chosen Option:** **Option 1 - Joi**

### Rationale

1. **Best fit for current architecture:**
   - **Pure JavaScript codebase** - No TypeScript migration required
   - **Express-based** - Easy middleware integration
   - **Battle-tested** - Proven in production environments
   - **Team familiarity** - Well-known pattern in Node.js community

2. **Security benefits:**
   - **Comprehensive validation** - Supports all security requirements
   - **Custom error messages** - Clear guidance for API consumers
   - **Type coercion** - `convert: true` prevents type confusion attacks
   - **Deny unknown fields** - `stripUnknown: true` in production

3. **Developer experience:**
   - **Clear error messages** - Detailed field-level errors
   - **Extensive documentation** - Easy onboarding for new developers
   - **Ecosystem support** - Many plugins and extensions
   - **Testing-friendly** - Easy to write unit tests for schemas

4. **Performance:**
   - **Fast enough** - <5ms overhead acceptable for API endpoints
   - **Schema compilation** - One-time cost at application startup
   - **Production-ready** - Used by Fortune 500 companies

### Why not Zod?

While Zod is excellent for TypeScript projects, the CTI Platform is currently **pure JavaScript**. Key reasons:

- **No TypeScript adoption planned** - Zod's main advantage (type inference) is not applicable
- **Migration cost** - Converting to TypeScript is a separate project (not in scope)
- **Team familiarity** - Joi is more widely known
- **Ecosystem maturity** - Joi has more examples and community support

**Future consideration:** If the platform migrates to TypeScript, we should revisit Zod as it provides superior type safety.

---

## Implementation Plan

### Phase 1: Schema Definition (Week 1)

Create validation schemas for all API endpoints:

```javascript
// backend/src/validation/schemas.js
const Joi = require('joi');

const schemas = {
  // Authentication schemas
  register: Joi.object({
    username: Joi.string()
      .alphanum()
      .min(3)
      .max(30)
      .required(),
    email: Joi.string()
      .email()
      .required(),
    password: Joi.string()
      .min(12)
      .pattern(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/)
      .required()
      .messages({
        'string.pattern.base': 'Password must include uppercase, lowercase, number, and special character'
      }),
    role: Joi.string()
      .valid('admin', 'analyst', 'viewer')
      .default('viewer')
  }),

  login: Joi.object({
    username: Joi.string().required(),
    password: Joi.string().required()
  }),

  // CVE search schemas
  cveSearch: Joi.object({
    keyword: Joi.string().max(200).optional(),
    severity: Joi.array()
      .items(Joi.string().valid('critical', 'high', 'medium', 'low', 'none', 'unknown'))
      .max(10)
      .optional(),
    limit: Joi.number().integer().min(1).max(1000).default(100),
    offset: Joi.number().integer().min(0).default(0),
    provider: Joi.string()
      .valid('auto', 'database', 'nvd', 'opencti', 'vendor')
      .default('auto')
  }),

  // Scan schemas
  scanRequest: Joi.object({
    ioc: Joi.string()
      .trim()
      .max(255)
      .pattern(/^[a-zA-Z0-9._:\/-]+$/)
      .required()
      .messages({
        'string.pattern.base': 'IOC contains invalid characters'
      }),
    type: Joi.string()
      .valid('ip', 'domain', 'url', 'hash')
      .required(),
    platform: Joi.string()
      .valid('virustotal', 'abuseipdb', 'all')
      .default('all')
  }),

  // Device schemas
  createDevice: Joi.object({
    name: Joi.string().max(100).required(),
    type: Joi.string().max(50).required(),
    vendor: Joi.string().max(100).required(),
    model: Joi.string().max(100).required(),
    version: Joi.string().max(50).required(),
    cpe: Joi.string().max(200).optional(),
    configuration: Joi.object().optional()
  }),

  updateDevice: Joi.object({
    name: Joi.string().max(100).optional(),
    type: Joi.string().max(50).optional(),
    vendor: Joi.string().max(100).optional(),
    model: Joi.string().max(100).optional(),
    version: Joi.string().max(50).optional(),
    cpe: Joi.string().max(200).optional(),
    configuration: Joi.object().optional()
  }).min(1), // At least one field required

  // SBOM upload metadata
  sbomMetadata: Joi.object({
    project: Joi.string().max(200).required(),
    version: Joi.string().max(50).required(),
    branch: Joi.string().max(100).optional()
  }),

  // Vulnerability upsert
  vulnerabilityUpsert: Joi.object({
    cve_id: Joi.string()
      .pattern(/^CVE-\d{4}-\d{4,}$/)
      .required(),
    summary: Joi.string().max(2000).optional(),
    severity: Joi.string()
      .valid('critical', 'high', 'medium', 'low', 'none', 'unknown')
      .optional(),
    cvss_score: Joi.number().min(0).max(10).optional(),
    published_at: Joi.date().iso().optional(),
    modified_at: Joi.date().iso().optional(),
    references: Joi.array().items(Joi.string().uri()).optional(),
    cwe_ids: Joi.array().items(Joi.string()).optional()
  }),

  // Threat actor query
  threatActorQuery: Joi.object({
    name: Joi.string().max(100).optional(),
    type: Joi.string()
      .valid('apt', 'cybercrime', 'hacktivist', 'nation-state')
      .optional(),
    country: Joi.string().length(2).optional(), // ISO 3166-1 alpha-2
    limit: Joi.number().integer().min(1).max(100).default(50)
  })
};

module.exports = schemas;
```

### Phase 2: Middleware Implementation (Week 1)

```javascript
// backend/src/middleware/validate.js
const logger = require('../utils/logger');

/**
 * Validate request body against Joi schema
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
        }))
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
 */
function validateParams(schema) {
  return (req, res, next) => {
    const { error, value } = schema.validate(req.params, {
      abortEarly: false,
      stripUnknown: true,
      convert: true
    });

    if (error) {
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
```

### Phase 3: Route Integration (Week 2)

Apply validation to all routes:

```javascript
// backend/src/routes/auth.routes.js
const express = require('express');
const router = express.Router();
const { validate } = require('../middleware/validate');
const schemas = require('../validation/schemas');
const authController = require('../controllers/auth.controller');

router.post('/register', validate(schemas.register), authController.register);
router.post('/login', validate(schemas.login), authController.login);
router.post('/refresh', authController.refresh);
router.post('/logout', authController.logout);

module.exports = router;

// backend/src/routes/cve.routes.js
const { validateQuery } = require('../middleware/validate');
const schemas = require('../validation/schemas');

router.get('/search', validateQuery(schemas.cveSearch), cveController.search);
router.post('/upsert', validate(schemas.vulnerabilityUpsert), cveController.upsert);

// backend/src/routes/scan.routes.js
router.post('/scan', validate(schemas.scanRequest), scanController.scan);

// backend/src/routes/device.routes.js
router.post('/devices', validate(schemas.createDevice), deviceController.create);
router.put('/devices/:id', validateParams(uuidSchema), validate(schemas.updateDevice), deviceController.update);
```

### Phase 4: Custom Validators (Week 2)

```javascript
// backend/src/validation/custom-validators.js
const Joi = require('joi');

// CVE ID format validator
const cveId = Joi.string().custom((value, helpers) => {
  const cveRegex = /^CVE-\d{4}-\d{4,}$/;
  if (!cveRegex.test(value)) {
    return helpers.error('any.invalid', { message: 'Invalid CVE ID format (expected CVE-YYYY-NNNN)' });
  }
  return value.toUpperCase(); // Normalize to uppercase
}, 'CVE ID validation');

// CPE string validator
const cpe = Joi.string().custom((value, helpers) => {
  // CPE 2.3 format: cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
  const cpeRegex = /^cpe:2\.3:[aho*-]:([\w*-]+:){10}[\w*-]+$/;
  if (!cpeRegex.test(value)) {
    return helpers.error('any.invalid', { message: 'Invalid CPE 2.3 format' });
  }
  return value;
}, 'CPE validation');

// IP address validator (IPv4 and IPv6)
const ipAddress = Joi.string().custom((value, helpers) => {
  const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
  const ipv6Regex = /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/;

  if (ipv4Regex.test(value)) {
    const octets = value.split('.');
    if (octets.some(octet => parseInt(octet) > 255)) {
      return helpers.error('any.invalid', { message: 'Invalid IPv4 address' });
    }
    return value;
  }

  if (ipv6Regex.test(value)) {
    return value;
  }

  return helpers.error('any.invalid', { message: 'Invalid IP address (IPv4 or IPv6)' });
}, 'IP address validation');

// Hash validator (MD5, SHA1, SHA256)
const hash = Joi.string().custom((value, helpers) => {
  const md5Regex = /^[a-fA-F0-9]{32}$/;
  const sha1Regex = /^[a-fA-F0-9]{40}$/;
  const sha256Regex = /^[a-fA-F0-9]{64}$/;

  if (!md5Regex.test(value) && !sha1Regex.test(value) && !sha256Regex.test(value)) {
    return helpers.error('any.invalid', { message: 'Invalid hash (expected MD5, SHA1, or SHA256)' });
  }

  return value.toLowerCase(); // Normalize to lowercase
}, 'Hash validation');

module.exports = {
  cveId,
  cpe,
  ipAddress,
  hash
};
```

---

## Consequences

### Positive

1. **Security improvements:**
   - ✅ All user inputs validated before processing
   - ✅ Type coercion prevents type confusion attacks
   - ✅ Length constraints prevent buffer overflow and DoS
   - ✅ Format validation prevents injection attacks
   - ✅ Unknown fields stripped in production

2. **Developer experience:**
   - ✅ Clear, reusable validation schemas
   - ✅ Detailed error messages for debugging
   - ✅ Easy to test validation logic
   - ✅ Centralized validation rules

3. **Maintainability:**
   - ✅ Single source of truth for validation rules
   - ✅ Easy to update validation logic
   - ✅ Self-documenting code (schemas show expected structure)

4. **API quality:**
   - ✅ Consistent error responses across all endpoints
   - ✅ Better client-side error handling
   - ✅ Improved API documentation (schemas → OpenAPI)

### Negative

1. **Performance overhead:**
   - ⚠️ ~2-5ms per request (acceptable for security)
   - ⚠️ Schema compilation at startup (~50-100ms total)

2. **Code verbosity:**
   - ⚠️ More code to write and maintain
   - ⚠️ Schemas can become complex for nested objects

3. **Learning curve:**
   - ⚠️ Developers must learn Joi syntax
   - ⚠️ Custom validators require deeper understanding

4. **Migration effort:**
   - ⚠️ All 25+ routes need validation schemas
   - ⚠️ Testing required for all schemas
   - ⚠️ ~40 hours of development effort

---

## Validation Criteria

### Functional Testing
- [ ] All 25+ routes have validation schemas
- [ ] Validation rejects invalid inputs with clear errors
- [ ] Type coercion works correctly (`convert: true`)
- [ ] Unknown fields are stripped in production
- [ ] Custom validators work correctly (CVE ID, CPE, IP, hash)
- [ ] Error messages are clear and actionable

### Security Testing
- [ ] SQL injection tests pass on all validated endpoints
- [ ] XSS tests pass on text fields
- [ ] Buffer overflow attempts rejected (length constraints)
- [ ] Type confusion attacks prevented (strict typing)
- [ ] Unknown fields cannot bypass validation

### Performance Testing
- [ ] Validation overhead < 5ms (p95)
- [ ] Schema compilation < 100ms total
- [ ] No memory leaks from validation
- [ ] Handles 1000 concurrent requests

### Integration Testing
- [ ] Works with existing error handling middleware
- [ ] Works with authentication middleware
- [ ] Works with CSRF protection
- [ ] Works with rate limiting

---

## References

- [Joi Documentation](https://joi.dev/api/)
- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [Express Validation Best Practices](https://expressjs.com/en/advanced/best-practice-security.html)

---

## Approval

**Lead Architect:** _____________________________ Date: ___________

**Security Lead:** _____________________________ Date: ___________

**Technical Lead:** _____________________________ Date: ___________
