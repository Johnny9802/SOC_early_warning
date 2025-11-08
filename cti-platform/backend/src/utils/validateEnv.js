/**
 * Environment Variable Validation Utility
 *
 * Validates that all required environment variables are present and properly formatted
 * before the application starts. This prevents runtime errors and security issues.
 *
 * SECURITY FEATURES:
 * - Fail-fast on missing critical secrets
 * - Password strength validation
 * - UUID format validation for tokens
 * - URL format validation
 * - Clear error messages without exposing secrets
 *
 * @module utils/validateEnv
 */

const crypto = require('crypto');

// Note: Cannot import logger here because validateEnv() runs BEFORE logger initialization
// We use console.* here but this is intentional - it's a bootstrap validation phase

/**
 * List of CRITICAL environment variables required for the application to run
 * Missing any of these will cause the application to fail immediately
 */
const REQUIRED_ENV_VARS = [
  // Database
  'DATABASE_URL',
  'POSTGRES_PASSWORD',

  // Redis
  'REDIS_PASSWORD',

  // OpenCTI - CRITICAL for platform integration
  'OPENCTI_URL',
  'OPENCTI_TOKEN',
  'OPENCTI_ADMIN_TOKEN',

  // MinIO
  'MINIO_ROOT_USER',
  'MINIO_ROOT_PASSWORD',

  // RabbitMQ
  'RABBITMQ_USER',
  'RABBITMQ_PASSWORD',
];

/**
 * Optional but recommended environment variables
 * Warning will be shown if these are missing
 */
const RECOMMENDED_ENV_VARS = [
  'NVD_API_KEY',          // Better rate limits for CVE data
  'VT_API_KEY',           // VirusTotal integration
  'ABUSEIPDB_API_KEY',    // IP reputation
  'OTX_KEY',              // AlienVault threat intel
  'GROQ_API_KEY',         // AI features
];

/**
 * Sensitive environment variables that should NEVER be logged
 */
const SENSITIVE_VARS = [
  'PASSWORD',
  'TOKEN',
  'KEY',
  'SECRET',
  'APIKEY',
  'API_KEY',
];

/**
 * Check if a variable name is sensitive (should not be logged)
 */
function isSensitive(varName) {
  const upperName = varName.toUpperCase();
  return SENSITIVE_VARS.some(sensitive => upperName.includes(sensitive));
}

/**
 * Validate UUID v4 format
 * Used for OpenCTI tokens
 */
function isValidUUID(value) {
  const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  return uuidRegex.test(value);
}

/**
 * Validate URL format
 */
function isValidURL(value) {
  try {
    new URL(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * Check password strength
 * @param {string} password - Password to validate
 * @returns {object} - {isStrong: boolean, reason: string}
 */
function validatePasswordStrength(password) {
  if (!password || password.length < 8) {
    return { isStrong: false, reason: 'Password must be at least 8 characters' };
  }

  if (password.length < 12) {
    return { isStrong: false, reason: 'Password should be at least 12 characters for production' };
  }

  // Check for common weak passwords
  const weakPasswords = ['password', 'admin', '12345678', 'changeme'];
  if (weakPasswords.some(weak => password.toLowerCase().includes(weak))) {
    return { isStrong: false, reason: 'Password is too common/weak' };
  }

  return { isStrong: true, reason: '' };
}

/**
 * Detect if environment variables contain placeholder values
 * These indicate that .env.example was copied without customization
 */
function hasPlaceholderValue(value) {
  const placeholders = [
    'CHANGE_ME',
    'your_api_key_here',
    'your_token_here',
    'GENERATE_UUID',
    'your_password',
    'changeme',
  ];

  return placeholders.some(placeholder =>
    value.toLowerCase().includes(placeholder.toLowerCase())
  );
}

/**
 * Validate specific environment variables with custom rules
 */
function validateSpecificVars(errors, warnings) {
  // Validate OpenCTI Token (must be UUID v4)
  if (process.env.OPENCTI_TOKEN && !isValidUUID(process.env.OPENCTI_TOKEN)) {
    errors.push('OPENCTI_TOKEN must be a valid UUID v4 format. Generate with: uuidgen');
  }

  if (process.env.OPENCTI_ADMIN_TOKEN && !isValidUUID(process.env.OPENCTI_ADMIN_TOKEN)) {
    errors.push('OPENCTI_ADMIN_TOKEN must be a valid UUID v4 format. Generate with: uuidgen');
  }

  // Validate URLs
  if (process.env.OPENCTI_URL && !isValidURL(process.env.OPENCTI_URL)) {
    errors.push('OPENCTI_URL must be a valid URL (e.g., http://opencti:8080)');
  }

  if (process.env.DATABASE_URL && !isValidURL(process.env.DATABASE_URL)) {
    errors.push('DATABASE_URL must be a valid PostgreSQL connection URL');
  }

  // Validate password strength for critical services
  const passwordVars = [
    'POSTGRES_PASSWORD',
    'REDIS_PASSWORD',
    'MINIO_ROOT_PASSWORD',
    'RABBITMQ_PASSWORD',
  ];

  passwordVars.forEach(varName => {
    if (process.env[varName]) {
      const validation = validatePasswordStrength(process.env[varName]);
      if (!validation.isStrong) {
        if (process.env.NODE_ENV === 'production') {
          errors.push(`${varName}: ${validation.reason}`);
        } else {
          warnings.push(`${varName}: ${validation.reason} (allowed in ${process.env.NODE_ENV} mode)`);
        }
      }
    }
  });

  // MinIO password must be at least 8 characters
  if (process.env.MINIO_ROOT_PASSWORD && process.env.MINIO_ROOT_PASSWORD.length < 8) {
    errors.push('MINIO_ROOT_PASSWORD must be at least 8 characters (MinIO requirement)');
  }

  // Check for placeholder values in production
  if (process.env.NODE_ENV === 'production') {
    REQUIRED_ENV_VARS.forEach(varName => {
      const value = process.env[varName];
      if (value && hasPlaceholderValue(value)) {
        errors.push(`${varName} appears to contain a placeholder value. Update .env with real credentials!`);
      }
    });
  }
}

/**
 * Generate a secure random token suggestion
 */
function generateTokenSuggestion(type = 'password') {
  if (type === 'uuid') {
    // Generate UUID v4
    return crypto.randomUUID();
  }

  // Generate secure random password
  const bytes = crypto.randomBytes(24);
  return bytes.toString('base64');
}

/**
 * Main validation function
 * Call this at application startup to ensure all required env vars are present
 *
 * @throws {Error} If validation fails
 */
function validateEnv() {
  console.log('\n=== Environment Variable Validation ===\n');

  const errors = [];
  const warnings = [];
  const missing = [];

  // Check for required variables
  REQUIRED_ENV_VARS.forEach(varName => {
    if (!process.env[varName]) {
      missing.push(varName);

      // Provide helpful generation commands
      if (varName.includes('TOKEN') || varName.includes('UUID')) {
        errors.push(`Missing: ${varName} - Generate with: uuidgen`);
      } else if (varName.includes('PASSWORD') || varName.includes('KEY')) {
        errors.push(`Missing: ${varName} - Generate with: openssl rand -base64 32`);
      } else {
        errors.push(`Missing: ${varName}`);
      }
    }
  });

  // Check for recommended variables
  RECOMMENDED_ENV_VARS.forEach(varName => {
    if (!process.env[varName]) {
      warnings.push(`Recommended: ${varName} not set - some features may be limited`);
    }
  });

  // Validate specific variables
  validateSpecificVars(errors, warnings);

  // Display results
  if (warnings.length > 0) {
    console.warn('⚠️  WARNINGS:\n');
    warnings.forEach(warning => console.warn(`   ${warning}`));
    console.warn('');
  }

  if (errors.length > 0) {
    console.error('❌ VALIDATION FAILED:\n');
    errors.forEach(error => console.error(`   ${error}`));
    console.error('\n');
    console.error('SOLUTION:');
    console.error('1. Copy template: cp .env.example .env');
    console.error('2. Edit .env and replace all CHANGE_ME placeholders');
    console.error('3. See /backend/docs/OPENCTI_TOKEN_SETUP.md for OpenCTI token setup');
    console.error('4. See /backend/docs/SECRET_ROTATION_POLICY.md for security best practices');
    console.error('');

    throw new Error(
      `Environment validation failed. ${errors.length} error(s) found. ` +
      `See console output above for details.`
    );
  }

  // Success message
  console.log('✅ Environment validation passed');
  console.log(`   - ${REQUIRED_ENV_VARS.length} required variables found`);
  console.log(`   - ${RECOMMENDED_ENV_VARS.filter(v => process.env[v]).length}/${RECOMMENDED_ENV_VARS.length} recommended variables set`);
  console.log(`   - Running in ${process.env.NODE_ENV || 'development'} mode\n`);

  // Security reminder for production
  if (process.env.NODE_ENV === 'production') {
    console.log('🔒 PRODUCTION MODE - Security Checklist:');
    console.log('   □ All passwords are strong and unique');
    console.log('   □ API keys are production-ready (not test keys)');
    console.log('   □ Secrets are rotated regularly');
    console.log('   □ .env file is not committed to version control');
    console.log('   □ Consider using Docker secrets for sensitive data');
    console.log('   See /backend/docs/DOCKER_SECRETS_GUIDE.md\n');
  }
}

/**
 * Get sanitized environment info for logging
 * This masks sensitive values while showing which vars are set
 *
 * @returns {object} - Sanitized env info
 */
function getSanitizedEnvInfo() {
  const info = {
    nodeEnv: process.env.NODE_ENV || 'development',
    requiredVars: {},
    optionalVars: {},
  };

  REQUIRED_ENV_VARS.forEach(varName => {
    if (process.env[varName]) {
      if (isSensitive(varName)) {
        info.requiredVars[varName] = '[SET - REDACTED]';
      } else {
        info.requiredVars[varName] = process.env[varName];
      }
    } else {
      info.requiredVars[varName] = '[NOT SET]';
    }
  });

  RECOMMENDED_ENV_VARS.forEach(varName => {
    info.optionalVars[varName] = process.env[varName] ? '[SET]' : '[NOT SET]';
  });

  return info;
}

module.exports = {
  validateEnv,
  getSanitizedEnvInfo,
  isValidUUID,
  isValidURL,
  validatePasswordStrength,
  generateTokenSuggestion,
  isSensitive,
};
