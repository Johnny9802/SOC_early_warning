#!/usr/bin/env node
/**
 * Test script for Winston logger
 * Tests all log levels and metadata functionality
 */

const logger = require('./src/utils/logger');

console.log('\n=== WINSTON LOGGER TEST ===\n');

// Test different log levels
logger.info('Testing INFO level log');
logger.warn('Testing WARN level log');
logger.error('Testing ERROR level log');
logger.debug('Testing DEBUG level log');

// Test with metadata
logger.info('Testing log with metadata', {
  userId: 12345,
  action: 'login',
  ip: '192.168.1.1'
});

// Test error logging with error object
try {
  throw new Error('Test error for logging');
} catch (error) {
  logger.logError(error, { context: 'test-logger', operation: 'error-test' });
}

// Test performance logging
logger.logPerformance('Database query', 1500, { query: 'SELECT * FROM users' });
logger.logPerformance('Slow API call', 6000, { endpoint: '/api/data' });

// Test different scenarios
logger.info('CVE data fetched', {
  cveId: 'CVE-2024-1234',
  severity: 'HIGH',
  source: 'NVD'
});

logger.warn('Rate limit approaching', {
  current: 95,
  limit: 100,
  endpoint: '/api/cve'
});

logger.error('Database connection failed', {
  host: 'postgres',
  port: 5432,
  database: 'cti_platform'
});

console.log('\n=== TEST COMPLETE ===');
console.log('Check the following log files:');
console.log('- backend/logs/application-*.log');
console.log('- backend/logs/error-*.log');
console.log('- backend/logs/debug-*.log');
console.log('\n');

// Exit after a short delay to ensure logs are flushed
setTimeout(() => {
  process.exit(0);
}, 1000);
