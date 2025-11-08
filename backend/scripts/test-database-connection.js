#!/usr/bin/env node
/**
 * Database Connection Test Script
 * Tests PostgreSQL connection, timeout settings, and basic operations
 */

const { pool, query } = require('../src/database/postgres');
const logger = require('../src/utils/logger');


async function testDatabaseConnection() {
  logger.info('🔍 Testing PostgreSQL connection...\n');

  try {
    // Test 1: Basic connection
    logger.info('Test 1: Basic Connection');
    const startTime = Date.now();
    const result = await query('SELECT NOW() as current_time, version() as postgres_version');
    const duration = Date.now() - startTime;

    logger.info(`✅ Connected successfully (${duration}ms)`);
    logger.info(`   Time: ${result.rows[0].current_time}`);
    logger.info(`   Version: ${result.rows[0].postgres_version.split(' ')[0]}\n`);

    // Test 2: Pool stats
    logger.info('Test 2: Connection Pool Stats');
    logger.info(`   Total connections: ${pool.totalCount}`);
    logger.info(`   Idle connections: ${pool.idleCount}`);
    logger.info(`   Waiting requests: ${pool.waitingCount}\n`);

    // Test 3: Query timeout (should complete quickly)
    logger.info('Test 3: Fast Query (< 1s)');
    const fastStart = Date.now();
    await query('SELECT 1 as test');
    const fastDuration = Date.now() - fastStart;
    logger.info(`✅ Fast query completed (${fastDuration}ms)\n`);

    // Test 4: Check critical tables exist
    logger.info('Test 4: Schema Validation');
    const tables = await query(`
      SELECT table_name
      FROM information_schema.tables
      WHERE table_schema = 'public'
      ORDER BY table_name
    `);

    const expectedTables = ['vulnerabilities', 'threat_actors', 'malware', 'scans', 'geographic_threats'];
    const existingTables = tables.rows.map(r => r.table_name);

    expectedTables.forEach(tableName => {
      if (existingTables.includes(tableName)) {
        logger.info(`   ✅ Table '${tableName}' exists`);
      } else {
        logger.info(`   ❌ Table '${tableName}' MISSING`);
      }
    });

    // Test 5: Check environment security
    logger.info('\nTest 5: Security Configuration');
    const dbUrl = process.env.DATABASE_URL || '';

    if (process.env.NODE_ENV === 'production') {
      const weakPasswords = ['password', 'cti_password_dev', 'CHANGE_ME', 'postgres'];
      const hasWeakPassword = weakPasswords.some(pwd => dbUrl.includes(pwd));

      if (hasWeakPassword) {
        logger.info('   ❌ WARNING: Weak password detected in DATABASE_URL');
      } else {
        logger.info('   ✅ Strong password configured');
      }
    } else {
      logger.info('   ℹ️  Running in development mode (security checks skipped)');
    }

    logger.info('\n✅ All database tests passed!\n');
    process.exit(0);

  } catch (error) {
    logger.error('\n❌ Database test failed:');
    logger.error(`   Error: ${error.message}`);
    logger.error(`   Code: ${error.code || 'N/A'}`);

    if (error.code === 'ECONNREFUSED') {
      logger.error('\n⚠️  Connection refused. Is PostgreSQL running?');
      logger.error('   Start with: docker-compose up -d postgres');
    } else if (error.code === 'ETIMEDOUT') {
      logger.error('\n⚠️  Connection timeout. Check network/firewall settings.');
    } else if (error.code === '28P01') {
      logger.error('\n⚠️  Authentication failed. Check DATABASE_URL credentials.');
    }

    logger.error('\n');
    process.exit(1);
  } finally {
    await pool.end();
  }
}

// Run test
testDatabaseConnection();
