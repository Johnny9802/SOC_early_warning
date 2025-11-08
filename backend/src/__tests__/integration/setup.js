/**
 * Integration Test Setup
 * Global setup and teardown for integration tests
 */

const { pool } = require('../../database/postgres');
const logger = require('../../utils/logger');

// Increase timeout for integration tests
jest.setTimeout(60000);

// Global setup
beforeAll(async () => {
  logger.info('🧪 Starting integration test suite');

  // Wait for database to be ready
  let retries = 5;
  while (retries > 0) {
    try {
      await pool.query('SELECT 1');
      logger.info('✅ Database connection established');
      break;
    } catch (error) {
      retries--;
      if (retries === 0) {
        logger.error('❌ Failed to connect to database');
        throw error;
      }
      logger.warn(`⏳ Waiting for database... (${retries} retries left)`);
      await new Promise(resolve => setTimeout(resolve, 2000));
    }
  }

  // Create test schema if needed
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS test_metadata (
        test_run_id SERIAL PRIMARY KEY,
        started_at TIMESTAMP DEFAULT NOW(),
        completed_at TIMESTAMP,
        status TEXT
      )
    `);

    // Record test run
    await pool.query(`
      INSERT INTO test_metadata (status) VALUES ('running')
    `);

    logger.info('✅ Test schema initialized');
  } catch (error) {
    logger.error('❌ Failed to initialize test schema:', error);
  }
});

// Global teardown
afterAll(async () => {
  logger.info('🧹 Cleaning up integration tests');

  try {
    // Mark test run as completed
    await pool.query(`
      UPDATE test_metadata
      SET completed_at = NOW(), status = 'completed'
      WHERE test_run_id = (SELECT MAX(test_run_id) FROM test_metadata)
    `);

    logger.info('✅ Test cleanup completed');
  } catch (error) {
    logger.error('❌ Test cleanup error:', error);
  }

  // Close database connection
  await pool.end();
  logger.info('🔌 Database connection closed');
});

// Handle unhandled promise rejections
process.on('unhandledRejection', (reason, promise) => {
  logger.error('Unhandled Rejection at:', promise, 'reason:', reason);
});
