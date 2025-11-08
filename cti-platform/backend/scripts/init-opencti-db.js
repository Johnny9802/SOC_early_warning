#!/usr/bin/env node

/**
 * OpenCTI Database Initialization Script
 *
 * Initializes the database with OpenCTI persistence schema
 * and performs initial sync if OpenCTI is configured.
 *
 * Usage:
 *   node scripts/init-opencti-db.js [--sync] [--force]
 *
 * Options:
 *   --sync    Perform initial sync after schema creation
 *   --force   Drop and recreate tables (WARNING: data loss)
 */

const { Pool } = require('pg');
const fs = require('fs');
const path = require('path');
const logger = require('../src/utils/logger');

require('dotenv').config();

const config = require('../src/config/config');

async function main() {
  const args = process.argv.slice(2);
  const shouldSync = args.includes('--sync');
  const force = args.includes('--force');

  logger.info('========================================');
  logger.info('OpenCTI Database Initialization');
  logger.info('========================================');
  logger.info('');

  // Connect to database
  const pool = new Pool({
    connectionString: config.database.url,
  });

  try {
    logger.info('📊 Connecting to PostgreSQL...');
    await pool.query('SELECT NOW()');
    logger.info('✅ Connected to database');
    logger.info('');

    // Check if tables exist
    const tablesCheck = await pool.query(`
      SELECT table_name
      FROM information_schema.tables
      WHERE table_name LIKE 'opencti_%'
        AND table_schema = 'public'
    `);

    if (tablesCheck.rows.length > 0 && !force) {
      logger.info('⚠️  OpenCTI tables already exist:');
      tablesCheck.rows.forEach((row) => {
        logger.info(`   - ${row.table_name}`);
      });
      logger.info('');
      logger.info('Use --force to drop and recreate (WARNING: data loss)');
      logger.info('');
    } else {
      if (force && tablesCheck.rows.length > 0) {
        logger.info('🗑️  Dropping existing tables (--force)...');
        await pool.query(`
          DROP TABLE IF EXISTS opencti_indicators CASCADE;
          DROP TABLE IF EXISTS opencti_reports CASCADE;
          DROP TABLE IF EXISTS opencti_relationships CASCADE;
          DROP TABLE IF EXISTS opencti_attack_patterns CASCADE;
          DROP TABLE IF EXISTS opencti_sync_metadata CASCADE;
        `);
        logger.info('✅ Dropped existing tables');
        logger.info('');
      }

      // Run migration
      logger.info('🔨 Running OpenCTI persistence migration...');
      const migrationPath = path.join(
        __dirname,
        '..',
        'database',
        'migrations',
        'init_opencti_persistence.sql'
      );

      const migrationSQL = fs.readFileSync(migrationPath, 'utf8');
      await pool.query(migrationSQL);
      logger.info('✅ Migration completed successfully');
      logger.info('');
    }

    // Verify installation
    logger.info('🔍 Verifying installation...');
    const verifyTables = await pool.query(`
      SELECT table_name
      FROM information_schema.tables
      WHERE table_name LIKE 'opencti_%'
        AND table_schema = 'public'
      ORDER BY table_name
    `);

    logger.info('✅ Found tables:');
    verifyTables.rows.forEach((row) => {
      logger.info(`   ✓ ${row.table_name}`);
    });
    logger.info('');

    // Check sync metadata
    const syncMetadata = await pool.query(
      'SELECT entity_type, sync_interval_hours, enabled FROM opencti_sync_metadata ORDER BY entity_type'
    );

    logger.info('📋 Sync metadata:');
    syncMetadata.rows.forEach((row) => {
      const status = row.enabled ? '✓' : '✗';
      logger.info(
        `   ${status} ${row.entity_type.padEnd(20)} (refresh: ${row.sync_interval_hours}h)`
      );
    });
    logger.info('');

    // Check OpenCTI configuration
    logger.info('🔗 Checking OpenCTI configuration...');
    const openctiUrl = process.env.OPENCTI_URL || config.apis?.openCTI?.url;
    const openctiToken = process.env.OPENCTI_TOKEN || config.apis?.openCTI?.token;

    if (openctiUrl && openctiToken && openctiToken !== 'your_opencti_token_here') {
      logger.info(`   URL: ${openctiUrl}`);
      logger.info(`   Token: ${openctiToken.substring(0, 10)}...`);
      logger.info('   Status: ✅ Configured');
      logger.info('');

      if (shouldSync) {
        logger.info('🔄 Starting initial sync...');
        logger.info('');

        // Import and run sync
        const OpenCTIPersistenceService = require('../src/services/opencti.persistence.service');
        const persistenceService = new OpenCTIPersistenceService();

        try {
          const result = await persistenceService.syncAll({ limit: 100 });

          logger.info('');
          logger.info('📊 Sync Results:');
          logger.info('   Total entity types:', result.summary.total);
          logger.info('   Successful:', result.summary.success);
          logger.info('   Failed:', result.summary.failed);
          logger.info('');

          if (result.results.threat_actors?.success) {
            logger.info('   ✓ Threat Actors:', result.results.threat_actors.stats.entities_added + result.results.threat_actors.stats.entities_updated);
          }

          if (result.results.malware?.success) {
            logger.info('   ✓ Malware:', result.results.malware.stats.entities_added + result.results.malware.stats.entities_updated);
          }

          logger.info('');
          logger.info('✅ Initial sync completed');
        } catch (error) {
          logger.error('❌ Sync failed:', error.message);
          logger.info('   You can sync manually later using:');
          logger.info('   curl -X POST http://localhost:3001/api/opencti/sync/all');
        }
      } else {
        logger.info('💡 To perform initial sync, run:');
        logger.info('   node scripts/init-opencti-db.js --sync');
        logger.info('   OR');
        logger.info('   curl -X POST http://localhost:3001/api/opencti/sync/all');
      }
    } else {
      logger.info('   Status: ⚠️  Not configured');
      logger.info('');
      logger.info('   To configure OpenCTI, add to .env:');
      logger.info('   OPENCTI_URL=http://localhost:8080');
      logger.info('   OPENCTI_TOKEN=your_api_token');
    }

    logger.info('');
    logger.info('========================================');
    logger.info('✅ OpenCTI Database Initialization Complete');
    logger.info('========================================');
    logger.info('');
    logger.info('Next steps:');
    logger.info('1. Start backend: npm run dev');
    logger.info('2. Check status: curl http://localhost:3001/api/opencti/status');
    logger.info('3. View docs: OPENCTI_PERSISTENCE_DOCUMENTATION.md');
    logger.info('');

  } catch (error) {
    logger.error('');
    logger.error('❌ Error during initialization:');
    logger.error(error);
    logger.error('');
    process.exit(1);
  } finally {
    await pool.end();
  }
}

// Run if called directly
if (require.main === module) {
  main().catch((error) => {
    logger.error('Fatal error:', error);
    process.exit(1);
  });
}

module.exports = { main };
