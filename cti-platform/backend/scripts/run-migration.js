#!/usr/bin/env node

/**
 * Database Migration Runner
 *
 * Runs SQL migration files against the CTI Platform database using the pg library.
 *
 * Usage:
 *   node scripts/run-migration.js database/migrations/014_user_authentication.sql
 */

const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');
require('dotenv').config();

// Get migration file from command line
const migrationFile = process.argv[2];

if (!migrationFile) {
  console.error('❌ Usage: node scripts/run-migration.js <migration-file>');
  console.error('   Example: node scripts/run-migration.js database/migrations/014_user_authentication.sql');
  process.exit(1);
}

// Resolve file path
const migrationPath = path.resolve(__dirname, '..', migrationFile);

if (!fs.existsSync(migrationPath)) {
  console.error(`❌ Migration file not found: ${migrationPath}`);
  process.exit(1);
}

// Create PostgreSQL connection pool
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 1,
  connectionTimeoutMillis: 10000
});

async function runMigration() {
  const client = await pool.connect();

  try {
    console.log(`🚀 Running migration: ${path.basename(migrationFile)}`);
    console.log(`📦 Database: ${process.env.POSTGRES_DB || 'cti_platform'}`);
    console.log('');

    // Read SQL file
    const sql = fs.readFileSync(migrationPath, 'utf8');

    // Begin transaction
    await client.query('BEGIN');

    console.log('📝 Executing SQL...');

    // Execute migration
    const startTime = Date.now();
    await client.query(sql);
    const duration = Date.now() - startTime;

    // Commit transaction
    await client.query('COMMIT');

    console.log('');
    console.log(`✅ Migration completed successfully in ${duration}ms!`);
    console.log('');

    // Verify users table was created
    const result = await client.query(`
      SELECT COUNT(*) as user_count FROM users;
    `);

    console.log(`👥 Users table created with ${result.rows[0].user_count} user(s)`);

    // Show default admin user
    const adminResult = await client.query(`
      SELECT username, email, role, is_active, created_at
      FROM users
      WHERE username = 'admin';
    `);

    if (adminResult.rows.length > 0) {
      const admin = adminResult.rows[0];
      console.log('');
      console.log('🔑 Default admin user:');
      console.log(`   Username: ${admin.username}`);
      console.log(`   Email: ${admin.email}`);
      console.log(`   Role: ${admin.role}`);
      console.log(`   Password: ChangeMe123!`);
      console.log(`   Active: ${admin.is_active}`);
      console.log(`   Created: ${admin.created_at}`);
    }

    process.exit(0);
  } catch (error) {
    // Rollback on error
    try {
      await client.query('ROLLBACK');
    } catch (rollbackError) {
      console.error('❌ Rollback failed:', rollbackError.message);
    }

    console.error('');
    console.error('❌ Migration failed!');
    console.error('');
    console.error('Error:', error.message);

    if (process.env.NODE_ENV === 'development') {
      console.error('');
      console.error('Stack trace:');
      console.error(error.stack);
    }

    process.exit(1);
  } finally {
    client.release();
    await pool.end();
  }
}

// Run migration
runMigration().catch((error) => {
  console.error('❌ Fatal error:', error.message);
  process.exit(1);
});
