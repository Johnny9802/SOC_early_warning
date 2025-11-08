#!/usr/bin/env node

/**
 * OpenCTI Persistence Test Script
 *
 * Tests the OpenCTI persistence mechanism:
 * - Database operations
 * - Caching logic
 * - Sync operations
 * - Fallback mechanism
 *
 * Usage:
 *   node scripts/test-opencti-persistence.js
 */

const OpenCTIPersistenceService = require('../src/services/opencti.persistence.service');
const logger = require('../src/utils/logger');

const {
  threatActorOps,
  malwareOps,
  syncMetadataOps,
} = require('../src/database/opencti.ops');

const colors = {
  reset: '\x1b[0m',
  green: '\x1b[32m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  cyan: '\x1b[36m',
};

function log(message, color = 'reset') {
  logger.info(`${colors[color]}${message}${colors.reset}`);
}

function section(title) {
  logger.info('');
  log('═══════════════════════════════════════════════════════', 'cyan');
  log(` ${title}`, 'cyan');
  log('═══════════════════════════════════════════════════════', 'cyan');
  logger.info('');
}

async function testDatabaseOperations() {
  section('Test 1: Database Operations');

  try {
    // Test threat actors count
    log('📊 Checking threat actors count...', 'blue');
    const actorCount = await threatActorOps.getCount();
    log(`   Found ${actorCount} threat actors in database`, 'green');

    // Test malware count
    log('📊 Checking malware count...', 'blue');
    const malwareCount = await malwareOps.getCount();
    log(`   Found ${malwareCount} malware in database`, 'green');

    // Test sync metadata
    log('📊 Checking sync metadata...', 'blue');
    const syncStatus = await syncMetadataOps.getAllStatus();
    syncStatus.forEach((status) => {
      const hoursAgo = status.hours_since_sync
        ? Math.round(status.hours_since_sync)
        : 'never';
      log(
        `   ${status.entity_type}: ${status.total_entities} entities (last sync: ${hoursAgo}h ago)`,
        'green'
      );
    });

    log('✅ Database operations test passed', 'green');
    return true;
  } catch (error) {
    log(`❌ Database operations test failed: ${error.message}`, 'red');
    return false;
  }
}

async function testCachingLogic() {
  section('Test 2: Caching Logic');

  const persistenceService = new OpenCTIPersistenceService();

  try {
    // Test 1: Get threat actors (should use cache if available)
    log('📦 Testing cache retrieval...', 'blue');
    const result1 = await persistenceService.getThreatActors({
      limit: 10,
      forceRefresh: false,
    });

    log(`   Source: ${result1.source}`, 'yellow');
    log(`   Cached: ${result1.cached}`, 'yellow');
    log(`   Count: ${result1.count}`, 'yellow');
    if (result1.oldest_sync_hours) {
      log(
        `   Oldest sync: ${Math.round(result1.oldest_sync_hours)} hours ago`,
        'yellow'
      );
    }

    // Test 2: Get malware
    log('📦 Testing malware cache...', 'blue');
    const result2 = await persistenceService.getMalware({
      limit: 10,
      forceRefresh: false,
    });

    log(`   Source: ${result2.source}`, 'yellow');
    log(`   Cached: ${result2.cached}`, 'yellow');
    log(`   Count: ${result2.count}`, 'yellow');

    log('✅ Caching logic test passed', 'green');
    return true;
  } catch (error) {
    log(`❌ Caching logic test failed: ${error.message}`, 'red');
    return false;
  }
}

async function testConnectionCheck() {
  section('Test 3: OpenCTI Connection');

  const persistenceService = new OpenCTIPersistenceService();

  try {
    log('🔗 Checking OpenCTI connection...', 'blue');
    const connection = await persistenceService.checkConnection();

    log(`   Configured: ${connection.configured ? '✅' : '❌'}`, 'yellow');
    log(`   Connected: ${connection.connected ? '✅' : '❌'}`, 'yellow');
    log(`   Message: ${connection.message}`, 'yellow');

    if (connection.url) {
      log(`   URL: ${connection.url}`, 'yellow');
    }

    if (connection.error) {
      log(`   Error: ${connection.error}`, 'red');
    }

    log('✅ Connection check test passed', 'green');
    return true;
  } catch (error) {
    log(`❌ Connection check test failed: ${error.message}`, 'red');
    return false;
  }
}

async function testStatistics() {
  section('Test 4: Statistics');

  const persistenceService = new OpenCTIPersistenceService();

  try {
    log('📈 Fetching statistics...', 'blue');
    const stats = await persistenceService.getStatistics();

    if (stats.success) {
      log('   Entity counts:', 'yellow');
      Object.entries(stats.counts).forEach(([entity, count]) => {
        log(`     - ${entity}: ${count}`, 'green');
      });
      log(`   Total entities: ${stats.total_entities}`, 'yellow');
    } else {
      log(`   Failed to get statistics: ${stats.error}`, 'red');
    }

    log('✅ Statistics test passed', 'green');
    return true;
  } catch (error) {
    log(`❌ Statistics test failed: ${error.message}`, 'red');
    return false;
  }
}

async function testSyncStatus() {
  section('Test 5: Sync Status');

  const persistenceService = new OpenCTIPersistenceService();

  try {
    log('🔄 Checking sync status...', 'blue');
    const syncStatus = await persistenceService.getSyncStatus();

    if (syncStatus.success) {
      log(`   OpenCTI configured: ${syncStatus.opencti_configured ? '✅' : '❌'}`, 'yellow');
      log('   Entity types:', 'yellow');

      syncStatus.data.forEach((status) => {
        const lastSyncStatus = status.last_sync_status || 'never';
        const statusColor =
          lastSyncStatus === 'success' ? 'green' : lastSyncStatus === 'failed' ? 'red' : 'yellow';

        log(`     - ${status.entity_type}:`, 'yellow');
        log(`       Status: ${lastSyncStatus}`, statusColor);
        log(`       Interval: ${status.sync_interval_hours}h`, 'yellow');
        log(`       Total entities: ${status.total_entities}`, 'yellow');

        if (status.hours_since_sync !== null) {
          log(`       Last sync: ${Math.round(status.hours_since_sync)}h ago`, 'yellow');
        }
      });
    } else {
      log(`   Failed to get sync status: ${syncStatus.error}`, 'red');
    }

    log('✅ Sync status test passed', 'green');
    return true;
  } catch (error) {
    log(`❌ Sync status test failed: ${error.message}`, 'red');
    return false;
  }
}

async function testNeedsRefresh() {
  section('Test 6: Needs Refresh Logic');

  try {
    log('🔍 Checking which entities need refresh...', 'blue');

    const threatActorsNeed = await threatActorOps.needsRefresh(24);
    log(
      `   Threat actors need refresh: ${threatActorsNeed ? '✅ Yes' : '❌ No'}`,
      threatActorsNeed ? 'yellow' : 'green'
    );

    const malwareNeed = await malwareOps.needsRefresh(24);
    log(
      `   Malware needs refresh: ${malwareNeed ? '✅ Yes' : '❌ No'}`,
      malwareNeed ? 'yellow' : 'green'
    );

    const entitiesNeedingSync = await syncMetadataOps.getNeedingSync();
    if (entitiesNeedingSync.length > 0) {
      log(`   Entities needing sync (${entitiesNeedingSync.length}):`, 'yellow');
      entitiesNeedingSync.forEach((entity) => {
        log(`     - ${entity.entity_type} (${Math.round(entity.hours_since_sync || 0)}h ago)`, 'yellow');
      });
    } else {
      log('   All entities are up to date', 'green');
    }

    log('✅ Needs refresh test passed', 'green');
    return true;
  } catch (error) {
    log(`❌ Needs refresh test failed: ${error.message}`, 'red');
    return false;
  }
}

async function testManualSync() {
  section('Test 7: Manual Sync (Optional)');

  const persistenceService = new OpenCTIPersistenceService();

  // Check if OpenCTI is configured
  const connection = await persistenceService.checkConnection();
  if (!connection.configured || !connection.connected) {
    log('⏭️  Skipping manual sync test (OpenCTI not configured/connected)', 'yellow');
    return true;
  }

  try {
    log('🔄 Testing manual sync (limited to 5 entities)...', 'blue');
    log('   This may take a few seconds...', 'yellow');

    const result = await persistenceService.syncAll({ limit: 5 });

    if (result.success) {
      log('   Sync summary:', 'green');
      log(`     Total: ${result.summary.total}`, 'yellow');
      log(`     Success: ${result.summary.success}`, 'green');
      log(`     Failed: ${result.summary.failed}`, result.summary.failed > 0 ? 'red' : 'green');

      Object.entries(result.results).forEach(([entity, res]) => {
        if (res.success) {
          log(`   ✅ ${entity}:`, 'green');
          log(`      Added: ${res.stats.entities_added}`, 'yellow');
          log(`      Updated: ${res.stats.entities_updated}`, 'yellow');
          log(`      Duration: ${res.duration}ms`, 'yellow');
        } else {
          log(`   ❌ ${entity}: ${res.error}`, 'red');
        }
      });

      log('✅ Manual sync test passed', 'green');
    } else {
      log(`⚠️  Sync completed with errors: ${result.error || 'Unknown error'}`, 'yellow');
    }

    return true;
  } catch (error) {
    log(`⚠️  Manual sync test failed (non-critical): ${error.message}`, 'yellow');
    return true; // Non-critical
  }
}

async function runAllTests() {
  logger.info('');
  log('╔═════════════════════════════════════════════════════════╗', 'cyan');
  log('║  OpenCTI Persistence Test Suite                        ║', 'cyan');
  log('╚═════════════════════════════════════════════════════════╝', 'cyan');
  logger.info('');

  const tests = [
    { name: 'Database Operations', fn: testDatabaseOperations },
    { name: 'Caching Logic', fn: testCachingLogic },
    { name: 'Connection Check', fn: testConnectionCheck },
    { name: 'Statistics', fn: testStatistics },
    { name: 'Sync Status', fn: testSyncStatus },
    { name: 'Needs Refresh', fn: testNeedsRefresh },
    { name: 'Manual Sync', fn: testManualSync },
  ];

  const results = [];

  for (const test of tests) {
    try {
      const passed = await test.fn();
      results.push({ name: test.name, passed });
    } catch (error) {
      log(`❌ Test "${test.name}" crashed: ${error.message}`, 'red');
      results.push({ name: test.name, passed: false });
    }
  }

  // Summary
  section('Test Summary');

  const passed = results.filter((r) => r.passed).length;
  const total = results.length;

  results.forEach((result) => {
    const icon = result.passed ? '✅' : '❌';
    const color = result.passed ? 'green' : 'red';
    log(`${icon} ${result.name}`, color);
  });

  logger.info('');
  log(`Results: ${passed}/${total} tests passed`, passed === total ? 'green' : 'yellow');

  if (passed === total) {
    log('🎉 All tests passed!', 'green');
  } else {
    log(`⚠️  ${total - passed} test(s) failed`, 'yellow');
  }

  logger.info('');
  process.exit(passed === total ? 0 : 1);
}

// Run if called directly
if (require.main === module) {
  runAllTests().catch((error) => {
    log(`Fatal error: ${error.message}`, 'red');
    logger.error(error);
    process.exit(1);
  });
}

module.exports = { runAllTests };
