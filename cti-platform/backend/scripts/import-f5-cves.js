#!/usr/bin/env node
/**
 * F5 BIG-IP CVE Import Script
 *
 * Imports F5 BIG-IP vulnerabilities from:
 * 1. F5 API (if configured)
 * 2. NVD (keyword search fallback)
 * 3. OSV.dev enrichment
 *
 * Usage:
 *   node scripts/import-f5-cves.js [options]
 *
 * Options:
 *   --year YYYY       Import CVEs from specific year (default: current year)
 *   --product NAME    Product name (big-ip, big-iq, nginx) (default: big-ip)
 *   --limit N         Max CVEs to import (default: 100)
 *   --force           Force re-import even if CVEs exist
 */

const F5BigIPService = require('../src/services/vendors/f5-bigip.service');
const { query } = require('../src/database/postgres');
const logger = require('../src/utils/logger');


async function importF5CVEs(options = {}) {
  const {
    year = new Date().getFullYear(),
    product = 'big-ip',
    limit = 100,
    force = false
  } = options;

  logger.info('╔═══════════════════════════════════════════════════╗');
  logger.info('║     F5 BIG-IP CVE Import                          ║');
  logger.info('╚═══════════════════════════════════════════════════╝');
  logger.info('');
  logger.info(`📋 Configuration:`);
  logger.info(`   - Product: ${product}`);
  logger.info(`   - Year: ${year}`);
  logger.info(`   - Limit: ${limit}`);
  logger.info(`   - Force re-import: ${force}`);
  logger.info('');

  const startTime = Date.now();
  const stats = {
    fetched: 0,
    inserted: 0,
    updated: 0,
    skipped: 0,
    errors: 0
  };

  try {
    // Step 1: Initialize F5 service
    logger.info('🔧 Initializing F5 BIG-IP service...');
    const f5Service = new F5BigIPService();
    const status = await f5Service.getStatus();

    logger.info(`✅ F5 Service Status:`);
    logger.info(`   - API Key Configured: ${status.apiKeyConfigured ? '✅ Yes' : '⚠️  No (using NVD fallback)'}`);
    logger.info(`   - Status: ${status.status}`);
    logger.info(`   - Fallback Mode: ${status.fallbackMode || 'None'}`);
    logger.info('');

    // Step 2: Fetch CVEs from F5
    logger.info(`🔍 Fetching F5 ${product} CVEs for ${year}...`);
    const cves = await f5Service.fetchCVEs({
      product,
      year,
      limit,
      severity: ['Critical', 'High', 'Medium'] // Include Medium for completeness
    });

    stats.fetched = cves.length;
    logger.info(`✅ Fetched ${cves.length} CVEs`);
    logger.info('');

    if (cves.length === 0) {
      logger.info('⚠️  No CVEs found. Exiting.');
      return stats;
    }

    // Step 3: Insert/Update CVEs in database
    logger.info('💾 Storing CVEs in database...');

    for (const cve of cves) {
      try {
        // Check if CVE already exists
        const existingResult = await query(
          'SELECT id, cvss_score FROM vulnerabilities WHERE cve_id = $1',
          [cve.cve_id]
        );

        const exists = existingResult.rows.length > 0;

        if (exists && !force) {
          stats.skipped++;
          logger.info(`   ⏭️  Skipped ${cve.cve_id} (already exists)`);
          continue;
        }

        // Prepare data
        const vulnerableProducts = cve.affected_products || [];
        const references = Array.isArray(cve.references)
          ? cve.references.map(ref => typeof ref === 'string' ? ref : ref.url).filter(Boolean)
          : [];

        // Extract CPE patterns
        const matchedCpes = [];
        if (cve.vulnerable_products) {
          // Look for CPE patterns in vulnerable_products
          cve.vulnerable_products.forEach(prod => {
            if (prod.includes('cpe:2.3')) {
              matchedCpes.push(prod);
            }
          });
        }
        // Add default F5 BIG-IP CPE
        matchedCpes.push('cpe:2.3:a:f5:big-ip:*:*:*:*:*:*:*:*');

        if (exists) {
          // Update existing CVE
          await query(
            `UPDATE vulnerabilities SET
              summary = $1,
              description = $2,
              cvss_score = $3,
              cvss_vector = $4,
              severity = $5,
              priority_score = $6,
              vulnerable_products = $7,
              matched_cpes = $8,
              references = $9,
              fleetdm_source = $10,
              fleetdm_synced_at = NOW(),
              modified_at = $11,
              updated_at = NOW()
            WHERE cve_id = $12`,
            [
              cve.summary || cve.description?.substring(0, 200),
              cve.description || cve.summary,
              cve.cvss_score || 0,
              cve.cvss_vector,
              cve.severity || 'UNKNOWN',
              cve.priority_score || (cve.cvss_score ? cve.cvss_score * 10 : 0),
              vulnerableProducts,
              matchedCpes,
              references,
              `f5_${product}`,
              cve.modified_at || cve.published_at || new Date(),
              cve.cve_id
            ]
          );
          stats.updated++;
          logger.info(`   ✏️  Updated ${cve.cve_id} (CVSS: ${cve.cvss_score})`);
        } else {
          // Insert new CVE
          await query(
            `INSERT INTO vulnerabilities (
              cve_id, summary, description,
              cvss_score, cvss_vector, severity,
              priority_score,
              vulnerable_products, matched_cpes,
              references,
              exploited_in_wild, cisa_kev,
              published_at, modified_at,
              fleetdm_source, fleetdm_synced_at,
              created_at, updated_at
            ) VALUES (
              $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, NOW(), NOW(), NOW()
            )`,
            [
              cve.cve_id,
              cve.summary || cve.description?.substring(0, 200),
              cve.description || cve.summary,
              cve.cvss_score || 0,
              cve.cvss_vector,
              cve.severity || 'UNKNOWN',
              cve.priority_score || (cve.cvss_score ? cve.cvss_score * 10 : 0),
              vulnerableProducts,
              matchedCpes,
              references,
              cve.exploited_in_wild || false,
              cve.cisa_kev || false,
              cve.published_at || new Date(),
              cve.modified_at || cve.published_at || new Date(),
              `f5_${product}`
            ]
          );
          stats.inserted++;
          logger.info(`   ✅ Inserted ${cve.cve_id} (CVSS: ${cve.cvss_score}, Severity: ${cve.severity})`);
        }
      } catch (error) {
        stats.errors++;
        logger.error(`   ❌ Error processing ${cve.cve_id}:`, error.message);
      }
    }

    logger.info('');
    logger.info('═══════════════════════════════════════════════════');
    logger.info('📊 Import Statistics');
    logger.info('═══════════════════════════════════════════════════');
    logger.info(`✅ Fetched:  ${stats.fetched}`);
    logger.info(`➕ Inserted: ${stats.inserted}`);
    logger.info(`✏️  Updated:  ${stats.updated}`);
    logger.info(`⏭️  Skipped:  ${stats.skipped}`);
    logger.info(`❌ Errors:   ${stats.errors}`);
    logger.info('');

    // Step 4: Query F5 statistics
    logger.info('📈 F5 Vulnerability Statistics:');
    const statsResult = await query('SELECT * FROM get_f5_vulnerability_stats()');
    if (statsResult.rows.length > 0) {
      const dbStats = statsResult.rows[0];
      logger.info(`   Total F5 Vulnerabilities: ${dbStats.total_vulnerabilities}`);
      logger.info(`   - Critical: ${dbStats.critical_count}`);
      logger.info(`   - High: ${dbStats.high_count}`);
      logger.info(`   - Medium: ${dbStats.medium_count}`);
      logger.info(`   - Low: ${dbStats.low_count}`);
      logger.info(`   Exploited in Wild: ${dbStats.exploited_count}`);
      logger.info(`   CISA KEV: ${dbStats.cisa_kev_count}`);
      logger.info(`   Recent (30 days): ${dbStats.recent_30_days}`);
      logger.info(`   Recent (7 days): ${dbStats.recent_7_days}`);
      logger.info(`   Average CVSS: ${dbStats.avg_cvss_score}`);
      logger.info(`   Max CVSS: ${dbStats.max_cvss_score}`);
    }
    logger.info('');

    const duration = ((Date.now() - startTime) / 1000).toFixed(2);
    logger.info(`⏱️  Duration: ${duration}s`);
    logger.info('');
    logger.info('✅ F5 BIG-IP CVE import completed successfully!');
    logger.info('');

    return stats;

  } catch (error) {
    logger.error('');
    logger.error('❌ Import failed with error:');
    logger.error(error);
    logger.error('');
    throw error;
  }
}

// CLI execution
if (require.main === module) {
  const args = process.argv.slice(2);
  const options = {};

  for (let i = 0; i < args.length; i++) {
    switch (args[i]) {
      case '--year':
        options.year = parseInt(args[++i]);
        break;
      case '--product':
        options.product = args[++i];
        break;
      case '--limit':
        options.limit = parseInt(args[++i]);
        break;
      case '--force':
        options.force = true;
        break;
      case '--help':
        logger.info('F5 BIG-IP CVE Import Script');
        logger.info('');
        logger.info('Usage: node scripts/import-f5-cves.js [options]');
        logger.info('');
        logger.info('Options:');
        logger.info('  --year YYYY       Import CVEs from specific year (default: current year)');
        logger.info('  --product NAME    Product name (big-ip, big-iq, nginx) (default: big-ip)');
        logger.info('  --limit N         Max CVEs to import (default: 100)');
        logger.info('  --force           Force re-import even if CVEs exist');
        logger.info('  --help            Show this help message');
        logger.info('');
        logger.info('Examples:');
        logger.info('  node scripts/import-f5-cves.js');
        logger.info('  node scripts/import-f5-cves.js --year 2024 --limit 200');
        logger.info('  node scripts/import-f5-cves.js --product big-iq --force');
        process.exit(0);
    }
  }

  importF5CVEs(options)
    .then(() => process.exit(0))
    .catch(error => {
      logger.error('Fatal error:', error);
      process.exit(1);
    });
}

module.exports = importF5CVEs;
