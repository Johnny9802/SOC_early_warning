#!/usr/bin/env node

/**
 * Seed Script: Populate Geographic Threats with Real Malicious IPs
 *
 * This script fetches real malicious IPs from AbuseIPDB and stores them
 * in the database for the Geographic Tab to display.
 *
 * Usage:
 *   node backend/scripts/seed-geographic-threats.js [limit]
 *
 * Example:
 *   node backend/scripts/seed-geographic-threats.js 100
 */

require('dotenv').config();
const AbuseIPDBService = require('../src/services/abuseipdb.service');
const { scanOps } = require('../src/database/postgres');
const logger = require('../src/utils/logger');


// Initialize services
const abuseIPDB = new AbuseIPDBService();

async function seedGeographicThreats(limit = 100) {
  logger.info('\n========================================');
  logger.info('🌍 GEOGRAPHIC THREATS SEEDING');
  logger.info('========================================\n');

  try {
    // Step 1: Fetch blacklist from AbuseIPDB
    logger.info(`📥 Fetching ${limit} malicious IPs from AbuseIPDB...`);
    const blacklist = await abuseIPDB.getBlacklist(90, limit);

    if (!blacklist || blacklist.length === 0) {
      logger.error('❌ No IPs returned from AbuseIPDB blacklist');
      logger.error('   Check your API key or network connection');
      process.exit(1);
    }

    logger.info(`✅ Retrieved ${blacklist.length} malicious IPs from AbuseIPDB\n`);

    // Step 2: Insert IPs into database
    let insertedCount = 0;
    let updatedCount = 0;
    let errorCount = 0;

    logger.info('💾 Inserting IPs into database...\n');

    for (const entry of blacklist) {
      try {
        // Get full details for this IP
        const ipDetails = await abuseIPDB.checkIP(entry.ipAddress);

        // Calculate confidence score based on abuse score and reports
        const confidenceScore = Math.min(
          100,
          (ipDetails.abuseConfidenceScore * 0.7) +
          (Math.min(ipDetails.totalReports, 100) * 0.3)
        );

        // Prepare scan data
        const scanData = {
          scan_type: 'ip',
          indicator: entry.ipAddress,
          malicious: ipDetails.abuseConfidenceScore >= 75,
          detection_count: ipDetails.totalReports,
          total_engines: 1, // AbuseIPDB as single source
          source: 'AbuseIPDB',
          confidence_score: Math.round(confidenceScore),
          geo_data: {
            country_code: ipDetails.countryCode,
            country_name: ipDetails.countryName,
            isp: ipDetails.isp,
            usage_type: ipDetails.usageType,
            domain: ipDetails.domain
          },
          vendor_results: {
            abuseIPDB: {
              abuse_confidence_score: ipDetails.abuseConfidenceScore,
              total_reports: ipDetails.totalReports,
              num_distinct_users: ipDetails.numDistinctUsers,
              last_reported_at: ipDetails.lastReportedAt,
              is_whitelisted: ipDetails.isWhitelisted
            }
          },
          full_result: {
            abuseIPDB: ipDetails,
            sources: ['AbuseIPDB']
          }
        };

        // Insert into database
        const result = await scanOps.create(scanData);

        if (result) {
          insertedCount++;
          logger.info(
            `  ✓ ${entry.ipAddress.padEnd(16)} | ` +
            `${ipDetails.countryCode.padEnd(4)} | ` +
            `Score: ${ipDetails.abuseConfidenceScore.toString().padStart(3)}% | ` +
            `Reports: ${ipDetails.totalReports.toString().padStart(4)} | ` +
            `${abuseIPDB.getThreatLevel(ipDetails.abuseConfidenceScore).toUpperCase()}`
          );
        }

        // Rate limiting - be respectful to AbuseIPDB API
        if (insertedCount % 10 === 0) {
          await new Promise(resolve => setTimeout(resolve, 1000));
        }

      } catch (error) {
        errorCount++;
        logger.error(`  ✗ ${entry.ipAddress}: ${error.message}`);
      }
    }

    // Step 3: Summary
    logger.info('\n========================================');
    logger.info('✅ SEEDING COMPLETE');
    logger.info('========================================\n');
    logger.info(`📊 Statistics:`);
    logger.info(`   - Total IPs processed: ${blacklist.length}`);
    logger.info(`   - Successfully inserted: ${insertedCount}`);
    logger.info(`   - Updated existing: ${updatedCount}`);
    logger.info(`   - Errors: ${errorCount}`);
    logger.info(`   - Success rate: ${((insertedCount / blacklist.length) * 100).toFixed(1)}%`);
    logger.info('\n🌍 Geographic Tab is now ready with real threat data!');
    logger.info('   Navigate to http://localhost:3000 and click "Geographic" tab\n');

  } catch (error) {
    logger.error('\n❌ SEEDING FAILED:', error.message);
    logger.error(error.stack);
    process.exit(1);
  }
}

// Run the seeding
const limit = parseInt(process.argv[2]) || 100;

if (limit > 10000) {
  logger.error('❌ Limit too high. Maximum 10,000 IPs allowed per run.');
  process.exit(1);
}

seedGeographicThreats(limit)
  .then(() => {
    logger.info('✅ Script completed successfully');
    process.exit(0);
  })
  .catch((error) => {
    logger.error('❌ Script failed:', error.message);
    process.exit(1);
  });
