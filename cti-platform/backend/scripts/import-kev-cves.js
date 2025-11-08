#!/usr/bin/env node

/**
 * Import CVEs from CISA KEV that are missing from our database
 * This script fetches all CVEs in the CISA KEV catalog and imports them
 * using CVEFeed.io API as a fallback when NVD doesn't have them
 */

const axios = require('axios');
const { pool, vulnerabilityOps } = require('../src/database/postgres');
const logger = require('../src/utils/logger');


const CISA_KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const CVEFEED_API = 'https://www.cve-search.org/api/cve';

async function importKEVCVEs() {
  logger.info('🚀 Starting CISA KEV CVE import...\n');

  try {
    // 1. Fetch CISA KEV catalog
    logger.info('📥 Fetching CISA KEV catalog...');
    const kevResponse = await axios.get(CISA_KEV_URL, { timeout: 30000 });
    const kevCatalog = kevResponse.data;
    const totalKEVs = kevCatalog.vulnerabilities.length;
    logger.info(`✅ Found ${totalKEVs} CVEs in CISA KEV catalog\n`);

    // 2. Check which KEVs are missing from our database
    logger.info('🔍 Checking which CVEs are missing from database...');
    const missingCVEs = [];

    for (const kev of kevCatalog.vulnerabilities) {
      const existing = await pool.query(
        'SELECT cve_id FROM vulnerabilities WHERE cve_id = $1',
        [kev.cveID]
      );

      if (existing.rows.length === 0) {
        missingCVEs.push(kev);
      }
    }

    logger.info(`❌ Missing ${missingCVEs.length} CVEs from database`);
    logger.info(`✅ Already have ${totalKEVs - missingCVEs.length} CVEs\n`);

    if (missingCVEs.length === 0) {
      logger.info('🎉 All CISA KEV CVEs are already in the database!');
      return;
    }

    // 3. Import missing CVEs using CVEFeed.io API
    logger.info(`🌊 Importing ${missingCVEs.length} missing CVEs...\n`);

    let imported = 0;
    let failed = 0;

    for (let i = 0; i < missingCVEs.length; i++) {
      const kev = missingCVEs[i];
      const cveId = kev.cveID;

      try {
        logger.info(`[${i + 1}/${missingCVEs.length}] Importing ${cveId}...`);

        // Fetch from CVEFeed.io
        const cveResponse = await axios.get(`${CVEFEED_API}/${cveId}`, {
          timeout: 10000
        });
        const cveData = cveResponse.data;

        // Map CVEFeed data to our schema
        const vulnerabilityData = {
          cve_id: cveId,
          summary: kev.shortDescription || cveData.summary || '',
          description: cveData.summary || kev.shortDescription || '',
          cvss_score: cveData.cvss || null,
          cvss_vector: cveData.cvss_vector || null,
          severity: mapCVSSToseverity(cveData.cvss),
          cisa_kev: true, // Mark as CISA KEV
          exploited_in_wild: true,
          published_at: kev.dateAdded || cveData.Published || new Date().toISOString(),
          modified_at: cveData.Modified || new Date().toISOString(),
          source: 'CVEFeed.io + CISA KEV',
          priority_score: 100, // Maximum priority for KEV
          vendor: extractVendor(kev.vendorProject),
          product: kev.product || null,
          references: JSON.stringify([
            kev.notes,
            `https://nvd.nist.gov/vuln/detail/${cveId}`,
            `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cveId}`
          ].filter(Boolean))
        };

        // Insert into database
        await vulnerabilityOps.upsert(vulnerabilityData);

        logger.info(`  ✅ Imported ${cveId} (CVSS: ${cveData.cvss || 'N/A'})`);
        imported++;

        // Rate limiting: wait 1 second between requests
        if (i < missingCVEs.length - 1) {
          await new Promise(resolve => setTimeout(resolve, 1000));
        }

      } catch (error) {
        logger.error(`  ❌ Failed to import ${cveId}: ${error.message}`);

        // Try to import with KEV data only (minimal data)
        try {
          const minimalData = {
            cve_id: cveId,
            summary: kev.shortDescription,
            description: kev.vulnerabilityName,
            cisa_kev: true,
            exploited_in_wild: true,
            published_at: kev.dateAdded,
            source: 'CISA KEV (minimal)',
            priority_score: 100,
            vendor: kev.vendorProject,
            product: kev.product,
            references: JSON.stringify([kev.notes])
          };

          await vulnerabilityOps.upsert(minimalData);
          logger.info(`  ⚠️ Imported ${cveId} with KEV data only (no CVSS)`);
          imported++;
        } catch (minimalError) {
          logger.error(`  ❌ Complete failure for ${cveId}: ${minimalError.message}`);
          failed++;
        }
      }
    }

    logger.info('\n' + '='.repeat(60));
    logger.info('📊 Import Complete!');
    logger.info('='.repeat(60));
    logger.info(`✅ Successfully imported: ${imported} CVEs`);
    logger.info(`❌ Failed to import: ${failed} CVEs`);
    logger.info(`📈 Success rate: ${((imported / missingCVEs.length) * 100).toFixed(1)}%`);
    logger.info('='.repeat(60) + '\n');

  } catch (error) {
    logger.error('❌ Fatal error:', error.message);
    process.exit(1);
  } finally {
    await pool.end();
  }
}

/**
 * Map CVSS score to severity level
 */
function mapCVSSToseverity(cvss) {
  if (!cvss) return 'unknown';
  if (cvss >= 9.0) return 'critical';
  if (cvss >= 7.0) return 'high';
  if (cvss >= 4.0) return 'medium';
  return 'low';
}

/**
 * Extract vendor name from vendor project string
 */
function extractVendor(vendorProject) {
  if (!vendorProject) return null;

  // Common patterns
  const cleanVendor = vendorProject
    .toLowerCase()
    .replace(/\s+inc\.?$/i, '')
    .replace(/\s+corp\.?$/i, '')
    .replace(/\s+ltd\.?$/i, '')
    .replace(/\s+llc\.?$/i, '')
    .trim();

  return cleanVendor.charAt(0).toUpperCase() + cleanVendor.slice(1);
}

// Run the import
importKEVCVEs().catch(error => {
  logger.error('Unhandled error:', error);
  process.exit(1);
});
