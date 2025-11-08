const axios = require('axios');
const { Pool } = require('pg');
const logger = require('./src/utils/logger');

const pool = new Pool({
  host: process.env.POSTGRES_HOST || 'localhost',
  port: process.env.POSTGRES_PORT || 5432,
  database: process.env.POSTGRES_DB || 'cti_platform',
  user: process.env.POSTGRES_USER || 'cti_user',
  password: process.env.POSTGRES_PASSWORD || 'cti_password_dev',
});

const EPSS_API_URL = 'https://api.first.org/data/v1/epss';
const BATCH_SIZE = 30; // Max allowed by FIRST.org API
const DELAY_BETWEEN_BATCHES = 1000; // 1 second

async function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function fetchEPSSScores(cveIds) {
  try {
    logger.info(`Fetching EPSS scores for ${cveIds.length} CVEs`);
    const response = await axios.get(EPSS_API_URL, {
      params: {
        cve: cveIds.join(','),
      },
      timeout: 15000,
    });

    if (response.data && response.data.data) {
      return response.data.data;
    }
    return [];
  } catch (error) {
    logger.error(`Error fetching EPSS: ${error.message}`, { error: error.stack });
    return [];
  }
}

async function updateCVEWithEPSS(cveId, epssScore, epssPercentile) {
  const query = `
    UPDATE vulnerabilities
    SET
      epss_score = $1,
      epss_percentile = $2,
      updated_at = NOW()
    WHERE cve_id = $3
    RETURNING cve_id, epss_score, epss_percentile;
  `;

  try {
    const result = await pool.query(query, [epssScore, epssPercentile, cveId]);
    return result.rows[0];
  } catch (error) {
    logger.error(`Error updating ${cveId}: ${error.message}`, { cveId, error: error.stack });
    return null;
  }
}

async function calculatePriorityScore(cveId) {
  // Fetch CVE data
  const query = `
    SELECT
      cve_id,
      cvss_score,
      epss_score,
      severity,
      exploit_available,
      in_kev
    FROM vulnerabilities
    WHERE cve_id = $1;
  `;

  try {
    const result = await pool.query(query, [cveId]);
    if (result.rows.length === 0) {
      return null;
    }

    const cve = result.rows[0];

    // Priority score calculation (0-100)
    let score = 0;

    // CVSS Score contribution (0-30 points)
    const cvssScore = parseFloat(cve.cvss_score) || 0;
    score += (cvssScore / 10) * 30;

    // EPSS contribution (0-25 points)
    const epssScore = parseFloat(cve.epss_score) || 0;
    score += epssScore * 100 * 0.25;

    // Exploit availability (0-15 points)
    if (cve.exploit_available === true) {
      score += 15;
    }

    // KEV status (0-20 points)
    if (cve.in_kev === true) {
      score += 20;
    }

    // Asset exposure (0-10 points) - default to 5 for now
    score += 5;

    // Cap at 100
    score = Math.min(Math.round(score), 100);

    // Update priority score
    const updateQuery = `
      UPDATE vulnerabilities
      SET
        priority_score = $1,
        updated_at = NOW()
      WHERE cve_id = $2
      RETURNING cve_id, priority_score;
    `;

    const updateResult = await pool.query(updateQuery, [score, cveId]);
    return updateResult.rows[0];
  } catch (error) {
    logger.error(`Error calculating priority for ${cveId}: ${error.message}`, { cveId, error: error.stack });
    return null;
  }
}

async function enrichCVEs(limit = 300) {
  logger.info('=== Starting CVE Enrichment Process ===');

  // Get HIGH and CRITICAL CVEs without EPSS
  const query = `
    SELECT cve_id
    FROM vulnerabilities
    WHERE severity IN ('high', 'critical')
      AND epss_score IS NULL
    ORDER BY published_at DESC
    LIMIT $1;
  `;

  try {
    const result = await pool.query(query, [limit]);
    const cves = result.rows.map(row => row.cve_id);

    logger.info(`Found ${cves.length} HIGH/CRITICAL CVEs without EPSS scores`);

    if (cves.length === 0) {
      logger.info('No CVEs to enrich. Exiting.');
      return;
    }

    let enrichedCount = 0;
    let batchNumber = 0;

    // Process in batches
    for (let i = 0; i < cves.length; i += BATCH_SIZE) {
      batchNumber++;
      const batch = cves.slice(i, i + BATCH_SIZE);

      logger.info(`[Batch ${batchNumber}/${Math.ceil(cves.length / BATCH_SIZE)}] Processing ${batch.length} CVEs`);

      // Fetch EPSS scores
      const epssData = await fetchEPSSScores(batch);

      // Update database
      for (const epssEntry of epssData) {
        const epssScore = parseFloat(epssEntry.epss);
        const epssPercentile = parseFloat(epssEntry.percentile);

        const updated = await updateCVEWithEPSS(
          epssEntry.cve,
          epssScore,
          epssPercentile
        );

        if (updated) {
          enrichedCount++;
          logger.info(`✓ ${epssEntry.cve}: EPSS=${(epssScore * 100).toFixed(3)}%, Percentile=${epssPercentile.toFixed(2)}%`);

          // Calculate priority score
          const priorityResult = await calculatePriorityScore(epssEntry.cve);
          if (priorityResult) {
            logger.info(`Priority Score for ${epssEntry.cve}: ${priorityResult.priority_score}`);
          }
        }
      }

      // CVEs not found in EPSS (too new or not scored)
      const foundCVEs = epssData.map(e => e.cve);
      const notFound = batch.filter(cve => !foundCVEs.includes(cve));
      if (notFound.length > 0) {
        logger.info(`${notFound.length} CVEs not found in EPSS database (too new)`);
      }

      // Rate limiting
      if (i + BATCH_SIZE < cves.length) {
        logger.debug(`Waiting ${DELAY_BETWEEN_BATCHES}ms before next batch`);
        await sleep(DELAY_BETWEEN_BATCHES);
      }
    }

    logger.info('=== Enrichment Complete ===');
    logger.info(`Total CVEs enriched: ${enrichedCount}/${cves.length}`);
    logger.info(`Success rate: ${((enrichedCount / cves.length) * 100).toFixed(1)}%`);

  } catch (error) {
    logger.error('Error during enrichment', { error: error.stack });
  } finally {
    await pool.end();
  }
}

// Parse command line arguments
const limit = parseInt(process.argv[2]) || 300;

logger.info(`Starting enrichment for up to ${limit} CVEs`);
enrichCVEs(limit);
