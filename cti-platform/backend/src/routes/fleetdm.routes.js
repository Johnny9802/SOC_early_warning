/**
 * FleetDM/NVD/OSV Vulnerability API Routes
 *
 * Endpoints:
 * - GET /v1/cve - Query CVEs by vendor/product/version (uses CPE match)
 * - POST /v1/sbom/ingest - Upload and analyze SBOM files (SPDX/CycloneDX)
 * - GET /v1/osv - Query OSV.dev package vulnerabilities
 * - GET /v1/sync/status - Get FleetDM sync status
 * - POST /v1/sync/trigger - Manually trigger sync
 */

const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const multer = require('multer');
const { query } = require('../database/postgres');

// Import services
const fleetdmHourly = require('../services/fleetdm-hourly.service');
const fleetdmDaily = require('../services/fleetdm-daily.service');
const nvdCPEMatch = require('../services/nvd-cpe-match.service');
const osvEnricher = require('../services/osv-enricher.service');

// Configure multer for SBOM file uploads
const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 10 * 1024 * 1024 // 10MB max
  },
  fileFilter: (req, file, cb) => {
    if (file.mimetype === 'application/json' || file.originalname.endsWith('.json')) {
      cb(null, true);
    } else {
      cb(new Error('Only JSON files are allowed'));
    }
  }
});

/**
 * GET /v1/cve
 * Query CVEs by vendor/product/version using CPE matching
 *
 * Query params:
 * - vendor (required): Vendor name
 * - product (required): Product name
 * - version (optional): Specific version
 * - limit (optional): Max results (default: 50)
 */
router.get('/v1/cve', async (req, res) => {
  try {
    const { vendor, product, version, limit = 50 } = req.query;

    if (!vendor || !product) {
      return res.status(400).json({
        success: false,
        error: 'Vendor and product parameters are required'
      });
    }

    logger.info(`[API] CVE query: ${vendor}:${product}${version ? `:${version}` : ''}`);

    // If version provided, check CPE match for exact version
    if (version) {
      const matchResult = await nvdCPEMatch.checkVersionMatch(vendor, product, version);

      if (!matchResult.success) {
        return res.status(500).json({
          success: false,
          error: matchResult.error
        });
      }

      // Query vulnerabilities with matched CPE
      const vulns = await query(
        `SELECT
          id, cve_id, summary, description, cvss_score, cvss_vector, severity,
          priority_score, exploited_in_wild, cisa_kev, exploit_available,
          vulnerable_products, matched_cpes, references,
          published_at, modified_at, fleetdm_source, fleetdm_synced_at
         FROM vulnerabilities
         WHERE (vendor ILIKE $1 OR $1 = ANY(matched_cpes::text[]))
           AND (product ILIKE $2 OR $2 = ANY(matched_cpes::text[]))
         ORDER BY priority_score DESC NULLS LAST, cvss_score DESC
         LIMIT $3`,
        [`%${vendor}%`, `%${product}%`, parseInt(limit)]
      );

      return res.json({
        success: true,
        query: { vendor, product, version },
        cpeMatch: matchResult,
        vulnerabilities: vulns.rows,
        total: vulns.rows.length
      });
    }

    // No version - query all vulnerabilities for vendor/product
    const vulns = await query(
      `SELECT
        id, cve_id, summary, description, cvss_score, cvss_vector, severity,
        priority_score, exploited_in_wild, cisa_kev, exploit_available,
        vulnerable_products, matched_cpes, references,
        published_at, modified_at, fleetdm_source, fleetdm_synced_at
       FROM vulnerabilities
       WHERE vendor ILIKE $1 AND product ILIKE $2
       ORDER BY priority_score DESC NULLS LAST, cvss_score DESC
       LIMIT $3`,
      [`%${vendor}%`, `%${product}%`, parseInt(limit)]
    );

    return res.json({
      success: true,
      query: { vendor, product },
      vulnerabilities: vulns.rows,
      total: vulns.rows.length
    });

  } catch (error) {
    logger.error('[API] CVE query error:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /v1/sbom/ingest
 * Upload and analyze SBOM file (SPDX or CycloneDX)
 *
 * Body: multipart/form-data with 'sbom' file field
 * Returns: Analysis results with vulnerability findings
 */
router.post('/v1/sbom/ingest', upload.single('sbom'), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({
        success: false,
        error: 'No SBOM file uploaded'
      });
    }

    const sbomData = JSON.parse(req.file.buffer.toString());

    // Detect SBOM format
    let format = 'unknown';
    let formatVersion = null;

    if (sbomData.spdxVersion) {
      format = 'spdx';
      formatVersion = sbomData.spdxVersion;
    } else if (sbomData.bomFormat === 'CycloneDX') {
      format = 'cyclonedx';
      formatVersion = sbomData.specVersion;
    } else {
      return res.status(400).json({
        success: false,
        error: 'Unknown SBOM format. Supported: SPDX, CycloneDX'
      });
    }

    logger.info(`[API] SBOM uploaded: ${format} v${formatVersion}`);

    // Create SBOM upload record
    const uploadResult = await query(
      `INSERT INTO sbom_uploads (
        filename, format, format_version, sbom_data, status, uploaded_by
      ) VALUES ($1, $2, $3, $4, 'analyzing', $5)
      RETURNING upload_id, id`,
      [
        req.file.originalname,
        format,
        formatVersion,
        JSON.stringify(sbomData),
        req.user?.id || 'anonymous'
      ]
    );

    const uploadId = uploadResult.rows[0].upload_id;
    const dbId = uploadResult.rows[0].id;

    // Start async analysis (don't wait for completion)
    analyzeSBOM(dbId, uploadId, sbomData, format).catch(err => {
      logger.error('[API] SBOM analysis error:', err);
    });

    return res.json({
      success: true,
      uploadId: uploadId,
      format: format,
      formatVersion: formatVersion,
      status: 'analyzing',
      message: 'SBOM uploaded successfully. Analysis in progress.'
    });

  } catch (error) {
    logger.error('[API] SBOM ingest error:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /v1/sbom/:uploadId
 * Get SBOM analysis results
 */
router.get('/v1/sbom/:uploadId', async (req, res) => {
  try {
    const { uploadId } = req.params;

    const result = await query(
      `SELECT
        upload_id, filename, format, format_version,
        total_components, vulnerable_components,
        critical_vulns, high_vulns, medium_vulns, low_vulns,
        findings, status, analysis_started_at, analysis_completed_at,
        created_at
       FROM sbom_uploads
       WHERE upload_id = $1`,
      [uploadId]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: 'SBOM not found'
      });
    }

    return res.json({
      success: true,
      sbom: result.rows[0]
    });

  } catch (error) {
    logger.error('[API] SBOM retrieval error:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /v1/osv
 * Query OSV.dev package vulnerabilities
 *
 * Query params:
 * - ecosystem (required): Package ecosystem (npm, PyPI, Go, etc.)
 * - package (required): Package name
 * - version (optional): Package version
 */
router.get('/v1/osv', async (req, res) => {
  try {
    const { ecosystem, package: packageName, version } = req.query;

    if (!ecosystem || !packageName) {
      return res.status(400).json({
        success: false,
        error: 'Ecosystem and package parameters are required'
      });
    }

    logger.info(`[API] OSV query: ${ecosystem}:${packageName}${version ? `@${version}` : ''}`);

    const result = await osvEnricher.queryPackage({
      ecosystem,
      package: packageName,
      version
    });

    return res.json(result);

  } catch (error) {
    logger.error('[API] OSV query error:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /v1/sync/status
 * Get FleetDM sync status and statistics
 */
router.get('/v1/sync/status', async (req, res) => {
  try {
    // Use Promise.allSettled to handle partial failures gracefully
    const results = await Promise.allSettled([
      fleetdmHourly.getSyncStatus(),
      fleetdmDaily.getSyncStatus(),
      nvdCPEMatch.getStatistics(),
      osvEnricher.getStatistics()
    ]);

    // Extract results with fallback values for failed services
    const hourlyStatus = results[0].status === 'fulfilled'
      ? results[0].value
      : { success: false, error: results[0].reason?.message || 'Service unavailable', offline: true };

    const dailyStatus = results[1].status === 'fulfilled'
      ? results[1].value
      : { success: false, error: results[1].reason?.message || 'Service unavailable', offline: true };

    const cpeStats = results[2].status === 'fulfilled'
      ? results[2].value
      : { success: false, error: results[2].reason?.message || 'Service unavailable', offline: true, statistics: null };

    const osvStats = results[3].status === 'fulfilled'
      ? results[3].value
      : { success: false, error: results[3].reason?.message || 'Service unavailable', offline: true, statistics: null };

    // Log any failures for monitoring
    results.forEach((result, index) => {
      if (result.status === 'rejected') {
        const serviceName = ['FleetDM Hourly', 'FleetDM Daily', 'NVD CPE Match', 'OSV Enricher'][index];
        logger.warn(`[API] ${serviceName} status check failed:`, result.reason?.message);
      }
    });

    return res.json({
      success: true,
      fleetdm: {
        hourly: hourlyStatus,
        daily: dailyStatus
      },
      cpeMatch: cpeStats,
      osv: osvStats
    });

  } catch (error) {
    logger.error('[API] Sync status error:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /v1/sync/trigger
 * Manually trigger FleetDM sync
 *
 * Body: { type: 'hourly' | 'daily' }
 */
router.post('/v1/sync/trigger', async (req, res) => {
  try {
    const { type = 'hourly' } = req.body;

    logger.info(`[API] Manual sync triggered: ${type}`);

    let result;
    if (type === 'hourly') {
      result = await fleetdmHourly.fetchVulnerabilities(true);
    } else if (type === 'daily') {
      result = await fleetdmDaily.syncDatabase();
    } else {
      return res.status(400).json({
        success: false,
        error: 'Invalid sync type. Use "hourly" or "daily"'
      });
    }

    return res.json(result);

  } catch (error) {
    logger.error('[API] Sync trigger error:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /v1/cve/:cveId/enrich
 * Enrich a specific CVE with OSV.dev data
 */
router.post('/v1/cve/:cveId/enrich', async (req, res) => {
  try {
    const { cveId } = req.params;

    logger.info(`[API] Enriching CVE: ${cveId}`);

    const result = await osvEnricher.enrichCVE(cveId);

    return res.json(result);

  } catch (error) {
    logger.error('[API] CVE enrichment error:', error);
    return res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * Helper: Analyze SBOM for vulnerabilities (async)
 */
async function analyzeSBOM(dbId, uploadId, sbomData, format) {
  try {
    await query(
      `UPDATE sbom_uploads SET
        status = 'analyzing',
        analysis_started_at = NOW()
       WHERE id = $1`,
      [dbId]
    );

    const components = extractComponents(sbomData, format);
    const findings = [];
    let criticalCount = 0;
    let highCount = 0;
    let mediumCount = 0;
    let lowCount = 0;

    for (const component of components) {
      // Query OSV for each component
      if (component.ecosystem && component.name) {
        const osvResult = await osvEnricher.queryPackage({
          ecosystem: component.ecosystem,
          package: component.name,
          version: component.version
        });

        if (osvResult.vulnerabilities && osvResult.vulnerabilities.length > 0) {
          findings.push({
            component: component,
            vulnerabilities: osvResult.vulnerabilities
          });

          // Count severities
          osvResult.vulnerabilities.forEach(vuln => {
            const severity = vuln.database_specific?.severity || 'UNKNOWN';
            if (severity === 'CRITICAL') criticalCount++;
            else if (severity === 'HIGH') highCount++;
            else if (severity === 'MEDIUM') mediumCount++;
            else if (severity === 'LOW') lowCount++;
          });
        }

        // Rate limiting
        await new Promise(resolve => setTimeout(resolve, 500));
      }
    }

    // Update SBOM upload with results
    await query(
      `UPDATE sbom_uploads SET
        status = 'completed',
        total_components = $1,
        vulnerable_components = $2,
        critical_vulns = $3,
        high_vulns = $4,
        medium_vulns = $5,
        low_vulns = $6,
        findings = $7,
        analysis_completed_at = NOW()
       WHERE id = $8`,
      [
        components.length,
        findings.length,
        criticalCount,
        highCount,
        mediumCount,
        lowCount,
        JSON.stringify(findings),
        dbId
      ]
    );

    logger.info(`[SBOM] Analysis completed for ${uploadId}: ${findings.length} vulnerable components`);

  } catch (error) {
    logger.error('[SBOM] Analysis failed:', error);

    await query(
      `UPDATE sbom_uploads SET
        status = 'failed',
        analysis_completed_at = NOW()
       WHERE id = $1`,
      [dbId]
    );
  }
}

/**
 * Helper: Extract components from SBOM
 */
function extractComponents(sbomData, format) {
  const components = [];

  if (format === 'spdx') {
    // SPDX format
    if (sbomData.packages) {
      for (const pkg of sbomData.packages) {
        const component = {
          name: pkg.name,
          version: pkg.versionInfo,
          ecosystem: detectEcosystem(pkg.name, pkg.externalRefs)
        };
        components.push(component);
      }
    }
  } else if (format === 'cyclonedx') {
    // CycloneDX format
    if (sbomData.components) {
      for (const comp of sbomData.components) {
        const component = {
          name: comp.name,
          version: comp.version,
          ecosystem: mapCycloneDXType(comp.type, comp.purl)
        };
        components.push(component);
      }
    }
  }

  return components;
}

/**
 * Helper: Detect package ecosystem
 */
function detectEcosystem(name, externalRefs = []) {
  // Check external refs for package URL
  for (const ref of externalRefs) {
    if (ref.referenceType === 'purl' && ref.referenceLocator) {
      const purl = ref.referenceLocator;
      if (purl.startsWith('pkg:npm/')) return 'npm';
      if (purl.startsWith('pkg:pypi/')) return 'PyPI';
      if (purl.startsWith('pkg:maven/')) return 'Maven';
      if (purl.startsWith('pkg:golang/')) return 'Go';
      if (purl.startsWith('pkg:cargo/')) return 'crates.io';
    }
  }

  // Fallback heuristics
  if (name.includes('@')) return 'npm';
  if (name.includes(':')) return 'Maven';

  return 'unknown';
}

/**
 * Helper: Map CycloneDX type to ecosystem
 */
function mapCycloneDXType(type, purl) {
  if (purl) {
    if (purl.startsWith('pkg:npm/')) return 'npm';
    if (purl.startsWith('pkg:pypi/')) return 'PyPI';
    if (purl.startsWith('pkg:maven/')) return 'Maven';
    if (purl.startsWith('pkg:golang/')) return 'Go';
    if (purl.startsWith('pkg:cargo/')) return 'crates.io';
  }

  return 'unknown';
}

module.exports = router;
