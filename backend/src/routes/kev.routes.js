const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const cisaKEVService = require('../services/cisa-kev.service');
const kevIntelligenceService = require('../services/kev-intelligence.service');

/**
 * GET /api/kev/catalog
 * Get KEV catalog with pagination and filters
 *
 * Query params:
 *   - keyword: Search term
 *   - vendor: Vendor filter
 *   - product: Product filter
 *   - ransomware: true/false for ransomware filter
 *   - limit: Max results (default: 50)
 *   - offset: Offset for pagination (default: 0)
 *   - sortBy: Sort field (default: 'date_added')
 *   - order: Sort order (default: 'desc')
 */
router.get('/catalog', async (req, res) => {
  try {
    const {
      keyword = '',
      vendor = '',
      product = '',
      ransomware = null,
      limit = 50,
      offset = 0,
      sortBy = 'date_added',
      order = 'desc'
    } = req.query;

    // Validate limit
    const validatedLimit = Math.min(parseInt(limit) || 50, 500);
    const validatedOffset = parseInt(offset) || 0;

    const result = await cisaKEVService.getKEVs({
      keyword,
      vendor,
      product,
      ransomware,
      limit: validatedLimit,
      offset: validatedOffset,
      sortBy,
      order
    });

    res.json(result);
  } catch (error) {
    logger.error('❌ [KEV API] /catalog error:', error.message);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/kev/search
 * Search KEV catalog
 *
 * Query params:
 *   - keyword: Required search term
 *   - vendor: Optional vendor filter
 *   - product: Optional product filter
 *   - ransomware: Optional ransomware filter
 *   - limit: Max results
 */
router.get('/search', async (req, res) => {
  try {
    const {
      keyword,
      vendor = '',
      product = '',
      ransomware = null,
      limit = 50
    } = req.query;

    if (!keyword) {
      return res.status(400).json({
        success: false,
        error: 'Keyword parameter is required for search'
      });
    }

    const result = await cisaKEVService.getKEVs({
      keyword,
      vendor,
      product,
      ransomware,
      limit: Math.min(parseInt(limit) || 50, 500),
      offset: 0,
      sortBy: 'date_added',
      order: 'desc'
    });

    res.json({
      success: true,
      query: keyword,
      count: result.total,
      data: result.data
    });
  } catch (error) {
    logger.error('❌ [KEV API] /search error:', error.message);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/kev/cve/:cveId
 * Get KEV details for specific CVE
 *
 * Path params:
 *   - cveId: CVE identifier (e.g., CVE-2024-1234)
 */
router.get('/cve/:cveId', async (req, res) => {
  try {
    const { cveId } = req.params;

    // Validate CVE ID format
    if (!/^CVE-\d{4}-\d{4,}$/i.test(cveId)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid CVE ID format. Expected format: CVE-YYYY-NNNN'
      });
    }

    const result = await cisaKEVService.getKEVByCVE(cveId);

    if (!result.found) {
      return res.status(404).json(result);
    }

    res.json(result);
  } catch (error) {
    logger.error(`❌ [KEV API] /cve/${req.params.cveId} error:`, error.message);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/kev/critical
 * Get critical KEVs (overdue or due soon)
 *
 * Query params:
 *   - daysUntilDue: Days threshold (default: 30)
 *   - limit: Max results (default: 20)
 */
router.get('/critical', async (req, res) => {
  try {
    const {
      daysUntilDue = 30,
      limit = 20
    } = req.query;

    const validatedDays = Math.min(parseInt(daysUntilDue) || 30, 365);
    const validatedLimit = Math.min(parseInt(limit) || 20, 100);

    const result = await cisaKEVService.getCriticalKEVs(validatedDays, validatedLimit);

    res.json(result);
  } catch (error) {
    logger.error('❌ [KEV API] /critical error:', error.message);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/kev/stats
 * Get KEV catalog statistics
 */
router.get('/stats', async (req, res) => {
  try {
    const result = await cisaKEVService.getKEVStats();
    res.json(result);
  } catch (error) {
    logger.error('❌ [KEV API] /stats error:', error.message);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/kev/sync
 * Manually trigger KEV catalog sync from CISA
 *
 * Body params:
 *   - force: Force refresh even if cached (optional)
 */
router.post('/sync', async (req, res) => {
  try {
    const { force = false } = req.body;

    logger.info('🔄 [KEV API] Manual sync triggered');

    // Clear cache if force refresh
    if (force) {
      cisaKEVService.clearCache();
    }

    // Fetch fresh data
    const catalog = await cisaKEVService.fetchKEVCatalog(force);

    res.json({
      success: true,
      message: 'KEV catalog synced successfully',
      stats: {
        total: catalog.vulnerabilities ? catalog.vulnerabilities.length : 0,
        cached: catalog.cached || false,
        lastSync: catalog.cached ? new Date(cisaKEVService.cacheTimestamp).toISOString() : new Date().toISOString()
      }
    });
  } catch (error) {
    logger.error('❌ [KEV API] /sync error:', error.message);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/kev/cross-reference/:cveId
 * Enhanced cross-reference with full threat intelligence
 *
 * Provides:
 * - Database match check
 * - APT group attribution (from OpenCTI)
 * - Malware families
 * - Risk assessment
 * - Timeline
 * - Actionable recommendations
 *
 * Path params:
 *   - cveId: CVE identifier
 */
router.get('/cross-reference/:cveId', async (req, res) => {
  try {
    const { cveId } = req.params;

    // Validate CVE ID format
    if (!/^CVE-\d{4}-\d{4,}$/i.test(cveId)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid CVE ID format. Expected format: CVE-YYYY-NNNN'
      });
    }

    logger.info(`🔍 [KEV Intel] Cross-referencing ${cveId} with full threat intelligence...`);

    // Get enriched intelligence report
    const result = await kevIntelligenceService.enrichedCrossReference(cveId);

    res.json(result);
  } catch (error) {
    logger.error(`❌ [KEV API] /cross-reference/${req.params.cveId} error:`, error.message);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/kev/vendors
 * Get list of unique vendors in KEV catalog
 */
router.get('/vendors', async (req, res) => {
  try {
    const result = await cisaKEVService.getVendors();
    res.json(result);
  } catch (error) {
    logger.error('❌ [KEV API] /vendors error:', error.message);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/kev/products
 * Get list of products for a specific vendor
 *
 * Query params:
 *   - vendor: Vendor name (required)
 */
router.get('/products', async (req, res) => {
  try {
    const { vendor } = req.query;

    if (!vendor) {
      return res.status(400).json({
        success: false,
        error: 'Vendor parameter is required'
      });
    }

    const result = await cisaKEVService.getProducts(vendor);
    res.json(result);
  } catch (error) {
    logger.error('❌ [KEV API] /products error:', error.message);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/kev/cache-status
 * Get cache status for monitoring
 */
router.get('/cache-status', async (req, res) => {
  try {
    const status = cisaKEVService.getCacheStatus();
    res.json({
      success: true,
      data: status
    });
  } catch (error) {
    logger.error('❌ [KEV API] /cache-status error:', error.message);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

module.exports = router;
