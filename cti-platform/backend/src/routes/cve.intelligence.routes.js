const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const CVEIntelligenceService = require('../services/cve.intelligence.service');

const cveIntelligence = new CVEIntelligenceService();

/**
 * CVE Intelligence API Routes
 *
 * Endpoints:
 * - GET /api/cve/search/id/:cveId - Search CVE by ID
 * - GET /api/cve/search/keyword - Search CVEs by keyword
 * - GET /api/cve/product/:productName - Get CVEs for specific product
 * - GET /api/cve/product/:productName/stats - Get CVE statistics for product
 */

// =====================================================
// ENDPOINT 1: SEARCH CVE BY ID
// =====================================================

/**
 * @route   GET /api/cve/search/id/:cveId
 * @desc    Search for a specific CVE by its ID
 * @access  Public
 * @example GET /api/cve/search/id/CVE-2024-21410
 *
 * Response example:
 * {
 *   "success": true,
 *   "data": {
 *     "id": "CVE-2024-21410",
 *     "description": "Microsoft Exchange Server Elevation of Privilege Vulnerability",
 *     "severity": "CRITICAL",
 *     "cvss": {
 *       "version": "v3.1",
 *       "baseScore": 9.8,
 *       "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
 *     },
 *     "published": "2024-02-13T18:15:00",
 *     "references": [...],
 *     "cpes": [...]
 *   },
 *   "source": "NVD"
 * }
 */
router.get('/search/id/:cveId', async (req, res) => {
  try {
    const { cveId } = req.params;

    logger.info(`🔍 Searching CVE by ID: ${cveId}`);

    const result = await cveIntelligence.searchCVEById(cveId);

    res.json({
      success: true,
      data: result,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    logger.error('CVE ID search error:', error.message);

    const statusCode = error.message.includes('Invalid CVE ID') ? 400 :
                       error.message.includes('not found') ? 404 : 500;

    res.status(statusCode).json({
      success: false,
      error: error.message,
      timestamp: new Date().toISOString()
    });
  }
});

// =====================================================
// ENDPOINT 2: SEARCH CVE BY KEYWORD
// =====================================================

/**
 * @route   GET /api/cve/search/keyword
 * @desc    Search CVEs by keyword with filters
 * @access  Public
 * @query   keyword (required) - Search keyword
 * @query   limit - Maximum results (default: 20, max: 100)
 * @query   minSeverity - Minimum severity (CRITICAL, HIGH, MEDIUM, LOW)
 * @query   startDate - Start date (ISO format)
 * @query   endDate - End date (ISO format)
 *
 * @example GET /api/cve/search/keyword?keyword=exchange&minSeverity=HIGH&limit=10
 *
 * Response example:
 * {
 *   "success": true,
 *   "data": [...],
 *   "count": 10,
 *   "source": "NVD",
 *   "filters": {...}
 * }
 */
router.get('/search/keyword', async (req, res) => {
  try {
    const { keyword, limit, minSeverity, startDate, endDate } = req.query;

    if (!keyword) {
      return res.status(400).json({
        success: false,
        error: 'Keyword parameter is required'
      });
    }

    logger.info(`🔍 Searching CVEs by keyword: "${keyword}"`);

    const options = {
      limit: limit ? Math.min(parseInt(limit, 10), 100) : 20,
      minSeverity: minSeverity?.toUpperCase(),
      startDate,
      endDate
    };

    const result = await cveIntelligence.searchCVEByKeyword(keyword, options);

    res.json({
      success: true,
      data: result.data,
      count: result.data.length,
      total: result.total,
      source: result.source,
      cached: result.cached,
      filters: {
        keyword,
        ...options
      },
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    logger.error('CVE keyword search error:', error.message);

    res.status(500).json({
      success: false,
      error: error.message,
      timestamp: new Date().toISOString()
    });
  }
});

// =====================================================
// ENDPOINT 3: GET CVEs FOR SPECIFIC PRODUCT
// =====================================================

/**
 * @route   GET /api/cve/product/:productName
 * @desc    Get CVEs affecting a specific product/system
 * @access  Public
 * @param   productName - Product name (e.g., "Exchange 2019", "Windows Server 2022")
 * @query   severity - Severity levels (comma-separated: CRITICAL,HIGH,MEDIUM,LOW)
 * @query   daysBack - Days to look back (default: 365)
 * @query   limit - Maximum results (default: 50)
 *
 * @example GET /api/cve/product/Exchange 2019
 * @example GET /api/cve/product/Exchange 2019?severity=CRITICAL,HIGH&daysBack=90
 * @example GET /api/cve/product/Windows Server 2022?severity=CRITICAL&daysBack=30
 *
 * Response example:
 * {
 *   "success": true,
 *   "data": {
 *     "product": "Exchange 2019",
 *     "vendor": "microsoft",
 *     "total": 15,
 *     "critical": 3,
 *     "high": 7,
 *     "medium": 5,
 *     "low": 0,
 *     "cves": [...],
 *     "searchPeriod": {
 *       "from": "2024-01-10T00:00:00Z",
 *       "to": "2025-10-10T00:00:00Z",
 *       "days": 365
 *     }
 *   },
 *   "source": "NVD"
 * }
 */
router.get('/product/:productName', async (req, res) => {
  try {
    const { productName } = req.params;
    const { severity, daysBack, limit } = req.query;

    logger.info(`🔍 Searching CVEs for product: "${productName}"`);

    const options = {
      severity: severity ? severity.split(',').map(s => s.trim().toUpperCase()) : ['CRITICAL', 'HIGH'],
      daysBack: daysBack ? parseInt(daysBack, 10) : 365,
      limit: limit ? parseInt(limit, 10) : 50
    };

    const result = await cveIntelligence.searchCVEForProduct(productName, options);

    res.json({
      success: true,
      data: result,
      source: result.source,
      cached: result.cached,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    logger.error('Product CVE search error:', error.message);

    const statusCode = error.message.includes('not found in database') ? 404 : 500;

    res.status(statusCode).json({
      success: false,
      error: error.message,
      help: error.message.includes('not found')
        ? 'Try using format: vendor:product (e.g., microsoft:exchange_server) or check supported products at /api/cve/products'
        : null,
      timestamp: new Date().toISOString()
    });
  }
});

// =====================================================
// ENDPOINT 4: GET PRODUCT CVE STATISTICS
// =====================================================

/**
 * @route   GET /api/cve/product/:productName/stats
 * @desc    Get CVE statistics and trends for a product
 * @access  Public
 * @param   productName - Product name
 * @query   daysBack - Days to analyze (default: 90)
 *
 * @example GET /api/cve/product/Exchange 2019/stats?daysBack=180
 *
 * Response example:
 * {
 *   "success": true,
 *   "data": {
 *     "product": "Exchange 2019",
 *     "period": { "days": 90 },
 *     "summary": {
 *       "total": 25,
 *       "critical": 5,
 *       "high": 12,
 *       "medium": 7,
 *       "low": 1
 *     },
 *     "monthlyTrend": {
 *       "2024-08": { "CRITICAL": 2, "HIGH": 4, "MEDIUM": 3, "total": 9 },
 *       "2024-09": { "CRITICAL": 1, "HIGH": 5, "MEDIUM": 2, "total": 8 },
 *       "2024-10": { "CRITICAL": 2, "HIGH": 3, "MEDIUM": 2, "total": 7 }
 *     },
 *     "recentCritical": [...]
 *   }
 * }
 */
router.get('/product/:productName/stats', async (req, res) => {
  try {
    const { productName } = req.params;
    const { daysBack } = req.query;

    logger.info(`📊 Getting CVE statistics for: "${productName}"`);

    const days = daysBack ? parseInt(daysBack, 10) : 90;
    const result = await cveIntelligence.getProductCVEStats(productName, days);

    res.json({
      success: true,
      data: result,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    logger.error('Product CVE stats error:', error.message);

    res.status(500).json({
      success: false,
      error: error.message,
      timestamp: new Date().toISOString()
    });
  }
});

// =====================================================
// HELPER ENDPOINT: LIST SUPPORTED PRODUCTS
// =====================================================

/**
 * @route   GET /api/cve/products
 * @desc    Get list of supported products for quick search
 * @access  Public
 */
router.get('/products', (req, res) => {
  const products = Object.keys(cveIntelligence.productMapping).map(name => ({
    name,
    ...cveIntelligence.productMapping[name]
  }));

  res.json({
    success: true,
    data: products,
    count: products.length,
    note: 'You can also use custom products with format: vendor:product:version',
    timestamp: new Date().toISOString()
  });
});

module.exports = router;
