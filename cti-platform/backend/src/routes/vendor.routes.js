/**
 * Vendor-Specific CVE Routes
 *
 * API endpoints for fetching CVEs from vendor sources:
 * - GET /api/vendor/status - Get status of all vendor services
 * - GET /api/vendor/cve/:cveId - Get CVE enriched with vendor data
 * - GET /api/vendor/search - Search CVEs by product across vendors
 * - GET /api/vendor/all - Get all CVEs from all vendors
 * - GET /api/vendor/list - Get list of available vendors
 */

const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const vendorAggregator = require('../services/vendors/vendor-aggregator.service');
const { generalLimiter } = require('../middleware/rateLimit');

/**
 * GET /api/vendor/status
 * Get status of all vendor services
 */
router.get('/status', async (req, res) => {
  try {
    const statuses = await vendorAggregator.getAllVendorStatus();

    const operational = Object.values(statuses).filter(s => s.status === 'operational').length;
    const configured = Object.values(statuses).filter(s => s.configured).length;

    res.json({
      success: true,
      vendors: statuses,
      summary: {
        total: Object.keys(statuses).length,
        operational,
        configured
      }
    });
  } catch (error) {
    logger.error('❌ [VendorRoutes] Status error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/vendor/list
 * Get list of available vendors
 */
router.get('/list', (req, res) => {
  try {
    const vendors = vendorAggregator.getAvailableVendors();

    res.json({
      success: true,
      vendors,
      total: vendors.length
    });
  } catch (error) {
    logger.error('❌ [VendorRoutes] List error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/vendor/cve/:cveId
 * Get CVE enriched with all vendor data
 */
router.get('/cve/:cveId', generalLimiter, async (req, res) => {
  try {
    const { cveId } = req.params;
    const { vendors, timeout } = req.query;

    // Validate CVE ID format
    const cvePattern = /^CVE-\d{4}-\d{4,}$/i;
    if (!cvePattern.test(cveId)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid CVE ID format'
      });
    }

    const enriched = await vendorAggregator.getEnrichedCVE(cveId, {
      vendors: vendors ? vendors.split(',') : undefined,
      timeout: timeout ? parseInt(timeout) : 15000
    });

    res.json({
      success: true,
      data: enriched
    });
  } catch (error) {
    logger.error('❌ [VendorRoutes] CVE enrichment error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/vendor/search
 * Search CVEs by product across vendors
 */
router.get('/search', generalLimiter, async (req, res) => {
  try {
    const { product, vendors, limit, severity } = req.query;

    if (!product) {
      return res.status(400).json({
        success: false,
        error: 'Product name is required'
      });
    }

    const results = await vendorAggregator.searchByProduct(product, {
      vendors: vendors ? vendors.split(',') : undefined,
      limit: limit ? parseInt(limit) : 50,
      severity: severity ? severity.split(',').map(s => s.toUpperCase()) : ['CRITICAL', 'HIGH']
    });

    res.json({
      success: true,
      ...results
    });
  } catch (error) {
    logger.error('❌ [VendorRoutes] Search error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/vendor/all
 * Get all CVEs from all vendors
 */
router.get('/all', generalLimiter, async (req, res) => {
  try {
    const { vendors, limit, severity } = req.query;

    const results = await vendorAggregator.getAllVendorCVEs({
      vendors: vendors ? vendors.split(',') : undefined,
      limit: limit ? parseInt(limit) : 100,
      severity: severity ? severity.split(',').map(s => s.toUpperCase()) : ['CRITICAL', 'HIGH']
    });

    res.json({
      success: true,
      ...results
    });
  } catch (error) {
    logger.error('❌ [VendorRoutes] All CVEs error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/vendor/:vendorName/cves
 * Get CVEs from a specific vendor
 */
router.get('/:vendorName/cves', generalLimiter, async (req, res) => {
  try {
    const { vendorName } = req.params;
    const { limit, severity, product } = req.query;

    const vendor = vendorAggregator.vendors[vendorName];

    if (!vendor) {
      return res.status(404).json({
        success: false,
        error: `Vendor '${vendorName}' not found`
      });
    }

    if (!vendor.isConfigured()) {
      return res.status(503).json({
        success: false,
        error: `Vendor '${vendorName}' is not configured`
      });
    }

    const cves = await vendor.searchCVEs({
      product,
      limit: limit ? parseInt(limit) : 50,
      severity: severity ? severity.split(',').map(s => s.toUpperCase()) : ['CRITICAL', 'HIGH']
    });

    res.json({
      success: true,
      vendor: vendorName,
      cves,
      total: cves.length
    });

  } catch (error) {
    logger.error(`❌ [VendorRoutes] ${req.params.vendorName} error:`, error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

module.exports = router;
