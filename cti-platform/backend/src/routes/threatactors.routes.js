const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const otxService = require('../services/otx.service');
const { parseAndValidateFilters, applyFiltersToArray } = require('../utils/filters');

/**
 * Get threat actors from AlienVault OTX (with filters)
 * GET /api/threat-actors?limit=50&startDate=2024-01-01&endDate=2024-12-31&status=active&country=US
 */
router.get('/', async (req, res) => {
  try {
    const { limit = 50, startDate, endDate, status, state, country, nation } = req.query;

    logger.info(`Fetching threat actors (limit: ${limit})`);

    // Validate filters
    const filterValidation = parseAndValidateFilters({
      startDate,
      endDate,
      status: status || state,
      country: country || nation
    });

    if (!filterValidation.valid) {
      return res.status(400).json({
        success: false,
        error: 'Invalid filter parameters',
        details: filterValidation.errors
      });
    }

    const actors = await otxService.getThreatActors(parseInt(limit));

    // Apply filters to threat actors
    const filtered = applyFiltersToArray(actors, filterValidation.filters, {
      date: 'created',
      status: 'status',
      country: 'country'
    });

    res.json({
      success: true,
      source: 'AlienVault OTX (LIVE DATA)',
      count: filtered.length,
      total: actors.length,
      data: filtered,
      mock: false,
      filters: filterValidation.filters
    });
  } catch (error) {
    logger.error('Threat actors error:', error);
    res.status(500).json({
      success: false,
      error: error.message,
      mock: true,
      data: []
    });
  }
});

/**
 * Get recent OTX pulses (with filters)
 * GET /api/threat-actors/pulses?limit=20&startDate=2024-01-01&country=RU
 */
router.get('/pulses', async (req, res) => {
  try {
    const { limit = 20, startDate, endDate, status, country } = req.query;

    // Validate filters
    const filterValidation = parseAndValidateFilters({
      startDate,
      endDate,
      status,
      country
    });

    if (!filterValidation.valid) {
      return res.status(400).json({
        success: false,
        error: 'Invalid filter parameters',
        details: filterValidation.errors
      });
    }

    const pulses = await otxService.getRecentPulses(parseInt(limit));

    // Apply filters to pulses
    const filtered = applyFiltersToArray(pulses, filterValidation.filters, {
      date: 'created',
      status: 'status',
      country: 'country'
    });

    res.json({
      success: true,
      source: 'AlienVault OTX (LIVE DATA)',
      count: filtered.length,
      total: pulses.length,
      data: filtered,
      mock: false,
      filters: filterValidation.filters
    });
  } catch (error) {
    logger.error('Pulses error:', error);
    res.status(500).json({
      success: false,
      error: error.message,
      mock: true,
      data: []
    });
  }
});

/**
 * Search OTX pulses (with filters)
 * GET /api/threat-actors/search?q=apt28&startDate=2024-01-01&country=CN
 */
router.get('/search', async (req, res) => {
  try {
    const { q, startDate, endDate, status, country } = req.query;

    if (!q) {
      return res.status(400).json({
        success: false,
        error: 'Query parameter required'
      });
    }

    // Validate filters
    const filterValidation = parseAndValidateFilters({
      startDate,
      endDate,
      status,
      country
    });

    if (!filterValidation.valid) {
      return res.status(400).json({
        success: false,
        error: 'Invalid filter parameters',
        details: filterValidation.errors
      });
    }

    const results = await otxService.searchPulses(q);

    // Apply filters to search results
    const filtered = applyFiltersToArray(results, filterValidation.filters, {
      date: 'created',
      status: 'status',
      country: 'country'
    });

    res.json({
      success: true,
      query: q,
      count: filtered.length,
      total: results.length,
      data: filtered,
      mock: false,
      filters: filterValidation.filters
    });
  } catch (error) {
    logger.error('Search error:', error);
    res.status(500).json({
      success: false,
      error: error.message,
      mock: true
    });
  }
});

module.exports = router;
