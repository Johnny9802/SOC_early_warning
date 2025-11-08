const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const OpenCTIPersistenceService = require('../services/opencti.persistence.service');
const OpenCTIService = require('../services/opencti.service');
const { parseAndValidateFilters, applyFiltersToArray } = require('../utils/filters');

const persistenceService = new OpenCTIPersistenceService();
const openctiService = new OpenCTIService();

/**
 * GET /api/opencti/threat-actors
 * Fetch threat actors from OpenCTI with intelligent caching and filters
 *
 * Query params:
 * - limit: Number of actors to fetch (default: 50)
 * - forceRefresh: Force refresh from OpenCTI (default: false)
 * - maxAgeHours: Maximum age of cached data in hours (default: 24)
 * - startDate: Filter by start date (ISO 8601)
 * - endDate: Filter by end date (ISO 8601)
 * - status: Filter by status (active, mitigated, etc.)
 * - country: Filter by country code or name
 * - targetCountry: Filter by targeted country (shows APTs targeting this country)
 */
router.get('/threat-actors', async (req, res) => {
  try {
    const {
      limit = 50,
      forceRefresh = false,
      maxAgeHours = 24,
      startDate,
      endDate,
      status,
      state,
      country,
      nation,
      targetCountry
    } = req.query;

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

    // If targetCountry filter is provided, use direct OpenCTI service
    // This bypasses cache to get fresh targeting data
    if (targetCountry) {
      const actors = await openctiService.getThreatActorsTargetingCountry(
        targetCountry,
        parseInt(limit)
      );

      return res.json({
        success: true,
        source: 'OpenCTI (filtered by targeting)',
        cached: false,
        count: actors.length,
        total: actors.length,
        data: actors,
        filters: {
          ...filterValidation.filters,
          targetCountry
        },
      });
    }

    const result = await persistenceService.getThreatActors({
      limit: parseInt(limit),
      forceRefresh: forceRefresh === 'true' || forceRefresh === true,
      maxAgeHours: parseInt(maxAgeHours),
    });

    // Apply filters to threat actors
    const filtered = applyFiltersToArray(result.data, filterValidation.filters, {
      date: 'created_at',
      status: 'status',
      country: 'country'
    });

    res.json({
      success: true,
      source: result.source,
      cached: result.cached,
      count: filtered.length,
      total: result.count,
      oldest_sync_hours: result.oldest_sync_hours,
      data: filtered,
      filters: filterValidation.filters,
      error: result.error || undefined,
    });
  } catch (error) {
    logger.error('OpenCTI threat actors route error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch threat actors',
      data: [],
    });
  }
});

/**
 * GET /api/opencti/threat-actors/targeting/:country
 * Get threat actors that target a specific country
 *
 * This endpoint returns APT groups with relationship data showing which countries they target
 *
 * Path params:
 * - country: Country code or name (e.g., "US", "Italy", "United States")
 *
 * Query params:
 * - limit: Number of actors to return (default: 50)
 *
 * Response includes:
 * - targeted_countries: Array of countries this APT targets
 * - targeted_sectors: Array of industries/sectors targeted
 * - origin_country: Country of origin (if known)
 */
router.get('/threat-actors/targeting/:country', async (req, res) => {
  try {
    const { country } = req.params;
    const { limit = 50 } = req.query;

    if (!country) {
      return res.status(400).json({
        success: false,
        error: 'Country parameter is required'
      });
    }

    const actors = await openctiService.getThreatActorsTargetingCountry(
      country,
      parseInt(limit)
    );

    res.json({
      success: true,
      source: 'OpenCTI',
      filter: {
        targetCountry: country
      },
      count: actors.length,
      data: actors,
      message: `Found ${actors.length} threat actors targeting ${country}`
    });
  } catch (error) {
    logger.error(`OpenCTI threat actors targeting ${req.params.country} error:`, error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch threat actors by targeting',
      data: []
    });
  }
});

/**
 * GET /api/opencti/threat-actors/with-targeting
 * Get all threat actors with targeting relationship data
 *
 * Query params:
 * - limit: Number of actors to fetch (default: 50)
 *
 * Returns enhanced threat actor data with:
 * - targeted_countries: Countries this APT targets
 * - targeted_sectors: Industries targeted
 * - origin_country: Country of origin
 * - has_targeting_data: Boolean flag
 */
router.get('/threat-actors/with-targeting', async (req, res) => {
  try {
    const { limit = 50 } = req.query;

    const actors = await openctiService.getThreatActors(parseInt(limit));

    // Filter to only return actors with targeting data
    const actorsWithTargeting = actors.filter(a => a.has_targeting_data);

    res.json({
      success: true,
      source: 'OpenCTI',
      count: actorsWithTargeting.length,
      total: actors.length,
      data: actorsWithTargeting,
      message: `${actorsWithTargeting.length}/${actors.length} threat actors have targeting data`
    });
  } catch (error) {
    logger.error('OpenCTI threat actors with targeting error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch threat actors with targeting',
      data: []
    });
  }
});

/**
 * GET /api/opencti/malware
 * Fetch malware families from OpenCTI with intelligent caching and filters
 *
 * Query params:
 * - limit: Number of malware to fetch (default: 50)
 * - forceRefresh: Force refresh from OpenCTI (default: false)
 * - maxAgeHours: Maximum age of cached data in hours (default: 24)
 * - startDate: Filter by start date (ISO 8601)
 * - endDate: Filter by end date (ISO 8601)
 * - status: Filter by status
 * - country: Filter by country of origin
 */
router.get('/malware', async (req, res) => {
  try {
    const {
      limit = 50,
      forceRefresh = false,
      maxAgeHours = 24,
      startDate,
      endDate,
      status,
      state,
      country,
      nation
    } = req.query;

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

    const result = await persistenceService.getMalware({
      limit: parseInt(limit),
      forceRefresh: forceRefresh === 'true' || forceRefresh === true,
      maxAgeHours: parseInt(maxAgeHours),
    });

    // Apply filters to malware
    const filtered = applyFiltersToArray(result.data, filterValidation.filters, {
      date: 'created_at',
      status: 'status',
      country: 'origin_country'
    });

    res.json({
      success: true,
      source: result.source,
      cached: result.cached,
      count: filtered.length,
      total: result.count,
      oldest_sync_hours: result.oldest_sync_hours,
      data: filtered,
      filters: filterValidation.filters,
      error: result.error || undefined,
    });
  } catch (error) {
    logger.error('OpenCTI malware route error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch malware',
      data: [],
    });
  }
});

/**
 * GET /api/opencti/vulnerabilities
 * Fetch CVEs/vulnerabilities from OpenCTI with filters
 *
 * Query params:
 * - limit: Number of CVEs to fetch (default: 50)
 * - startDate: Filter by start date (ISO 8601)
 * - endDate: Filter by end date (ISO 8601)
 * - status: Filter by status
 * - country: Filter by affected country
 */
router.get('/vulnerabilities', async (req, res) => {
  try {
    const { limit = 50, startDate, endDate, status, country } = req.query;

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

    const vulnerabilities = await openctiService.getVulnerabilities(parseInt(limit));

    // Apply filters
    const filtered = applyFiltersToArray(vulnerabilities, filterValidation.filters, {
      date: 'created',
      status: 'status',
      country: 'country'
    });

    res.json({
      success: true,
      count: filtered.length,
      total: vulnerabilities.length,
      source: openctiService.isConfigured() ? 'OpenCTI' : 'Mock Data',
      data: filtered,
      filters: filterValidation.filters,
    });
  } catch (error) {
    logger.error('OpenCTI vulnerabilities route error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch vulnerabilities',
      data: [],
    });
  }
});

/**
 * GET /api/opencti/vulnerabilities/:cveId
 * Get a specific CVE by ID from OpenCTI
 *
 * Params:
 * - cveId: CVE identifier (e.g., CVE-2024-1234)
 */
router.get('/vulnerabilities/:cveId', async (req, res) => {
  try {
    const { cveId } = req.params;

    const vulnerability = await openctiService.getCVEById(cveId);

    if (!vulnerability) {
      return res.status(404).json({
        success: false,
        error: `CVE ${cveId} not found in OpenCTI`,
      });
    }

    res.json({
      success: true,
      source: openctiService.isConfigured() ? 'OpenCTI' : 'Mock Data',
      data: vulnerability,
    });
  } catch (error) {
    logger.error(`OpenCTI CVE ${req.params.cveId} route error:`, error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch CVE details',
    });
  }
});

/**
 * GET /api/opencti/cves
 * Alias for /vulnerabilities - returns CVEs from OpenCTI with filters
 */
router.get('/cves', async (req, res) => {
  try {
    const { limit = 50, startDate, endDate, status, country } = req.query;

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

    const cves = await openctiService.getCVEs(parseInt(limit));

    // Apply filters
    const filtered = applyFiltersToArray(cves, filterValidation.filters, {
      date: 'created',
      status: 'status',
      country: 'country'
    });

    res.json({
      success: true,
      count: filtered.length,
      total: cves.length,
      source: openctiService.isConfigured() ? 'OpenCTI' : 'Mock Data',
      data: filtered,
      filters: filterValidation.filters,
    });
  } catch (error) {
    logger.error('OpenCTI CVEs route error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch CVEs',
      data: [],
    });
  }
});

/**
 * GET /api/opencti/status
 * Check OpenCTI connection status and database statistics
 */
router.get('/status', async (req, res) => {
  try {
    const connection = await persistenceService.checkConnection();
    const stats = await persistenceService.getStatistics();

    res.json({
      success: true,
      data: {
        connected: connection.connected,
        configured: connection.configured,
        healthy: connection.connected,
        version: connection.version || null,
        url: connection.url,
        message: connection.message,
        statistics: stats.success ? stats : undefined,
      },
      connection,
      statistics: stats.success ? stats : undefined,
      error: stats.error || undefined,
    });
  } catch (error) {
    logger.error('OpenCTI status route error:', error);
    res.status(500).json({
      success: false,
      data: {
        connected: false,
        healthy: false,
        configured: false,
      },
      error: error.message || 'Failed to check OpenCTI status',
    });
  }
});

/**
 * GET /api/opencti/sync/status
 * Get synchronization status for all entity types
 */
router.get('/sync/status', async (req, res) => {
  try {
    const result = await persistenceService.getSyncStatus();

    res.json({
      success: result.success,
      data: result.data,
      opencti_configured: result.opencti_configured,
      error: result.error || undefined,
    });
  } catch (error) {
    logger.error('OpenCTI sync status route error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to get sync status',
    });
  }
});

/**
 * GET /api/opencti/sync/needed
 * Get list of entities that need synchronization
 */
router.get('/sync/needed', async (req, res) => {
  try {
    const result = await persistenceService.getEntitiesNeedingSync();

    res.json({
      success: result.success,
      data: result.data,
      count: result.count,
      error: result.error || undefined,
    });
  } catch (error) {
    logger.error('OpenCTI sync needed route error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to get entities needing sync',
    });
  }
});

/**
 * POST /api/opencti/sync/threat-actors
 * Manually trigger threat actors synchronization
 *
 * Body:
 * - limit: Number of actors to sync (default: 100)
 */
router.post('/sync/threat-actors', async (req, res) => {
  try {
    const { limit = 100 } = req.body;

    const result = await persistenceService.syncThreatActors(
      parseInt(limit)
    );

    res.json({
      success: result.success,
      stats: result.stats,
      duration_ms: result.duration,
      message: result.success
        ? `Synced ${result.stats.entities_added + result.stats.entities_updated} threat actors`
        : 'Sync failed',
    });
  } catch (error) {
    logger.error('OpenCTI sync threat actors error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to sync threat actors',
    });
  }
});

/**
 * POST /api/opencti/sync/malware
 * Manually trigger malware synchronization
 *
 * Body:
 * - limit: Number of malware to sync (default: 100)
 */
router.post('/sync/malware', async (req, res) => {
  try {
    const { limit = 100 } = req.body;

    const result = await persistenceService.syncMalware(parseInt(limit));

    res.json({
      success: result.success,
      stats: result.stats,
      duration_ms: result.duration,
      message: result.success
        ? `Synced ${result.stats.entities_added + result.stats.entities_updated} malware`
        : 'Sync failed',
    });
  } catch (error) {
    logger.error('OpenCTI sync malware error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to sync malware',
    });
  }
});

/**
 * POST /api/opencti/sync/all
 * Synchronize all entity types from OpenCTI
 *
 * Body:
 * - limit: Number of entities per type to sync (default: 100)
 */
router.post('/sync/all', async (req, res) => {
  try {
    const { limit = 100 } = req.body;

    const result = await persistenceService.syncAll({
      limit: parseInt(limit),
    });

    res.json({
      success: result.success,
      results: result.results,
      summary: result.summary,
      message: result.success
        ? `Synced ${result.summary.success}/${result.summary.total} entity types`
        : 'Sync failed',
    });
  } catch (error) {
    logger.error('OpenCTI sync all error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to sync all entities',
    });
  }
});

/**
 * GET /api/opencti/statistics
 * Get database statistics for OpenCTI data
 */
router.get('/statistics', async (req, res) => {
  try {
    const result = await persistenceService.getStatistics();

    res.json({
      success: result.success,
      counts: result.counts,
      sync_status: result.sync_status,
      total_entities: result.total_entities,
      error: result.error || undefined,
    });
  } catch (error) {
    logger.error('OpenCTI statistics route error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to get statistics',
    });
  }
});

/**
 * DELETE /api/opencti/cache/clear
 * Clear cached OpenCTI data (forces refresh on next request)
 * Note: This doesn't delete data, just marks it as needing refresh
 */
router.delete('/cache/clear', async (req, res) => {
  try {
    // This would require additional implementation in the persistence service
    // For now, we return a not implemented message
    res.json({
      success: false,
      message: 'Cache clearing not implemented yet. Use forceRefresh=true parameter instead.',
    });
  } catch (error) {
    logger.error('OpenCTI cache clear error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to clear cache',
    });
  }
});

// ===================================================================
// ON-DEMAND QUERY ROUTES
// ===================================================================

/**
 * GET /api/opencti/search/cves
 * Search for CVEs in OpenCTI by keyword or CVE ID
 *
 * Query params:
 * - q: Search query (CVE ID, keyword, description text)
 * - limit: Maximum results (default: 20, max: 100)
 *
 * Examples:
 * - /api/opencti/search/cves?q=CVE-2024-1234
 * - /api/opencti/search/cves?q=apache&limit=10
 * - /api/opencti/search/cves?q=remote code execution
 */
router.get('/search/cves', async (req, res) => {
  try {
    const { q, query, limit = 20 } = req.query;
    const searchQuery = q || query;

    if (!searchQuery) {
      return res.status(400).json({
        success: false,
        error: 'Search query parameter (q or query) is required',
        example: '/api/opencti/search/cves?q=CVE-2024-1234'
      });
    }

    logger.info(`[OpenCTI] CVE search request: "${searchQuery}"`);

    const cves = await openctiService.searchCVEs(searchQuery, parseInt(limit));

    res.json({
      success: true,
      source: 'OpenCTI',
      query: searchQuery,
      count: cves.length,
      data: cves,
      message: cves.length > 0
        ? `Found ${cves.length} CVEs matching "${searchQuery}"`
        : `No CVEs found matching "${searchQuery}"`
    });
  } catch (error) {
    logger.error('OpenCTI CVE search route error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to search CVEs',
      data: []
    });
  }
});

/**
 * GET /api/opencti/search/apt
 * Search for APT groups/threat actors in OpenCTI
 *
 * Query params:
 * - q: Search query (APT name, alias, country, motivation)
 * - limit: Maximum results (default: 20, max: 100)
 *
 * Examples:
 * - /api/opencti/search/apt?q=APT28
 * - /api/opencti/search/apt?q=lazarus
 * - /api/opencti/search/apt?q=china&limit=10
 */
router.get('/search/apt', async (req, res) => {
  try {
    const { q, query, limit = 20 } = req.query;
    const searchQuery = q || query;

    if (!searchQuery) {
      return res.status(400).json({
        success: false,
        error: 'Search query parameter (q or query) is required',
        example: '/api/opencti/search/apt?q=APT28'
      });
    }

    logger.info(`[OpenCTI] APT search request: "${searchQuery}"`);

    const aptGroups = await openctiService.searchAPTGroups(searchQuery, parseInt(limit));

    res.json({
      success: true,
      source: 'OpenCTI',
      query: searchQuery,
      count: aptGroups.length,
      data: aptGroups,
      message: aptGroups.length > 0
        ? `Found ${aptGroups.length} APT groups matching "${searchQuery}"`
        : `No APT groups found matching "${searchQuery}"`
    });
  } catch (error) {
    logger.error('OpenCTI APT search route error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to search APT groups',
      data: []
    });
  }
});

/**
 * GET /api/opencti/apt/:name
 * Get detailed information about a specific APT group by name
 *
 * Path params:
 * - name: APT group name or alias (e.g., "APT28", "Lazarus Group")
 *
 * Returns comprehensive APT information including:
 * - Basic info (name, aliases, description)
 * - Origin country and targeted countries/sectors
 * - Malware used by the group
 * - CVEs exploited by the group
 * - Motivation and goals
 */
router.get('/apt/:name', async (req, res) => {
  try {
    const { name } = req.params;

    if (!name) {
      return res.status(400).json({
        success: false,
        error: 'APT group name is required'
      });
    }

    logger.info(`[OpenCTI] APT lookup request: "${name}"`);

    const apt = await openctiService.getAPTByName(name);

    if (!apt) {
      return res.status(404).json({
        success: false,
        error: `APT group "${name}" not found in OpenCTI`,
        suggestion: 'Try using /api/opencti/search/apt?q=' + encodeURIComponent(name)
      });
    }

    res.json({
      success: true,
      source: 'OpenCTI',
      data: apt
    });
  } catch (error) {
    logger.error(`OpenCTI APT lookup "${req.params.name}" error:`, error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch APT group details',
    });
  }
});

module.exports = router;
