const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const NationalSecurityService = require('../services/nationalsecurity.service');

const nsService = new NationalSecurityService();

/**
 * National Security Dashboard Routes
 *
 * Provides specialized endpoints for government threat intelligence:
 * - APT campaign tracking
 * - Government entity monitoring
 * - Attack technique analysis
 * - Threat actor profiling
 */

/**
 * GET /api/national-security/overview
 *
 * Get high-level national security statistics
 *
 * Query Parameters:
 * - country: ISO 2-letter country code (default: IT)
 * - timeRange: 24h, 7d, 30d, 1y, or custom format: startDate|endDate
 *
 * Response:
 * {
 *   success: true,
 *   data: {
 *     summary: { activeAPTs, activeCampaigns, threatLevel, recentIncidents, criticalAlerts, targetedEntities },
 *     threatLevel: { level, score, trend, lastUpdated },
 *     topThreats: { actors, techniques, sectors },
 *     timeRange: { label, startDate, endDate },
 *     country: string
 *   },
 *   metadata: { generatedAt, dataSource }
 * }
 */
router.get('/overview', async (req, res) => {
  try {
    const { country, timeRange } = req.query;

    logger.info(`[NationalSecurity API] GET /overview - country: ${country}, timeRange: ${timeRange}`);

    // Validate parameters
    if (country && !/^[A-Z]{2}$/i.test(country)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid country parameter. Must be ISO 2-letter code (e.g., IT, US)'
      });
    }

    const validTimeRanges = ['24h', '7d', '30d', '1y'];
    if (timeRange && !validTimeRanges.includes(timeRange) && !timeRange.includes('|')) {
      return res.status(400).json({
        success: false,
        error: `Invalid timeRange. Must be one of: ${validTimeRanges.join(', ')} or custom format: startDate|endDate`
      });
    }

    const overview = await nsService.getOverview({
      country: country?.toUpperCase() || 'IT',
      timeRange: timeRange || '30d'
      // demoMode REMOVED - only real verified threat data
    });

    res.json({
      success: true,
      data: overview,
      metadata: {
        generatedAt: new Date().toISOString(),
        dataSource: 'OpenCTI + Mock Data',
        endpoint: '/api/national-security/overview'
      }
    });

  } catch (error) {
    logger.error('[NationalSecurity API] Overview error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch national security overview'
    });
  }
});

/**
 * GET /api/national-security/apt-activity
 *
 * Get detailed APT campaign activity and timeline
 *
 * Query Parameters:
 * - country: ISO 2-letter country code (default: IT)
 * - sector: STIX sector (government-national, defense, etc.)
 * - timeRange: 24h, 7d, 30d, 1y, or custom
 * - threatActor: Filter by specific APT name
 * - status: Filter by campaign status (active, monitoring, mitigated, historical, all) - NEW
 *
 * Response:
 * {
 *   success: true,
 *   data: {
 *     campaigns: [...],
 *     timeline: { "2024-10": [...], ... },
 *     total: number,
 *     statusBreakdown: { active, monitoring, mitigated },
 *     filters: { ... }
 *   },
 *   metadata: { ... }
 * }
 */
router.get('/apt-activity', async (req, res) => {
  try {
    const { country, sector, timeRange, threatActor, status } = req.query;

    logger.info(`[NationalSecurity API] GET /apt-activity - filters:`,
      { country, sector, timeRange, threatActor, status });

    // Validate country
    if (country && !/^[A-Z]{2}$/i.test(country)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid country parameter. Must be ISO 2-letter code'
      });
    }

    // Validate sector
    const validSectors = [
      'government-national', 'government-regional', 'government-local',
      'defense', 'military', 'intelligence', 'law-enforcement'
    ];
    if (sector && !validSectors.includes(sector)) {
      return res.status(400).json({
        success: false,
        error: `Invalid sector. Must be one of: ${validSectors.join(', ')}`
      });
    }

    // NEW: Validate status parameter
    if (status) {
      const validStatuses = ['active', 'monitoring', 'mitigated', 'historical', 'all'];
      const statusValues = status.toLowerCase().split(',').map(s => s.trim());

      const invalidStatuses = statusValues.filter(s => !validStatuses.includes(s));

      if (invalidStatuses.length > 0) {
        return res.status(400).json({
          success: false,
          error: `Invalid status parameter. Must be one of: ${validStatuses.join(', ')}. ` +
                 `Multiple values can be comma-separated (e.g., status=active,monitoring). ` +
                 `Invalid values: ${invalidStatuses.join(', ')}`
        });
      }
    }

    const result = await nsService.getAPTActivity({
      country: country?.toUpperCase() || 'IT',
      sector: sector || undefined,
      timeRange: timeRange || '30d',
      threatActor: threatActor || undefined,
      status: status || 'all'
      // demoMode REMOVED - National Security data must be 100% verified
      // Mock APT data could cause false alarms and reputational damage
    });

    // NEW: Build human-readable filter description
    const filterParts = [];
    filterParts.push(`${result.campaigns.length} campaigns`);

    if (status && status !== 'all') {
      const statusLabel = status === 'historical'
        ? 'historical (monitoring/mitigated)'
        : status.replace(',', ' or ');
      filterParts.push(`status: ${statusLabel}`);
    }

    if (country) filterParts.push(`country: ${country.toUpperCase()}`);
    if (sector) filterParts.push(`sector: ${sector}`);
    if (threatActor) filterParts.push(`actor: ${threatActor}`);

    const filterDescription = `Showing ${filterParts.join(', ')}`;

    res.json({
      success: true,
      data: result,
      metadata: {
        generatedAt: new Date().toISOString(),
        dataSource: 'OpenCTI + Mock Data',
        endpoint: '/api/national-security/apt-activity',
        resultsCount: result.campaigns.length,
        filterApplied: filterDescription  // NEW FIELD
      }
    });

  } catch (error) {
    logger.error('[NationalSecurity API] APT activity error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch APT activity'
    });
  }
});

/**
 * GET /api/national-security/threat-actors
 *
 * Get threat actors (APT groups) targeting government sectors
 *
 * Query Parameters:
 * - targetCountry: ISO 2-letter country code
 * - sector: STIX sector filter
 * - activeSince: ISO date string (e.g., 2024-01-01)
 *
 * Response:
 * {
 *   success: true,
 *   data: [
 *     {
 *       id, name, aliases, description,
 *       targetedSectors, targetedCountries,
 *       campaigns, lastActivity, threatScore,
 *       resource_level, primary_motivation
 *     },
 *     ...
 *   ],
 *   metadata: { count, filters, ... }
 * }
 */
router.get('/threat-actors', async (req, res) => {
  try {
    const { targetCountry, sector, activeSince } = req.query;

    logger.info(`[NationalSecurity API] GET /threat-actors - filters:`, { targetCountry, sector, activeSince });

    // Validate targetCountry
    if (targetCountry && !/^[A-Z]{2}$/i.test(targetCountry)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid targetCountry parameter. Must be ISO 2-letter code'
      });
    }

    // Validate activeSince
    if (activeSince) {
      const date = new Date(activeSince);
      if (isNaN(date.getTime())) {
        return res.status(400).json({
          success: false,
          error: 'Invalid activeSince parameter. Must be valid ISO date string'
        });
      }
    }

    const actors = await nsService.getThreatActorsTargetingGovernment({
      targetCountry: targetCountry?.toUpperCase() || undefined,
      sector: sector || undefined,
      activeSince: activeSince || undefined
    });

    res.json({
      success: true,
      data: actors,
      metadata: {
        generatedAt: new Date().toISOString(),
        dataSource: 'OpenCTI + Mock Data',
        endpoint: '/api/national-security/threat-actors',
        count: actors.length,
        filters: { targetCountry, sector, activeSince }
      }
    });

  } catch (error) {
    logger.error('[NationalSecurity API] Threat actors error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch threat actors'
    });
  }
});

/**
 * GET /api/national-security/attack-techniques
 *
 * Get MITRE ATT&CK technique frequency and time-series data
 *
 * Query Parameters:
 * - timeRange: 24h, 7d, 30d, 1y, or custom
 * - country: ISO 2-letter country code (default: IT)
 * - sector: STIX sector filter
 *
 * Response:
 * {
 *   success: true,
 *   data: {
 *     techniques: [
 *       {
 *         id, name, description, frequency, percentage,
 *         timeSeries, killChainPhases, platforms
 *       },
 *       ...
 *     ],
 *     statistics: { totalTechniques, totalObservations, averagePerCampaign, topTechnique },
 *     filters: { ... }
 *   },
 *   metadata: { ... }
 * }
 */
router.get('/attack-techniques', async (req, res) => {
  try {
    const { timeRange, country, sector } = req.query;

    logger.info(`[NationalSecurity API] GET /attack-techniques - filters:`, { timeRange, country, sector });

    // Validate country
    if (country && !/^[A-Z]{2}$/i.test(country)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid country parameter. Must be ISO 2-letter code'
      });
    }

    const result = await nsService.getAttackTechniques({
      timeRange: timeRange || '30d',
      country: country?.toUpperCase() || 'IT',
      sector: sector || undefined
    });

    res.json({
      success: true,
      data: result,
      metadata: {
        generatedAt: new Date().toISOString(),
        dataSource: 'OpenCTI + Mock Data',
        endpoint: '/api/national-security/attack-techniques',
        techniquesCount: result.techniques.length
      }
    });

  } catch (error) {
    logger.error('[NationalSecurity API] Attack techniques error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch attack techniques'
    });
  }
});

/**
 * GET /api/national-security/entities
 *
 * Get government entities with threat status and attack counts
 *
 * Query Parameters:
 * - country: ISO 2-letter country code (default: IT)
 *
 * Response:
 * {
 *   success: true,
 *   data: [
 *     {
 *       name, sector, country,
 *       totalAttacks, criticalAttacks, lastAttack,
 *       threatActors, riskScore, status
 *     },
 *     ...
 *   ],
 *   metadata: { count, highRiskCount, criticalCount, ... }
 * }
 */
router.get('/entities', async (req, res) => {
  try {
    const { country } = req.query;

    logger.info(`[NationalSecurity API] GET /entities - country: ${country}`);

    // Validate country
    if (country && !/^[A-Z]{2}$/i.test(country)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid country parameter. Must be ISO 2-letter code'
      });
    }

    const entities = await nsService.getGovernmentEntities({
      country: country?.toUpperCase() || 'IT'
    });

    // Calculate summary statistics
    const criticalCount = entities.filter(e => e.status === 'critical').length;
    const highRiskCount = entities.filter(e => e.status === 'high-risk').length;
    const totalAttacks = entities.reduce((sum, e) => sum + e.totalAttacks, 0);

    res.json({
      success: true,
      data: entities,
      metadata: {
        generatedAt: new Date().toISOString(),
        dataSource: 'OpenCTI + Mock Data',
        endpoint: '/api/national-security/entities',
        count: entities.length,
        summary: {
          critical: criticalCount,
          highRisk: highRiskCount,
          totalAttacks: totalAttacks
        },
        filters: { country }
      }
    });

  } catch (error) {
    logger.error('[NationalSecurity API] Entities error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch government entities'
    });
  }
});

/**
 * GET /api/national-security/sectors
 *
 * Get available government sectors for filtering
 *
 * Response:
 * {
 *   success: true,
 *   data: {
 *     sectors: [...],
 *     description: { ... }
 *   }
 * }
 */
router.get('/sectors', async (req, res) => {
  try {
    const sectors = [
      {
        id: 'government-national',
        name: 'National Government',
        description: 'Federal/National government agencies and ministries'
      },
      {
        id: 'government-regional',
        name: 'Regional Government',
        description: 'State, provincial, and regional government entities'
      },
      {
        id: 'government-local',
        name: 'Local Government',
        description: 'Municipal and local government offices'
      },
      {
        id: 'defense',
        name: 'Defense Sector',
        description: 'Military and defense organizations'
      },
      {
        id: 'military',
        name: 'Military',
        description: 'Armed forces and military installations'
      },
      {
        id: 'intelligence',
        name: 'Intelligence Services',
        description: 'Intelligence and security agencies'
      },
      {
        id: 'law-enforcement',
        name: 'Law Enforcement',
        description: 'Police and law enforcement agencies'
      },
      {
        id: 'emergency-services',
        name: 'Emergency Services',
        description: 'Emergency response and civil protection'
      }
    ];

    res.json({
      success: true,
      data: {
        sectors: sectors,
        total: sectors.length
      },
      metadata: {
        generatedAt: new Date().toISOString(),
        endpoint: '/api/national-security/sectors'
      }
    });

  } catch (error) {
    logger.error('[NationalSecurity API] Sectors error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch sectors'
    });
  }
});

/**
 * GET /api/national-security/statistics
 *
 * Get comprehensive statistics across all dimensions
 *
 * Query Parameters:
 * - country: ISO 2-letter country code (default: IT)
 * - timeRange: 24h, 7d, 30d, 1y
 *
 * Response:
 * {
 *   success: true,
 *   data: {
 *     campaignStats, actorStats, techniqueStats, sectorStats
 *   }
 * }
 */
router.get('/statistics', async (req, res) => {
  try {
    const { country, timeRange } = req.query;

    logger.info(`[NationalSecurity API] GET /statistics - country: ${country}, timeRange: ${timeRange}`);

    // Get all data in parallel
    const [overview, aptActivity, actors, techniques, entities] = await Promise.all([
      nsService.getOverview({ country: country || 'IT', timeRange: timeRange || '30d' }),
      nsService.getAPTActivity({ country: country || 'IT', timeRange: timeRange || '30d' }),
      nsService.getThreatActorsTargetingGovernment({ targetCountry: country || 'IT' }),
      nsService.getAttackTechniques({ country: country || 'IT', timeRange: timeRange || '30d' }),
      nsService.getGovernmentEntities({ country: country || 'IT' })
    ]);

    const statistics = {
      overview: overview.summary,
      campaigns: {
        total: aptActivity.total,
        active: aptActivity.campaigns.filter(c => c.status === 'active').length,
        critical: aptActivity.campaigns.filter(c => c.severity === 'critical').length,
        bySeverity: {
          critical: aptActivity.campaigns.filter(c => c.severity === 'critical').length,
          high: aptActivity.campaigns.filter(c => c.severity === 'high').length,
          medium: aptActivity.campaigns.filter(c => c.severity === 'medium').length,
          low: aptActivity.campaigns.filter(c => c.severity === 'low').length
        }
      },
      actors: {
        total: actors.length,
        averageThreatScore: (actors.reduce((sum, a) => sum + a.threatScore, 0) / actors.length).toFixed(1),
        topActor: actors[0]?.name || 'N/A'
      },
      techniques: techniques.statistics,
      entities: {
        total: entities.length,
        critical: entities.filter(e => e.status === 'critical').length,
        highRisk: entities.filter(e => e.status === 'high-risk').length,
        totalAttacks: entities.reduce((sum, e) => sum + e.totalAttacks, 0)
      }
    };

    res.json({
      success: true,
      data: statistics,
      metadata: {
        generatedAt: new Date().toISOString(),
        dataSource: 'OpenCTI + Mock Data',
        endpoint: '/api/national-security/statistics',
        filters: { country, timeRange }
      }
    });

  } catch (error) {
    logger.error('[NationalSecurity API] Statistics error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to fetch statistics'
    });
  }
});

/**
 * GET /api/national-security/health
 *
 * Health check endpoint for National Security Dashboard
 */
router.get('/health', async (req, res) => {
  try {
    const nsService = new NationalSecurityService();
    const isOpenCTIConfigured = nsService.openCTIService.isConfigured();

    res.json({
      success: true,
      data: {
        service: 'National Security Dashboard',
        status: 'operational',
        openCTI: isOpenCTIConfigured ? 'connected' : 'not configured (using mock data)',
        endpoints: [
          '/api/national-security/overview',
          '/api/national-security/apt-activity',
          '/api/national-security/threat-actors',
          '/api/national-security/attack-techniques',
          '/api/national-security/entities',
          '/api/national-security/sectors',
          '/api/national-security/statistics'
        ],
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      error: error.message || 'Health check failed'
    });
  }
});

module.exports = router;
