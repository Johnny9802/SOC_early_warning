const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const NCSCCService = require('../services/ncscc.service');

/**
 * National Cyber Security Command Center (NCSCC) Routes
 *
 * High-performance API endpoints for real-time cyber attack monitoring
 * Used by security operations centers and incident response teams
 *
 * Performance targets:
 * - Response time: < 500ms (with cache)
 * - Response time: < 2000ms (without cache)
 * - Availability: 99.9%
 */

const ncsccService = new NCSCCService();

/**
 * GET /api/ncscc/apt-groups
 *
 * Get APT (Advanced Persistent Threat) groups from OpenCTI
 *
 * Query Parameters:
 * @param {number} limit - Maximum results (default: 50, max: 200)
 * @param {string} country - Filter by targeted country (ISO 2-letter code)
 * @param {string} sector - Filter by targeted sector
 * @param {boolean} cache - Use cached data (default: true)
 *
 * Response Format:
 * {
 *   "success": true,
 *   "data": {
 *     "groups": [
 *       {
 *         "id": "intrusion-set--xxx",
 *         "name": "APT28",
 *         "aliases": ["Fancy Bear", "Sofacy"],
 *         "description": "Russian state-sponsored APT group...",
 *         "sophistication": "advanced",
 *         "activity": "high",
 *         "resource_level": "government",
 *         "primary_motivation": "strategic",
 *         "goals": ["espionage", "disruption"],
 *         "first_seen": "2024-01-01T00:00:00.000Z",
 *         "last_seen": "2024-10-10T00:00:00.000Z",
 *         "targeted_countries": ["US", "UK", "DE"],
 *         "targeted_sectors": ["government", "defense"],
 *         "campaigns_count": 5,
 *         "confidence": 85
 *       }
 *     ],
 *     "totalCount": 50,
 *     "displayedCount": 50,
 *     "statistics": {
 *       "total": 50,
 *       "by_sophistication": { "advanced": 30, "intermediate": 15, "unknown": 5 },
 *       "by_activity": { "high": 10, "active": 20, "moderate": 15, "low": 5 },
 *       "top_targeted_countries": [...]
 *     }
 *   }
 * }
 */
router.get('/apt-groups', async (req, res) => {
  const startTime = Date.now();

  try {
    const {
      limit = 50,
      country,
      sector,
      cache = 'true'
    } = req.query;

    logger.info('[NCSCC API] GET /apt-groups - filters:', { limit, country, sector, cache });

    const limitNum = parseInt(limit, 10);
    if (isNaN(limitNum) || limitNum < 1 || limitNum > 200) {
      return res.status(400).json({
        success: false,
        error: 'Invalid limit parameter',
        details: 'Limit must be a number between 1 and 200'
      });
    }

    const useCache = cache.toLowerCase() !== 'false';

    const result = await ncsccService.getAPTGroups({
      limit: limitNum,
      country,
      sector,
      useCache
    });

    const responseTime = Date.now() - startTime;

    res.json({
      success: true,
      data: result,
      metadata: {
        endpoint: '/api/ncscc/apt-groups',
        responseTime: `${responseTime}ms`,
        cached: useCache,
        timestamp: new Date().toISOString()
      }
    });

    logger.info(`[NCSCC API] APT groups sent in ${responseTime}ms (${result.displayedCount}/${result.totalCount} groups)`);

  } catch (error) {
    const responseTime = Date.now() - startTime;
    logger.error('[NCSCC API] Error in /apt-groups:', error);

    res.status(500).json({
      success: false,
      error: 'Failed to fetch APT groups',
      details: error.message,
      metadata: {
        endpoint: '/api/ncscc/apt-groups',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  }
});

/**
 * GET /api/ncscc/attacks
 *
 * Get attack patterns and campaigns from OpenCTI
 *
 * Query Parameters:
 * @param {number} limit - Maximum results (default: 50, max: 200)
 * @param {string} type - Filter by attack type (attack_pattern, indicator, campaign)
 * @param {string} country - Filter by targeted country
 * @param {boolean} cache - Use cached data (default: true)
 *
 * Response Format:
 * {
 *   "success": true,
 *   "data": {
 *     "attacks": [
 *       {
 *         "id": "attack-pattern--xxx",
 *         "attack_id": "T1566",
 *         "name": "Phishing",
 *         "description": "Adversaries may send phishing messages...",
 *         "type": "attack_pattern",
 *         "mitre_id": "T1566",
 *         "platforms": ["Windows", "Linux", "macOS"],
 *         "severity": "high",
 *         "status": "active",
 *         "first_observed": "2024-01-01T00:00:00.000Z",
 *         "last_observed": "2024-10-10T00:00:00.000Z",
 *         "confidence": 80
 *       }
 *     ],
 *     "totalCount": 100,
 *     "displayedCount": 50,
 *     "statistics": {
 *       "by_type": { "attack_pattern": 50, "indicator": 30, "campaign": 20 },
 *       "by_severity": { "critical": 10, "high": 40, "medium": 30, "low": 20 }
 *     }
 *   }
 * }
 */
router.get('/attacks', async (req, res) => {
  const startTime = Date.now();

  try {
    const {
      limit = 50,
      type,
      country,
      cache = 'true'
    } = req.query;

    logger.info('[NCSCC API] GET /attacks - filters:', { limit, type, country, cache });

    const limitNum = parseInt(limit, 10);
    if (isNaN(limitNum) || limitNum < 1 || limitNum > 200) {
      return res.status(400).json({
        success: false,
        error: 'Invalid limit parameter',
        details: 'Limit must be a number between 1 and 200'
      });
    }

    const useCache = cache.toLowerCase() !== 'false';

    const result = await ncsccService.getAttacks({
      limit: limitNum,
      type,
      country,
      useCache
    });

    const responseTime = Date.now() - startTime;

    res.json({
      success: true,
      data: result,
      metadata: {
        endpoint: '/api/ncscc/attacks',
        responseTime: `${responseTime}ms`,
        cached: useCache,
        timestamp: new Date().toISOString()
      }
    });

    logger.info(`[NCSCC API] Attacks sent in ${responseTime}ms (${result.displayedCount}/${result.totalCount} attacks)`);

  } catch (error) {
    const responseTime = Date.now() - startTime;
    logger.error('[NCSCC API] Error in /attacks:', error);

    res.status(500).json({
      success: false,
      error: 'Failed to fetch attacks',
      details: error.message,
      metadata: {
        endpoint: '/api/ncscc/attacks',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  }
});

/**
 * GET /api/ncscc/threats
 *
 * Get combined threat intelligence view (APT groups + attacks)
 *
 * Query Parameters:
 * @param {number} limit - Maximum results per category (default: 50)
 * @param {boolean} cache - Use cached data (default: true)
 *
 * Response Format:
 * {
 *   "success": true,
 *   "data": {
 *     "apt_groups": [...],
 *     "attacks": [...],
 *     "summary": {
 *       "total_apt_groups": 50,
 *       "active_apt_groups": 25,
 *       "total_attacks": 100,
 *       "recent_attacks": 45,
 *       "severity_breakdown": { "critical": 10, "high": 40, "medium": 30, "low": 20 },
 *       "top_targeted_countries": [...],
 *       "top_attack_types": [...]
 *     }
 *   }
 * }
 */
router.get('/threats', async (req, res) => {
  const startTime = Date.now();

  try {
    const {
      limit = 50,
      cache = 'true'
    } = req.query;

    logger.info('[NCSCC API] GET /threats - filters:', { limit, cache });

    const limitNum = parseInt(limit, 10);
    if (isNaN(limitNum) || limitNum < 1 || limitNum > 200) {
      return res.status(400).json({
        success: false,
        error: 'Invalid limit parameter',
        details: 'Limit must be a number between 1 and 200'
      });
    }

    const useCache = cache.toLowerCase() !== 'false';

    const result = await ncsccService.getThreats({
      limit: limitNum,
      useCache
    });

    const responseTime = Date.now() - startTime;

    res.json({
      success: result.success,
      data: result.data,
      metadata: {
        endpoint: '/api/ncscc/threats',
        responseTime: `${responseTime}ms`,
        cached: useCache,
        timestamp: new Date().toISOString()
      }
    });

    logger.info(`[NCSCC API] Combined threats sent in ${responseTime}ms`);

  } catch (error) {
    const responseTime = Date.now() - startTime;
    logger.error('[NCSCC API] Error in /threats:', error);

    res.status(500).json({
      success: false,
      error: 'Failed to fetch threat intelligence',
      details: error.message,
      metadata: {
        endpoint: '/api/ncscc/threats',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  }
});

/**
 * GET /api/ncscc/active-attacks
 *
 * Get currently active cyber attacks with real-time threat intelligence
 *
 * Query Parameters:
 * @param {string} severity - Filter by severity level (critical, high, medium, low)
 * @param {string} attackType - Filter by attack type
 * @param {string} country - Filter by destination country (ISO 2-letter code)
 * @param {string} timeRange - Time range filter (default: all)
 * @param {number} limit - Maximum results to return (default: 50, max: 200)
 * @param {boolean} cache - Use cached data (default: true)
 */
router.get('/active-attacks', async (req, res) => {
  const startTime = Date.now();

  try {
    const {
      severity,
      attackType,
      country,
      timeRange = 'all',
      limit = 50,
      cache = 'true'
    } = req.query;

    logger.info('[NCSCC API] GET /active-attacks - filters:', {
      severity,
      attackType,
      country,
      timeRange,
      limit,
      cache
    });

    // Validate severity parameter
    if (severity) {
      const validSeverities = ['critical', 'high', 'medium', 'low'];
      const severityValues = severity.toLowerCase().split(',').map(s => s.trim());
      const invalidSeverities = severityValues.filter(s => !validSeverities.includes(s));

      if (invalidSeverities.length > 0) {
        return res.status(400).json({
          success: false,
          error: 'Invalid severity parameter',
          details: `Valid values: ${validSeverities.join(', ')}. Invalid values: ${invalidSeverities.join(', ')}`,
          example: '/api/ncscc/active-attacks?severity=critical,high'
        });
      }
    }

    // Validate attackType parameter
    if (attackType) {
      const validTypes = [
        'ddos',
        'malware',
        'ransomware',
        'phishing',
        'intrusion',
        'apt_campaign',
        'vulnerability_exploitation',
        'reconnaissance',
        'unknown'
      ];
      const typeValues = attackType.toLowerCase().split(',').map(t => t.trim());
      const invalidTypes = typeValues.filter(t => !validTypes.includes(t));

      if (invalidTypes.length > 0) {
        return res.status(400).json({
          success: false,
          error: 'Invalid attackType parameter',
          details: `Valid values: ${validTypes.join(', ')}. Invalid values: ${invalidTypes.join(', ')}`,
          example: '/api/ncscc/active-attacks?attackType=ddos,ransomware'
        });
      }
    }

    // Validate country parameter
    if (country) {
      const countryValues = country.toUpperCase().split(',').map(c => c.trim());
      const invalidCountries = countryValues.filter(c => !/^[A-Z]{2}$/.test(c));

      if (invalidCountries.length > 0) {
        return res.status(400).json({
          success: false,
          error: 'Invalid country parameter',
          details: `Must be ISO 2-letter country codes. Invalid values: ${invalidCountries.join(', ')}`,
          example: '/api/ncscc/active-attacks?country=IT,US,UK'
        });
      }
    }

    // Validate timeRange parameter
    if (timeRange) {
      const validRanges = ['1h', '24h', '7d', '30d', '90d', '1y', 'all'];
      if (!validRanges.includes(timeRange)) {
        return res.status(400).json({
          success: false,
          error: 'Invalid timeRange parameter',
          details: `Valid values: ${validRanges.join(', ')}. Provided value: ${timeRange}`,
          examples: [
            '/api/ncscc/active-attacks?timeRange=7d',
            '/api/ncscc/active-attacks?timeRange=30d',
            '/api/ncscc/active-attacks?timeRange=all'
          ]
        });
      }
    }

    // Validate limit parameter
    const limitNum = parseInt(limit, 10);
    if (isNaN(limitNum) || limitNum < 1 || limitNum > 200) {
      return res.status(400).json({
        success: false,
        error: 'Invalid limit parameter',
        details: 'Limit must be a number between 1 and 200',
        example: '/api/ncscc/active-attacks?limit=50'
      });
    }

    const useCache = cache.toLowerCase() !== 'false';

    const result = await ncsccService.getActiveAttacks({
      severity,
      attackType,
      country,
      timeRange,
      limit: limitNum,
      useCache
    });

    const responseTime = Date.now() - startTime;

    if (responseTime > 500) {
      logger.warn(`[NCSCC API] Slow response: ${responseTime}ms (target: <500ms)`);
    }

    res.json({
      success: true,
      data: result,
      metadata: {
        endpoint: '/api/ncscc/active-attacks',
        responseTime: `${responseTime}ms`,
        cached: useCache && result.lastUpdate !== null,
        timestamp: new Date().toISOString(),
        performanceTarget: '500ms',
        performanceMet: responseTime < 500
      }
    });

    logger.info(`[NCSCC API] Response sent in ${responseTime}ms (${result.displayedCount}/${result.totalCount} attacks, timeRange: ${timeRange})`);

  } catch (error) {
    const responseTime = Date.now() - startTime;
    logger.error('[NCSCC API] Error in /active-attacks:', error);

    let statusCode = 500;
    let errorMessage = 'Internal server error';

    if (error.message.includes('timeout')) {
      statusCode = 503;
      errorMessage = 'Service temporarily unavailable - external services timeout';
    } else if (error.message.includes('rate limit')) {
      statusCode = 429;
      errorMessage = 'Rate limit exceeded on external services';
    }

    res.status(statusCode).json({
      success: false,
      error: errorMessage,
      details: error.message,
      metadata: {
        endpoint: '/api/ncscc/active-attacks',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  }
});

/**
 * GET /api/ncscc/cyber-threat-index
 *
 * Calculate overall cyber threat index (0-100 score)
 * Aggregates: active attacks severity, threat actor sophistication, recent trends
 */
router.get('/cyber-threat-index', async (req, res) => {
  const startTime = Date.now();
  try {
    const { country = 'IT', timeRange = '30d' } = req.query;

    const result = await ncsccService.getCyberThreatIndex({ country, timeRange });

    const responseTime = Date.now() - startTime;
    res.json({
      success: true,
      data: result,
      metadata: {
        endpoint: '/api/ncscc/cyber-threat-index',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    logger.error('[NCSCC API] Cyber Threat Index error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to calculate cyber threat index',
      details: error.message
    });
  }
});

/**
 * GET /api/ncscc/mitre-heatmap
 *
 * MITRE ATT&CK tactics/techniques heatmap data
 */
router.get('/mitre-heatmap', async (req, res) => {
  const startTime = Date.now();
  try {
    const { timeRange = '30d' } = req.query;

    const result = await ncsccService.getMITREHeatmap({ timeRange });

    const responseTime = Date.now() - startTime;
    res.json({
      success: true,
      data: result,
      metadata: {
        endpoint: '/api/ncscc/mitre-heatmap',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    logger.error('[NCSCC API] MITRE Heatmap error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to generate MITRE heatmap',
      details: error.message
    });
  }
});

/**
 * GET /api/ncscc/ransomware-tracker
 *
 * Active ransomware campaigns
 */
router.get('/ransomware-tracker', async (req, res) => {
  const startTime = Date.now();
  try {
    const { limit = 20, country } = req.query;

    const result = await ncsccService.getRansomwareCampaigns({ limit: parseInt(limit), country });

    const responseTime = Date.now() - startTime;
    res.json({
      success: true,
      data: result,
      metadata: {
        endpoint: '/api/ncscc/ransomware-tracker',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    logger.error('[NCSCC API] Ransomware Tracker error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch ransomware campaigns',
      details: error.message
    });
  }
});

/**
 * GET /api/ncscc/phishing-tracker
 *
 * Active phishing campaigns
 */
router.get('/phishing-tracker', async (req, res) => {
  const startTime = Date.now();
  try {
    const { limit = 20, country } = req.query;

    const result = await ncsccService.getPhishingCampaigns({ limit: parseInt(limit), country });

    const responseTime = Date.now() - startTime;
    res.json({
      success: true,
      data: result,
      metadata: {
        endpoint: '/api/ncscc/phishing-tracker',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    logger.error('[NCSCC API] Phishing Tracker error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch phishing campaigns',
      details: error.message
    });
  }
});

/**
 * GET /api/ncscc/ioc-tracker
 *
 * Indicators of Compromise (IPs, hashes, domains)
 */
router.get('/ioc-tracker', async (req, res) => {
  const startTime = Date.now();
  try {
    const { limit = 50, type, country } = req.query;

    const result = await ncsccService.getIOCs({
      limit: parseInt(limit),
      type, // 'ip', 'hash', 'domain', or 'all'
      country
    });

    const responseTime = Date.now() - startTime;
    res.json({
      success: true,
      data: result,
      metadata: {
        endpoint: '/api/ncscc/ioc-tracker',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    logger.error('[NCSCC API] IOC Tracker error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch IOCs',
      details: error.message
    });
  }
});

/**
 * GET /api/ncscc/ioc-apt-correlation
 *
 * IOC to APT group correlation graph
 */
router.get('/ioc-apt-correlation', async (req, res) => {
  const startTime = Date.now();
  try {
    const { limit = 100 } = req.query;

    const result = await ncsccService.getIOCAPTCorrelation({ limit: parseInt(limit) });

    const responseTime = Date.now() - startTime;
    res.json({
      success: true,
      data: result,
      metadata: {
        endpoint: '/api/ncscc/ioc-apt-correlation',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    logger.error('[NCSCC API] IOC-APT Correlation error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to generate correlation graph',
      details: error.message
    });
  }
});

/**
 * GET /api/ncscc/malware-dashboard
 *
 * Malware families with detection rates
 */
router.get('/malware-dashboard', async (req, res) => {
  const startTime = Date.now();
  try {
    const { limit = 20 } = req.query;

    const result = await ncsccService.getMalwareDashboard({ limit: parseInt(limit) });

    const responseTime = Date.now() - startTime;
    res.json({
      success: true,
      data: result,
      metadata: {
        endpoint: '/api/ncscc/malware-dashboard',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    logger.error('[NCSCC API] Malware Dashboard error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch malware data',
      details: error.message
    });
  }
});

/**
 * GET /api/ncscc/incident-timeline
 *
 * Timeline of significant cyber incidents
 */
router.get('/incident-timeline', async (req, res) => {
  const startTime = Date.now();
  try {
    const { timeRange = '90d', country } = req.query;

    const result = await ncsccService.getIncidentTimeline({ timeRange, country });

    const responseTime = Date.now() - startTime;
    res.json({
      success: true,
      data: result,
      metadata: {
        endpoint: '/api/ncscc/incident-timeline',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    logger.error('[NCSCC API] Incident Timeline error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to generate incident timeline',
      details: error.message
    });
  }
});

/**
 * GET /api/ncscc/cve-exploitation-tracker
 *
 * Track CVEs being actively exploited with EPSS scores
 */
router.get('/cve-exploitation-tracker', async (req, res) => {
  const startTime = Date.now();
  try {
    const { limit = 30, minCVSS = 7.0 } = req.query;

    const result = await ncsccService.getCVEExploitationTracker({
      limit: parseInt(limit),
      minCVSS: parseFloat(minCVSS)
    });

    const responseTime = Date.now() - startTime;
    res.json({
      success: true,
      data: result,
      metadata: {
        endpoint: '/api/ncscc/cve-exploitation-tracker',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    logger.error('[NCSCC API] CVE Exploitation Tracker error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch CVE exploitation data',
      details: error.message
    });
  }
});

/**
 * POST /api/ncscc/active-attacks/refresh
 *
 * Force refresh of active attacks data (clears cache)
 */
router.post('/active-attacks/refresh', async (req, res) => {
  const startTime = Date.now();

  try {
    logger.info('[NCSCC API] POST /active-attacks/refresh - forcing cache refresh');

    ncsccService.clearCache();

    const result = await ncsccService.getActiveAttacks({
      useCache: false,
      limit: 50
    });

    const responseTime = Date.now() - startTime;

    res.json({
      success: true,
      message: 'Cache cleared, fetched fresh data',
      data: result,
      metadata: {
        endpoint: '/api/ncscc/active-attacks/refresh',
        responseTime: `${responseTime}ms`,
        cached: false,
        timestamp: new Date().toISOString()
      }
    });

    logger.info(`[NCSCC API] Cache refreshed in ${responseTime}ms`);

  } catch (error) {
    const responseTime = Date.now() - startTime;
    logger.error('[NCSCC API] Error in /active-attacks/refresh:', error);

    res.status(500).json({
      success: false,
      error: 'Failed to refresh active attacks data',
      details: error.message,
      metadata: {
        endpoint: '/api/ncscc/active-attacks/refresh',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  }
});

/**
 * GET /api/ncscc/health
 *
 * Get NCSCC service health status and data source availability
 */
router.get('/health', async (req, res) => {
  try {
    const health = await ncsccService.getHealthStatus();

    const statusCode = health.status === 'operational' ? 200 : 503;

    res.status(statusCode).json({
      success: true,
      data: health,
      metadata: {
        endpoint: '/api/ncscc/health',
        timestamp: new Date().toISOString()
      }
    });

  } catch (error) {
    logger.error('[NCSCC API] Error in /health:', error);

    res.status(500).json({
      success: false,
      error: 'Health check failed',
      details: error.message,
      metadata: {
        endpoint: '/api/ncscc/health',
        timestamp: new Date().toISOString()
      }
    });
  }
});

/**
 * GET /api/ncscc/statistics
 *
 * Get aggregated statistics about active attacks
 */
router.get('/statistics', async (req, res) => {
  const startTime = Date.now();

  try {
    logger.info('[NCSCC API] GET /statistics');

    const result = await ncsccService.getActiveAttacks({
      limit: 1000,
      useCache: true
    });

    const responseTime = Date.now() - startTime;

    res.json({
      success: true,
      data: {
        ...result.statistics,
        lastUpdate: result.lastUpdate
      },
      metadata: {
        endpoint: '/api/ncscc/statistics',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString(),
        dataPoints: result.totalCount
      }
    });

  } catch (error) {
    const responseTime = Date.now() - startTime;
    logger.error('[NCSCC API] Error in /statistics:', error);

    res.status(500).json({
      success: false,
      error: 'Failed to fetch statistics',
      details: error.message,
      metadata: {
        endpoint: '/api/ncscc/statistics',
        responseTime: `${responseTime}ms`,
        timestamp: new Date().toISOString()
      }
    });
  }
});

/**
 * GET /api/ncscc/attack-types
 *
 * Get list of available attack types for filtering
 */
router.get('/attack-types', (req, res) => {
  const attackTypes = [
    {
      id: 'ddos',
      name: 'DDoS Attack',
      description: 'Distributed Denial of Service - overwhelming target with traffic'
    },
    {
      id: 'malware',
      name: 'Malware',
      description: 'Malicious software including trojans, worms, and viruses'
    },
    {
      id: 'ransomware',
      name: 'Ransomware',
      description: 'Malware that encrypts data and demands ransom payment'
    },
    {
      id: 'phishing',
      name: 'Phishing',
      description: 'Social engineering attacks via email or messaging'
    },
    {
      id: 'intrusion',
      name: 'Intrusion',
      description: 'Unauthorized access to systems or networks'
    },
    {
      id: 'apt_campaign',
      name: 'APT Campaign',
      description: 'Advanced Persistent Threat - sophisticated, targeted attacks'
    },
    {
      id: 'vulnerability_exploitation',
      name: 'Vulnerability Exploitation',
      description: 'Exploiting known security vulnerabilities'
    },
    {
      id: 'reconnaissance',
      name: 'Reconnaissance',
      description: 'Information gathering and network scanning'
    },
    {
      id: 'unknown',
      name: 'Unknown',
      description: 'Attack type not yet classified'
    }
  ];

  res.json({
    success: true,
    data: attackTypes,
    metadata: {
      endpoint: '/api/ncscc/attack-types',
      timestamp: new Date().toISOString(),
      count: attackTypes.length
    }
  });
});

/**
 * GET /api/ncscc/time-ranges
 *
 * Get list of available time ranges for filtering
 */
router.get('/time-ranges', (req, res) => {
  const timeRanges = [
    {
      id: '1h',
      name: 'Last Hour',
      description: 'Attacks detected in the last 60 minutes'
    },
    {
      id: '24h',
      name: 'Last 24 Hours',
      description: 'Attacks detected in the last day'
    },
    {
      id: '7d',
      name: 'Last 7 Days',
      description: 'Attacks detected in the last week'
    },
    {
      id: '30d',
      name: 'Last 30 Days',
      description: 'Attacks detected in the last month'
    },
    {
      id: '90d',
      name: 'Last 90 Days',
      description: 'Attacks detected in the last quarter'
    },
    {
      id: '1y',
      name: 'Last Year',
      description: 'Attacks detected in the last 365 days'
    },
    {
      id: 'all',
      name: 'All Time',
      description: 'All historical attack data'
    }
  ];

  res.json({
    success: true,
    data: timeRanges,
    metadata: {
      endpoint: '/api/ncscc/time-ranges',
      timestamp: new Date().toISOString(),
      count: timeRanges.length
    }
  });
});

module.exports = router;
