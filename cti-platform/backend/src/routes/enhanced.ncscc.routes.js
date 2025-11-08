/**
 * Enhanced NCSCC API Routes
 *
 * Provides comprehensive threat intelligence endpoints with:
 * - Multi-source data aggregation
 * - Real-time alerting
 * - Threat correlation
 * - IP enrichment
 * - Export capabilities
 */

const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();

const multiSourceAggregator = require('../services/multi-source.aggregator');
const alertService = require('../services/alert.service');
const NCSCCService = require('../services/ncscc.service');

const ncsccService = new NCSCCService();

/**
 * GET /api/ncscc/enhanced/threats
 *
 * Get aggregated threats from ALL sources (OpenCTI, OTX, VirusTotal, etc.)
 * NO MOCK DATA - All real threat intelligence
 */
router.get('/enhanced/threats', async (req, res) => {
  try {
    const {
      country = null,
      timeRange = '30d',
      limit = 100,
      includeIOCs = 'true',
      includeAPTs = 'true',
      includeVulns = 'true'
    } = req.query;

    logger.info(`[NCSCC Enhanced] GET /enhanced/threats - country=${country}, timeRange=${timeRange}`);

    const data = await multiSourceAggregator.aggregateThreats({
      country,
      timeRange,
      limit: parseInt(limit),
      includeIOCs: includeIOCs === 'true',
      includeAPTs: includeAPTs === 'true',
      includeVulns: includeVulns === 'true'
    });

    // Process alerts for critical threats
    for (const threat of data.threats) {
      if (threat.severity === 'critical' || threat.severity === 'high') {
        await alertService.processData(threat);
      }
    }

    res.json({
      success: true,
      data,
      message: `Aggregated ${data.threats.length} threats from ${data.sources.length} sources`
    });

  } catch (error) {
    logger.error('[NCSCC Enhanced] Error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/ncscc/enhanced/correlate
 *
 * Get threat correlations across multiple sources
 * Links IOCs → APT Groups → Campaigns → Vulnerabilities
 */
router.get('/enhanced/correlate', async (req, res) => {
  try {
    const {
      country = null,
      timeRange = '30d',
      limit = 100
    } = req.query;

    logger.info(`[NCSCC Enhanced] GET /enhanced/correlate`);

    const data = await multiSourceAggregator.correlateThreats({
      country,
      timeRange,
      limit: parseInt(limit)
    });

    res.json({
      success: true,
      data,
      message: `Found ${data.correlations.iocToAPT.length} IOC-APT links, ${data.correlations.campaignToVuln.length} campaign-vuln links`
    });

  } catch (error) {
    logger.error('[NCSCC Enhanced] Correlation error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/ncscc/enhanced/enrich-ip/:ip
 *
 * Enrich IP with multi-source intelligence
 * Uses: GreyNoise, Shodan, AbuseIPDB, IPInfo, VirusTotal
 */
router.get('/enhanced/enrich-ip/:ip', async (req, res) => {
  try {
    const { ip } = req.params;

    logger.info(`[NCSCC Enhanced] GET /enhanced/enrich-ip/${ip}`);

    const data = await multiSourceAggregator.enrichIP(ip);

    res.json({
      success: true,
      data,
      message: `IP enriched with ${data.sources.length} sources`
    });

  } catch (error) {
    logger.error('[NCSCC Enhanced] IP enrichment error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/ncscc/enhanced/status
 *
 * Get status of all threat intelligence sources
 */
router.get('/enhanced/status', async (req, res) => {
  try {
    const status = multiSourceAggregator.getStatus();

    res.json({
      success: true,
      data: status,
      message: `${status.enabled.length}/${status.total} sources enabled`
    });

  } catch (error) {
    logger.error('[NCSCC Enhanced] Status error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

// =====================================================
// ALERTING ENDPOINTS
// =====================================================

/**
 * GET /api/ncscc/alerts
 *
 * Get all alerts (with optional filters)
 */
router.get('/alerts', async (req, res) => {
  try {
    const {
      severity = null,
      status = null,
      acknowledged = null,
      since = null,
      limit = 100
    } = req.query;

    logger.info(`[NCSCC Alerts] GET /alerts`);

    const alerts = alertService.getAlerts({
      severity,
      status,
      acknowledged,
      since,
      limit: parseInt(limit)
    });

    res.json({
      success: true,
      data: {
        alerts,
        totalCount: alerts.length
      },
      message: `Retrieved ${alerts.length} alerts`
    });

  } catch (error) {
    logger.error('[NCSCC Alerts] Error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/ncscc/alerts/statistics
 *
 * Get alert statistics
 */
router.get('/alerts/statistics', async (req, res) => {
  try {
    const { timeRange = '24h' } = req.query;

    logger.info(`[NCSCC Alerts] GET /alerts/statistics`);

    const stats = alertService.getStatistics(timeRange);

    res.json({
      success: true,
      data: stats,
      message: `Alert statistics for ${timeRange}`
    });

  } catch (error) {
    logger.error('[NCSCC Alerts] Statistics error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/ncscc/alerts/:id/acknowledge
 *
 * Acknowledge an alert
 */
router.post('/alerts/:id/acknowledge', async (req, res) => {
  try {
    const { id } = req.params;
    const { userId = 'system' } = req.body;

    logger.info(`[NCSCC Alerts] POST /alerts/${id}/acknowledge`);

    const success = alertService.acknowledgeAlert(id, userId);

    if (success) {
      res.json({
        success: true,
        message: `Alert ${id} acknowledged`
      });
    } else {
      res.status(404).json({
        success: false,
        error: 'Alert not found'
      });
    }

  } catch (error) {
    logger.error('[NCSCC Alerts] Acknowledge error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/ncscc/alerts/:id/dismiss
 *
 * Dismiss an alert
 */
router.post('/alerts/:id/dismiss', async (req, res) => {
  try {
    const { id } = req.params;
    const { userId = 'system', reason = 'No reason provided' } = req.body;

    logger.info(`[NCSCC Alerts] POST /alerts/${id}/dismiss`);

    const success = alertService.dismissAlert(id, userId, reason);

    if (success) {
      res.json({
        success: true,
        message: `Alert ${id} dismissed`
      });
    } else {
      res.status(404).json({
        success: false,
        error: 'Alert not found'
      });
    }

  } catch (error) {
    logger.error('[NCSCC Alerts] Dismiss error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/ncscc/alerts/rules
 *
 * Get all alert rules
 */
router.get('/alerts/rules', async (req, res) => {
  try {
    logger.info(`[NCSCC Alerts] GET /alerts/rules`);

    const rules = alertService.getRules();

    res.json({
      success: true,
      data: {
        rules,
        totalCount: rules.length
      },
      message: `Retrieved ${rules.length} alert rules`
    });

  } catch (error) {
    logger.error('[NCSCC Alerts] Rules error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * PATCH /api/ncscc/alerts/rules/:id/toggle
 *
 * Enable/disable an alert rule
 */
router.patch('/alerts/rules/:id/toggle', async (req, res) => {
  try {
    const { id } = req.params;
    const { enabled } = req.body;

    logger.info(`[NCSCC Alerts] PATCH /alerts/rules/${id}/toggle - enabled=${enabled}`);

    const success = alertService.toggleRule(id, enabled === true);

    if (success) {
      res.json({
        success: true,
        message: `Rule ${id} ${enabled ? 'enabled' : 'disabled'}`
      });
    } else {
      res.status(404).json({
        success: false,
        error: 'Rule not found'
      });
    }

  } catch (error) {
    logger.error('[NCSCC Alerts] Toggle rule error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

// =====================================================
// EXPORT ENDPOINTS
// =====================================================

/**
 * GET /api/ncscc/export/threats
 *
 * Export threats in various formats (JSON, CSV)
 */
router.get('/export/threats', async (req, res) => {
  try {
    const {
      format = 'json',
      country = null,
      timeRange = '30d',
      severity = null
    } = req.query;

    logger.info(`[NCSCC Export] GET /export/threats - format=${format}`);

    // Get threats
    const data = await ncsccService.getActiveAttacks({
      country,
      timeRange,
      severity,
      limit: 1000
    });

    if (format === 'csv') {
      // Convert to CSV
      const csv = convertThreatsToCSV(data.attacks);
      res.setHeader('Content-Type', 'text/csv');
      res.setHeader('Content-Disposition', `attachment; filename="threats-${new Date().toISOString()}.csv"`);
      res.send(csv);
    } else {
      // Return JSON
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', `attachment; filename="threats-${new Date().toISOString()}.json"`);
      res.json(data);
    }

  } catch (error) {
    logger.error('[NCSCC Export] Error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/ncscc/export/alerts
 *
 * Export alerts in various formats
 */
router.get('/export/alerts', async (req, res) => {
  try {
    const {
      format = 'json',
      timeRange = '24h',
      severity = null
    } = req.query;

    logger.info(`[NCSCC Export] GET /export/alerts - format=${format}`);

    const alerts = alertService.getAlerts({
      severity,
      limit: 10000,
      since: getTimeRangeCutoff(timeRange)
    });

    if (format === 'csv') {
      const csv = convertAlertsToCSV(alerts);
      res.setHeader('Content-Type', 'text/csv');
      res.setHeader('Content-Disposition', `attachment; filename="alerts-${new Date().toISOString()}.csv"`);
      res.send(csv);
    } else {
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', `attachment; filename="alerts-${new Date().toISOString()}.json"`);
      res.json({ alerts, totalCount: alerts.length });
    }

  } catch (error) {
    logger.error('[NCSCC Export] Alerts error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

// =====================================================
// HELPER FUNCTIONS
// =====================================================

/**
 * Convert threats array to CSV format
 */
function convertThreatsToCSV(threats) {
  const headers = ['ID', 'Name', 'Severity', 'Attack Type', 'Source', 'Destination', 'Timestamp', 'Status', 'Confidence', 'Description'];
  const rows = threats.map(t => [
    t.id || t.attackId,
    `"${(t.name || t.mitreTechnique || 'Unknown').replace(/"/g, '""')}"`,
    t.severity,
    t.attackType,
    t.sourceCountry || t.sourceIP || 'Unknown',
    t.destinationCountry || t.targetCountry || 'Unknown',
    t.timestamp,
    t.status,
    t.confidence || 'N/A',
    `"${(t.description || '').substring(0, 200).replace(/"/g, '""')}"`
  ]);

  return [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
}

/**
 * Convert alerts array to CSV format
 */
function convertAlertsToCSV(alerts) {
  const headers = ['ID', 'Rule Name', 'Severity', 'Title', 'Description', 'Timestamp', 'Status', 'Acknowledged'];
  const rows = alerts.map(a => [
    a.id,
    `"${a.ruleName.replace(/"/g, '""')}"`,
    a.severity,
    `"${a.title.replace(/"/g, '""')}"`,
    `"${(a.description || '').replace(/"/g, '""')}"`,
    a.timestamp,
    a.status,
    a.acknowledged ? 'Yes' : 'No'
  ]);

  return [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
}

/**
 * Get time range cutoff date
 */
function getTimeRangeCutoff(timeRange) {
  const now = Date.now();
  switch (timeRange) {
    case '1h': return new Date(now - 1 * 60 * 60 * 1000).toISOString();
    case '24h': return new Date(now - 24 * 60 * 60 * 1000).toISOString();
    case '7d': return new Date(now - 7 * 24 * 60 * 60 * 1000).toISOString();
    case '30d': return new Date(now - 30 * 24 * 60 * 60 * 1000).toISOString();
    default: return new Date(now - 24 * 60 * 60 * 1000).toISOString();
  }
}

module.exports = router;
