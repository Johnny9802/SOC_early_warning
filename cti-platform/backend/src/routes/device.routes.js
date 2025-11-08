/**
 * Device Configuration Routes
 *
 * Endpoints for managing and querying configured devices for CVE filtering
 */

const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const deviceMatcher = require('../services/device-matcher.service');
const deviceCVEImport = require('../services/device-cve-import.service');
const cveFeedAPI = require('../services/cvefeed-api.service');
const { vulnerabilityOps } = require('../database/postgres');
const cisaKEVService = require('../services/cisa-kev.service');

/**
 * GET /api/devices
 * Get all active configured devices
 */
router.get('/', async (req, res) => {
  try {
    const devices = await deviceMatcher.getActiveDevices();

    res.json({
      success: true,
      count: devices.length,
      devices
    });
  } catch (error) {
    logger.error('[DeviceRoutes] Error fetching devices:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch devices',
      details: error.message
    });
  }
});

/**
 * GET /api/devices/stats
 * Get CVE statistics grouped by device
 *
 * Query params:
 *   - severity: comma-separated (critical,high,medium,low)
 *   - days: number of days to look back (default: 30)
 *   - deviceIds: comma-separated device IDs (optional)
 */
router.get('/stats', async (req, res) => {
  try {
    const {
      severity = 'critical,high',
      days = 30,
      deviceIds
    } = req.query;

    const filters = {
      severity: severity.split(',').map(s => s.trim()),
      days: parseInt(days, 10),
      deviceIds: deviceIds ? deviceIds.split(',').map(id => parseInt(id, 10)) : undefined
    };

    const stats = await deviceMatcher.getDeviceStats(filters);

    res.json({
      success: true,
      filters,
      stats
    });
  } catch (error) {
    logger.error('[DeviceRoutes] Error fetching device stats:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch device stats',
      details: error.message
    });
  }
});

/**
 * GET /api/devices/:deviceId/cves
 * Get CVEs affecting a specific device
 *
 * Query params:
 *   - severity: critical,high,medium,low (default: critical,high)
 *   - days: number of days (default: 30)
 *   - limit: max results (default: 100)
 */
router.get('/:deviceId/cves', async (req, res) => {
  try {
    const deviceId = parseInt(req.params.deviceId, 10);
    const {
      severity = 'critical,high',
      days = 30,
      limit = 100
    } = req.query;

    // Get device info
    const devices = await deviceMatcher.getActiveDevices();
    const device = devices.find(d => d.id === deviceId);

    if (!device) {
      return res.status(404).json({
        success: false,
        error: 'Device not found'
      });
    }

    // Calculate date range based on days parameter
    const daysNum = parseInt(days, 10);
    const startDate = new Date();
    startDate.setDate(startDate.getDate() - daysNum);

    logger.info(`[DeviceRoutes] GET /:deviceId/cves - Filtering CVEs: last ${daysNum} days (since ${startDate.toISOString()})`);

    // Query CVEs matching device vendor/product with time range filter
    const cves = await vulnerabilityOps.search({
      severity: severity.split(',').map(s => s.trim()),
      start_date: startDate.toISOString(),
      limit: parseInt(limit, 10)
    });

    // Filter CVEs by device matching
    const filtered = await deviceMatcher.filterByDevices(cves, [deviceId]);

    res.json({
      success: true,
      device: {
        id: device.id,
        name: device.display_name,
        vendor: device.vendor,
        product: device.product,
        category: device.category,
        priority: device.priority
      },
      filters: {
        severity: severity.split(','),
        days: parseInt(days, 10)
      },
      count: filtered.length,
      cves: filtered
    });
  } catch (error) {
    logger.error('[DeviceRoutes] Error fetching device CVEs:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch device CVEs',
      details: error.message
    });
  }
});

/**
 * POST /api/devices
 * Add a new device configuration
 *
 * Body:
 * {
 *   "vendor": "cisco",
 *   "product": "asa",
 *   "display_name": "Cisco ASA",
 *   "category": "firewall",
 *   "priority": 85,
 *   "tags": ["network", "firewall"],
 *   "cpe_pattern": "cpe:2.3:o:cisco:adaptive_security_appliance_software:*"
 * }
 */
router.post('/', async (req, res) => {
  try {
    const deviceConfig = req.body;

    // Validation
    if (!deviceConfig.vendor || !deviceConfig.product || !deviceConfig.display_name) {
      return res.status(400).json({
        success: false,
        error: 'Missing required fields: vendor, product, display_name'
      });
    }

    const result = await deviceMatcher.addDevice(deviceConfig);

    if (result.success) {
      res.status(201).json(result);
    } else {
      res.status(400).json(result);
    }
  } catch (error) {
    logger.error('[DeviceRoutes] Error adding device:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to add device',
      details: error.message
    });
  }
});

/**
 * PATCH /api/devices/:deviceId
 * Update a device configuration
 *
 * Body: { "priority": 95, "active": true, ... }
 */
router.patch('/:deviceId', async (req, res) => {
  try {
    const deviceId = parseInt(req.params.deviceId, 10);
    const updates = req.body;

    const result = await deviceMatcher.updateDevice(deviceId, updates);

    if (result.success) {
      res.json(result);
    } else {
      res.status(400).json(result);
    }
  } catch (error) {
    logger.error('[DeviceRoutes] Error updating device:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to update device',
      details: error.message
    });
  }
});

/**
 * DELETE /api/devices/:deviceId
 * Remove a device configuration
 */
router.delete('/:deviceId', async (req, res) => {
  try {
    const deviceId = parseInt(req.params.deviceId, 10);

    const result = await deviceMatcher.removeDevice(deviceId);

    if (result.success) {
      res.json({ success: true, message: 'Device removed' });
    } else {
      res.status(400).json(result);
    }
  } catch (error) {
    logger.error('[DeviceRoutes] Error removing device:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to remove device',
      details: error.message
    });
  }
});

/**
 * GET /api/devices/cves/overview
 * Get CVE overview for all configured devices
 *
 * Query params:
 *   - severity: critical,high,medium,low (default: critical,high)
 *   - days: number of days (default: 30)
 *   - deviceIds: comma-separated (optional, default: all)
 *   - limit: max CVEs per device (default: 5)
 *   - alertsOnly: boolean (optional) - filter to show only CVEs with active alerts
 */
router.get('/cves/overview', async (req, res) => {
  try {
    const {
      severity = 'critical,high',
      days = 30,
      deviceIds,
      limit = 5,
      alertsOnly
    } = req.query;

    const severityList = severity.split(',').map(s => s.trim());
    const daysNum = parseInt(days, 10);
    const limitNum = parseInt(limit, 10);
    const filterByAlerts = alertsOnly === 'true' || alertsOnly === '1';

    // Get devices
    const allDevices = await deviceMatcher.getActiveDevices();
    const targetDevices = deviceIds
      ? allDevices.filter(d => deviceIds.split(',').map(id => parseInt(id, 10)).includes(d.id))
      : allDevices;

    // Calculate date range based on days parameter
    const startDate = new Date();
    startDate.setDate(startDate.getDate() - daysNum);

    logger.info(`[DeviceRoutes] GET /cves/overview - Time Range Filter: ${daysNum} days (since ${startDate.toISOString()})`);
    logger.info(`[DeviceRoutes] Query params: severity=${severity}, days=${days}, alertsOnly=${alertsOnly}`);

    // If alertsOnly is enabled, fetch CVE IDs from alerts
    let alertCVEIds = [];
    if (filterByAlerts) {
      try {
        alertCVEIds = await cveFeedAPI.getCVEsFromAlerts({
          timestamp_after: startDate.toISOString()
        });
        logger.info(`[DeviceRoutes] Filtering by ${alertCVEIds.length} CVEs from alerts (since ${startDate.toISOString()})`);
      } catch (error) {
        logger.warn('[DeviceRoutes] Failed to fetch alerts, showing all CVEs:', error.message);
      }
    }

    // Query all CVEs in date range
    logger.info(`[DeviceRoutes] Querying database: severity=${severityList.join(',')}, start_date=${startDate.toISOString()}`);
    const allCves = await vulnerabilityOps.search({
      severity: severityList,
      start_date: startDate.toISOString(),
      limit: 1000 // Large limit for matching
    });
    logger.info(`[DeviceRoutes] Database returned ${allCves.length} CVEs matching filters`);

    // Filter by alerts if enabled
    const filteredCves = filterByAlerts
      ? alertCVEIds.length > 0
        ? allCves.filter(cve => alertCVEIds.includes(cve.cve_id))
        : [] // If alertsOnly is ON but no alerts exist, show empty list
      : allCves; // If alertsOnly is OFF, show all CVEs from local DB

    // Group CVEs by device
    const overview = {};

    for (const device of targetDevices) {
      const deviceKey = `device_${device.id}`;

      // Match CVEs to this device
      const matchedCves = [];
      for (const cve of filteredCves) {
        const matches = await deviceMatcher.matchCVE(cve);
        if (matches.some(m => m.id === device.id)) {
          // SEVERITY ESCALATION LOGIC: Check if CVE is in CISA KEV
          let processedCve = {
            ...cve,
            matched_device: device.display_name,
            has_alert: filterByAlerts ? true : alertCVEIds.includes(cve.cve_id)
          };

          // Check CISA KEV for severity escalation
          try {
            const kevResult = await cisaKEVService.getKEVByCVE(cve.cve_id);

            if (kevResult.found) {
              // Store original severity before escalation
              processedCve.original_severity = cve.severity;

              // Apply severity escalation rules
              let escalatedSeverity = cve.severity;
              const originalSeverity = (cve.severity || '').toUpperCase();

              if (originalSeverity === 'MEDIUM') {
                escalatedSeverity = 'HIGH';
              } else if (originalSeverity === 'HIGH') {
                escalatedSeverity = 'CRITICAL';
              } else if (originalSeverity === 'CRITICAL') {
                escalatedSeverity = 'GRAVISSIMO';
              }

              // Only mark as escalated if severity actually changed
              if (escalatedSeverity !== originalSeverity) {
                processedCve.severity = escalatedSeverity;
                processedCve.escalated_by_kev = true;
                processedCve.kev_data = {
                  date_added: kevResult.data.date_added,
                  due_date: kevResult.data.due_date,
                  ransomware: kevResult.data.known_ransomware_campaign_use
                };
              }
            }
          } catch (kevError) {
            // KEV check failed, continue without escalation
            logger.warn(`[DeviceRoutes] KEV check failed for ${cve.cve_id}:`, kevError.message);
          }

          matchedCves.push(processedCve);
        }
      }

      overview[deviceKey] = {
        device: {
          id: device.id,
          name: device.display_name,
          vendor: device.vendor,
          product: device.product,
          category: device.category,
          priority: device.priority
        },
        count: matchedCves.length,
        cves: matchedCves.slice(0, limitNum) // Top N CVEs
      };
    }

    // Calculate totals
    const totalCves = Object.values(overview).reduce((sum, d) => sum + d.count, 0);

    res.json({
      success: true,
      filters: {
        severity: severityList,
        days: daysNum,
        limit: limitNum,
        alertsOnly: filterByAlerts
      },
      totalDevices: targetDevices.length,
      totalCves,
      alertCVECount: filterByAlerts ? alertCVEIds.length : undefined,
      overview
    });
  } catch (error) {
    logger.error('[DeviceRoutes] Error fetching CVE overview:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch CVE overview',
      details: error.message
    });
  }
});

/**
 * POST /api/devices/cves/refresh
 * Manually trigger CVE import for all configured devices
 *
 * This fetches fresh CVEs from NVD API and saves them to database
 */
router.post('/cves/refresh', async (req, res) => {
  try {
    const { days = 90 } = req.body;

    // Start import in background
    const result = await deviceCVEImport.importForAllDevices({ days });

    res.json(result);
  } catch (error) {
    logger.error('[DeviceRoutes] Error refreshing CVEs:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to refresh CVEs',
      details: error.message
    });
  }
});

/**
 * GET /api/devices/cves/import-status
 * Get status of CVE import process
 */
router.get('/cves/import-status', async (req, res) => {
  try {
    const status = deviceCVEImport.getLastImportStatus();
    res.json(status);
  } catch (error) {
    logger.error('[DeviceRoutes] Error fetching import status:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch import status',
      details: error.message
    });
  }
});

/**
 * GET /api/devices/alerts
 * Get user alerts from CVEFeed.io
 *
 * Query params:
 *   - unread: boolean (optional) - filter by unread status
 *   - timestamp_after: ISO 8601 date (optional) - filter alerts after this date
 *   - timestamp_before: ISO 8601 date (optional) - filter alerts before this date
 *   - order_by: comma-separated (e.g., "-timestamp,unread") - sort order
 *   - page: integer - page number
 */
router.get('/alerts', async (req, res) => {
  try {
    const {
      unread,
      timestamp_after,
      timestamp_before,
      order_by,
      page
    } = req.query;

    const options = {};
    if (typeof unread !== 'undefined') {
      options.unread = unread === 'true' || unread === '1';
    }
    if (timestamp_after) options.timestamp_after = timestamp_after;
    if (timestamp_before) options.timestamp_before = timestamp_before;
    if (order_by) options.order_by = order_by.split(',').map(s => s.trim());
    if (page) options.page = parseInt(page, 10);

    const alerts = await cveFeedAPI.getAlerts(options);

    res.json(alerts);
  } catch (error) {
    logger.error('[DeviceRoutes] Error fetching alerts:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch alerts',
      details: error.message
    });
  }
});

/**
 * GET /api/devices/cves/from-alerts
 * Get CVE IDs from user alerts (useful for filtering)
 *
 * Query params: same as /api/devices/alerts
 */
router.get('/cves/from-alerts', async (req, res) => {
  try {
    const {
      unread,
      timestamp_after,
      timestamp_before,
      order_by,
      page
    } = req.query;

    const options = {};
    if (typeof unread !== 'undefined') {
      options.unread = unread === 'true' || unread === '1';
    }
    if (timestamp_after) options.timestamp_after = timestamp_after;
    if (timestamp_before) options.timestamp_before = timestamp_before;
    if (order_by) options.order_by = order_by.split(',').map(s => s.trim());
    if (page) options.page = parseInt(page, 10);

    const cveIds = await cveFeedAPI.getCVEsFromAlerts(options);

    res.json({
      success: true,
      count: cveIds.length,
      cve_ids: cveIds
    });
  } catch (error) {
    logger.error('[DeviceRoutes] Error fetching CVEs from alerts:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch CVEs from alerts',
      details: error.message
    });
  }
});

module.exports = router;
