const express = require('express');
const router = express.Router();
const networkTopologyService = require('../services/network-topology.service');
const riskPrioritizationService = require('../services/risk-prioritization.service');
const defectdojoService = require('../services/defectdojo.service');
const cvemapService = require('../services/cvemap.service');
const logger = require('../utils/logger');

/**
 * @route   GET /api/cvemaps/topology
 * @desc    Get network topology (nodes and edges)
 * @access  Public
 */
router.get('/topology', async (req, res) => {
  try {
    const result = await networkTopologyService.getTopology();

    if (result.success) {
      res.json({
        success: true,
        topology: result.data
      });
    } else {
      res.status(500).json({
        success: false,
        error: result.error
      });
    }
  } catch (error) {
    logger.error('Topology fetch failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch network topology'
    });
  }
});

/**
 * @route   GET /api/cvemaps/devices
 * @desc    Get all network devices
 * @access  Public
 */
router.get('/devices', async (req, res) => {
  try {
    const filters = {
      deviceType: req.query.type,
      vendor: req.query.vendor,
      exposureLevel: req.query.exposure
    };

    const result = await networkTopologyService.getAllDevices(filters);

    if (result.success) {
      res.json({
        success: true,
        devices: result.data,
        count: result.count
      });
    } else {
      res.status(500).json({
        success: false,
        error: result.error
      });
    }
  } catch (error) {
    logger.error('Device fetch failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch devices'
    });
  }
});

/**
 * @route   GET /api/cvemaps/devices/:id
 * @desc    Get device by ID
 * @access  Public
 */
router.get('/devices/:id', async (req, res) => {
  try {
    const deviceId = parseInt(req.params.id);
    const result = await networkTopologyService.getDeviceById(deviceId);

    if (result.success) {
      res.json({
        success: true,
        device: result.data
      });
    } else {
      res.status(404).json({
        success: false,
        error: result.error
      });
    }
  } catch (error) {
    logger.error('Device fetch failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch device'
    });
  }
});

/**
 * @route   POST /api/cvemaps/devices
 * @desc    Create new network device
 * @access  Public
 */
router.post('/devices', async (req, res) => {
  try {
    const deviceData = req.body;

    // Validate required fields
    if (!deviceData.name || !deviceData.deviceType) {
      return res.status(400).json({
        success: false,
        error: 'Name and device type are required'
      });
    }

    const result = await networkTopologyService.createDevice(deviceData);

    if (result.success) {
      res.status(201).json({
        success: true,
        device: result.data
      });
    } else {
      res.status(500).json({
        success: false,
        error: result.error
      });
    }
  } catch (error) {
    logger.error('Device creation failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to create device'
    });
  }
});

/**
 * @route   PUT /api/cvemaps/devices/:id
 * @desc    Update network device
 * @access  Public
 */
router.put('/devices/:id', async (req, res) => {
  try {
    const deviceId = parseInt(req.params.id);
    const updateData = req.body;

    const result = await networkTopologyService.updateDevice(deviceId, updateData);

    if (result.success) {
      res.json({
        success: true,
        device: result.data
      });
    } else {
      res.status(500).json({
        success: false,
        error: result.error
      });
    }
  } catch (error) {
    logger.error('Device update failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to update device'
    });
  }
});

/**
 * @route   DELETE /api/cvemaps/devices/:id
 * @desc    Delete network device
 * @access  Public
 */
router.delete('/devices/:id', async (req, res) => {
  try {
    const deviceId = parseInt(req.params.id);
    const result = await networkTopologyService.deleteDevice(deviceId);

    if (result.success) {
      res.json({
        success: true,
        message: 'Device deleted successfully'
      });
    } else {
      res.status(500).json({
        success: false,
        error: result.error
      });
    }
  } catch (error) {
    logger.error('Device deletion failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to delete device'
    });
  }
});

/**
 * @route   GET /api/cvemaps/devices/:id/vulnerabilities
 * @desc    Get CVEs for a specific device
 * @access  Public
 */
router.get('/devices/:id/vulnerabilities', async (req, res) => {
  try {
    const deviceId = parseInt(req.params.id);
    const options = {
      severity: req.query.severity,
      remediationStatus: req.query.status,
      kevOnly: req.query.kev === 'true'
    };

    const result = await networkTopologyService.getDeviceCVEs(deviceId, options);

    if (result.success) {
      res.json({
        success: true,
        ...result
      });
    } else {
      res.status(500).json({
        success: false,
        error: result.error
      });
    }
  } catch (error) {
    logger.error('Device CVE fetch failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch device vulnerabilities'
    });
  }
});

/**
 * @route   POST /api/cvemaps/devices/:id/scan
 * @desc    Scan device for CVEs from multiple sources
 * @access  Public
 */
router.post('/devices/:id/scan', async (req, res) => {
  try {
    const deviceId = parseInt(req.params.id);
    const sources = req.body.sources || ['database', 'cvemap'];

    const result = await networkTopologyService.scanDeviceForCVEs(deviceId, sources);

    if (result.success && result.cves.length > 0) {
      // Save CVE mappings
      const saveResult = await networkTopologyService.saveCVEMappings(deviceId, result.cves);

      res.json({
        success: true,
        scan: result,
        saved: saveResult.success ? saveResult : null
      });
    } else {
      res.json({
        success: true,
        scan: result
      });
    }
  } catch (error) {
    logger.error('Device scan failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to scan device'
    });
  }
});

/**
 * @route   GET /api/cvemaps/critical-priorities
 * @desc    Get critical CVEs that need immediate attention
 * @access  Public
 */
router.get('/critical-priorities', async (req, res) => {
  try {
    // Get all devices
    const devicesResult = await networkTopologyService.getAllDevices();
    if (!devicesResult.success) {
      return res.status(500).json({
        success: false,
        error: 'Failed to fetch devices'
      });
    }

    // Get CVEs for each device
    const deviceCVEMappings = [];
    for (const device of devicesResult.data) {
      const cvesResult = await networkTopologyService.getDeviceCVEs(device.id);
      if (cvesResult.success) {
        deviceCVEMappings.push({
          device,
          cves: cvesResult.cves
        });
      }
    }

    // Get critical CVEs
    const result = riskPrioritizationService.getCriticalCVEs(deviceCVEMappings);

    if (result.success) {
      res.json({
        success: true,
        criticalCVEs: result.criticalCVEs,
        count: result.count,
        recommendations: result.recommendedActions
      });
    } else {
      res.status(500).json({
        success: false,
        error: result.error
      });
    }
  } catch (error) {
    logger.error('Critical priorities fetch failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch critical priorities'
    });
  }
});

/**
 * @route   GET /api/cvemaps/risk-summary
 * @desc    Get risk summary across all devices
 * @access  Public
 */
router.get('/risk-summary', async (req, res) => {
  try {
    // Get all devices
    const devicesResult = await networkTopologyService.getAllDevices();
    if (!devicesResult.success) {
      return res.status(500).json({
        success: false,
        error: 'Failed to fetch devices'
      });
    }

    // Get CVEs for each device and calculate risks
    const allCVEs = [];
    const deviceCVEMappings = [];

    for (const device of devicesResult.data) {
      const cvesResult = await networkTopologyService.getDeviceCVEs(device.id);
      if (cvesResult.success && cvesResult.cves.length > 0) {
        const scoredCVEs = riskPrioritizationService.calculateBulkRiskScores(
          cvesResult.cves,
          device
        );
        allCVEs.push(...scoredCVEs);
        deviceCVEMappings.push({
          device,
          cves: cvesResult.cves
        });
      }
    }

    // Generate executive summary
    const summary = riskPrioritizationService.generateExecutiveSummary(
      allCVEs,
      devicesResult.data
    );

    res.json({
      success: true,
      summary
    });
  } catch (error) {
    logger.error('Risk summary fetch failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to generate risk summary'
    });
  }
});

/**
 * @route   GET /api/cvemaps/kev-status
 * @desc    Get KEV (Known Exploited Vulnerabilities) status
 * @access  Public
 */
router.get('/kev-status', async (req, res) => {
  try {
    // Get all devices
    const devicesResult = await networkTopologyService.getAllDevices();
    if (!devicesResult.success) {
      return res.status(500).json({
        success: false,
        error: 'Failed to fetch devices'
      });
    }

    // Collect KEV vulnerabilities
    const kevVulnerabilities = [];

    for (const device of devicesResult.data) {
      const cvesResult = await networkTopologyService.getDeviceCVEs(device.id, {
        kevOnly: true
      });

      if (cvesResult.success && cvesResult.cves.length > 0) {
        kevVulnerabilities.push({
          device: {
            id: device.id,
            name: device.name,
            type: device.device_type,
            exposureLevel: device.exposure_level
          },
          cves: cvesResult.cves
        });
      }
    }

    const totalKEV = kevVulnerabilities.reduce((sum, item) => sum + item.cves.length, 0);

    res.json({
      success: true,
      kevCount: totalKEV,
      affectedDevices: kevVulnerabilities.length,
      details: kevVulnerabilities
    });
  } catch (error) {
    logger.error('KEV status fetch failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch KEV status'
    });
  }
});

/**
 * @route   POST /api/cvemaps/sync-defectdojo
 * @desc    Sync with DefectDojo
 * @access  Public
 */
router.post('/sync-defectdojo', async (req, res) => {
  try {
    if (!defectdojoService.isEnabled()) {
      return res.status(400).json({
        success: false,
        error: 'DefectDojo integration is not enabled'
      });
    }

    // Test connection
    const connectionTest = await defectdojoService.testConnection();
    if (!connectionTest.success) {
      return res.status(500).json({
        success: false,
        error: 'DefectDojo connection failed',
        details: connectionTest.error
      });
    }

    // Get statistics
    const stats = await defectdojoService.getStatistics();

    res.json({
      success: true,
      connection: connectionTest,
      statistics: stats.success ? stats.statistics : null
    });
  } catch (error) {
    logger.error('DefectDojo sync failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to sync with DefectDojo'
    });
  }
});

/**
 * @route   GET /api/cvemaps/config
 * @desc    Get CVE Maps configuration
 * @access  Public
 */
router.get('/config', async (req, res) => {
  try {
    res.json({
      success: true,
      config: {
        defectdojo: {
          enabled: defectdojoService.isEnabled(),
          url: process.env.DEFECTDOJO_URL || ''
        },
        cvemap: {
          enabled: cvemapService.enabled,
          available: await cvemapService.isAvailable()
        }
      }
    });
  } catch (error) {
    logger.error('Config fetch failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch configuration'
    });
  }
});

/**
 * @route   POST /api/cvemaps/devices/bulk-import
 * @desc    Bulk import devices from CSV/JSON
 * @access  Public
 */
router.post('/devices/bulk-import', async (req, res) => {
  try {
    const devices = req.body.devices;

    if (!Array.isArray(devices)) {
      return res.status(400).json({
        success: false,
        error: 'Devices must be an array'
      });
    }

    const results = {
      success: 0,
      failed: 0,
      errors: []
    };

    for (const deviceData of devices) {
      const result = await networkTopologyService.createDevice(deviceData);
      if (result.success) {
        results.success++;
      } else {
        results.failed++;
        results.errors.push({
          device: deviceData.name,
          error: result.error
        });
      }
    }

    res.json({
      success: true,
      results
    });
  } catch (error) {
    logger.error('Bulk import failed:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to import devices'
    });
  }
});

module.exports = router;
