/**
 * Device Routes Integration Tests
 * Tests for device configuration and CVE filtering endpoints
 */

const request = require('supertest');
const express = require('express');
const deviceRoutes = require('../device.routes');
const deviceMatcher = require('../../services/device-matcher.service');
const cisaKEVService = require('../../services/cisa-kev.service');

// Mock dependencies
jest.mock('../../services/device-matcher.service');
jest.mock('../../services/device-cve-import.service');
jest.mock('../../services/cvefeed-api.service');
jest.mock('../../services/cisa-kev.service');
jest.mock('../../database/postgres', () => ({
  vulnerabilityOps: {
    search: jest.fn()
  }
}));

const { vulnerabilityOps } = require('../../database/postgres');

// Create test app
const app = express();
app.use(express.json());
app.use('/api/devices', deviceRoutes);

describe('Device Routes', () => {
  const mockDevices = [
    {
      id: 1,
      vendor: 'cisco',
      product: 'firepower',
      display_name: 'Cisco Firepower Threat Defense',
      category: 'firewall',
      priority: 90
    },
    {
      id: 2,
      vendor: 'paloaltonetworks',
      product: 'pan-os',
      display_name: 'Palo Alto PAN-OS',
      category: 'firewall',
      priority: 85
    }
  ];

  const mockCVEs = [
    {
      cve_id: 'CVE-2024-1111',
      severity: 'CRITICAL',
      vendor: 'cisco',
      product: 'firepower',
      published_at: '2024-10-20'
    },
    {
      cve_id: 'CVE-2024-2222',
      severity: 'HIGH',
      vendor: 'paloaltonetworks',
      product: 'pan-os',
      published_at: '2024-10-22'
    }
  ];

  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe('GET /api/devices', () => {
    test('should return all active devices', async () => {
      deviceMatcher.getActiveDevices.mockResolvedValue(mockDevices);

      const response = await request(app)
        .get('/api/devices')
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.count).toBe(2);
      expect(response.body.devices).toHaveLength(2);
      expect(deviceMatcher.getActiveDevices).toHaveBeenCalled();
    });

    test('should handle errors gracefully', async () => {
      deviceMatcher.getActiveDevices.mockRejectedValue(new Error('Database error'));

      const response = await request(app)
        .get('/api/devices')
        .expect(500);

      expect(response.body.success).toBe(false);
      expect(response.body.error).toBeDefined();
    });
  });

  describe('GET /api/devices/stats', () => {
    test('should return device statistics', async () => {
      const mockStats = {
        'cisco/firepower': { device: 'Cisco Firepower', count: 15 },
        'paloaltonetworks/pan-os': { device: 'Palo Alto PAN-OS', count: 10 }
      };

      deviceMatcher.getDeviceStats.mockResolvedValue(mockStats);

      const response = await request(app)
        .get('/api/devices/stats')
        .query({ severity: 'critical,high', days: 30 })
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.stats).toBeDefined();
      expect(deviceMatcher.getDeviceStats).toHaveBeenCalledWith(
        expect.objectContaining({
          severity: ['critical', 'high'],
          days: 30
        })
      );
    });

    test('should accept deviceIds filter', async () => {
      deviceMatcher.getDeviceStats.mockResolvedValue({});

      await request(app)
        .get('/api/devices/stats')
        .query({ deviceIds: '1,2', days: 30 })
        .expect(200);

      expect(deviceMatcher.getDeviceStats).toHaveBeenCalledWith(
        expect.objectContaining({
          deviceIds: [1, 2]
        })
      );
    });
  });

  describe('GET /api/devices/:deviceId/cves', () => {
    test('should return CVEs for specific device', async () => {
      deviceMatcher.getActiveDevices.mockResolvedValue(mockDevices);
      vulnerabilityOps.search.mockResolvedValue(mockCVEs);
      deviceMatcher.filterByDevices.mockResolvedValue([mockCVEs[0]]);

      const response = await request(app)
        .get('/api/devices/1/cves')
        .query({ severity: 'critical,high', days: 30 })
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.device.id).toBe(1);
      expect(response.body.cves).toBeInstanceOf(Array);
    });

    test('should return 404 for invalid device ID', async () => {
      deviceMatcher.getActiveDevices.mockResolvedValue(mockDevices);

      const response = await request(app)
        .get('/api/devices/999/cves')
        .expect(404);

      expect(response.body.success).toBe(false);
      expect(response.body.error).toContain('Device not found');
    });

    test('should apply time range filter', async () => {
      deviceMatcher.getActiveDevices.mockResolvedValue(mockDevices);
      vulnerabilityOps.search.mockResolvedValue(mockCVEs);
      deviceMatcher.filterByDevices.mockResolvedValue([]);

      await request(app)
        .get('/api/devices/1/cves')
        .query({ days: 60 })
        .expect(200);

      expect(vulnerabilityOps.search).toHaveBeenCalledWith(
        expect.objectContaining({
          start_date: expect.any(String)
        })
      );
    });
  });

  describe('GET /api/devices/cves/overview', () => {
    test('should return CVE overview for all devices', async () => {
      deviceMatcher.getActiveDevices.mockResolvedValue(mockDevices);
      vulnerabilityOps.search.mockResolvedValue(mockCVEs);
      deviceMatcher.matchCVE.mockResolvedValue([mockDevices[0]]);
      cisaKEVService.getKEVByCVE.mockResolvedValue({ found: false });

      const response = await request(app)
        .get('/api/devices/cves/overview')
        .query({ severity: 'critical,high', days: 30 })
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.filters).toBeDefined();
      expect(response.body.overview).toBeDefined();
      expect(response.body.totalDevices).toBe(2);
    });

    test('should filter by device IDs', async () => {
      deviceMatcher.getActiveDevices.mockResolvedValue(mockDevices);
      vulnerabilityOps.search.mockResolvedValue(mockCVEs);
      deviceMatcher.matchCVE.mockResolvedValue([]);

      const response = await request(app)
        .get('/api/devices/cves/overview')
        .query({ deviceIds: '1', days: 30 })
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.totalDevices).toBe(1);
    });

    test('should apply KEV severity escalation', async () => {
      deviceMatcher.getActiveDevices.mockResolvedValue(mockDevices);
      vulnerabilityOps.search.mockResolvedValue([
        { ...mockCVEs[0], severity: 'HIGH' }
      ]);
      deviceMatcher.matchCVE.mockResolvedValue([mockDevices[0]]);
      cisaKEVService.getKEVByCVE.mockResolvedValue({
        found: true,
        data: {
          date_added: '2024-10-20',
          due_date: '2024-11-20',
          known_ransomware_campaign_use: true
        }
      });

      const response = await request(app)
        .get('/api/devices/cves/overview')
        .query({ severity: 'high', days: 30 })
        .expect(200);

      expect(response.body.success).toBe(true);
    });

    test('should accept alertsOnly filter', async () => {
      const cveFeedAPI = require('../../services/cvefeed-api.service');
      cveFeedAPI.getCVEsFromAlerts = jest.fn().mockResolvedValue(['CVE-2024-1111']);

      deviceMatcher.getActiveDevices.mockResolvedValue(mockDevices);
      vulnerabilityOps.search.mockResolvedValue(mockCVEs);
      deviceMatcher.matchCVE.mockResolvedValue([]);

      const response = await request(app)
        .get('/api/devices/cves/overview')
        .query({ alertsOnly: 'true', days: 30 })
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.filters.alertsOnly).toBe(true);
    });

    test('should limit CVEs per device', async () => {
      deviceMatcher.getActiveDevices.mockResolvedValue([mockDevices[0]]);
      vulnerabilityOps.search.mockResolvedValue(Array(10).fill(mockCVEs[0]));
      deviceMatcher.matchCVE.mockResolvedValue([mockDevices[0]]);
      cisaKEVService.getKEVByCVE.mockResolvedValue({ found: false });

      const response = await request(app)
        .get('/api/devices/cves/overview')
        .query({ limit: 3, days: 30 })
        .expect(200);

      const deviceOverview = Object.values(response.body.overview)[0];
      expect(deviceOverview.cves.length).toBeLessThanOrEqual(3);
    });
  });

  describe('POST /api/devices', () => {
    test('should add new device configuration', async () => {
      const newDevice = {
        vendor: 'fortinet',
        product: 'fortigate',
        display_name: 'Fortinet FortiGate',
        category: 'firewall',
        priority: 75
      };

      deviceMatcher.addDevice.mockResolvedValue({
        success: true,
        device: { id: 3, ...newDevice }
      });

      const response = await request(app)
        .post('/api/devices')
        .send(newDevice)
        .expect(201);

      expect(response.body.success).toBe(true);
      expect(response.body.device.id).toBe(3);
    });

    test('should validate required fields', async () => {
      const response = await request(app)
        .post('/api/devices')
        .send({ vendor: 'test' })
        .expect(400);

      expect(response.body.success).toBe(false);
      expect(response.body.error).toContain('Missing required fields');
    });

    test('should handle service errors', async () => {
      deviceMatcher.addDevice.mockResolvedValue({
        success: false,
        error: 'Duplicate entry'
      });

      const response = await request(app)
        .post('/api/devices')
        .send({
          vendor: 'cisco',
          product: 'firepower',
          display_name: 'Test'
        })
        .expect(400);

      expect(response.body.success).toBe(false);
    });
  });

  describe('PATCH /api/devices/:deviceId', () => {
    test('should update device configuration', async () => {
      const updates = { priority: 95, active: true };

      deviceMatcher.updateDevice.mockResolvedValue({
        success: true,
        device: { id: 1, ...mockDevices[0], ...updates }
      });

      const response = await request(app)
        .patch('/api/devices/1')
        .send(updates)
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.device.priority).toBe(95);
    });

    test('should handle update errors', async () => {
      deviceMatcher.updateDevice.mockResolvedValue({
        success: false,
        error: 'Invalid field'
      });

      const response = await request(app)
        .patch('/api/devices/1')
        .send({ invalid: 'field' })
        .expect(400);

      expect(response.body.success).toBe(false);
    });
  });

  describe('DELETE /api/devices/:deviceId', () => {
    test('should remove device configuration', async () => {
      deviceMatcher.removeDevice.mockResolvedValue({ success: true });

      const response = await request(app)
        .delete('/api/devices/1')
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.message).toContain('removed');
    });

    test('should handle deletion errors', async () => {
      deviceMatcher.removeDevice.mockResolvedValue({
        success: false,
        error: 'Device in use'
      });

      const response = await request(app)
        .delete('/api/devices/1')
        .expect(400);

      expect(response.body.success).toBe(false);
    });
  });

  describe('GET /api/devices/alerts', () => {
    test('should fetch alerts from CVEFeed API', async () => {
      const cveFeedAPI = require('../../services/cvefeed-api.service');
      cveFeedAPI.getAlerts = jest.fn().mockResolvedValue({
        success: true,
        data: [{ id: 1, cve_id: 'CVE-2024-1111' }]
      });

      const response = await request(app)
        .get('/api/devices/alerts')
        .query({ unread: 'true' })
        .expect(200);

      expect(cveFeedAPI.getAlerts).toHaveBeenCalled();
    });
  });

  describe('GET /api/devices/cves/from-alerts', () => {
    test('should return CVE IDs from alerts', async () => {
      const cveFeedAPI = require('../../services/cvefeed-api.service');
      cveFeedAPI.getCVEsFromAlerts = jest.fn().mockResolvedValue([
        'CVE-2024-1111',
        'CVE-2024-2222'
      ]);

      const response = await request(app)
        .get('/api/devices/cves/from-alerts')
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.count).toBe(2);
      expect(response.body.cve_ids).toBeInstanceOf(Array);
    });
  });

  describe('Error Handling', () => {
    test('should handle unexpected errors', async () => {
      deviceMatcher.getActiveDevices.mockImplementation(() => {
        throw new Error('Unexpected error');
      });

      const response = await request(app)
        .get('/api/devices')
        .expect(500);

      expect(response.body.success).toBe(false);
      expect(response.body.error).toBeDefined();
    });
  });
});
