/**
 * KEV Routes Integration Tests
 * Tests for CISA KEV API endpoints
 */

const request = require('supertest');
const express = require('express');
const kevRoutes = require('../kev.routes');
const cisaKEVService = require('../../services/cisa-kev.service');

// Mock the KEV service
jest.mock('../../services/cisa-kev.service');
jest.mock('../../services/kev-intelligence.service');

// Create test app
const app = express();
app.use(express.json());
app.use('/api/kev', kevRoutes);

describe('KEV Routes', () => {
  const mockKEVData = {
    success: true,
    data: [
      {
        cve_id: 'CVE-2025-33073',
        vendor_project: 'Cisco',
        product: 'Firepower',
        date_added: '2025-10-20',
        known_ransomware_campaign_use: true
      },
      {
        cve_id: 'CVE-2024-1234',
        vendor_project: 'Microsoft',
        product: 'Windows',
        date_added: '2024-05-15',
        known_ransomware_campaign_use: false
      }
    ],
    total: 2,
    limit: 50,
    offset: 0,
    cached: false
  };

  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe('GET /api/kev/catalog', () => {
    test('should return KEV catalog', async () => {
      cisaKEVService.getKEVs.mockResolvedValue(mockKEVData);

      const response = await request(app)
        .get('/api/kev/catalog')
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.data).toBeInstanceOf(Array);
      expect(response.body.total).toBe(2);
      expect(cisaKEVService.getKEVs).toHaveBeenCalled();
    });

    test('should accept pagination parameters', async () => {
      cisaKEVService.getKEVs.mockResolvedValue(mockKEVData);

      await request(app)
        .get('/api/kev/catalog')
        .query({ limit: 10, offset: 20 })
        .expect(200);

      expect(cisaKEVService.getKEVs).toHaveBeenCalledWith(
        expect.objectContaining({
          limit: 10,
          offset: 20
        })
      );
    });

    test('should accept filter parameters', async () => {
      cisaKEVService.getKEVs.mockResolvedValue(mockKEVData);

      await request(app)
        .get('/api/kev/catalog')
        .query({
          vendor: 'Cisco',
          product: 'Firepower',
          ransomware: 'true'
        })
        .expect(200);

      expect(cisaKEVService.getKEVs).toHaveBeenCalledWith(
        expect.objectContaining({
          vendor: 'Cisco',
          product: 'Firepower',
          ransomware: 'true'
        })
      );
    });

    test('should accept sort parameters', async () => {
      cisaKEVService.getKEVs.mockResolvedValue(mockKEVData);

      await request(app)
        .get('/api/kev/catalog')
        .query({ sortBy: 'vendor', order: 'asc' })
        .expect(200);

      expect(cisaKEVService.getKEVs).toHaveBeenCalledWith(
        expect.objectContaining({
          sortBy: 'vendor',
          order: 'asc'
        })
      );
    });

    test('should enforce maximum limit', async () => {
      cisaKEVService.getKEVs.mockResolvedValue(mockKEVData);

      await request(app)
        .get('/api/kev/catalog')
        .query({ limit: 1000 })
        .expect(200);

      expect(cisaKEVService.getKEVs).toHaveBeenCalledWith(
        expect.objectContaining({
          limit: 500 // Max limit
        })
      );
    });

    test('should handle service errors', async () => {
      cisaKEVService.getKEVs.mockRejectedValue(new Error('Service error'));

      const response = await request(app)
        .get('/api/kev/catalog')
        .expect(500);

      expect(response.body.success).toBe(false);
      expect(response.body.error).toBeDefined();
    });
  });

  describe('GET /api/kev/search', () => {
    test('should search KEV catalog', async () => {
      cisaKEVService.getKEVs.mockResolvedValue(mockKEVData);

      const response = await request(app)
        .get('/api/kev/search')
        .query({ keyword: 'cisco' })
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.query).toBe('cisco');
      expect(cisaKEVService.getKEVs).toHaveBeenCalledWith(
        expect.objectContaining({
          keyword: 'cisco'
        })
      );
    });

    test('should require keyword parameter', async () => {
      const response = await request(app)
        .get('/api/kev/search')
        .expect(400);

      expect(response.body.success).toBe(false);
      expect(response.body.error).toContain('Keyword parameter is required');
    });

    test('should accept additional filters', async () => {
      cisaKEVService.getKEVs.mockResolvedValue(mockKEVData);

      await request(app)
        .get('/api/kev/search')
        .query({
          keyword: 'firepower',
          vendor: 'cisco',
          ransomware: 'true'
        })
        .expect(200);

      expect(cisaKEVService.getKEVs).toHaveBeenCalledWith(
        expect.objectContaining({
          keyword: 'firepower',
          vendor: 'cisco',
          ransomware: 'true'
        })
      );
    });
  });

  describe('GET /api/kev/cve/:cveId', () => {
    test('should get KEV by CVE ID', async () => {
      const mockKEV = {
        success: true,
        found: true,
        data: {
          cve_id: 'CVE-2025-33073',
          vendor_project: 'Cisco',
          product: 'Firepower'
        }
      };

      cisaKEVService.getKEVByCVE.mockResolvedValue(mockKEV);

      const response = await request(app)
        .get('/api/kev/cve/CVE-2025-33073')
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.found).toBe(true);
      expect(response.body.data.cve_id).toBe('CVE-2025-33073');
    });

    test('should return 404 for CVE not in KEV', async () => {
      cisaKEVService.getKEVByCVE.mockResolvedValue({
        success: false,
        found: false,
        error: 'CVE not found in CISA KEV catalog'
      });

      await request(app)
        .get('/api/kev/cve/CVE-9999-99999')
        .expect(404);
    });

    test('should validate CVE ID format', async () => {
      const response = await request(app)
        .get('/api/kev/cve/INVALID-ID')
        .expect(400);

      expect(response.body.error).toContain('Invalid CVE ID format');
    });

    test('should accept lowercase CVE ID', async () => {
      cisaKEVService.getKEVByCVE.mockResolvedValue({
        success: true,
        found: true,
        data: { cve_id: 'CVE-2024-1234' }
      });

      await request(app)
        .get('/api/kev/cve/cve-2024-1234')
        .expect(200);
    });
  });

  describe('GET /api/kev/critical', () => {
    test('should return critical KEVs', async () => {
      const mockCritical = {
        success: true,
        data: [{ cve_id: 'CVE-2024-1234' }],
        urgentCount: 5,
        overdueCount: 2
      };

      cisaKEVService.getCriticalKEVs.mockResolvedValue(mockCritical);

      const response = await request(app)
        .get('/api/kev/critical')
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.urgentCount).toBe(5);
      expect(response.body.overdueCount).toBe(2);
    });

    test('should accept daysUntilDue parameter', async () => {
      cisaKEVService.getCriticalKEVs.mockResolvedValue({
        success: true,
        data: [],
        urgentCount: 0,
        overdueCount: 0
      });

      await request(app)
        .get('/api/kev/critical')
        .query({ daysUntilDue: 60, limit: 50 })
        .expect(200);

      expect(cisaKEVService.getCriticalKEVs).toHaveBeenCalledWith(60, 50);
    });

    test('should enforce maximum values', async () => {
      cisaKEVService.getCriticalKEVs.mockResolvedValue({
        success: true,
        data: [],
        urgentCount: 0,
        overdueCount: 0
      });

      await request(app)
        .get('/api/kev/critical')
        .query({ daysUntilDue: 500, limit: 200 })
        .expect(200);

      expect(cisaKEVService.getCriticalKEVs).toHaveBeenCalledWith(365, 100);
    });
  });

  describe('GET /api/kev/stats', () => {
    test('should return KEV statistics', async () => {
      const mockStats = {
        success: true,
        data: {
          total: 100,
          byVendor: { Cisco: 20, Microsoft: 15 },
          byYear: { '2024': 50, '2025': 50 },
          ransomwareCount: 30,
          overdueCount: 10
        }
      };

      cisaKEVService.getKEVStats.mockResolvedValue(mockStats);

      const response = await request(app)
        .get('/api/kev/stats')
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.data.total).toBe(100);
      expect(response.body.data.byVendor).toBeDefined();
    });
  });

  describe('GET /api/kev/vendors', () => {
    test('should return vendor list', async () => {
      const mockVendors = {
        success: true,
        data: ['Cisco', 'Microsoft', 'Palo Alto Networks']
      };

      cisaKEVService.getVendors.mockResolvedValue(mockVendors);

      const response = await request(app)
        .get('/api/kev/vendors')
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.data).toBeInstanceOf(Array);
      expect(response.body.data).toHaveLength(3);
    });
  });

  describe('GET /api/kev/products', () => {
    test('should return products for vendor', async () => {
      const mockProducts = {
        success: true,
        vendor: 'Cisco',
        data: ['Firepower', 'ASA', 'IOS']
      };

      cisaKEVService.getProducts.mockResolvedValue(mockProducts);

      const response = await request(app)
        .get('/api/kev/products')
        .query({ vendor: 'Cisco' })
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.vendor).toBe('Cisco');
      expect(response.body.data).toBeInstanceOf(Array);
    });

    test('should require vendor parameter', async () => {
      const response = await request(app)
        .get('/api/kev/products')
        .expect(400);

      expect(response.body.error).toContain('Vendor parameter is required');
    });
  });

  describe('POST /api/kev/sync', () => {
    test('should trigger manual sync', async () => {
      const mockCatalog = {
        vulnerabilities: Array(100).fill({}),
        cached: false
      };

      cisaKEVService.fetchKEVCatalog.mockResolvedValue(mockCatalog);

      const response = await request(app)
        .post('/api/kev/sync')
        .send({})
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.message).toContain('synced successfully');
      expect(response.body.stats.total).toBe(100);
    });

    test('should support force refresh', async () => {
      const mockCatalog = {
        vulnerabilities: [],
        cached: false
      };

      cisaKEVService.fetchKEVCatalog.mockResolvedValue(mockCatalog);
      cisaKEVService.clearCache.mockImplementation(() => {});

      await request(app)
        .post('/api/kev/sync')
        .send({ force: true })
        .expect(200);

      expect(cisaKEVService.clearCache).toHaveBeenCalled();
      expect(cisaKEVService.fetchKEVCatalog).toHaveBeenCalledWith(true);
    });

    test('should handle sync errors', async () => {
      cisaKEVService.fetchKEVCatalog.mockRejectedValue(new Error('Sync failed'));

      const response = await request(app)
        .post('/api/kev/sync')
        .send({})
        .expect(500);

      expect(response.body.success).toBe(false);
    });
  });

  describe('GET /api/kev/cache-status', () => {
    test('should return cache status', async () => {
      const mockStatus = {
        cached: true,
        cacheAge: 30,
        lastSync: '2024-10-24T12:00:00Z',
        cacheTTL: 360
      };

      cisaKEVService.getCacheStatus.mockReturnValue(mockStatus);

      const response = await request(app)
        .get('/api/kev/cache-status')
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.data.cached).toBe(true);
      expect(response.body.data.cacheAge).toBe(30);
    });
  });

  describe('GET /api/kev/cross-reference/:cveId', () => {
    test('should return enriched cross-reference data', async () => {
      const kevIntelligenceService = require('../../services/kev-intelligence.service');

      const mockCrossRef = {
        success: true,
        cve_id: 'CVE-2024-1234',
        in_kev: true,
        in_database: true,
        threat_intelligence: {
          apt_groups: ['APT28'],
          malware_families: ['TrickBot']
        }
      };

      kevIntelligenceService.enrichedCrossReference = jest.fn()
        .mockResolvedValue(mockCrossRef);

      const response = await request(app)
        .get('/api/kev/cross-reference/CVE-2024-1234')
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.cve_id).toBe('CVE-2024-1234');
    });

    test('should validate CVE ID format', async () => {
      const response = await request(app)
        .get('/api/kev/cross-reference/INVALID')
        .expect(400);

      expect(response.body.error).toContain('Invalid CVE ID format');
    });
  });

  describe('Error Handling', () => {
    test('should handle unexpected errors gracefully', async () => {
      cisaKEVService.getKEVs.mockImplementation(() => {
        throw new Error('Unexpected error');
      });

      const response = await request(app)
        .get('/api/kev/catalog')
        .expect(500);

      expect(response.body.success).toBe(false);
      expect(response.body.error).toBeDefined();
    });

    test('should return appropriate HTTP status codes', async () => {
      // 400 for bad request
      await request(app)
        .get('/api/kev/search')
        .expect(400);

      // 404 for not found
      cisaKEVService.getKEVByCVE.mockResolvedValue({
        success: false,
        found: false
      });

      await request(app)
        .get('/api/kev/cve/CVE-9999-99999')
        .expect(404);
    });
  });
});
