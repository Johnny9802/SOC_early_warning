/**
 * CISA KEV Service Tests
 * Tests for Known Exploited Vulnerabilities catalog service
 */

const axios = require('axios');
const cisaKEVService = require('../cisa-kev.service');

// Mock axios
jest.mock('axios');

describe('CISA KEV Service', () => {
  // Mock KEV catalog data
  const mockKEVCatalog = {
    title: 'CISA Catalog of Known Exploited Vulnerabilities',
    catalogVersion: '2024.10.24',
    dateReleased: '2024-10-24T00:00:00.000Z',
    count: 3,
    vulnerabilities: [
      {
        cveID: 'CVE-2025-33073',
        vendorProject: 'Cisco',
        product: 'Firepower',
        vulnerabilityName: 'Cisco Firepower Command Injection',
        dateAdded: '2025-10-20',
        shortDescription: 'Critical command injection vulnerability',
        requiredAction: 'Apply updates per vendor instructions',
        dueDate: '2025-11-20',
        knownRansomwareCampaignUse: 'Known',
        notes: 'Active exploitation detected'
      },
      {
        cveID: 'CVE-2024-1234',
        vendorProject: 'Microsoft',
        product: 'Windows',
        vulnerabilityName: 'Windows Privilege Escalation',
        dateAdded: '2024-05-15',
        shortDescription: 'Privilege escalation vulnerability',
        requiredAction: 'Apply updates per vendor instructions',
        dueDate: '2024-06-15',
        knownRansomwareCampaignUse: 'Unknown',
        notes: ''
      },
      {
        cveID: 'CVE-2024-5678',
        vendorProject: 'Palo Alto Networks',
        product: 'PAN-OS',
        vulnerabilityName: 'PAN-OS Authentication Bypass',
        dateAdded: '2024-08-10',
        shortDescription: 'Authentication bypass vulnerability',
        requiredAction: 'Apply updates immediately',
        dueDate: '2024-09-10',
        knownRansomwareCampaignUse: 'Known',
        notes: 'Actively exploited in the wild'
      }
    ]
  };

  beforeEach(() => {
    // Clear cache before each test
    cisaKEVService.clearCache();
    jest.clearAllMocks();
  });

  describe('fetchKEVCatalog', () => {
    test('should fetch and cache KEV catalog from CISA API', async () => {
      axios.get.mockResolvedValue({ data: mockKEVCatalog });

      const catalog = await cisaKEVService.fetchKEVCatalog();

      expect(catalog).toBeDefined();
      expect(catalog.vulnerabilities).toBeInstanceOf(Array);
      expect(catalog.vulnerabilities).toHaveLength(3);
      expect(catalog.cached).toBe(false); // First call should not be cached
      expect(axios.get).toHaveBeenCalledTimes(1);
    });

    test('should use cached data on second call', async () => {
      axios.get.mockResolvedValue({ data: mockKEVCatalog });

      // First call
      const first = await cisaKEVService.fetchKEVCatalog();
      expect(first.cached).toBe(false);

      // Second call - should use cache
      const second = await cisaKEVService.fetchKEVCatalog();
      expect(second.cached).toBe(true);
      expect(second.cacheAge).toBeGreaterThanOrEqual(0);
      expect(axios.get).toHaveBeenCalledTimes(1); // Only called once
    });

    test('should force refresh when forceRefresh is true', async () => {
      axios.get.mockResolvedValue({ data: mockKEVCatalog });

      // First call
      await cisaKEVService.fetchKEVCatalog();

      // Force refresh
      const refreshed = await cisaKEVService.fetchKEVCatalog(true);
      expect(refreshed.cached).toBe(false);
      expect(axios.get).toHaveBeenCalledTimes(2); // Called twice
    });

    test('should handle API errors gracefully', async () => {
      axios.get.mockRejectedValue(new Error('Network error'));

      await expect(cisaKEVService.fetchKEVCatalog()).rejects.toThrow('Failed to fetch CISA KEV catalog');
    });

    test('should return stale cache on API error if cache exists', async () => {
      // First successful call
      axios.get.mockResolvedValueOnce({ data: mockKEVCatalog });
      await cisaKEVService.fetchKEVCatalog();

      // Second call fails but returns stale cache
      axios.get.mockRejectedValueOnce(new Error('Network error'));
      const stale = await cisaKEVService.fetchKEVCatalog(true);

      expect(stale.cached).toBe(true);
      expect(stale.stale).toBe(true);
      expect(stale.vulnerabilities).toBeDefined();
    });

    test('should validate response structure', async () => {
      axios.get.mockResolvedValue({ data: { invalid: 'structure' } });

      await expect(cisaKEVService.fetchKEVCatalog()).rejects.toThrow('Invalid KEV catalog structure');
    });
  });

  describe('getKEVByCVE', () => {
    beforeEach(() => {
      axios.get.mockResolvedValue({ data: mockKEVCatalog });
    });

    test('should find CVE in KEV catalog', async () => {
      const result = await cisaKEVService.getKEVByCVE('CVE-2025-33073');

      expect(result.success).toBe(true);
      expect(result.found).toBe(true);
      expect(result.data.cve_id).toBe('CVE-2025-33073');
      expect(result.data.vendor_project).toBe('Cisco');
    });

    test('should return not found for CVE not in catalog', async () => {
      const result = await cisaKEVService.getKEVByCVE('CVE-9999-99999');

      expect(result.success).toBe(false);
      expect(result.found).toBe(false);
      expect(result.error).toContain('not found in CISA KEV catalog');
    });

    test('should be case-insensitive for CVE ID', async () => {
      const result = await cisaKEVService.getKEVByCVE('cve-2025-33073');

      expect(result.success).toBe(true);
      expect(result.found).toBe(true);
    });
  });

  describe('getKEVs', () => {
    beforeEach(() => {
      axios.get.mockResolvedValue({ data: mockKEVCatalog });
    });

    test('should return all KEVs with default filters', async () => {
      const result = await cisaKEVService.getKEVs();

      expect(result.success).toBe(true);
      expect(result.data).toBeInstanceOf(Array);
      expect(result.total).toBe(3);
      expect(result.limit).toBe(50);
      expect(result.offset).toBe(0);
    });

    test('should filter by keyword', async () => {
      const result = await cisaKEVService.getKEVs({ keyword: 'cisco' });

      expect(result.success).toBe(true);
      expect(result.data).toHaveLength(1);
      expect(result.data[0].vendor_project).toBe('Cisco');
    });

    test('should filter by vendor', async () => {
      const result = await cisaKEVService.getKEVs({ vendor: 'Microsoft' });

      expect(result.success).toBe(true);
      expect(result.data).toHaveLength(1);
      expect(result.data[0].vendor_project).toBe('Microsoft');
    });

    test('should filter by product', async () => {
      const result = await cisaKEVService.getKEVs({ product: 'Windows' });

      expect(result.success).toBe(true);
      expect(result.data).toHaveLength(1);
      expect(result.data[0].product).toBe('Windows');
    });

    test('should filter by ransomware campaign', async () => {
      const result = await cisaKEVService.getKEVs({ ransomware: true });

      expect(result.success).toBe(true);
      expect(result.data).toHaveLength(2); // Cisco and Palo Alto
      expect(result.data.every(v => v.known_ransomware_campaign_use)).toBe(true);
    });

    test('should apply pagination', async () => {
      const result = await cisaKEVService.getKEVs({ limit: 2, offset: 1 });

      expect(result.success).toBe(true);
      expect(result.data).toHaveLength(2);
      expect(result.total).toBe(3);
      expect(result.limit).toBe(2);
      expect(result.offset).toBe(1);
    });

    test('should sort by date_added descending', async () => {
      const result = await cisaKEVService.getKEVs({ sortBy: 'date_added', order: 'desc' });

      expect(result.success).toBe(true);
      expect(result.data[0].cve_id).toBe('CVE-2025-33073'); // Most recent
    });

    test('should sort by vendor ascending', async () => {
      const result = await cisaKEVService.getKEVs({ sortBy: 'vendor', order: 'asc' });

      expect(result.success).toBe(true);
      expect(result.data[0].vendor_project).toBe('Cisco'); // Alphabetically first
    });
  });

  describe('getCriticalKEVs', () => {
    beforeEach(() => {
      axios.get.mockResolvedValue({ data: mockKEVCatalog });
    });

    test('should return critical KEVs due soon', async () => {
      const result = await cisaKEVService.getCriticalKEVs(365, 10);

      expect(result.success).toBe(true);
      expect(result.data).toBeInstanceOf(Array);
      expect(result.urgentCount).toBeGreaterThan(0);
    });

    test('should count overdue KEVs', async () => {
      const result = await cisaKEVService.getCriticalKEVs(30, 10);

      expect(result.success).toBe(true);
      expect(result.overdueCount).toBeDefined();
      expect(typeof result.overdueCount).toBe('number');
    });

    test('should limit results', async () => {
      const result = await cisaKEVService.getCriticalKEVs(365, 2);

      expect(result.success).toBe(true);
      expect(result.data.length).toBeLessThanOrEqual(2);
    });
  });

  describe('getKEVStats', () => {
    beforeEach(() => {
      axios.get.mockResolvedValue({ data: mockKEVCatalog });
    });

    test('should return KEV statistics', async () => {
      const result = await cisaKEVService.getKEVStats();

      expect(result.success).toBe(true);
      expect(result.data.total).toBe(3);
      expect(result.data.byVendor).toBeDefined();
      expect(result.data.byYear).toBeDefined();
      expect(result.data.ransomwareCount).toBe(2);
    });

    test('should count by vendor', async () => {
      const result = await cisaKEVService.getKEVStats();

      expect(result.data.byVendor['Cisco']).toBe(1);
      expect(result.data.byVendor['Microsoft']).toBe(1);
      expect(result.data.byVendor['Palo Alto Networks']).toBe(1);
    });

    test('should count by year', async () => {
      const result = await cisaKEVService.getKEVStats();

      expect(result.data.byYear['2024']).toBe(2);
      expect(result.data.byYear['2025']).toBe(1);
    });
  });

  describe('getVendors', () => {
    beforeEach(() => {
      axios.get.mockResolvedValue({ data: mockKEVCatalog });
    });

    test('should return unique vendors', async () => {
      const result = await cisaKEVService.getVendors();

      expect(result.success).toBe(true);
      expect(result.data).toBeInstanceOf(Array);
      expect(result.data).toHaveLength(3);
      expect(result.data).toContain('Cisco');
      expect(result.data).toContain('Microsoft');
      expect(result.data).toContain('Palo Alto Networks');
    });

    test('should return sorted vendors', async () => {
      const result = await cisaKEVService.getVendors();

      expect(result.data[0]).toBe('Cisco');
      expect(result.data[1]).toBe('Microsoft');
      expect(result.data[2]).toBe('Palo Alto Networks');
    });
  });

  describe('getProducts', () => {
    beforeEach(() => {
      axios.get.mockResolvedValue({ data: mockKEVCatalog });
    });

    test('should return products for vendor', async () => {
      const result = await cisaKEVService.getProducts('Cisco');

      expect(result.success).toBe(true);
      expect(result.vendor).toBe('Cisco');
      expect(result.data).toContain('Firepower');
    });

    test('should handle case-insensitive vendor search', async () => {
      const result = await cisaKEVService.getProducts('cisco');

      expect(result.success).toBe(true);
      expect(result.data).toContain('Firepower');
    });

    test('should return empty array for unknown vendor', async () => {
      const result = await cisaKEVService.getProducts('UnknownVendor');

      expect(result.success).toBe(true);
      expect(result.data).toHaveLength(0);
    });
  });

  describe('normalizeKEV', () => {
    test('should normalize KEV entry format', () => {
      const rawKEV = {
        cveID: 'CVE-2024-1234',
        vendorProject: 'Test Vendor',
        product: 'Test Product',
        dateAdded: '2024-01-01',
        shortDescription: 'Test description',
        requiredAction: 'Test action',
        dueDate: '2024-02-01',
        knownRansomwareCampaignUse: 'Known',
        notes: 'Test notes'
      };

      const normalized = cisaKEVService.normalizeKEV(rawKEV);

      expect(normalized.cve_id).toBe('CVE-2024-1234');
      expect(normalized.vendor_project).toBe('Test Vendor');
      expect(normalized.product).toBe('Test Product');
      expect(normalized.known_ransomware_campaign_use).toBe(true);
    });

    test('should handle unknown ransomware status', () => {
      const rawKEV = {
        cveID: 'CVE-2024-1234',
        vendorProject: 'Test',
        product: 'Test',
        dateAdded: '2024-01-01',
        shortDescription: 'Test',
        requiredAction: 'Test',
        dueDate: '2024-02-01',
        knownRansomwareCampaignUse: 'Unknown',
        notes: null
      };

      const normalized = cisaKEVService.normalizeKEV(rawKEV);

      expect(normalized.known_ransomware_campaign_use).toBe(false);
      expect(normalized.notes).toBe(null);
    });
  });

  describe('Cache Management', () => {
    beforeEach(() => {
      axios.get.mockResolvedValue({ data: mockKEVCatalog });
    });

    test('clearCache should invalidate cache', async () => {
      // Fetch to populate cache
      await cisaKEVService.fetchKEVCatalog();

      // Clear cache
      cisaKEVService.clearCache();

      // Next fetch should hit API again
      await cisaKEVService.fetchKEVCatalog();
      expect(axios.get).toHaveBeenCalledTimes(2);
    });

    test('getCacheStatus should return cache metadata', async () => {
      await cisaKEVService.fetchKEVCatalog();

      const status = cisaKEVService.getCacheStatus();

      expect(status.cached).toBe(true);
      expect(status.cacheAge).toBeGreaterThanOrEqual(0);
      expect(status.lastSync).toBeDefined();
      expect(status.cacheTTL).toBe(360); // 6 hours in minutes
    });

    test('isCacheValid should return false when cache is empty', () => {
      cisaKEVService.clearCache();
      expect(cisaKEVService.isCacheValid()).toBe(false);
    });

    test('isCacheValid should return true when cache is fresh', async () => {
      await cisaKEVService.fetchKEVCatalog();
      expect(cisaKEVService.isCacheValid()).toBe(true);
    });
  });
});
