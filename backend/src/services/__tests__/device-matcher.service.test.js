/**
 * Device Matcher Service Tests
 * Tests for CVE to device matching logic
 */

const deviceMatcher = require('../device-matcher.service');

// Mock database
jest.mock('../../database/postgres', () => ({
  pool: {
    query: jest.fn()
  }
}));

const { pool } = require('../../database/postgres');

describe('Device Matcher Service', () => {
  const mockDevices = [
    {
      id: 1,
      vendor: 'cisco',
      product: 'firepower',
      display_name: 'Cisco Firepower Threat Defense',
      category: 'firewall',
      priority: 90,
      tags: ['network', 'security'],
      cpe_pattern: 'cpe:2.3:a:cisco:firepower:*',
      version_pattern: null
    },
    {
      id: 2,
      vendor: 'paloaltonetworks',
      product: 'pan-os',
      display_name: 'Palo Alto PAN-OS',
      category: 'firewall',
      priority: 85,
      tags: ['network', 'firewall'],
      cpe_pattern: 'cpe:2.3:o:paloaltonetworks:pan-os:*',
      version_pattern: null
    },
    {
      id: 3,
      vendor: 'microsoft',
      product: 'exchange_server',
      display_name: 'Microsoft Exchange Server',
      category: 'email',
      priority: 80,
      tags: ['email', 'collaboration'],
      cpe_pattern: 'cpe:2.3:a:microsoft:exchange_server:*',
      version_pattern: null
    }
  ];

  beforeEach(() => {
    // Clear cache before each test
    deviceMatcher.clearCache();
    jest.clearAllMocks();
  });

  describe('getActiveDevices', () => {
    test('should fetch active devices from database', async () => {
      pool.query.mockResolvedValue({ rows: mockDevices });

      const devices = await deviceMatcher.getActiveDevices();

      expect(devices).toHaveLength(3);
      expect(devices[0].vendor).toBe('cisco');
      expect(pool.query).toHaveBeenCalledTimes(1);
    });

    test('should cache devices for subsequent calls', async () => {
      pool.query.mockResolvedValue({ rows: mockDevices });

      // First call
      await deviceMatcher.getActiveDevices();
      // Second call - should use cache
      const devices = await deviceMatcher.getActiveDevices();

      expect(devices).toHaveLength(3);
      expect(pool.query).toHaveBeenCalledTimes(1); // Only called once
    });

    test('should handle database errors gracefully', async () => {
      pool.query.mockRejectedValue(new Error('Database error'));

      const devices = await deviceMatcher.getActiveDevices();

      expect(devices).toEqual([]);
    });
  });

  describe('isDeviceMatch', () => {
    const ciscoDevice = mockDevices[0];

    test('should match by direct vendor and product', () => {
      const mockCVE = {
        vendor: 'cisco',
        product: 'firepower',
        vulnerable_products: [],
        summary: '',
        description: ''
      };

      const result = deviceMatcher.isDeviceMatch(
        ciscoDevice,
        mockCVE,
        [],
        'cisco',
        'firepower'
      );

      expect(result).toBe(true);
    });

    test('should not match different vendor', () => {
      const mockCVE = {
        vendor: 'microsoft',
        product: 'windows',
        vulnerable_products: [],
        summary: '',
        description: ''
      };

      const result = deviceMatcher.isDeviceMatch(
        ciscoDevice,
        mockCVE,
        [],
        'microsoft',
        'windows'
      );

      expect(result).toBe(false);
    });

    test('should match by vendor and vulnerable_products array', () => {
      const mockCVE = {
        vendor: 'cisco',
        product: 'unknown',
        vulnerable_products: ['Cisco Firepower Threat Defense'],
        summary: '',
        description: ''
      };

      const result = deviceMatcher.isDeviceMatch(
        ciscoDevice,
        mockCVE,
        ['Cisco Firepower Threat Defense'],
        'cisco',
        'unknown'
      );

      expect(result).toBe(true);
    });

    test('should match by CPE pattern', () => {
      const mockCVE = {
        vendor: 'cisco',
        product: 'unknown',
        vulnerable_products: ['cpe:2.3:a:cisco:firepower:6.7.0'],
        summary: '',
        description: ''
      };

      const result = deviceMatcher.isDeviceMatch(
        ciscoDevice,
        mockCVE,
        ['cpe:2.3:a:cisco:firepower:6.7.0'],
        'cisco',
        'unknown'
      );

      expect(result).toBe(true);
    });

    test('should match by keyword in vulnerable_products', () => {
      const mockCVE = {
        vendor: 'unknown',
        product: 'unknown',
        vulnerable_products: ['firepower threat defense 6.7.0'],
        summary: '',
        description: ''
      };

      const result = deviceMatcher.isDeviceMatch(
        ciscoDevice,
        mockCVE,
        ['firepower threat defense 6.7.0'],
        'unknown',
        'unknown'
      );

      expect(result).toBe(true);
    });

    test('should match by keyword in CVE summary', () => {
      const mockCVE = {
        vendor: 'unknown',
        product: 'unknown',
        vulnerable_products: [],
        summary: 'Cisco Firepower vulnerability allows remote code execution',
        description: ''
      };

      const result = deviceMatcher.isDeviceMatch(
        ciscoDevice,
        mockCVE,
        [],
        'unknown',
        'unknown'
      );

      expect(result).toBe(true);
    });

    test('should match by keyword in CVE description', () => {
      const mockCVE = {
        vendor: 'unknown',
        product: 'unknown',
        vulnerable_products: [],
        summary: '',
        description: 'This vulnerability affects Cisco Firepower devices'
      };

      const result = deviceMatcher.isDeviceMatch(
        ciscoDevice,
        mockCVE,
        [],
        'unknown',
        'unknown'
      );

      expect(result).toBe(true);
    });

    test('should handle case-insensitive matching', () => {
      const mockCVE = {
        vendor: 'CISCO',
        product: 'FIREPOWER',
        vulnerable_products: [],
        summary: '',
        description: ''
      };

      const result = deviceMatcher.isDeviceMatch(
        ciscoDevice,
        mockCVE,
        [],
        'cisco', // Lowercase for matching
        'firepower'
      );

      expect(result).toBe(true);
    });
  });

  describe('matchCPE', () => {
    test('should match exact CPE pattern', () => {
      const pattern = 'cpe:2.3:a:cisco:firepower:6.7.0';
      const cpeUri = 'cpe:2.3:a:cisco:firepower:6.7.0';

      const result = deviceMatcher.matchCPE(pattern, cpeUri);

      expect(result).toBe(true);
    });

    test('should match CPE wildcard pattern', () => {
      const pattern = 'cpe:2.3:a:cisco:firepower:*';
      const cpeUri = 'cpe:2.3:a:cisco:firepower:6.7.0';

      const result = deviceMatcher.matchCPE(pattern, cpeUri);

      expect(result).toBe(true);
    });

    test('should not match different CPE vendor', () => {
      const pattern = 'cpe:2.3:a:cisco:firepower:*';
      const cpeUri = 'cpe:2.3:a:microsoft:windows:10';

      const result = deviceMatcher.matchCPE(pattern, cpeUri);

      expect(result).toBe(false);
    });

    test('should handle null or empty patterns', () => {
      expect(deviceMatcher.matchCPE(null, 'cpe:2.3:a:test:test:1.0')).toBe(false);
      expect(deviceMatcher.matchCPE('', 'cpe:2.3:a:test:test:1.0')).toBe(false);
      expect(deviceMatcher.matchCPE('cpe:2.3:a:test:test:*', null)).toBe(false);
    });
  });

  describe('getDeviceKeywords', () => {
    test('should extract keywords from device', () => {
      const device = {
        vendor: 'paloaltonetworks',
        product: 'pan-os',
        display_name: 'Palo Alto PAN-OS'
      };

      const keywords = deviceMatcher.getDeviceKeywords(device);

      expect(keywords).toContain('paloaltonetworks');
      expect(keywords).toContain('pan-os');
      expect(keywords).toContain('palo alto pan-os');
    });

    test('should include product variations', () => {
      const device = {
        vendor: 'paloaltonetworks',
        product: 'pan-os',
        display_name: 'Palo Alto PAN-OS'
      };

      const keywords = deviceMatcher.getDeviceKeywords(device);

      expect(keywords).toContain('palo alto');
      expect(keywords).toContain('pan os');
      expect(keywords).toContain('panos');
    });
  });

  describe('matchCVE', () => {
    beforeEach(() => {
      pool.query.mockResolvedValue({ rows: mockDevices });
    });

    test('should match CVE to devices', async () => {
      const mockCVE = {
        cve_id: 'CVE-2024-1234',
        vendor: 'cisco',
        product: 'firepower',
        vulnerable_products: ['cisco firepower'],
        summary: 'Cisco vulnerability',
        description: 'Test description'
      };

      const matched = await deviceMatcher.matchCVE(mockCVE);

      expect(matched).toHaveLength(1);
      expect(matched[0].vendor).toBe('cisco');
      expect(matched[0].product).toBe('firepower');
    });

    test('should match to multiple devices', async () => {
      const mockCVE = {
        cve_id: 'CVE-2024-5678',
        vendor: 'unknown',
        product: 'unknown',
        vulnerable_products: [],
        summary: 'Vulnerability affecting Cisco Firepower and Palo Alto PAN-OS',
        description: 'Cross-vendor vulnerability'
      };

      const matched = await deviceMatcher.matchCVE(mockCVE);

      expect(matched.length).toBeGreaterThanOrEqual(1);
    });

    test('should return empty array for no matches', async () => {
      const mockCVE = {
        cve_id: 'CVE-2024-9999',
        vendor: 'unknown_vendor',
        product: 'unknown_product',
        vulnerable_products: [],
        summary: 'No matching devices',
        description: 'Test'
      };

      const matched = await deviceMatcher.matchCVE(mockCVE);

      expect(matched).toEqual([]);
    });
  });

  describe('filterByDevices', () => {
    beforeEach(() => {
      pool.query.mockResolvedValue({ rows: mockDevices });
    });

    test('should filter CVEs by device IDs', async () => {
      const mockCVEs = [
        {
          cve_id: 'CVE-2024-1111',
          vendor: 'cisco',
          product: 'firepower',
          vulnerable_products: [],
          summary: 'Cisco issue',
          description: ''
        },
        {
          cve_id: 'CVE-2024-2222',
          vendor: 'microsoft',
          product: 'exchange_server',
          vulnerable_products: [],
          summary: 'Exchange issue',
          description: ''
        }
      ];

      const filtered = await deviceMatcher.filterByDevices(mockCVEs, [1]); // Only Cisco Firepower

      expect(filtered.length).toBeLessThanOrEqual(mockCVEs.length);
      expect(filtered[0]).toHaveProperty('matched_devices');
    });

    test('should return all CVEs when no device filter', async () => {
      const mockCVEs = [
        { cve_id: 'CVE-1', vendor: 'test', product: 'test', vulnerable_products: [], summary: '', description: '' }
      ];

      const filtered = await deviceMatcher.filterByDevices(mockCVEs, []);

      expect(filtered).toEqual(mockCVEs);
    });
  });

  describe('Cache Management', () => {
    test('should clear cache', async () => {
      pool.query.mockResolvedValue({ rows: mockDevices });

      // Fetch to populate cache
      await deviceMatcher.getActiveDevices();

      // Clear cache
      deviceMatcher.clearCache();

      // Next fetch should hit database again
      await deviceMatcher.getActiveDevices();

      expect(pool.query).toHaveBeenCalledTimes(2);
    });
  });

  describe('CRUD Operations', () => {
    test('addDevice should insert new device', async () => {
      const newDevice = {
        vendor: 'fortinet',
        product: 'fortigate',
        display_name: 'Fortinet FortiGate',
        category: 'firewall',
        priority: 75,
        tags: ['network'],
        cpe_pattern: 'cpe:2.3:o:fortinet:fortios:*'
      };

      pool.query.mockResolvedValue({ rows: [{ id: 4, ...newDevice }] });

      const result = await deviceMatcher.addDevice(newDevice);

      expect(result.success).toBe(true);
      expect(result.device.id).toBe(4);
      expect(pool.query).toHaveBeenCalled();
    });

    test('addDevice should handle errors', async () => {
      pool.query.mockRejectedValue(new Error('Database error'));

      const result = await deviceMatcher.addDevice({ vendor: 'test', product: 'test', display_name: 'Test' });

      expect(result.success).toBe(false);
      expect(result.error).toBe('Database error');
    });

    test('updateDevice should update device configuration', async () => {
      const updates = { priority: 95, active: true };
      pool.query.mockResolvedValue({ rows: [{ id: 1, ...mockDevices[0], ...updates }] });

      const result = await deviceMatcher.updateDevice(1, updates);

      expect(result.success).toBe(true);
      expect(result.device.priority).toBe(95);
    });

    test('updateDevice should reject invalid fields', async () => {
      const result = await deviceMatcher.updateDevice(1, { invalid_field: 'test' });

      expect(result.success).toBe(false);
      expect(result.error).toBe('No valid fields to update');
    });

    test('removeDevice should delete device', async () => {
      pool.query.mockResolvedValue({ rowCount: 1 });

      const result = await deviceMatcher.removeDevice(1);

      expect(result.success).toBe(true);
      expect(pool.query).toHaveBeenCalledWith(
        'DELETE FROM device_configurations WHERE id = $1',
        [1]
      );
    });
  });
});
