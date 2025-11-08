/**
 * CVE Aggregator Service Tests
 * Tests for unified CVE search across multiple data sources
 */

const CVEAggregatorService = require('../cve.aggregator.service');
const CVEFeedService = require('../cvefeed.service');
const OpenCTIService = require('../opencti.service');
const {
  createMockCVE,
  createMockDbResult,
  createMockOpenCTIVulnerability,
  createMockArray
} = require('./test-utils');

// Mock dependencies
jest.mock('../cvefeed.service');
jest.mock('../opencti.service');
jest.mock('../../database/db', () => ({
  pool: {
    query: jest.fn()
  }
}));
jest.mock('../../utils/logger', () => ({
  info: jest.fn(),
  warn: jest.fn(),
  error: jest.fn(),
  debug: jest.fn()
}));

const { pool } = require('../../database/db');

describe('CVEAggregatorService', () => {
  let aggregatorService;
  let mockCVEFeedService;
  let mockOpenCTIService;

  beforeEach(() => {
    // Create fresh instance
    aggregatorService = new CVEAggregatorService();

    // Get mocked instances
    mockCVEFeedService = aggregatorService.cveFeed;
    mockOpenCTIService = aggregatorService.openCTI;

    // Clear all mocks
    jest.clearAllMocks();
  });

  describe('searchCVEs - Unified Search', () => {
    const mockCVEs = createMockArray(createMockCVE, 3);

    describe('Auto mode - Database first strategy', () => {
      test('should return database results when available', async () => {
        pool.query.mockResolvedValue(createMockDbResult(mockCVEs));

        const result = await aggregatorService.searchCVEs({
          keyword: 'windows',
          source: 'auto'
        });

        expect(result.success).toBe(true);
        expect(result.data).toHaveLength(3);
        expect(result.source).toBe('database');
        expect(result.cached).toBe(true);
        expect(result.strategy).toBe('database-first');
        expect(result.apiCallsMade).toBe(0);
        expect(pool.query).toHaveBeenCalled();
      });

      test('should fallback to APIs when database is empty', async () => {
        pool.query.mockResolvedValue(createMockDbResult([]));
        mockCVEFeedService.searchCVEsByKeyword = jest.fn().mockResolvedValue(mockCVEs);

        const result = await aggregatorService.searchCVEs({
          keyword: 'windows',
          source: 'auto'
        });

        expect(result.success).toBe(true);
        expect(result.data).toHaveLength(3);
        expect(pool.query).toHaveBeenCalled();
        expect(mockCVEFeedService.searchCVEsByKeyword).toHaveBeenCalled();
      });

      test('should respect forceRealTime flag', async () => {
        pool.query.mockResolvedValue(createMockDbResult(mockCVEs));
        mockCVEFeedService.searchCVEsByKeyword = jest.fn().mockResolvedValue(mockCVEs);

        const result = await aggregatorService.searchCVEs({
          keyword: 'windows',
          source: 'auto',
          forceRealTime: true
        });

        expect(pool.query).not.toHaveBeenCalled();
        expect(mockCVEFeedService.searchCVEsByKeyword).toHaveBeenCalled();
      });
    });

    describe('Database search', () => {
      test('should search by keyword', async () => {
        pool.query.mockResolvedValue(createMockDbResult(mockCVEs));

        const result = await aggregatorService.searchDatabase({
          keyword: 'windows',
          limit: 50
        });

        expect(result.success).toBe(true);
        expect(result.data).toHaveLength(3);
        expect(pool.query).toHaveBeenCalledWith(
          expect.stringContaining('WHERE 1=1'),
          expect.arrayContaining(['%windows%', 50])
        );
      });

      test('should filter by year', async () => {
        pool.query.mockResolvedValue(createMockDbResult([mockCVEs[0]]));

        const result = await aggregatorService.searchDatabase({
          keyword: 'windows',
          year: '2024',
          limit: 50
        });

        expect(result.success).toBe(true);
        expect(pool.query).toHaveBeenCalledWith(
          expect.stringContaining('EXTRACT(YEAR FROM published_at)'),
          expect.arrayContaining(['%windows%', 2024, 50])
        );
      });

      test('should filter by severity', async () => {
        const criticalCVEs = [createMockCVE({ severity: 'critical' })];
        pool.query.mockResolvedValue(createMockDbResult(criticalCVEs));

        const result = await aggregatorService.searchDatabase({
          keyword: 'windows',
          severity: ['critical', 'high'],
          limit: 50
        });

        expect(result.success).toBe(true);
        expect(pool.query).toHaveBeenCalledWith(
          expect.stringContaining('severity = ANY'),
          expect.arrayContaining(['%windows%', ['critical', 'high'], 50])
        );
      });

      test('should handle database errors gracefully', async () => {
        pool.query.mockRejectedValue(new Error('Database connection failed'));

        const result = await aggregatorService.searchDatabase({
          keyword: 'windows',
          limit: 50
        });

        expect(result.success).toBe(false);
        expect(result.error).toContain('Database search failed');
        expect(result.data).toEqual([]);
      });

      test('should normalize database results', async () => {
        const dbRow = {
          cve_id: 'CVE-2024-1234',
          summary: 'Test summary',
          description: 'Test description',
          published_at: '2024-01-01',
          modified_at: '2024-01-02',
          cvss_score: '9.8',
          severity: 'CRITICAL',
          vulnerable_products: ['test:product:1.0'],
          references: ['https://nvd.nist.gov'],
          source: 'NVD',
          apt_groups: ['APT28'],
          cisa_kev: true,
          exploited_in_wild: true,
          stored_at: '2024-01-01'
        };

        pool.query.mockResolvedValue(createMockDbResult([dbRow]));

        const result = await aggregatorService.searchDatabase({
          keyword: 'test',
          limit: 50
        });

        expect(result.data[0]).toMatchObject({
          cve_id: 'CVE-2024-1234',
          severity: 'critical',
          cvss_score: 9.8,
          cisa_kev: true
        });
      });
    });

    describe('NVD API search', () => {
      test('should search NVD API successfully', async () => {
        mockCVEFeedService.checkRateLimit = jest.fn().mockReturnValue({
          allowed: true,
          remaining: 25,
          limit: 30
        });
        mockCVEFeedService.searchCVEsByKeyword = jest.fn().mockResolvedValue(mockCVEs);

        const result = await aggregatorService.searchNVD({
          keyword: 'windows',
          year: '2024',
          limit: 40
        });

        expect(result.success).toBe(true);
        expect(result.data).toHaveLength(3);
        expect(result.source).toBe('nvd');
        expect(result.cached).toBe(false);
        expect(mockCVEFeedService.checkRateLimit).toHaveBeenCalledWith('nvd');
      });

      test('should handle rate limit exceeded', async () => {
        mockCVEFeedService.checkRateLimit = jest.fn().mockReturnValue({
          allowed: false,
          remaining: 0,
          limit: 30
        });

        const result = await aggregatorService.searchNVD({
          keyword: 'windows',
          limit: 40
        });

        expect(result.success).toBe(false);
        expect(result.error).toContain('rate limit exceeded');
        expect(mockCVEFeedService.searchCVEsByKeyword).not.toHaveBeenCalled();
      });

      test('should handle NVD API errors', async () => {
        mockCVEFeedService.checkRateLimit = jest.fn().mockReturnValue({ allowed: true });
        mockCVEFeedService.searchCVEsByKeyword = jest.fn().mockRejectedValue(
          new Error('NVD API timeout')
        );

        const result = await aggregatorService.searchNVD({
          keyword: 'windows',
          limit: 40
        });

        expect(result.success).toBe(false);
        expect(result.error).toContain('NVD API timeout');
        expect(result.data).toEqual([]);
      });
    });

    describe('OpenCTI search', () => {
      const mockOpenCTICVEs = createMockArray(createMockOpenCTIVulnerability, 2);

      test('should search OpenCTI successfully', async () => {
        mockOpenCTIService.isConfigured = jest.fn().mockReturnValue(true);
        mockOpenCTIService.getVulnerabilities = jest.fn().mockResolvedValue(mockOpenCTICVEs);

        const result = await aggregatorService.searchOpenCTI({
          keyword: 'windows',
          limit: 50
        });

        expect(result.success).toBe(true);
        expect(result.data.length).toBeLessThanOrEqual(2);
        expect(result.source).toBe('opencti');
        expect(mockOpenCTIService.getVulnerabilities).toHaveBeenCalled();
      });

      test('should filter OpenCTI results by keyword', async () => {
        const cves = [
          createMockOpenCTIVulnerability({ cve_id: 'CVE-2024-1111', name: 'CVE-2024-1111' }),
          createMockOpenCTIVulnerability({ cve_id: 'CVE-2024-2222', name: 'CVE-2024-2222', description: 'windows vulnerability' })
        ];

        mockOpenCTIService.isConfigured = jest.fn().mockReturnValue(true);
        mockOpenCTIService.getVulnerabilities = jest.fn().mockResolvedValue(cves);

        const result = await aggregatorService.searchOpenCTI({
          keyword: 'windows',
          limit: 50
        });

        expect(result.success).toBe(true);
        expect(result.data.length).toBe(1);
        expect(result.data[0].cve_id).toBe('CVE-2024-2222');
      });

      test('should handle OpenCTI not configured', async () => {
        mockOpenCTIService.isConfigured = jest.fn().mockReturnValue(false);

        const result = await aggregatorService.searchOpenCTI({
          keyword: 'windows',
          limit: 50
        });

        expect(result.success).toBe(false);
        expect(result.error).toContain('OpenCTI not configured');
        expect(mockOpenCTIService.getVulnerabilities).not.toHaveBeenCalled();
      });

      test('should handle OpenCTI API errors', async () => {
        mockOpenCTIService.isConfigured = jest.fn().mockReturnValue(true);
        mockOpenCTIService.getVulnerabilities = jest.fn().mockRejectedValue(
          new Error('OpenCTI connection timeout')
        );

        const result = await aggregatorService.searchOpenCTI({
          keyword: 'windows',
          limit: 50
        });

        expect(result.success).toBe(false);
        expect(result.error).toContain('OpenCTI connection timeout');
      });
    });

    describe('CIRCL API search', () => {
      test('should search CIRCL successfully', async () => {
        mockCVEFeedService.searchCVEsByKeyword = jest.fn().mockResolvedValue(mockCVEs);

        const result = await aggregatorService.searchCIRCL({
          keyword: 'windows',
          limit: 40
        });

        expect(result.success).toBe(true);
        expect(result.data).toHaveLength(3);
        expect(result.source).toBe('circl');
        expect(mockCVEFeedService.searchCVEsByKeyword).toHaveBeenCalledWith(
          'windows',
          40,
          'circl'
        );
      });

      test('should handle CIRCL API errors', async () => {
        mockCVEFeedService.searchCVEsByKeyword = jest.fn().mockRejectedValue(
          new Error('CIRCL API error')
        );

        const result = await aggregatorService.searchCIRCL({
          keyword: 'windows',
          limit: 40
        });

        expect(result.success).toBe(false);
        expect(result.error).toContain('CIRCL API error');
      });
    });

    describe('Auto fallback chain', () => {
      test('should try all providers until success', async () => {
        // Database fails
        pool.query.mockRejectedValue(new Error('DB error'));

        // NVD succeeds
        mockCVEFeedService.checkRateLimit = jest.fn().mockReturnValue({ allowed: true });
        mockCVEFeedService.searchCVEsByKeyword = jest.fn()
          .mockResolvedValueOnce(mockCVEs); // NVD call

        const result = await aggregatorService.autoFallbackSearch({
          keyword: 'windows',
          year: '2024',
          severity: ['critical'],
          limit: 50
        });

        expect(result.success).toBe(true);
        expect(result.data).toHaveLength(3);
        expect(result.strategy).toBe('auto-fallback');
        expect(result.attemptedProviders).toContain('nvd');
      });

      test('should return error when all providers fail', async () => {
        pool.query.mockRejectedValue(new Error('DB error'));
        mockCVEFeedService.checkRateLimit = jest.fn().mockReturnValue({ allowed: false });
        mockCVEFeedService.searchCVEsByKeyword = jest.fn().mockRejectedValue(
          new Error('API error')
        );
        mockOpenCTIService.isConfigured = jest.fn().mockReturnValue(false);

        const result = await aggregatorService.autoFallbackSearch({
          keyword: 'windows',
          limit: 50
        });

        expect(result.success).toBe(false);
        expect(result.error).toContain('All providers failed');
        expect(result.errors).toBeDefined();
        expect(result.errors.length).toBeGreaterThan(0);
      });
    });
  });

  describe('getCVEById', () => {
    const testCVE = createMockCVE({ cve_id: 'CVE-2024-1234' });

    test('should fetch CVE from database cache', async () => {
      pool.query.mockResolvedValue(createMockDbResult([testCVE]));

      const result = await aggregatorService.getCVEById('CVE-2024-1234');

      expect(result.success).toBe(true);
      expect(result.data.cve_id).toBe('CVE-2024-1234');
      expect(result.source).toBe('database');
      expect(result.cached).toBe(true);
      expect(pool.query).toHaveBeenCalledWith(
        'SELECT * FROM vulnerabilities WHERE cve_id = $1',
        ['CVE-2024-1234']
      );
    });

    test('should fallback to NVD when not in database', async () => {
      pool.query.mockResolvedValue(createMockDbResult([]));
      mockCVEFeedService.checkRateLimit = jest.fn().mockReturnValue({ allowed: true });
      mockCVEFeedService.getCVEDetails = jest.fn().mockResolvedValue(testCVE);

      const result = await aggregatorService.getCVEById('CVE-2024-1234');

      expect(result.success).toBe(true);
      expect(result.data.cve_id).toBe('CVE-2024-1234');
      expect(result.source).toBe('nvd');
      expect(result.cached).toBe(false);
    });

    test('should try OpenCTI when NVD fails', async () => {
      pool.query.mockResolvedValue(createMockDbResult([]));
      mockCVEFeedService.checkRateLimit = jest.fn().mockReturnValue({ allowed: true });
      mockCVEFeedService.getCVEDetails = jest.fn().mockResolvedValue(null);
      mockOpenCTIService.isConfigured = jest.fn().mockReturnValue(true);
      mockOpenCTIService.getCVEById = jest.fn().mockResolvedValue(
        createMockOpenCTIVulnerability({ cve_id: 'CVE-2024-1234' })
      );

      const result = await aggregatorService.getCVEById('CVE-2024-1234');

      expect(result.success).toBe(true);
      expect(result.source).toBe('opencti');
      expect(mockOpenCTIService.getCVEById).toHaveBeenCalled();
    });

    test('should try CIRCL as last resort', async () => {
      pool.query.mockResolvedValue(createMockDbResult([]));
      mockCVEFeedService.checkRateLimit = jest.fn().mockReturnValue({ allowed: true });
      mockCVEFeedService.getCVEDetails = jest.fn()
        .mockResolvedValueOnce(null) // NVD
        .mockResolvedValueOnce(testCVE); // CIRCL
      mockOpenCTIService.isConfigured = jest.fn().mockReturnValue(true);
      mockOpenCTIService.getCVEById = jest.fn().mockResolvedValue(null);

      const result = await aggregatorService.getCVEById('CVE-2024-1234');

      expect(result.success).toBe(true);
      expect(result.source).toBe('circl');
    });

    test('should return error when CVE not found anywhere', async () => {
      pool.query.mockResolvedValue(createMockDbResult([]));
      mockCVEFeedService.checkRateLimit = jest.fn().mockReturnValue({ allowed: true });
      mockCVEFeedService.getCVEDetails = jest.fn().mockResolvedValue(null);
      mockOpenCTIService.isConfigured = jest.fn().mockReturnValue(false);

      const result = await aggregatorService.getCVEById('CVE-9999-99999');

      expect(result.success).toBe(false);
      expect(result.error).toContain('not found in any data source');
    });
  });

  describe('getDatabaseStats', () => {
    test('should return database statistics', async () => {
      pool.query
        .mockResolvedValueOnce(createMockDbResult([{ total: '1500' }]))
        .mockResolvedValueOnce(createMockDbResult([
          { severity: 'critical', count: '150' },
          { severity: 'high', count: '450' },
          { severity: 'medium', count: '600' },
          { severity: 'low', count: '300' }
        ]))
        .mockResolvedValueOnce(createMockDbResult([
          { year: '2024', count: '800' },
          { year: '2023', count: '700' }
        ]));

      const result = await aggregatorService.getDatabaseStats();

      expect(result.success).toBe(true);
      expect(result.data.total).toBe(1500);
      expect(result.data.bySeverity).toEqual({
        critical: 150,
        high: 450,
        medium: 600,
        low: 300
      });
      expect(result.data.byYear).toEqual({
        '2024': 800,
        '2023': 700
      });
    });

    test('should handle database errors', async () => {
      pool.query.mockRejectedValue(new Error('Database connection failed'));

      const result = await aggregatorService.getDatabaseStats();

      expect(result.success).toBe(false);
      expect(result.error).toContain('Failed to get database stats');
    });
  });

  describe('normalizeDbResult', () => {
    test('should normalize database row to standard format', () => {
      const dbRow = {
        cve_id: 'CVE-2024-1234',
        summary: 'Test summary',
        description: null,
        published_at: '2024-01-01',
        modified_at: '2024-01-02',
        cvss_score: '9.8',
        severity: 'CRITICAL',
        vulnerable_products: ['test:product'],
        references: ['https://test.com'],
        source: 'NVD',
        apt_groups: ['APT28'],
        cisa_kev: true,
        exploited_in_wild: false,
        stored_at: '2024-01-01'
      };

      const normalized = aggregatorService.normalizeDbResult(dbRow);

      expect(normalized).toMatchObject({
        cve_id: 'CVE-2024-1234',
        severity: 'critical',
        cvss_score: 9.8,
        cisa_kev: true,
        exploited_in_wild: false
      });
      expect(normalized.description).toBe('Test summary');
    });

    test('should handle null/undefined values', () => {
      const dbRow = {
        cve_id: 'CVE-2024-1234',
        cvss_score: null,
        severity: null,
        vulnerable_products: null,
        references: null,
        apt_groups: null
      };

      const normalized = aggregatorService.normalizeDbResult(dbRow);

      expect(normalized.cvss_score).toBe(0);
      expect(normalized.severity).toBe('unknown');
      expect(normalized.vulnerable_products).toEqual([]);
      expect(normalized.references).toEqual([]);
      expect(normalized.apt_groups).toEqual([]);
    });
  });

  describe('Edge Cases', () => {
    test('should handle empty keyword search', async () => {
      pool.query.mockResolvedValue(createMockDbResult([]));

      const result = await aggregatorService.searchDatabase({
        keyword: '',
        limit: 50
      });

      expect(result.success).toBe(true);
      expect(pool.query).toHaveBeenCalled();
    });

    test('should handle very large result sets', async () => {
      const largeCVESet = createMockArray(createMockCVE, 1000);
      pool.query.mockResolvedValue(createMockDbResult(largeCVESet));

      const result = await aggregatorService.searchDatabase({
        keyword: 'test',
        limit: 1000
      });

      expect(result.success).toBe(true);
      expect(result.data).toHaveLength(1000);
    });

    test('should handle special characters in keyword', async () => {
      pool.query.mockResolvedValue(createMockDbResult([]));

      const result = await aggregatorService.searchDatabase({
        keyword: "'; DROP TABLE vulnerabilities; --",
        limit: 50
      });

      expect(result.success).toBe(true);
      // Should be parameterized, not vulnerable to SQL injection
      expect(pool.query).toHaveBeenCalledWith(
        expect.any(String),
        expect.arrayContaining([expect.stringContaining("'; DROP TABLE")])
      );
    });

    test('should handle concurrent search requests', async () => {
      pool.query.mockResolvedValue(createMockDbResult(mockCVEs));

      const searches = Promise.all([
        aggregatorService.searchDatabase({ keyword: 'windows', limit: 50 }),
        aggregatorService.searchDatabase({ keyword: 'linux', limit: 50 }),
        aggregatorService.searchDatabase({ keyword: 'macos', limit: 50 })
      ]);

      const results = await searches;

      expect(results).toHaveLength(3);
      results.forEach(result => {
        expect(result.success).toBe(true);
      });
    });
  });
});
