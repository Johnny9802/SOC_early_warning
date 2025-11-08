/**
 * Enrichment Service Tests
 * Tests for CVE enrichment with EPSS, CISA KEV, GitHub exploits, and threat intelligence
 */

const axios = require('axios');
const enrichmentService = require('../enrichment.service');
const {
  createMockCVE,
  createMockEPSSResponse,
  createMockKEVCatalog,
  createMockAxiosResponse,
  createMockAxiosError,
  waitFor
} = require('./test-utils');

// Mock axios
jest.mock('axios');

// Mock config
jest.mock('../../config/config', () => ({
  apis: {
    epss: {
      baseUrl: 'https://api.first.org/data/v1/epss'
    },
    cisaKev: {
      baseUrl: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
    },
    greyNoise: {
      baseUrl: 'https://api.greynoise.io/v3',
      apiKey: 'test-greynoise-key'
    },
    shodan: {
      baseUrl: 'https://api.shodan.io',
      apiKey: 'test-shodan-key'
    },
    threatFox: {
      baseUrl: 'https://threatfox-api.abuse.ch/api/v1/'
    }
  }
}));

// Mock logger
jest.mock('../../utils/logger', () => ({
  info: jest.fn(),
  warn: jest.fn(),
  error: jest.fn(),
  debug: jest.fn()
}));

describe('EnrichmentService', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    // Clear CISA KEV cache before each test
    enrichmentService.cisaKevCache = {
      data: null,
      timestamp: 0,
      ttl: 24 * 60 * 60 * 1000
    };
  });

  describe('calculatePriorityScore', () => {
    test('should calculate high priority for critical CVE with exploits', () => {
      const enrichment = {
        cvss_score: 9.8,
        epss_score: 0.9,
        exploit_available: true,
        exploited_in_wild: true,
        cisa_kev: true
      };

      const score = enrichmentService.calculatePriorityScore(enrichment);

      expect(score).toBeGreaterThan(80);
      expect(score).toBeLessThanOrEqual(100);
    });

    test('should calculate medium priority for moderate CVE', () => {
      const enrichment = {
        cvss_score: 5.0,
        epss_score: 0.3,
        exploit_available: false,
        exploited_in_wild: false,
        cisa_kev: false
      };

      const score = enrichmentService.calculatePriorityScore(enrichment);

      expect(score).toBeGreaterThan(20);
      expect(score).toBeLessThan(50);
    });

    test('should calculate low priority for low severity CVE', () => {
      const enrichment = {
        cvss_score: 2.0,
        epss_score: 0.01,
        exploit_available: false,
        exploited_in_wild: false,
        cisa_kev: false
      };

      const score = enrichmentService.calculatePriorityScore(enrichment);

      expect(score).toBeLessThan(20);
    });

    test('should boost score for CISA KEV', () => {
      const withoutKEV = enrichmentService.calculatePriorityScore({
        cvss_score: 7.0,
        epss_score: 0.5,
        cisa_kev: false
      });

      const withKEV = enrichmentService.calculatePriorityScore({
        cvss_score: 7.0,
        epss_score: 0.5,
        cisa_kev: true
      });

      expect(withKEV).toBeGreaterThan(withoutKEV);
    });

    test('should never exceed 100', () => {
      const enrichment = {
        cvss_score: 10.0,
        epss_score: 1.0,
        exploit_available: true,
        exploited_in_wild: true,
        cisa_kev: true
      };

      const score = enrichmentService.calculatePriorityScore(enrichment);

      expect(score).toBeLessThanOrEqual(100);
    });

    test('should handle missing data gracefully', () => {
      const score = enrichmentService.calculatePriorityScore({});

      expect(score).toBeGreaterThanOrEqual(0);
      expect(score).toBeLessThanOrEqual(100);
    });
  });

  describe('fetchEPSS', () => {
    const testCVE = 'CVE-2024-1234';

    test('should fetch EPSS score successfully', async () => {
      const mockEPSS = createMockEPSSResponse(testCVE, 0.75, 0.95);
      axios.get.mockResolvedValue(createMockAxiosResponse(mockEPSS));

      const result = await enrichmentService.fetchEPSS(testCVE);

      expect(result).toBeDefined();
      expect(result.epss_score).toBe(0.75);
      expect(result.epss_percentile).toBe(0.95);
      expect(axios.get).toHaveBeenCalledWith(
        expect.any(String),
        expect.objectContaining({
          params: { cve: testCVE }
        })
      );
    });

    test('should handle no EPSS data available', async () => {
      axios.get.mockResolvedValue(createMockAxiosResponse({
        status: 'OK',
        data: []
      }));

      const result = await enrichmentService.fetchEPSS(testCVE);

      expect(result).toBeNull();
    });

    test('should handle EPSS API errors', async () => {
      axios.get.mockRejectedValue(createMockAxiosError('API timeout', 500));

      const result = await enrichmentService.fetchEPSS(testCVE);

      expect(result).toBeNull();
    });

    test('should parse EPSS values as floats', async () => {
      const mockEPSS = {
        status: 'OK',
        data: [{
          cve: testCVE,
          epss: '0.12345',
          percentile: '0.67890'
        }]
      };

      axios.get.mockResolvedValue(createMockAxiosResponse(mockEPSS));

      const result = await enrichmentService.fetchEPSS(testCVE);

      expect(typeof result.epss_score).toBe('number');
      expect(typeof result.epss_percentile).toBe('number');
      expect(result.epss_score).toBeCloseTo(0.12345);
    });
  });

  describe('checkCISA_KEV', () => {
    const testCVE = 'CVE-2024-1234';
    const mockKEVData = createMockKEVCatalog([
      { cve_id: 'CVE-2024-1234' },
      { cve_id: 'CVE-2024-5678' }
    ]);

    test('should find CVE in CISA KEV catalog', async () => {
      axios.get.mockResolvedValue(createMockAxiosResponse(mockKEVData));

      const isKEV = await enrichmentService.checkCISA_KEV(testCVE);

      expect(isKEV).toBe(true);
      expect(axios.get).toHaveBeenCalled();
    });

    test('should return false for CVE not in catalog', async () => {
      axios.get.mockResolvedValue(createMockAxiosResponse(mockKEVData));

      const isKEV = await enrichmentService.checkCISA_KEV('CVE-9999-99999');

      expect(isKEV).toBe(false);
    });

    test('should cache CISA KEV catalog', async () => {
      axios.get.mockResolvedValue(createMockAxiosResponse(mockKEVData));

      await enrichmentService.checkCISA_KEV(testCVE);
      await enrichmentService.checkCISA_KEV('CVE-2024-5678');

      // Should only call API once due to caching
      expect(axios.get).toHaveBeenCalledTimes(1);
      expect(enrichmentService.cisaKevCache.data).toBeDefined();
    });

    test('should refresh cache after TTL expires', async () => {
      axios.get.mockResolvedValue(createMockAxiosResponse(mockKEVData));

      await enrichmentService.checkCISA_KEV(testCVE);

      // Expire cache
      enrichmentService.cisaKevCache.timestamp = Date.now() - (25 * 60 * 60 * 1000);

      await enrichmentService.checkCISA_KEV(testCVE);

      expect(axios.get).toHaveBeenCalledTimes(2);
    });

    test('should handle CISA API errors', async () => {
      axios.get.mockRejectedValue(createMockAxiosError('Service unavailable', 503));

      const isKEV = await enrichmentService.checkCISA_KEV(testCVE);

      expect(isKEV).toBe(false);
    });
  });

  describe('checkGreyNoise', () => {
    const testCVE = 'CVE-2024-1234';

    test('should check GreyNoise for scanning activity', async () => {
      const mockGreyNoise = {
        noise: true,
        classification: 'malicious',
        riot: false
      };

      axios.get.mockResolvedValue(createMockAxiosResponse(mockGreyNoise));

      const result = await enrichmentService.checkGreyNoise(testCVE);

      expect(result).toBeDefined();
      expect(result.scanning_detected).toBe(true);
      expect(result.classification).toBe('malicious');
      expect(axios.get).toHaveBeenCalledWith(
        expect.stringContaining('/quick/'),
        expect.objectContaining({
          headers: { key: 'test-greynoise-key' }
        })
      );
    });

    test('should handle no activity detected', async () => {
      const mockGreyNoise = {
        noise: false,
        classification: 'benign',
        riot: false
      };

      axios.get.mockResolvedValue(createMockAxiosResponse(mockGreyNoise));

      const result = await enrichmentService.checkGreyNoise(testCVE);

      expect(result.scanning_detected).toBe(false);
    });

    test('should handle 404 not found', async () => {
      axios.get.mockRejectedValue(createMockAxiosError('Not found', 404));

      const result = await enrichmentService.checkGreyNoise(testCVE);

      expect(result).toBeNull();
    });

    test('should skip when API key is demo_key', async () => {
      const originalKey = require('../../config/config').apis.greyNoise.apiKey;
      require('../../config/config').apis.greyNoise.apiKey = 'demo_key';

      const result = await enrichmentService.checkGreyNoise(testCVE);

      expect(result).toBeNull();
      expect(axios.get).not.toHaveBeenCalled();

      require('../../config/config').apis.greyNoise.apiKey = originalKey;
    });
  });

  describe('checkShodan', () => {
    const testCVE = 'CVE-2024-1234';

    test('should check Shodan for exposed hosts', async () => {
      const mockShodan = {
        total: 1234,
        matches: []
      };

      axios.get.mockResolvedValue(createMockAxiosResponse(mockShodan));

      const result = await enrichmentService.checkShodan(testCVE);

      expect(result).toBeDefined();
      expect(result.exposed_hosts).toBe(1234);
      expect(axios.get).toHaveBeenCalledWith(
        expect.stringContaining('/shodan/host/count'),
        expect.objectContaining({
          params: expect.objectContaining({
            query: `vuln:${testCVE}`
          })
        })
      );
    });

    test('should handle no exposed hosts', async () => {
      const mockShodan = { total: 0 };

      axios.get.mockResolvedValue(createMockAxiosResponse(mockShodan));

      const result = await enrichmentService.checkShodan(testCVE);

      expect(result.exposed_hosts).toBe(0);
    });

    test('should handle Shodan API errors', async () => {
      axios.get.mockRejectedValue(createMockAxiosError('API error', 500));

      const result = await enrichmentService.checkShodan(testCVE);

      expect(result).toBeNull();
    });
  });

  describe('checkThreatFox', () => {
    const testCVE = 'CVE-2024-1234';

    test('should find malware families using CVE', async () => {
      const mockThreatFox = {
        query_status: 'ok',
        data: [
          { malware: 'WannaCry', ioc_type: 'ip' },
          { malware: 'Emotet', ioc_type: 'domain' },
          { malware: 'WannaCry', ioc_type: 'hash' }
        ]
      };

      axios.post.mockResolvedValue(createMockAxiosResponse(mockThreatFox));

      const result = await enrichmentService.checkThreatFox(testCVE);

      expect(result).toBeDefined();
      expect(result.malware_count).toBe(3);
      expect(result.malware_families).toContain('WannaCry');
      expect(result.malware_families).toContain('Emotet');
      expect(result.malware_families).toHaveLength(2); // Unique families
    });

    test('should handle no related malware', async () => {
      const mockThreatFox = {
        query_status: 'no_result',
        data: null
      };

      axios.post.mockResolvedValue(createMockAxiosResponse(mockThreatFox));

      const result = await enrichmentService.checkThreatFox(testCVE);

      expect(result).toBeNull();
    });

    test('should handle ThreatFox API errors', async () => {
      axios.post.mockRejectedValue(createMockAxiosError('API error', 500));

      const result = await enrichmentService.checkThreatFox(testCVE);

      expect(result).toBeNull();
    });
  });

  describe('checkGitHubExploits', () => {
    const testCVE = 'CVE-2024-1234';

    test('should find public exploits on GitHub', async () => {
      const mockGitHub = {
        total_count: 5,
        items: [
          { html_url: 'https://github.com/user1/exploit1' },
          { html_url: 'https://github.com/user2/exploit2' },
          { html_url: 'https://github.com/user3/exploit3' }
        ]
      };

      axios.get.mockResolvedValue(createMockAxiosResponse(mockGitHub));

      const result = await enrichmentService.checkGitHubExploits(testCVE);

      expect(result).toBeDefined();
      expect(result.exploit_available).toBe(true);
      expect(result.exploit_count).toBe(5);
      expect(result.exploit_repos).toHaveLength(3);
    });

    test('should handle no exploits found', async () => {
      const mockGitHub = {
        total_count: 0,
        items: []
      };

      axios.get.mockResolvedValue(createMockAxiosResponse(mockGitHub));

      const result = await enrichmentService.checkGitHubExploits(testCVE);

      expect(result.exploit_available).toBe(false);
      expect(result.exploit_count).toBe(0);
    });

    test('should handle GitHub API errors', async () => {
      axios.get.mockRejectedValue(createMockAxiosError('Rate limited', 403));

      const result = await enrichmentService.checkGitHubExploits(testCVE);

      expect(result).toBeNull();
    });

    test('should search with correct query parameters', async () => {
      axios.get.mockResolvedValue(createMockAxiosResponse({ total_count: 0, items: [] }));

      await enrichmentService.checkGitHubExploits(testCVE);

      expect(axios.get).toHaveBeenCalledWith(
        'https://api.github.com/search/code',
        expect.objectContaining({
          params: expect.objectContaining({
            q: expect.stringContaining(testCVE)
          })
        })
      );
    });
  });

  describe('enrichCVE - Full Pipeline', () => {
    const testCVE = createMockCVE({ cve_id: 'CVE-2024-1234', cvss_score: 9.8 });

    test('should enrich CVE with all data sources', async () => {
      // Mock all enrichment sources
      axios.get
        .mockResolvedValueOnce(createMockAxiosResponse(createMockEPSSResponse('CVE-2024-1234', 0.85, 0.92))) // EPSS
        .mockResolvedValueOnce(createMockAxiosResponse(createMockKEVCatalog([{ cve_id: 'CVE-2024-1234' }]))) // CISA KEV
        .mockResolvedValueOnce(createMockAxiosResponse({ noise: true, classification: 'malicious' })) // GreyNoise
        .mockResolvedValueOnce(createMockAxiosResponse({ total: 500 })) // Shodan
        .mockResolvedValueOnce(createMockAxiosResponse({ total_count: 3, items: [{ html_url: 'test' }] })); // GitHub

      axios.post.mockResolvedValue(createMockAxiosResponse({
        query_status: 'ok',
        data: [{ malware: 'TestMalware' }]
      })); // ThreatFox

      const enrichment = await enrichmentService.enrichCVE(testCVE);

      expect(enrichment).toBeDefined();
      expect(enrichment.epss_score).toBe(0.85);
      expect(enrichment.cisa_kev).toBe(true);
      expect(enrichment.exploited_in_wild).toBe(true);
      expect(enrichment.exploit_available).toBe(true);
      expect(enrichment.scanning_detected).toBe(true);
      expect(enrichment.exposed_hosts).toBe(500);
      expect(enrichment.malware_families).toContain('TestMalware');
      expect(enrichment.priority_score).toBeGreaterThan(0);
    });

    test('should calculate priority score after enrichment', async () => {
      axios.get.mockResolvedValue(createMockAxiosResponse({
        data: [{ epss: '0.9', percentile: '0.95' }]
      }));
      axios.post.mockResolvedValue(createMockAxiosResponse({ query_status: 'no_result' }));

      const enrichment = await enrichmentService.enrichCVE(testCVE);

      expect(enrichment.priority_score).toBeDefined();
      expect(enrichment.priority_score).toBeGreaterThan(0);
      expect(enrichment.priority_score).toBeLessThanOrEqual(100);
    });

    test('should handle partial enrichment failures gracefully', async () => {
      axios.get
        .mockResolvedValueOnce(createMockAxiosResponse({ data: [] })) // EPSS fails
        .mockRejectedValueOnce(new Error('CISA API down')) // CISA KEV fails
        .mockResolvedValueOnce(createMockAxiosResponse({ noise: false })); // GreyNoise succeeds

      axios.post.mockRejectedValue(new Error('ThreatFox error'));

      const enrichment = await enrichmentService.enrichCVE(testCVE);

      expect(enrichment).toBeDefined();
      expect(enrichment.priority_score).toBeDefined();
      // Should still have some fields even with failures
    });

    test('should handle all sources failing', async () => {
      axios.get.mockRejectedValue(new Error('Network error'));
      axios.post.mockRejectedValue(new Error('Network error'));

      const enrichment = await enrichmentService.enrichCVE(testCVE);

      expect(enrichment).toBeDefined();
      expect(enrichment.priority_score).toBeGreaterThanOrEqual(0);
    });
  });

  describe('enrichBatch', () => {
    const testCVEs = [
      createMockCVE({ cve_id: 'CVE-2024-1111', cvss_score: 9.8 }),
      createMockCVE({ cve_id: 'CVE-2024-2222', cvss_score: 8.5 }),
      createMockCVE({ cve_id: 'CVE-2024-3333', cvss_score: 7.0 })
    ];

    test('should enrich multiple CVEs in batches', async () => {
      axios.get.mockResolvedValue(createMockAxiosResponse({ data: [] }));
      axios.post.mockResolvedValue(createMockAxiosResponse({ query_status: 'no_result' }));

      const results = await enrichmentService.enrichBatch(testCVEs, 2);

      expect(results).toHaveLength(3);
      expect(results.filter(r => r !== null)).toHaveLength(3);
    });

    test('should respect concurrency limit', async () => {
      axios.get.mockResolvedValue(createMockAxiosResponse({ data: [] }));
      axios.post.mockResolvedValue(createMockAxiosResponse({ query_status: 'no_result' }));

      let concurrentCalls = 0;
      let maxConcurrent = 0;

      const originalEnrich = enrichmentService.enrichCVE;
      enrichmentService.enrichCVE = jest.fn(async (cve) => {
        concurrentCalls++;
        maxConcurrent = Math.max(maxConcurrent, concurrentCalls);
        await waitFor(50);
        concurrentCalls--;
        return {};
      });

      await enrichmentService.enrichBatch(testCVEs, 2);

      expect(maxConcurrent).toBeLessThanOrEqual(2);

      enrichmentService.enrichCVE = originalEnrich;
    });

    test('should handle enrichment failures in batch', async () => {
      axios.get
        .mockResolvedValueOnce(createMockAxiosResponse({ data: [] }))
        .mockRejectedValueOnce(new Error('Network error'))
        .mockResolvedValueOnce(createMockAxiosResponse({ data: [] }));

      axios.post.mockResolvedValue(createMockAxiosResponse({ query_status: 'no_result' }));

      const results = await enrichmentService.enrichBatch(testCVEs, 3);

      expect(results).toHaveLength(3);
      // Even with failures, should return results array
      expect(results.some(r => r !== null)).toBe(true);
    });

    test('should add delay between batches', async () => {
      axios.get.mockResolvedValue(createMockAxiosResponse({ data: [] }));
      axios.post.mockResolvedValue(createMockAxiosResponse({ query_status: 'no_result' }));

      const startTime = Date.now();
      await enrichmentService.enrichBatch(testCVEs, 1);
      const duration = Date.now() - startTime;

      // Should take at least 2 seconds for 3 CVEs with 1 concurrency and 2s delay
      expect(duration).toBeGreaterThan(2000);
    });
  });

  describe('Integration Tests', () => {
    test('should provide complete enrichment for critical CVE', async () => {
      const criticalCVE = createMockCVE({
        cve_id: 'CVE-2024-9999',
        cvss_score: 10.0
      });

      axios.get.mockResolvedValue(createMockAxiosResponse({
        data: [{ epss: '0.99', percentile: '0.999' }]
      }));
      axios.post.mockResolvedValue(createMockAxiosResponse({ query_status: 'no_result' }));

      const enrichment = await enrichmentService.enrichCVE(criticalCVE);

      expect(enrichment.priority_score).toBeGreaterThan(70);
      expect(enrichment.cvss_score).toBe(10.0);
    });

    test('should handle real-world CVE enrichment workflow', async () => {
      const realCVE = createMockCVE({
        cve_id: 'CVE-2021-44228', // Log4Shell
        cvss_score: 10.0
      });

      // Simulate Log4Shell being in CISA KEV
      axios.get
        .mockResolvedValueOnce(createMockAxiosResponse({
          data: [{ epss: '0.975', percentile: '0.999' }]
        }))
        .mockResolvedValueOnce(createMockAxiosResponse(createMockKEVCatalog([
          { cve_id: 'CVE-2021-44228' }
        ])));

      axios.post.mockResolvedValue(createMockAxiosResponse({ query_status: 'no_result' }));

      const enrichment = await enrichmentService.enrichCVE(realCVE);

      expect(enrichment.cisa_kev).toBe(true);
      expect(enrichment.priority_score).toBeGreaterThan(90);
    });
  });
});
