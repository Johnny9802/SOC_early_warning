/**
 * Multi-Source Aggregator Tests
 * Tests for threat intelligence aggregation from multiple sources
 */

const multiSourceAggregator = require('../multi-source.aggregator');
const OpenCTIService = require('../opencti.service');
const otxService = require('../otx.service');
const virusTotalService = require('../virustotal.service');
const greynoiseService = require('../greynoise.service');
const shodanService = require('../shodan.service');
const ipinfoService = require('../ipinfo.service');
const {
  createMockThreatActor,
  createMockOpenCTIVulnerability,
  createMockOTXPulse,
  createMockArray
} = require('./test-utils');

// Mock all services
jest.mock('../opencti.service');
jest.mock('../otx.service');
jest.mock('../virustotal.service');
jest.mock('../greynoise.service');
jest.mock('../shodan.service');
jest.mock('../ipinfo.service');
jest.mock('../../utils/logger', () => ({
  info: jest.fn(),
  warn: jest.fn(),
  error: jest.fn(),
  debug: jest.fn()
}));

describe('MultiSourceAggregator', () => {
  beforeEach(() => {
    jest.clearAllMocks();

    // Reset service status
    multiSourceAggregator.serviceStatus = {
      opencti: { enabled: false, lastCheck: null, errors: 0 },
      otx: { enabled: false, lastCheck: null, errors: 0 },
      virustotal: { enabled: false, lastCheck: null, errors: 0 },
      greynoise: { enabled: false, lastCheck: null, errors: 0 },
      shodan: { enabled: false, lastCheck: null, errors: 0 },
      ipinfo: { enabled: false, lastCheck: null, errors: 0 }
    };
  });

  describe('Service Health Checks', () => {
    test('should check all service availability', async () => {
      OpenCTIService.prototype.isConfigured = jest.fn().mockReturnValue(true);
      otxService.isConfigured = jest.fn().mockReturnValue(true);
      virusTotalService.isConfigured = jest.fn().mockReturnValue(true);
      greynoiseService.isConfigured = jest.fn().mockReturnValue(true);
      shodanService.isConfigured = jest.fn().mockReturnValue(true);
      ipinfoService.isConfigured = jest.fn().mockReturnValue(true);

      const status = await multiSourceAggregator.checkAllServices();

      expect(status.opencti.enabled).toBe(true);
      expect(status.otx.enabled).toBe(true);
      expect(status.opencti.lastCheck).toBeDefined();
    });

    test('should handle service check failures gracefully', async () => {
      OpenCTIService.prototype.isConfigured = jest.fn().mockImplementation(() => {
        throw new Error('Service unavailable');
      });

      const status = await multiSourceAggregator.checkAllServices();

      expect(status.opencti.enabled).toBe(false);
    });

    test('should use getStatus method when available', async () => {
      otxService.getStatus = jest.fn().mockReturnValue({ enabled: true });

      await multiSourceAggregator.checkAllServices();

      expect(otxService.getStatus).toHaveBeenCalled();
      expect(multiSourceAggregator.serviceStatus.otx.enabled).toBe(true);
    });
  });

  describe('getStatus', () => {
    test('should return aggregated service status', () => {
      multiSourceAggregator.serviceStatus = {
        opencti: { enabled: true, lastCheck: '2024-01-01', errors: 0 },
        otx: { enabled: true, lastCheck: '2024-01-01', errors: 0 },
        virustotal: { enabled: false, lastCheck: '2024-01-01', errors: 2 },
        greynoise: { enabled: false, lastCheck: null, errors: 0 },
        shodan: { enabled: false, lastCheck: null, errors: 0 },
        ipinfo: { enabled: true, lastCheck: '2024-01-01', errors: 0 }
      };

      const status = multiSourceAggregator.getStatus();

      expect(status.status).toBe('operational');
      expect(status.enabled).toContain('opencti');
      expect(status.enabled).toContain('otx');
      expect(status.enabled).toContain('ipinfo');
      expect(status.disabled).toContain('virustotal');
      expect(status.disabled).toContain('greynoise');
      expect(status.total).toBe(6);
    });

    test('should report degraded status when no services enabled', () => {
      const status = multiSourceAggregator.getStatus();

      expect(status.status).toBe('degraded');
      expect(status.enabled).toHaveLength(0);
    });
  });

  describe('aggregateThreats', () => {
    const mockThreatActors = createMockArray(createMockThreatActor, 3);
    const mockVulnerabilities = createMockArray(createMockOpenCTIVulnerability, 2);
    const mockPulses = createMockArray(createMockOTXPulse, 2);

    beforeEach(() => {
      // Enable services
      multiSourceAggregator.serviceStatus.opencti.enabled = true;
      multiSourceAggregator.serviceStatus.otx.enabled = true;

      // Mock OpenCTI methods
      OpenCTIService.prototype.getThreatActors = jest.fn().mockResolvedValue(mockThreatActors);
      OpenCTIService.prototype.getVulnerabilities = jest.fn().mockResolvedValue(mockVulnerabilities);
      OpenCTIService.prototype.getIndicators = jest.fn().mockResolvedValue([]);

      // Mock OTX service
      otxService.getRecentPulses = jest.fn().mockResolvedValue(mockPulses);
    });

    test('should aggregate threats from all enabled sources', async () => {
      const result = await multiSourceAggregator.aggregateThreats({
        limit: 100
      });

      expect(result.threats).toBeDefined();
      expect(result.aptGroups).toHaveLength(3);
      expect(result.vulnerabilities).toHaveLength(2);
      expect(result.sources).toHaveLength(2);
      expect(result.metadata.servicesUsed).toContain('OpenCTI');
      expect(result.metadata.servicesUsed).toContain('OTX');
    });

    test('should filter threats by country', async () => {
      const result = await multiSourceAggregator.aggregateThreats({
        country: 'United States',
        limit: 100
      });

      expect(result.threats).toBeDefined();
      result.threats.forEach(threat => {
        const hasCountry =
          threat.destinationCountry?.includes('United States') ||
          threat.targetCountry?.includes('United States') ||
          threat.targetedCountries?.includes('United States');
        expect(hasCountry).toBe(true);
      });
    });

    test('should filter threats by time range', async () => {
      const cutoffDate = new Date();
      cutoffDate.setDate(cutoffDate.getDate() - 7);

      const result = await multiSourceAggregator.aggregateThreats({
        timeRange: '7d',
        limit: 100
      });

      result.threats.forEach(threat => {
        const threatDate = new Date(threat.timestamp || threat.modified || threat.created);
        expect(threatDate.getTime()).toBeGreaterThanOrEqual(cutoffDate.getTime());
      });
    });

    test('should sort threats by severity and date', async () => {
      const result = await multiSourceAggregator.aggregateThreats({
        limit: 100
      });

      const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };

      for (let i = 1; i < result.threats.length; i++) {
        const prev = result.threats[i - 1];
        const curr = result.threats[i];

        const prevSeverity = severityOrder[prev.severity] || 2;
        const currSeverity = severityOrder[curr.severity] || 2;

        expect(prevSeverity).toBeLessThanOrEqual(currSeverity);
      }
    });

    test('should limit results to specified count', async () => {
      const result = await multiSourceAggregator.aggregateThreats({
        limit: 5
      });

      expect(result.threats.length).toBeLessThanOrEqual(5);
    });

    test('should handle OpenCTI errors gracefully', async () => {
      OpenCTIService.prototype.getThreatActors = jest.fn().mockRejectedValue(
        new Error('OpenCTI error')
      );

      const result = await multiSourceAggregator.aggregateThreats({
        limit: 100
      });

      expect(result.threats).toBeDefined();
      expect(multiSourceAggregator.serviceStatus.opencti.errors).toBeGreaterThan(0);
    });

    test('should handle OTX errors gracefully', async () => {
      otxService.getRecentPulses = jest.fn().mockRejectedValue(
        new Error('OTX error')
      );

      const result = await multiSourceAggregator.aggregateThreats({
        limit: 100
      });

      expect(result.threats).toBeDefined();
      expect(multiSourceAggregator.serviceStatus.otx.errors).toBeGreaterThan(0);
    });

    test('should include metadata in results', async () => {
      const result = await multiSourceAggregator.aggregateThreats({
        country: 'US',
        timeRange: '30d',
        limit: 100
      });

      expect(result.metadata.country).toBe('US');
      expect(result.metadata.timeRange).toBe('30d');
      expect(result.metadata.timestamp).toBeDefined();
      expect(result.metadata.responseTime).toBeDefined();
      expect(result.metadata.totalThreats).toBeDefined();
    });
  });

  describe('enrichIP', () => {
    const testIP = '8.8.8.8';

    beforeEach(() => {
      multiSourceAggregator.serviceStatus.greynoise.enabled = true;
      multiSourceAggregator.serviceStatus.ipinfo.enabled = true;
      multiSourceAggregator.serviceStatus.shodan.enabled = true;
      multiSourceAggregator.serviceStatus.virustotal.enabled = true;
    });

    test('should enrich IP with multiple sources', async () => {
      greynoiseService.quickCheck = jest.fn().mockResolvedValue({
        classification: 'benign',
        noise: false
      });

      ipinfoService.lookup = jest.fn().mockResolvedValue({
        country: 'US',
        city: 'Mountain View',
        asn: 'AS15169',
        organization: 'Google LLC',
        location: { latitude: 37.4056, longitude: -122.0775 }
      });

      shodanService.lookup = jest.fn().mockResolvedValue({
        ports: [53, 443],
        vulns: []
      });

      virusTotalService.getIPReport = jest.fn().mockResolvedValue({
        detectionRate: 0,
        engines: 70,
        malicious: 0
      });

      const result = await multiSourceAggregator.enrichIP(testIP);

      expect(result.ip).toBe(testIP);
      expect(result.reputation).toBe('benign');
      expect(result.classification).toBe('benign');
      expect(result.geolocation).toBeDefined();
      expect(result.geolocation.country).toBe('US');
      expect(result.asnInfo).toBeDefined();
      expect(result.asnInfo.asn).toBe('AS15169');
      expect(result.openPorts).toEqual([53, 443]);
      expect(result.sources).toHaveLength(4);
    });

    test('should mark IP as malicious if detected by VirusTotal', async () => {
      greynoiseService.quickCheck = jest.fn().mockResolvedValue({
        classification: 'benign'
      });

      virusTotalService.getIPReport = jest.fn().mockResolvedValue({
        detectionRate: 15,
        engines: 70,
        malicious: 10
      });

      const result = await multiSourceAggregator.enrichIP(testIP);

      expect(result.reputation).toBe('malicious');
      expect(result.malwareAnalysis.malicious).toBe(true);
    });

    test('should handle service errors gracefully', async () => {
      greynoiseService.quickCheck = jest.fn().mockRejectedValue(
        new Error('GreyNoise error')
      );

      ipinfoService.lookup = jest.fn().mockResolvedValue({
        country: 'US'
      });

      const result = await multiSourceAggregator.enrichIP(testIP);

      expect(result.ip).toBe(testIP);
      expect(result.sources.length).toBeGreaterThan(0);
    });

    test('should return unknown reputation when no data available', async () => {
      greynoiseService.quickCheck = jest.fn().mockResolvedValue(null);
      ipinfoService.lookup = jest.fn().mockResolvedValue(null);

      const result = await multiSourceAggregator.enrichIP(testIP);

      expect(result.reputation).toBe('unknown');
    });
  });

  describe('correlateThreats', () => {
    test('should find correlations between IOCs and APT groups', async () => {
      multiSourceAggregator.serviceStatus.opencti.enabled = true;
      multiSourceAggregator.serviceStatus.otx.enabled = true;

      const mockAPT = createMockThreatActor({
        name: 'APT28',
        description: 'Uses malicious IP 192.0.2.1 for C2'
      });

      OpenCTIService.prototype.getThreatActors = jest.fn().mockResolvedValue([mockAPT]);
      OpenCTIService.prototype.getVulnerabilities = jest.fn().mockResolvedValue([]);
      OpenCTIService.prototype.getIndicators = jest.fn().mockResolvedValue([]);

      const mockPulse = createMockOTXPulse({
        indicators: [{
          type: 'IPv4',
          indicator: '192.0.2.1'
        }]
      });

      otxService.getRecentPulses = jest.fn().mockResolvedValue([mockPulse]);

      const result = await multiSourceAggregator.correlateThreats();

      expect(result.correlations).toBeDefined();
      expect(result.correlations.iocToAPT.length).toBeGreaterThan(0);
    });

    test('should find campaigns linked to vulnerabilities', async () => {
      multiSourceAggregator.serviceStatus.opencti.enabled = true;
      multiSourceAggregator.serviceStatus.otx.enabled = true;

      const mockVuln = createMockOpenCTIVulnerability({
        cve_id: 'CVE-2024-1234'
      });

      OpenCTIService.prototype.getThreatActors = jest.fn().mockResolvedValue([]);
      OpenCTIService.prototype.getVulnerabilities = jest.fn().mockResolvedValue([mockVuln]);
      OpenCTIService.prototype.getIndicators = jest.fn().mockResolvedValue([]);

      const mockPulse = createMockOTXPulse({
        name: 'Exploitation of CVE-2024-1234',
        description: 'Campaign using CVE-2024-1234'
      });

      otxService.getRecentPulses = jest.fn().mockResolvedValue([mockPulse]);

      const result = await multiSourceAggregator.correlateThreats();

      expect(result.correlations.campaignToVuln.length).toBeGreaterThan(0);
    });

    test('should find related threats by adversary', async () => {
      multiSourceAggregator.serviceStatus.otx.enabled = true;
      multiSourceAggregator.serviceStatus.opencti.enabled = true;

      OpenCTIService.prototype.getThreatActors = jest.fn().mockResolvedValue([]);
      OpenCTIService.prototype.getVulnerabilities = jest.fn().mockResolvedValue([]);
      OpenCTIService.prototype.getIndicators = jest.fn().mockResolvedValue([]);

      const pulses = [
        createMockOTXPulse({ adversary: 'APT28', name: 'Campaign 1' }),
        createMockOTXPulse({ adversary: 'APT28', name: 'Campaign 2' }),
        createMockOTXPulse({ adversary: 'APT29', name: 'Campaign 3' })
      ];

      otxService.getRecentPulses = jest.fn().mockResolvedValue(pulses);

      const result = await multiSourceAggregator.correlateThreats();

      expect(result.correlations.relatedThreats.length).toBeGreaterThan(0);
      const apt28Group = result.correlations.relatedThreats.find(
        group => group.adversary === 'APT28'
      );
      expect(apt28Group.threatCount).toBe(2);
    });
  });

  describe('Helper Functions', () => {
    test('mapConfidenceToSeverity should map correctly', () => {
      expect(multiSourceAggregator.mapConfidenceToSeverity(95)).toBe('critical');
      expect(multiSourceAggregator.mapConfidenceToSeverity(80)).toBe('high');
      expect(multiSourceAggregator.mapConfidenceToSeverity(60)).toBe('medium');
      expect(multiSourceAggregator.mapConfidenceToSeverity(40)).toBe('low');
    });

    test('determinePulseSeverity should assess pulse severity', () => {
      const criticalPulse = createMockOTXPulse({
        tags: ['ransomware', 'critical'],
        indicator_count: 150
      });

      const highPulse = createMockOTXPulse({
        tags: ['exploit'],
        indicator_count: 60
      });

      const mediumPulse = createMockOTXPulse({
        tags: ['malware'],
        indicator_count: 20
      });

      expect(multiSourceAggregator.determinePulseSeverity(criticalPulse)).toBe('critical');
      expect(multiSourceAggregator.determinePulseSeverity(highPulse)).toBe('high');
      expect(multiSourceAggregator.determinePulseSeverity(mediumPulse)).toBe('medium');
    });

    test('getTimeRangeCutoff should calculate cutoff dates', () => {
      const now = Date.now();

      const oneHour = multiSourceAggregator.getTimeRangeCutoff('1h');
      expect(oneHour.getTime()).toBeGreaterThan(now - 2 * 60 * 60 * 1000);
      expect(oneHour.getTime()).toBeLessThan(now);

      const oneDay = multiSourceAggregator.getTimeRangeCutoff('24h');
      expect(oneDay.getTime()).toBeGreaterThan(now - 25 * 60 * 60 * 1000);

      const oneWeek = multiSourceAggregator.getTimeRangeCutoff('7d');
      expect(oneWeek.getTime()).toBeGreaterThan(now - 8 * 24 * 60 * 60 * 1000);

      const oneMonth = multiSourceAggregator.getTimeRangeCutoff('30d');
      expect(oneMonth.getTime()).toBeGreaterThan(now - 31 * 24 * 60 * 60 * 1000);
    });
  });

  describe('Performance and Concurrency', () => {
    test('should handle concurrent enrichment requests', async () => {
      multiSourceAggregator.serviceStatus.ipinfo.enabled = true;
      ipinfoService.lookup = jest.fn().mockResolvedValue({
        country: 'US'
      });

      const ips = ['8.8.8.8', '1.1.1.1', '9.9.9.9'];
      const results = await Promise.all(
        ips.map(ip => multiSourceAggregator.enrichIP(ip))
      );

      expect(results).toHaveLength(3);
      expect(ipinfoService.lookup).toHaveBeenCalledTimes(3);
    });

    test('should complete aggregation within reasonable time', async () => {
      multiSourceAggregator.serviceStatus.opencti.enabled = true;

      OpenCTIService.prototype.getThreatActors = jest.fn().mockResolvedValue([]);
      OpenCTIService.prototype.getVulnerabilities = jest.fn().mockResolvedValue([]);
      OpenCTIService.prototype.getIndicators = jest.fn().mockResolvedValue([]);

      const startTime = Date.now();
      await multiSourceAggregator.aggregateThreats({ limit: 100 });
      const duration = Date.now() - startTime;

      // Should complete in under 5 seconds
      expect(duration).toBeLessThan(5000);
    });
  });
});
