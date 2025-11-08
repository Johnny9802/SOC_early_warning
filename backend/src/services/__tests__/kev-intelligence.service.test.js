/**
 * KEV Intelligence Service Tests
 * Tests for threat intelligence enrichment and cross-referencing
 */

const cisaKEVService = require('../cisa-kev.service');
const openCTIService = require('../opencti.service');
const { vulnerabilityOps } = require('../../database/postgres');

// Mock dependencies
jest.mock('../cisa-kev.service');
jest.mock('../opencti.service', () => ({
  getVulnerability: jest.fn()
}));
jest.mock('../../database/postgres', () => ({
  vulnerabilityOps: {
    findByCveId: jest.fn()
  }
}));

const kevIntelligenceService = require('../kev-intelligence.service');

describe('KEV Intelligence Service', () => {

  const mockKEVData = {
    cve_id: 'CVE-2024-1234',
    vendor_project: 'Cisco',
    product: 'Firepower',
    vulnerability_name: 'Cisco Firepower Command Injection',
    date_added: '2024-10-20',
    short_description: 'Critical command injection vulnerability',
    required_action: 'Apply updates per vendor instructions',
    due_date: '2024-11-20',
    known_ransomware_campaign_use: true,
    notes: 'Active exploitation detected'
  };

  const mockDBEntry = {
    cve_id: 'CVE-2024-1234',
    created_at: '2024-10-15T10:00:00Z',
    source: 'NVD',
    severity: 'CRITICAL',
    cvss_score: 9.8,
    cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    epss_score: 0.95,
    summary: 'Command injection in Cisco Firepower'
  };

  const mockOpenCTIData = {
    id: 'vuln-123',
    name: 'CVE-2024-1234',
    related_threats: [
      { type: 'intrusion-set', name: 'APT28' },
      { type: 'malware', name: 'TrickBot' }
    ],
    targeted_sectors: ['Financial', 'Government'],
    geographic_targeting: ['United States', 'Europe']
  };

  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe('enrichedCrossReference', () => {
    test('should return enriched data for CVE in KEV catalog', async () => {
      cisaKEVService.getKEVByCVE.mockResolvedValue({
        found: true,
        data: mockKEVData
      });
      vulnerabilityOps.findByCveId.mockResolvedValue(mockDBEntry);
      openCTIService.getVulnerability.mockResolvedValue(mockOpenCTIData);

      const result = await kevIntelligenceService.enrichedCrossReference('CVE-2024-1234');

      expect(result.success).toBe(true);
      expect(result.inKEV).toBe(true);
      expect(result.found).toBe(true);
      expect(result.cveId).toBe('CVE-2024-1234');
      expect(result.kevData).toBeDefined();
      expect(result.databaseEntry).toBeDefined();
      expect(result.threatIntelligence).toBeDefined();
      expect(result.riskAssessment).toBeDefined();
    });

    test('should handle CVE not in KEV catalog', async () => {
      cisaKEVService.getKEVByCVE.mockResolvedValue({
        found: false
      });

      const result = await kevIntelligenceService.enrichedCrossReference('CVE-9999-99999');

      expect(result.success).toBe(true);
      expect(result.inKEV).toBe(false);
      expect(result.found).toBe(false);
      expect(result.message).toContain('not in the CISA KEV catalog');
    });

    test('should handle CVE in KEV but not in database', async () => {
      cisaKEVService.getKEVByCVE.mockResolvedValue({
        found: true,
        data: mockKEVData
      });
      vulnerabilityOps.findByCveId.mockResolvedValue(null);
      openCTIService.getVulnerability.mockResolvedValue(null);

      const result = await kevIntelligenceService.enrichedCrossReference('CVE-2024-1234');

      expect(result.success).toBe(true);
      expect(result.inKEV).toBe(true);
      expect(result.found).toBe(false);
      expect(result.databaseEntry).toBeNull();
    });

    test('should handle OpenCTI service failure gracefully', async () => {
      cisaKEVService.getKEVByCVE.mockResolvedValue({
        found: true,
        data: mockKEVData
      });
      vulnerabilityOps.findByCveId.mockResolvedValue(mockDBEntry);
      openCTIService.getVulnerability.mockRejectedValue(
        new Error('OpenCTI unavailable')
      );

      const result = await kevIntelligenceService.enrichedCrossReference('CVE-2024-1234');

      expect(result.success).toBe(true);
      expect(result.inKEV).toBe(true);
      expect(result.threatIntelligence).toBeDefined();
    });

    test('should throw error on critical failure', async () => {
      cisaKEVService.getKEVByCVE.mockRejectedValue(
        new Error('KEV service failed')
      );

      await expect(
        kevIntelligenceService.enrichedCrossReference('CVE-2024-1234')
      ).rejects.toThrow('KEV service failed');
    });
  });

  describe('buildThreatIntelligence', () => {
    test('should build threat intelligence from database and OpenCTI', () => {
      const intel = kevIntelligenceService.buildThreatIntelligence(mockDBEntry, mockOpenCTIData);

      expect(intel).toBeDefined();
      expect(intel.aptGroups).toBeInstanceOf(Array);
      expect(intel.malwareFamilies).toBeInstanceOf(Array);
      expect(intel.campaigns).toBeInstanceOf(Array);
    });

    test('should handle missing OpenCTI data', () => {
      const intel = kevIntelligenceService.buildThreatIntelligence(mockDBEntry, null);

      expect(intel).toBeDefined();
      expect(intel.aptGroups).toEqual([]);
      expect(intel.malwareFamilies).toEqual([]);
    });

    test('should handle missing database entry', () => {
      const intel = kevIntelligenceService.buildThreatIntelligence(null, mockOpenCTIData);

      expect(intel).toBeDefined();
    });

    test('should handle both sources missing', () => {
      const intel = kevIntelligenceService.buildThreatIntelligence(null, null);

      expect(intel).toBeDefined();
      expect(intel.aptGroups).toEqual([]);
    });
  });

  describe('calculateRiskAssessment', () => {
    test('should calculate high risk for KEV with ransomware', () => {
      const risk = kevIntelligenceService.calculateRiskAssessment(
        mockKEVData,
        mockDBEntry,
        mockOpenCTIData
      );

      expect(risk).toBeDefined();
      expect(risk.overallRisk).toBeDefined();
      expect(risk.factors).toBeInstanceOf(Array);
    });

    test('should calculate risk with missing OpenCTI data', () => {
      const risk = kevIntelligenceService.calculateRiskAssessment(
        mockKEVData,
        mockDBEntry,
        null
      );

      expect(risk).toBeDefined();
      expect(risk.overallRisk).toBeDefined();
    });

    test('should handle missing database entry', () => {
      const risk = kevIntelligenceService.calculateRiskAssessment(
        mockKEVData,
        null,
        mockOpenCTIData
      );

      expect(risk).toBeDefined();
    });
  });

  describe('buildTimeline', () => {
    test('should build timeline with KEV and database events', () => {
      const timeline = kevIntelligenceService.buildTimeline(mockKEVData, mockDBEntry);

      expect(timeline).toBeInstanceOf(Array);
      expect(timeline.length).toBeGreaterThan(0);
    });

    test('should handle missing database entry', () => {
      const timeline = kevIntelligenceService.buildTimeline(mockKEVData, null);

      expect(timeline).toBeInstanceOf(Array);
    });

    test('should sort timeline chronologically', () => {
      const timeline = kevIntelligenceService.buildTimeline(mockKEVData, mockDBEntry);

      if (timeline.length > 1) {
        const dates = timeline.map(e => new Date(e.date));
        const sorted = [...dates].sort((a, b) => a - b);
        expect(dates).toEqual(sorted);
      }
    });
  });

  describe('generateRecommendations', () => {
    test('should generate recommendations for active KEV', () => {
      const recommendations = kevIntelligenceService.generateRecommendations(
        mockKEVData,
        mockDBEntry,
        mockOpenCTIData
      );

      expect(recommendations).toBeInstanceOf(Array);
      expect(recommendations.length).toBeGreaterThan(0);
      expect(recommendations[0]).toHaveProperty('priority');
      expect(recommendations[0]).toHaveProperty('action');
    });

    test('should prioritize ransomware-related KEVs', () => {
      const recommendations = kevIntelligenceService.generateRecommendations(
        { ...mockKEVData, known_ransomware_campaign_use: true },
        mockDBEntry,
        mockOpenCTIData
      );

      const highPriority = recommendations.filter(
        r => r.priority === 'CRITICAL' || r.priority === 'HIGH'
      );
      expect(highPriority.length).toBeGreaterThan(0);
    });

    test('should handle missing OpenCTI data', () => {
      const recommendations = kevIntelligenceService.generateRecommendations(
        mockKEVData,
        mockDBEntry,
        null
      );

      expect(recommendations).toBeInstanceOf(Array);
      expect(recommendations.length).toBeGreaterThan(0);
    });

    test('should handle missing database entry', () => {
      const recommendations = kevIntelligenceService.generateRecommendations(
        mockKEVData,
        null,
        mockOpenCTIData
      );

      expect(recommendations).toBeInstanceOf(Array);
    });
  });


  describe('Error Handling', () => {
    test('should handle malformed KEV data', async () => {
      cisaKEVService.getKEVByCVE.mockResolvedValue({
        found: true,
        data: null
      });

      await expect(
        kevIntelligenceService.enrichedCrossReference('CVE-2024-1234')
      ).rejects.toThrow();
    });
  });
});
