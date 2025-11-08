/**
 * OpenCTI Service Tests
 * Tests for OpenCTI threat intelligence integration
 */

const axios = require('axios');
const OpenCTIService = require('../opencti.service');
const {
  createMockThreatActor,
  createMockOpenCTIVulnerability,
  createMockGraphQLResponse,
  createMockAxiosError,
  createMockArray
} = require('./test-utils');

// Mock axios
jest.mock('axios');

// Mock config
jest.mock('../../config/config', () => ({
  apis: {
    openCTI: {
      url: 'http://localhost:8080',
      token: 'test-token-12345'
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

describe('OpenCTIService', () => {
  let service;

  beforeEach(() => {
    service = new OpenCTIService();
    jest.clearAllMocks();
  });

  describe('Configuration', () => {
    test('should be configured with valid token and URL', () => {
      expect(service.isConfigured()).toBe(true);
      expect(service.baseUrl).toBe('http://localhost:8080');
      expect(service.token).toBe('test-token-12345');
    });

    test('should not be configured with default token', () => {
      service.token = 'your_opencti_token_here';
      expect(service.isConfigured()).toBe(false);
    });

    test('should not be configured without token', () => {
      service.token = null;
      expect(service.isConfigured()).toBe(false);
    });

    test('should not be configured without URL', () => {
      service.baseUrl = null;
      expect(service.isConfigured()).toBe(false);
    });
  });

  describe('Timestamp Validation', () => {
    test('should validate correct timestamps', () => {
      expect(service.isValidTimestamp('2024-01-01T00:00:00.000Z')).toBe(true);
      expect(service.isValidTimestamp('2020-06-15T12:30:45.123Z')).toBe(true);
    });

    test('should reject invalid timestamps', () => {
      expect(service.isValidTimestamp(null)).toBe(false);
      expect(service.isValidTimestamp('invalid')).toBe(false);
      expect(service.isValidTimestamp('1999-01-01T00:00:00.000Z')).toBe(false); // Before 2000
      expect(service.isValidTimestamp('2101-01-01T00:00:00.000Z')).toBe(false); // After 2100
    });

    test('should reject corrupted year values', () => {
      expect(service.isValidTimestamp('9999-01-01T00:00:00.000Z')).toBe(false);
      expect(service.isValidTimestamp('1800-01-01T00:00:00.000Z')).toBe(false);
    });
  });

  describe('sanitizeThreatActor', () => {
    test('should sanitize actor with corrupted timestamps', () => {
      const actor = {
        name: 'APT28',
        last_seen: '9999-12-31T23:59:59.999Z',
        first_seen: '1800-01-01T00:00:00.000Z',
        created: '2024-01-01T00:00:00.000Z',
        modified: '2024-01-01T00:00:00.000Z'
      };

      const sanitized = service.sanitizeThreatActor(actor);

      expect(sanitized.name).toBe('APT28');
      expect(sanitized.last_seen).toBeNull();
      expect(sanitized.first_seen).toBeNull();
      expect(sanitized.created).toBe('2024-01-01T00:00:00.000Z');
    });

    test('should keep valid timestamps', () => {
      const actor = {
        name: 'APT29',
        last_seen: '2024-01-01T00:00:00.000Z',
        first_seen: '2020-01-01T00:00:00.000Z',
        created: '2024-01-01T00:00:00.000Z',
        modified: '2024-01-01T00:00:00.000Z'
      };

      const sanitized = service.sanitizeThreatActor(actor);

      expect(sanitized.last_seen).toBe('2024-01-01T00:00:00.000Z');
      expect(sanitized.first_seen).toBe('2020-01-01T00:00:00.000Z');
    });
  });

  describe('getThreatActors', () => {
    const mockActorsData = createMockArray(createMockThreatActor, 3);
    const mockGraphQLActors = {
      intrusionSets: {
        edges: mockActorsData.map(actor => ({
          node: {
            id: actor.id,
            name: actor.name,
            description: actor.description,
            aliases: actor.aliases,
            first_seen: actor.first_seen,
            last_seen: actor.last_seen,
            goals: actor.goals,
            resource_level: actor.resource_level,
            primary_motivation: actor.primary_motivation,
            secondary_motivations: [],
            created: actor.created,
            modified: actor.modified,
            createdBy: { name: 'Test' },
            stixCoreRelationships: { edges: [] },
            originLocations: { edges: [] }
          }
        }))
      }
    };

    test('should fetch threat actors successfully', async () => {
      axios.post.mockResolvedValue(createMockGraphQLResponse(mockGraphQLActors));

      const actors = await service.getThreatActors(50);

      expect(actors).toHaveLength(3);
      expect(actors[0]).toMatchObject({
        name: expect.any(String),
        description: expect.any(String),
        aliases: expect.any(Array)
      });
      expect(axios.post).toHaveBeenCalledWith(
        'http://localhost:8080/graphql',
        expect.objectContaining({
          query: expect.stringContaining('GetIntrusionSetsWithTargeting')
        }),
        expect.objectContaining({
          headers: expect.objectContaining({
            Authorization: 'Bearer test-token-12345'
          })
        })
      );
    });

    test('should limit results correctly', async () => {
      axios.post.mockResolvedValue(createMockGraphQLResponse(mockGraphQLActors));

      await service.getThreatActors(25);

      expect(axios.post).toHaveBeenCalledWith(
        expect.any(String),
        expect.objectContaining({
          variables: { limit: 25 }
        }),
        expect.any(Object)
      );
    });

    test('should enforce limit bounds (min 1, max 200)', async () => {
      axios.post.mockResolvedValue(createMockGraphQLResponse({ intrusionSets: { edges: [] } }));

      await service.getThreatActors(0); // Should use 1
      expect(axios.post).toHaveBeenCalledWith(
        expect.any(String),
        expect.objectContaining({ variables: { limit: 1 } }),
        expect.any(Object)
      );

      await service.getThreatActors(500); // Should use 200
      expect(axios.post).toHaveBeenCalledWith(
        expect.any(String),
        expect.objectContaining({ variables: { limit: 200 } }),
        expect.any(Object)
      );
    });

    test('should handle GraphQL errors', async () => {
      axios.post.mockResolvedValue({
        data: {
          errors: [{ message: 'GraphQL error' }]
        }
      });

      const actors = await service.getThreatActors(50);

      expect(actors).toEqual([]);
    });

    test('should handle network errors', async () => {
      axios.post.mockRejectedValue(createMockAxiosError('Network timeout', 500));

      const actors = await service.getThreatActors(50);

      expect(actors).toEqual([]);
    });

    test('should return empty array when not configured', async () => {
      service.baseUrl = null;

      const actors = await service.getThreatActors(50);

      expect(actors).toEqual([]);
      expect(axios.post).not.toHaveBeenCalled();
    });

    test('should extract targeting data from relationships', async () => {
      const actorWithTargets = {
        intrusionSets: {
          edges: [{
            node: {
              id: 'test-1',
              name: 'APT28',
              description: 'Test',
              aliases: [],
              stixCoreRelationships: {
                edges: [
                  {
                    node: {
                      to: {
                        entity_type: 'Country',
                        name: 'United States',
                        x_opencti_aliases: []
                      }
                    }
                  },
                  {
                    node: {
                      to: {
                        entity_type: 'Sector',
                        name: 'Government'
                      }
                    }
                  }
                ]
              },
              originLocations: { edges: [] }
            }
          }]
        }
      };

      axios.post.mockResolvedValue(createMockGraphQLResponse(actorWithTargets));

      const actors = await service.getThreatActors(50);

      expect(actors[0].targeted_countries).toContain('United States');
      expect(actors[0].targeted_sectors).toContain('Government');
      expect(actors[0].has_targeting_data).toBe(true);
    });
  });

  describe('getVulnerabilities', () => {
    const mockVulnsData = createMockArray(createMockOpenCTIVulnerability, 2);
    const mockGraphQLVulns = {
      vulnerabilities: {
        edges: mockVulnsData.map(vuln => ({
          node: {
            id: vuln.id,
            standard_id: vuln.standard_id,
            name: vuln.name,
            description: vuln.description,
            x_opencti_cvss_base_score: vuln.cvss_score,
            x_opencti_cvss_base_severity: vuln.base_severity,
            x_opencti_cvss_attack_vector: vuln.attack_vector,
            x_opencti_cvss_integrity_impact: vuln.integrity_impact,
            x_opencti_cvss_availability_impact: vuln.availability_impact,
            created: vuln.created,
            modified: vuln.modified,
            createdBy: { name: 'Test' },
            exploitedBy: { edges: [] }
          }
        }))
      }
    };

    test('should fetch vulnerabilities successfully', async () => {
      axios.post.mockResolvedValue(createMockGraphQLResponse(mockGraphQLVulns));

      const vulns = await service.getVulnerabilities(50);

      expect(vulns).toHaveLength(2);
      expect(vulns[0]).toMatchObject({
        cve_id: expect.any(String),
        cvss_score: expect.any(Number),
        severity: expect.any(String)
      });
    });

    test('should normalize CVSS severity correctly', async () => {
      axios.post.mockResolvedValue(createMockGraphQLResponse(mockGraphQLVulns));

      const vulns = await service.getVulnerabilities(50);

      vulns.forEach(vuln => {
        expect(['critical', 'high', 'medium', 'low', 'none', 'unknown']).toContain(vuln.severity);
      });
    });

    test('should extract APT groups from exploitedBy relationships', async () => {
      const vulnWithAPT = {
        vulnerabilities: {
          edges: [{
            node: {
              id: 'vuln-1',
              name: 'CVE-2024-1234',
              description: 'Test',
              x_opencti_cvss_base_score: 9.8,
              x_opencti_cvss_base_severity: 'CRITICAL',
              created: '2024-01-01',
              modified: '2024-01-01',
              createdBy: { name: 'Test' },
              exploitedBy: {
                edges: [
                  {
                    node: {
                      from: {
                        id: 'apt-1',
                        name: 'APT28',
                        aliases: ['Fancy Bear']
                      }
                    }
                  }
                ]
              }
            }
          }]
        }
      };

      axios.post.mockResolvedValue(createMockGraphQLResponse(vulnWithAPT));

      const vulns = await service.getVulnerabilities(50);

      expect(vulns[0].apt_groups).toContain('APT28');
      expect(vulns[0].apt_details).toHaveLength(1);
      expect(vulns[0].apt_details[0].aliases).toContain('Fancy Bear');
    });

    test('should handle empty vulnerability database', async () => {
      axios.post.mockResolvedValue(createMockGraphQLResponse({
        vulnerabilities: { edges: [] }
      }));

      const vulns = await service.getVulnerabilities(50);

      expect(vulns).toEqual([]);
    });

    test('should handle 401 authentication error', async () => {
      axios.post.mockRejectedValue(createMockAxiosError('Unauthorized', 401));

      const vulns = await service.getVulnerabilities(50);

      expect(vulns).toEqual([]);
    });
  });

  describe('getCVEById', () => {
    const mockCVE = createMockOpenCTIVulnerability({ cve_id: 'CVE-2024-1234' });

    test('should fetch specific CVE by ID', async () => {
      const response = {
        vulnerabilities: {
          edges: [{
            node: {
              id: mockCVE.id,
              name: 'CVE-2024-1234',
              description: mockCVE.description,
              x_opencti_cvss_base_score: mockCVE.cvss_score,
              x_opencti_cvss_base_severity: mockCVE.base_severity,
              created: mockCVE.created,
              modified: mockCVE.modified,
              createdBy: { name: 'Test' }
            }
          }]
        }
      };

      axios.post.mockResolvedValue(createMockGraphQLResponse(response));

      const cve = await service.getCVEById('CVE-2024-1234');

      expect(cve).toBeDefined();
      expect(cve.cve_id).toBe('CVE-2024-1234');
      expect(axios.post).toHaveBeenCalledWith(
        expect.any(String),
        expect.objectContaining({
          variables: { name: 'CVE-2024-1234' }
        }),
        expect.any(Object)
      );
    });

    test('should return null when CVE not found', async () => {
      axios.post.mockResolvedValue(createMockGraphQLResponse({
        vulnerabilities: { edges: [] }
      }));

      const cve = await service.getCVEById('CVE-9999-99999');

      expect(cve).toBeNull();
    });

    test('should return null when not configured', async () => {
      service.baseUrl = null;

      const cve = await service.getCVEById('CVE-2024-1234');

      expect(cve).toBeNull();
      expect(axios.post).not.toHaveBeenCalled();
    });
  });

  describe('Severity Normalization', () => {
    test('should normalize severity strings', () => {
      expect(service.normalizeSeverity('CRITICAL', 9.8)).toBe('critical');
      expect(service.normalizeSeverity('HIGH', 8.5)).toBe('high');
      expect(service.normalizeSeverity('MEDIUM', 6.0)).toBe('medium');
      expect(service.normalizeSeverity('LOW', 2.0)).toBe('low');
    });

    test('should calculate severity from CVSS score when string invalid', () => {
      expect(service.normalizeSeverity('invalid', 9.5)).toBe('critical');
      expect(service.normalizeSeverity(null, 8.0)).toBe('high');
      expect(service.normalizeSeverity('', 5.0)).toBe('medium');
      expect(service.normalizeSeverity(undefined, 2.0)).toBe('low');
    });

    test('should handle edge cases', () => {
      expect(service.normalizeSeverity(null, 10.0)).toBe('critical');
      expect(service.normalizeSeverity(null, 0)).toBe('none');
      expect(service.normalizeSeverity(null, -1)).toBe('unknown');
      expect(service.normalizeSeverity(null, NaN)).toBe('unknown');
    });
  });

  describe('getMalware', () => {
    test('should fetch malware families', async () => {
      const mockMalware = {
        malwares: {
          edges: [
            {
              node: {
                id: 'malware-1',
                name: 'WannaCry',
                description: 'Ransomware',
                aliases: ['WannaCryptor'],
                malware_types: ['ransomware'],
                is_family: true,
                first_seen: '2017-05-12',
                last_seen: '2024-01-01',
                architecture_execution_envs: ['x86', 'x64'],
                implementation_languages: ['C'],
                capabilities: ['encrypts-files']
              }
            }
          ]
        }
      };

      axios.post.mockResolvedValue(createMockGraphQLResponse(mockMalware));

      const malware = await service.getMalware(50);

      expect(malware).toHaveLength(1);
      expect(malware[0].name).toBe('WannaCry');
      expect(malware[0].aliases).toContain('WannaCryptor');
    });
  });

  describe('getIndicators', () => {
    test('should fetch indicators of compromise', async () => {
      const mockIndicators = {
        indicators: {
          edges: [
            {
              node: {
                id: 'indicator-1',
                standard_id: 'indicator--test',
                name: 'Malicious IP',
                description: 'Known C2 server',
                pattern: '[ipv4-addr:value = "192.0.2.1"]',
                pattern_type: 'stix',
                indicator_types: ['malicious-activity'],
                valid_from: '2024-01-01',
                valid_until: '2024-12-31',
                x_opencti_score: 85,
                x_opencti_detection: true,
                created: '2024-01-01',
                modified: '2024-01-01',
                createdBy: { name: 'Test' }
              }
            }
          ]
        }
      };

      axios.post.mockResolvedValue(createMockGraphQLResponse(mockIndicators));

      const indicators = await service.getIndicators(50);

      expect(indicators).toHaveLength(1);
      expect(indicators[0].pattern).toContain('192.0.2.1');
      expect(indicators[0].confidence).toBe(85);
    });
  });

  describe('getAttackPatterns', () => {
    test('should fetch MITRE ATT&CK patterns', async () => {
      const mockPatterns = {
        attackPatterns: {
          edges: [
            {
              node: {
                id: 'attack-pattern-1',
                standard_id: 'attack-pattern--test',
                name: 'Phishing',
                description: 'Spearphishing via email',
                x_mitre_id: 'T1566.001',
                x_mitre_platforms: ['Windows', 'Linux', 'macOS'],
                x_mitre_detection: 'Monitor for suspicious emails',
                created: '2024-01-01',
                modified: '2024-01-01',
                createdBy: { name: 'MITRE' }
              }
            }
          ]
        }
      };

      axios.post.mockResolvedValue(createMockGraphQLResponse(mockPatterns));

      const patterns = await service.getAttackPatterns(50);

      expect(patterns).toHaveLength(1);
      expect(patterns[0].mitre_id).toBe('T1566.001');
      expect(patterns[0].platforms).toContain('Windows');
    });
  });

  describe('Error Handling', () => {
    test('should handle connection refused errors', async () => {
      const error = new Error('Connection refused');
      error.code = 'ECONNREFUSED';
      axios.post.mockRejectedValue(error);

      const vulns = await service.getVulnerabilities(50);

      expect(vulns).toEqual([]);
    });

    test('should handle timeout errors', async () => {
      const error = new Error('Request timeout');
      error.code = 'ETIMEDOUT';
      axios.post.mockRejectedValue(error);

      const vulns = await service.getVulnerabilities(50);

      expect(vulns).toEqual([]);
    });

    test('should handle 403 forbidden errors', async () => {
      axios.post.mockRejectedValue(createMockAxiosError('Forbidden', 403));

      const vulns = await service.getVulnerabilities(50);

      expect(vulns).toEqual([]);
    });

    test('should handle 404 not found errors', async () => {
      axios.post.mockRejectedValue(createMockAxiosError('Not found', 404));

      const vulns = await service.getVulnerabilities(50);

      expect(vulns).toEqual([]);
    });

    test('should handle 500 server errors', async () => {
      axios.post.mockRejectedValue(createMockAxiosError('Internal server error', 500));

      const vulns = await service.getVulnerabilities(50);

      expect(vulns).toEqual([]);
    });
  });

  describe('Helper Functions', () => {
    test('determineStatus should categorize by CVSS score', () => {
      expect(service.determineStatus(9.5, 'critical')).toContain('Critical');
      expect(service.determineStatus(8.0, 'high')).toContain('Active');
      expect(service.determineStatus(5.0, 'medium')).toContain('Monitoring');
      expect(service.determineStatus(2.0, 'low')).toContain('Low Priority');
    });

    test('calculateImpact should format impact string', () => {
      const node = {
        x_opencti_cvss_integrity_impact: 'HIGH',
        x_opencti_cvss_availability_impact: 'HIGH',
        x_opencti_cvss_attack_vector: 'NETWORK'
      };

      const impact = service.calculateImpact(node);

      expect(impact).toContain('Integrity: HIGH');
      expect(impact).toContain('Availability: HIGH');
      expect(impact).toContain('Vector: NETWORK');
    });

    test('calculateImpact should handle missing data', () => {
      const node = {};
      const impact = service.calculateImpact(node);

      expect(impact).toBe('Impact data not available');
    });
  });
});
