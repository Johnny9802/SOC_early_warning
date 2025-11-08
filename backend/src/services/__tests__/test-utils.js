/**
 * Test Utilities and Mock Factories
 * Reusable mocks and helpers for service testing
 */

/**
 * Mock CVE factory - generates realistic CVE data
 */
const createMockCVE = (overrides = {}) => ({
  cve_id: `CVE-2024-${Math.floor(Math.random() * 10000)}`,
  summary: 'Test vulnerability in test product',
  description: 'A critical vulnerability that allows remote code execution',
  published_at: new Date('2024-01-15').toISOString(),
  modified_at: new Date('2024-01-20').toISOString(),
  cvss_score: 9.8,
  severity: 'critical',
  vulnerable_products: ['cpe:2.3:a:test:product:1.0:*:*:*:*:*:*:*'],
  references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-1234'],
  source: 'NVD',
  apt_groups: [],
  cisa_kev: false,
  exploited_in_wild: false,
  stored_at: new Date().toISOString(),
  ...overrides
});

/**
 * Mock OpenCTI threat actor factory
 */
const createMockThreatActor = (overrides = {}) => ({
  id: `actor-${Math.random().toString(36).substr(2, 9)}`,
  name: 'APT28',
  description: 'Advanced Persistent Threat group',
  aliases: ['Fancy Bear', 'Sofacy'],
  sophistication: 'advanced',
  resource_level: 'government',
  primary_motivation: 'espionage',
  goals: ['intelligence gathering', 'data theft'],
  first_seen: '2014-01-01',
  last_seen: '2024-01-01',
  created: new Date('2024-01-01').toISOString(),
  modified: new Date('2024-01-01').toISOString(),
  source: 'OpenCTI',
  country: 'Russia',
  origin_country: 'Russia',
  targeted_countries: ['United States', 'Germany', 'France'],
  targeted_sectors: ['Government', 'Defense', 'Technology'],
  has_targeting_data: true,
  ...overrides
});

/**
 * Mock vulnerability from OpenCTI
 */
const createMockOpenCTIVulnerability = (overrides = {}) => ({
  id: `vuln-${Math.random().toString(36).substr(2, 9)}`,
  cve_id: `CVE-2024-${Math.floor(Math.random() * 10000)}`,
  opencti_id: `vulnerability--${Math.random().toString(36).substr(2, 9)}`,
  standard_id: `vulnerability--${Math.random().toString(36).substr(2, 9)}`,
  name: `CVE-2024-${Math.floor(Math.random() * 10000)}`,
  description: 'Critical vulnerability description',
  cvss_score: 9.1,
  severity: 'critical',
  base_severity: 'CRITICAL',
  attack_vector: 'NETWORK',
  integrity_impact: 'HIGH',
  availability_impact: 'HIGH',
  status: 'Critical - Immediate Action Required',
  impact: 'Integrity: HIGH | Availability: HIGH | Vector: NETWORK',
  created: new Date('2024-01-01').toISOString(),
  modified: new Date('2024-01-01').toISOString(),
  published: new Date('2024-01-01').toISOString(),
  source: 'OpenCTI',
  vulnerable_products: [],
  references: [],
  apt_groups: [],
  apt_details: [],
  ...overrides
});

/**
 * Mock database query result
 */
const createMockDbResult = (rows = []) => ({
  rows,
  rowCount: rows.length,
  command: 'SELECT',
  fields: []
});

/**
 * Mock PostgreSQL pool
 */
const createMockPool = () => ({
  query: jest.fn(),
  connect: jest.fn(),
  end: jest.fn()
});

/**
 * Mock Redis client
 */
const createMockRedis = () => ({
  get: jest.fn(),
  set: jest.fn(),
  del: jest.fn(),
  setex: jest.fn(),
  exists: jest.fn(),
  disconnect: jest.fn()
});

/**
 * Mock axios response
 */
const createMockAxiosResponse = (data, status = 200) => ({
  data,
  status,
  statusText: 'OK',
  headers: {},
  config: {}
});

/**
 * Mock axios error
 */
const createMockAxiosError = (message, status = 500) => {
  const error = new Error(message);
  error.response = {
    status,
    statusText: status === 404 ? 'Not Found' : 'Internal Server Error',
    data: { error: message }
  };
  error.isAxiosError = true;
  return error;
};

/**
 * Mock NVD API response
 */
const createMockNVDResponse = (cves = []) => ({
  resultsPerPage: cves.length,
  startIndex: 0,
  totalResults: cves.length,
  format: 'NVD_CVE',
  version: '2.0',
  timestamp: new Date().toISOString(),
  vulnerabilities: cves.map(cve => ({
    cve: {
      id: cve.cve_id || 'CVE-2024-1234',
      sourceIdentifier: 'cve@mitre.org',
      published: cve.published_at || '2024-01-01T00:00:00.000',
      lastModified: cve.modified_at || '2024-01-01T00:00:00.000',
      vulnStatus: 'Analyzed',
      descriptions: [{
        lang: 'en',
        value: cve.description || 'Test vulnerability description'
      }],
      metrics: {
        cvssMetricV31: [{
          source: 'nvd@nist.gov',
          type: 'Primary',
          cvssData: {
            version: '3.1',
            vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            attackVector: 'NETWORK',
            baseScore: cve.cvss_score || 9.8,
            baseSeverity: cve.severity?.toUpperCase() || 'CRITICAL'
          }
        }]
      },
      references: cve.references || []
    }
  }))
});

/**
 * Mock CIRCL API response
 */
const createMockCIRCLResponse = (cves = []) => {
  return cves.map(cve => ({
    id: cve.cve_id || 'CVE-2024-1234',
    summary: cve.summary || cve.description || 'Test vulnerability',
    cvss: cve.cvss_score || 7.5,
    cvss3: cve.cvss_score || 7.5,
    Published: cve.published_at || '2024-01-01',
    Modified: cve.modified_at || '2024-01-01',
    vulnerable_product: cve.vulnerable_products || [],
    references: cve.references || []
  }));
};

/**
 * Mock OpenCTI GraphQL response
 */
const createMockGraphQLResponse = (data) => ({
  data: {
    data
  },
  errors: null
});

/**
 * Mock enrichment data
 */
const createMockEnrichment = (overrides = {}) => ({
  epss_score: 0.45,
  epss_percentile: 0.89,
  cisa_kev: false,
  exploited_in_wild: false,
  exploit_available: true,
  exploit_count: 3,
  exploit_repos: [
    'https://github.com/test/exploit1',
    'https://github.com/test/exploit2'
  ],
  scanning_detected: false,
  exposed_hosts: 0,
  malware_families: [],
  priority_score: 75,
  ...overrides
});

/**
 * Mock logger (silent for tests)
 */
const createMockLogger = () => ({
  info: jest.fn(),
  warn: jest.fn(),
  error: jest.fn(),
  debug: jest.fn()
});

/**
 * Wait for async operations
 */
const waitFor = (ms = 100) => new Promise(resolve => setTimeout(resolve, ms));

/**
 * Generate array of mock items
 */
const createMockArray = (factory, count = 5, overrides = {}) => {
  return Array.from({ length: count }, (_, i) =>
    factory({ ...overrides, index: i })
  );
};

/**
 * Mock EPSS API response
 */
const createMockEPSSResponse = (cveId, score = 0.45, percentile = 0.89) => ({
  status: 'OK',
  'status-code': 200,
  version: '1.0',
  data: [{
    cve: cveId,
    epss: score.toString(),
    percentile: percentile.toString(),
    date: new Date().toISOString().split('T')[0]
  }]
});

/**
 * Mock CISA KEV catalog response
 */
const createMockKEVCatalog = (cves = []) => ({
  title: 'CISA Catalog of Known Exploited Vulnerabilities',
  catalogVersion: '2024.10.26',
  dateReleased: new Date().toISOString(),
  count: cves.length,
  vulnerabilities: cves.map(cve => ({
    cveID: cve.cve_id || 'CVE-2024-1234',
    vendorProject: cve.vendor || 'Test Vendor',
    product: cve.product || 'Test Product',
    vulnerabilityName: cve.summary || 'Test Vulnerability',
    dateAdded: cve.date_added || '2024-01-01',
    shortDescription: cve.description || 'Test description',
    requiredAction: 'Apply updates per vendor instructions',
    dueDate: cve.due_date || '2024-02-01',
    knownRansomwareCampaignUse: cve.ransomware ? 'Known' : 'Unknown',
    notes: cve.notes || ''
  }))
});

/**
 * Mock multi-source aggregation result
 */
const createMockAggregationResult = (overrides = {}) => ({
  threats: [],
  iocs: [],
  aptGroups: [],
  vulnerabilities: [],
  sources: [],
  metadata: {
    country: null,
    timeRange: '30d',
    timestamp: new Date().toISOString(),
    servicesUsed: [],
    responseTime: '100ms',
    totalThreats: 0,
    totalIOCs: 0,
    totalAPTs: 0
  },
  ...overrides
});

/**
 * Mock OTX pulse
 */
const createMockOTXPulse = (overrides = {}) => ({
  id: `pulse-${Math.random().toString(36).substr(2, 9)}`,
  name: 'Test Threat Pulse',
  description: 'Test threat intelligence pulse',
  author_name: 'Test Author',
  modified: new Date().toISOString(),
  created: new Date().toISOString(),
  tags: ['malware', 'apt'],
  adversary: 'APT28',
  targeted_countries: ['US', 'UK'],
  malware_families: ['WannaCry'],
  attack_ids: ['T1566'],
  indicator_count: 50,
  indicators: [],
  ...overrides
});

module.exports = {
  // Factories
  createMockCVE,
  createMockThreatActor,
  createMockOpenCTIVulnerability,
  createMockDbResult,
  createMockPool,
  createMockRedis,
  createMockAxiosResponse,
  createMockAxiosError,
  createMockNVDResponse,
  createMockCIRCLResponse,
  createMockGraphQLResponse,
  createMockEnrichment,
  createMockLogger,
  createMockEPSSResponse,
  createMockKEVCatalog,
  createMockAggregationResult,
  createMockOTXPulse,

  // Utilities
  waitFor,
  createMockArray
};
