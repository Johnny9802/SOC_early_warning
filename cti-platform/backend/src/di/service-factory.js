const logger = require('../utils/logger');

/**
 * Service Factory Functions
 *
 * Factory functions for creating service instances with dependency injection.
 * Each factory accepts a dependencies object and returns a new service instance.
 *
 * Benefits:
 * - Eliminates circular dependencies
 * - Enables testing with mocked dependencies
 * - Centralized service creation logic
 * - Lazy loading support
 */

/**
 * Create OpenCTI Service
 * @param {Object} deps - Dependencies
 * @returns {Object} OpenCTI Service instance
 */
function createOpenCTIService(deps = {}) {
  const OpenCTIService = require('../services/opencti.service');
  return new OpenCTIService();
}

/**
 * Create OpenCTI Persistence Service
 * @param {Object} deps - Dependencies
 * @param {Object} deps.openCTIService - Optional OpenCTI Service (injected to avoid circular dep)
 * @returns {Object} OpenCTI Persistence Service instance
 */
function createOpenCTIPersistenceService(deps = {}) {
  const OpenCTIPersistenceService = require('../services/opencti.persistence.service');
  return new OpenCTIPersistenceService();
}

/**
 * Create NVD Service
 * @param {Object} deps - Dependencies
 * @returns {Object} NVD Service instance
 */
function createNVDService(deps = {}) {
  const NVDService = require('../services/nvd.service');
  return new NVDService();
}

/**
 * Create CVE Feed Service
 * @param {Object} deps - Dependencies
 * @returns {Object} CVE Feed Service instance
 */
function createCVEFeedService(deps = {}) {
  const CVEFeedService = require('../services/cvefeed.service');
  return new CVEFeedService();
}

/**
 * Create Enrichment Service
 * @param {Object} deps - Dependencies
 * @returns {Object} Enrichment Service instance
 */
function createEnrichmentService(deps = {}) {
  const enrichmentService = require('../services/enrichment.service');
  return enrichmentService;
}

/**
 * Create Vendor CVE Aggregator Service
 * @param {Object} deps - Dependencies
 * @returns {Object} Vendor CVE Aggregator instance
 */
function createVendorCVEAggregatorService(deps = {}) {
  const VendorCVEAggregator = require('../services/vendor-cve-aggregator.service');
  return new VendorCVEAggregator();
}

/**
 * Create Vulnerability Service with Dependency Injection
 * @param {Object} deps - Dependencies
 * @param {Object} deps.nvdService - NVD Service instance
 * @param {Object} deps.cveFeedService - CVE Feed Service instance
 * @param {Object} deps.enrichmentService - Enrichment Service instance
 * @param {Object} deps.openCTIService - OpenCTI Service instance (optional)
 * @param {Object} deps.vendorAggregatorService - Vendor Aggregator Service instance (optional)
 * @returns {Object} Vulnerability Service instance
 */
function createVulnerabilityService(deps = {}) {
  const {
    nvdService,
    cveFeedService,
    enrichmentService,
    openCTIService,
    vendorAggregatorService
  } = deps;

  // Create VulnerabilityServiceWithDI class that accepts dependencies
  const VulnerabilityServiceWithDI = require('../services/vulnerability.service.di');

  return new VulnerabilityServiceWithDI({
    nvdService,
    cveFeedService,
    enrichmentService,
    openCTIService,
    vendorAggregatorService
  });
}

/**
 * Create NCSCC Service with Dependency Injection
 * @param {Object} deps - Dependencies
 * @param {Object} deps.openCTIService - OpenCTI Service instance
 * @param {Object} deps.nvdService - NVD Service instance
 * @param {Object} deps.mispService - MISP Service instance
 * @param {Object} deps.otxPulseService - OTX Pulse Service instance
 * @param {Object} deps.greynoiseAttackService - GreyNoise Attack Service instance
 * @param {Object} deps.cisaKEVAttacks - CISA KEV Attacks instance
 * @param {Object} deps.shodanService - Shodan Service instance
 * @param {Object} deps.greynoiseService - GreyNoise Service instance
 * @param {Object} deps.otxService - OTX Service instance
 * @param {Object} deps.ipinfoService - IPInfo Service instance
 * @returns {Object} NCSCC Service instance
 */
function createNCSCCService(deps = {}) {
  const {
    openCTIService,
    nvdService,
    mispService,
    otxPulseService,
    greynoiseAttackService,
    cisaKEVAttacks,
    shodanService,
    greynoiseService,
    otxService,
    ipinfoService
  } = deps;

  const NCSCCServiceWithDI = require('../services/ncscc.service.di');

  return new NCSCCServiceWithDI({
    openCTIService,
    nvdService,
    mispService,
    otxPulseService,
    greynoiseAttackService,
    cisaKEVAttacks,
    shodanService,
    greynoiseService,
    otxService,
    ipinfoService
  });
}

/**
 * Create National Security Service with Dependency Injection
 * @param {Object} deps - Dependencies
 * @param {Object} deps.openCTIService - OpenCTI Service instance
 * @param {Object} deps.openCTIPersistence - OpenCTI Persistence Service instance
 * @param {Object} deps.otxService - OTX Service instance
 * @returns {Object} National Security Service instance
 */
function createNationalSecurityService(deps = {}) {
  const {
    openCTIService,
    openCTIPersistence,
    otxService
  } = deps;

  const NationalSecurityServiceWithDI = require('../services/nationalsecurity.service.di');

  return new NationalSecurityServiceWithDI({
    openCTIService,
    openCTIPersistence,
    otxService
  });
}

/**
 * Create Shodan Service
 * @param {Object} deps - Dependencies
 * @returns {Object} Shodan Service instance
 */
function createShodanService(deps = {}) {
  const shodanService = require('../services/shodan.service');
  return shodanService;
}

/**
 * Create GreyNoise Service
 * @param {Object} deps - Dependencies
 * @returns {Object} GreyNoise Service instance
 */
function createGreyNoiseService(deps = {}) {
  const greynoiseService = require('../services/greynoise.service');
  return greynoiseService;
}

/**
 * Create OTX Service
 * @param {Object} deps - Dependencies
 * @returns {Object} OTX Service instance
 */
function createOTXService(deps = {}) {
  const otxService = require('../services/otx.service');
  return otxService;
}

/**
 * Create IPInfo Service
 * @param {Object} deps - Dependencies
 * @returns {Object} IPInfo Service instance
 */
function createIPInfoService(deps = {}) {
  const ipinfoService = require('../services/ipinfo.service');
  return ipinfoService;
}

/**
 * Create MISP Service
 * @param {Object} deps - Dependencies
 * @returns {Object} MISP Service instance
 */
function createMISPService(deps = {}) {
  const MISPService = require('../services/misp.service');
  return new MISPService();
}

/**
 * Create OTX Pulse Service
 * @param {Object} deps - Dependencies
 * @returns {Object} OTX Pulse Service instance
 */
function createOTXPulseService(deps = {}) {
  const OTXPulseService = require('../services/otx-pulse.service');
  return new OTXPulseService();
}

/**
 * Create GreyNoise Attack Service
 * @param {Object} deps - Dependencies
 * @returns {Object} GreyNoise Attack Service instance
 */
function createGreyNoiseAttackService(deps = {}) {
  const GreyNoiseAttackService = require('../services/greynoise-attacks.service');
  return new GreyNoiseAttackService();
}

/**
 * Create CISA KEV Attacks Service
 * @param {Object} deps - Dependencies
 * @returns {Object} CISA KEV Attacks instance
 */
function createCISAKEVAttacksService(deps = {}) {
  const cisaKEVAttacks = require('../services/cisa-kev-attacks.service');
  return cisaKEVAttacks;
}

/**
 * Factory registry - maps service names to factory functions
 */
const factoryRegistry = {
  // Core services
  'openCTIService': createOpenCTIService,
  'openCTIPersistence': createOpenCTIPersistenceService,
  'nvdService': createNVDService,
  'cveFeedService': createCVEFeedService,
  'enrichmentService': createEnrichmentService,
  'vendorAggregatorService': createVendorCVEAggregatorService,

  // Composite services with dependencies
  'vulnerabilityService': createVulnerabilityService,
  'ncsccService': createNCSCCService,
  'nationalSecurityService': createNationalSecurityService,

  // External threat intelligence services
  'shodanService': createShodanService,
  'greynoiseService': createGreyNoiseService,
  'otxService': createOTXService,
  'ipinfoService': createIPInfoService,
  'mispService': createMISPService,
  'otxPulseService': createOTXPulseService,
  'greynoiseAttackService': createGreyNoiseAttackService,
  'cisaKEVAttacks': createCISAKEVAttacksService
};

/**
 * Get factory function by name
 * @param {string} serviceName - Service name
 * @returns {Function} Factory function
 */
function getFactory(serviceName) {
  const factory = factoryRegistry[serviceName];
  if (!factory) {
    throw new Error(`No factory registered for service: ${serviceName}`);
  }
  return factory;
}

/**
 * Get all registered factory names
 * @returns {Array<string>}
 */
function getRegisteredFactories() {
  return Object.keys(factoryRegistry);
}

module.exports = {
  // Individual factories
  createOpenCTIService,
  createOpenCTIPersistenceService,
  createNVDService,
  createCVEFeedService,
  createEnrichmentService,
  createVendorCVEAggregatorService,
  createVulnerabilityService,
  createNCSCCService,
  createNationalSecurityService,
  createShodanService,
  createGreyNoiseService,
  createOTXService,
  createIPInfoService,
  createMISPService,
  createOTXPulseService,
  createGreyNoiseAttackService,
  createCISAKEVAttacksService,

  // Registry utilities
  factoryRegistry,
  getFactory,
  getRegisteredFactories
};
