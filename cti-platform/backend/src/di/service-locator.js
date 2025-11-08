const container = require('./container');
const factories = require('./service-factory');
const logger = require('../utils/logger');

/**
 * Service Locator Pattern
 *
 * Provides a global registry for accessing services throughout the application.
 * Acts as a facade over the DI container with additional convenience methods.
 *
 * Features:
 * - Global service access
 * - Auto-registration of services
 * - Lazy loading
 * - Type-safe service retrieval
 *
 * @example
 * const ServiceLocator = require('./di/service-locator');
 * const nvdService = ServiceLocator.get('nvdService');
 */
class ServiceLocator {
  constructor() {
    this.container = container;
    this.initialized = false;
  }

  /**
   * Initialize the service locator with all factories
   */
  initialize() {
    if (this.initialized) {
      logger.warn('[ServiceLocator] Already initialized');
      return;
    }

    logger.info('[ServiceLocator] Initializing service registry...');

    // Register all factories with explicit dependencies
    this.registerServices();

    this.initialized = true;
    logger.info('[ServiceLocator] Service registry initialized successfully');
  }

  /**
   * Register all services with their dependencies
   * @private
   */
  registerServices() {
    // Core services (no dependencies)
    this.container.register('openCTIService', factories.createOpenCTIService, {
      singleton: true,
      dependencies: []
    });

    this.container.register('nvdService', factories.createNVDService, {
      singleton: true,
      dependencies: []
    });

    this.container.register('cveFeedService', factories.createCVEFeedService, {
      singleton: true,
      dependencies: []
    });

    this.container.register('enrichmentService', factories.createEnrichmentService, {
      singleton: true,
      dependencies: []
    });

    this.container.register('shodanService', factories.createShodanService, {
      singleton: true,
      dependencies: []
    });

    this.container.register('greynoiseService', factories.createGreyNoiseService, {
      singleton: true,
      dependencies: []
    });

    this.container.register('otxService', factories.createOTXService, {
      singleton: true,
      dependencies: []
    });

    this.container.register('ipinfoService', factories.createIPInfoService, {
      singleton: true,
      dependencies: []
    });

    this.container.register('mispService', factories.createMISPService, {
      singleton: true,
      dependencies: []
    });

    this.container.register('otxPulseService', factories.createOTXPulseService, {
      singleton: true,
      dependencies: []
    });

    this.container.register('greynoiseAttackService', factories.createGreyNoiseAttackService, {
      singleton: true,
      dependencies: []
    });

    this.container.register('cisaKEVAttacks', factories.createCISAKEVAttacksService, {
      singleton: true,
      dependencies: []
    });

    this.container.register('vendorAggregatorService', factories.createVendorCVEAggregatorService, {
      singleton: true,
      dependencies: []
    });

    // Services with dependencies
    this.container.register('openCTIPersistence', factories.createOpenCTIPersistenceService, {
      singleton: true,
      dependencies: ['openCTIService']
    });

    this.container.register('vulnerabilityService', factories.createVulnerabilityService, {
      singleton: true,
      dependencies: [
        'nvdService',
        'cveFeedService',
        'enrichmentService',
        'openCTIService',
        'vendorAggregatorService'
      ]
    });

    this.container.register('ncsccService', factories.createNCSCCService, {
      singleton: true,
      dependencies: [
        'openCTIService',
        'nvdService',
        'mispService',
        'otxPulseService',
        'greynoiseAttackService',
        'cisaKEVAttacks',
        'shodanService',
        'greynoiseService',
        'otxService',
        'ipinfoService'
      ]
    });

    this.container.register('nationalSecurityService', factories.createNationalSecurityService, {
      singleton: true,
      dependencies: [
        'openCTIService',
        'openCTIPersistence',
        'otxService'
      ]
    });

    logger.info(`[ServiceLocator] Registered ${this.container.getRegisteredServices().length} services`);
  }

  /**
   * Get a service by name
   * @param {string} serviceName - Name of the service
   * @returns {*} Service instance
   */
  get(serviceName) {
    if (!this.initialized) {
      this.initialize();
    }

    try {
      return this.container.resolve(serviceName);
    } catch (error) {
      logger.error(`[ServiceLocator] Failed to get service ${serviceName}:`, error.message);
      throw error;
    }
  }

  /**
   * Get multiple services at once
   * @param {Array<string>} serviceNames - Array of service names
   * @returns {Object} Map of service name to instance
   */
  getMany(serviceNames) {
    if (!this.initialized) {
      this.initialize();
    }

    return this.container.resolveMany(serviceNames);
  }

  /**
   * Check if a service is registered
   * @param {string} serviceName - Name of the service
   * @returns {boolean}
   */
  has(serviceName) {
    return this.container.has(serviceName);
  }

  /**
   * Get all registered service names
   * @returns {Array<string>}
   */
  getServiceNames() {
    return this.container.getRegisteredServices();
  }

  /**
   * Register a custom service
   * @param {string} name - Service name
   * @param {Function} factory - Factory function
   * @param {Object} options - Registration options
   */
  register(name, factory, options = {}) {
    this.container.register(name, factory, options);
  }

  /**
   * Register an existing instance
   * @param {string} name - Service name
   * @param {*} instance - Service instance
   */
  registerInstance(name, instance) {
    this.container.registerInstance(name, instance);
  }

  /**
   * Clear a specific service (useful for testing)
   * @param {string} serviceName - Name of the service
   */
  clear(serviceName) {
    this.container.clear(serviceName);
  }

  /**
   * Clear all services
   */
  clearAll() {
    this.container.clearAll();
  }

  /**
   * Reset the service locator completely
   */
  reset() {
    this.container.reset();
    this.initialized = false;
  }

  /**
   * Get container statistics
   * @returns {Object}
   */
  getStats() {
    return this.container.getStats();
  }

  /**
   * Convenience getters for commonly used services
   */
  get nvdService() {
    return this.get('nvdService');
  }

  get openCTIService() {
    return this.get('openCTIService');
  }

  get vulnerabilityService() {
    return this.get('vulnerabilityService');
  }

  get ncsccService() {
    return this.get('ncsccService');
  }

  get nationalSecurityService() {
    return this.get('nationalSecurityService');
  }

  get enrichmentService() {
    return this.get('enrichmentService');
  }

  get cveFeedService() {
    return this.get('cveFeedService');
  }
}

// Export singleton instance
const serviceLocator = new ServiceLocator();

module.exports = serviceLocator;
