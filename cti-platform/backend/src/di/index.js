/**
 * Dependency Injection Module Entry Point
 *
 * Central export for all DI components
 */

const container = require('./container');
const serviceLocator = require('./service-locator');
const factories = require('./service-factory');

/**
 * Initialize the DI system
 * Call this once at application startup
 */
function initialize() {
  serviceLocator.initialize();
  return serviceLocator;
}

/**
 * Get a service by name
 * @param {string} serviceName - Service identifier
 * @returns {*} Service instance
 */
function getService(serviceName) {
  return serviceLocator.get(serviceName);
}

/**
 * Get multiple services
 * @param {Array<string>} serviceNames - Service identifiers
 * @returns {Object} Map of service instances
 */
function getServices(serviceNames) {
  return serviceLocator.getMany(serviceNames);
}

module.exports = {
  // Core components
  container,
  serviceLocator,
  factories,

  // Convenience functions
  initialize,
  getService,
  getServices,

  // Aliases
  get: getService,
  getMany: getServices
};
