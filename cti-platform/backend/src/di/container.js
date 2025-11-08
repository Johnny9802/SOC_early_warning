const logger = require('../utils/logger');

/**
 * Dependency Injection Container
 *
 * Manages service instances and their dependencies with lazy loading
 * and circular dependency resolution.
 *
 * Features:
 * - Singleton service management
 * - Lazy initialization
 * - Circular dependency resolution
 * - Service lifecycle management
 * - Factory function support
 *
 * @example
 * const container = require('./di/container');
 * container.register('logger', () => require('../utils/logger'));
 * const logger = container.resolve('logger');
 */
class DIContainer {
  constructor() {
    this.services = new Map();
    this.factories = new Map();
    this.singletons = new Map();
    this.resolving = new Set(); // Track services being resolved to detect circular deps

    logger.info('[DIContainer] Initialized dependency injection container');
  }

  /**
   * Register a service with a factory function
   * @param {string} name - Service name
   * @param {Function} factory - Factory function that creates the service
   * @param {Object} options - Configuration options
   * @param {boolean} options.singleton - Whether to cache instance (default: true)
   * @param {Array<string>} options.dependencies - Explicit dependency list
   */
  register(name, factory, options = {}) {
    const { singleton = true, dependencies = [] } = options;

    if (this.factories.has(name)) {
      logger.warn(`[DIContainer] Overwriting existing factory for service: ${name}`);
    }

    this.factories.set(name, {
      factory,
      singleton,
      dependencies
    });

    logger.debug(`[DIContainer] Registered service: ${name} (singleton: ${singleton})`);
  }

  /**
   * Register an existing instance as a service
   * @param {string} name - Service name
   * @param {*} instance - Service instance
   */
  registerInstance(name, instance) {
    this.singletons.set(name, instance);
    logger.debug(`[DIContainer] Registered instance: ${name}`);
  }

  /**
   * Resolve a service by name
   * @param {string} name - Service name
   * @param {Object} context - Optional context object for constructor injection
   * @returns {*} Service instance
   */
  resolve(name, context = {}) {
    // Check if singleton instance exists
    if (this.singletons.has(name)) {
      return this.singletons.get(name);
    }

    // Check if factory exists
    if (!this.factories.has(name)) {
      throw new Error(`[DIContainer] Service not registered: ${name}`);
    }

    // Detect circular dependencies
    if (this.resolving.has(name)) {
      logger.warn(`[DIContainer] Circular dependency detected for: ${name}. Returning null to break cycle.`);
      return null; // Return null to break the cycle
    }

    // Mark as resolving
    this.resolving.add(name);

    try {
      const { factory, singleton, dependencies } = this.factories.get(name);

      // Resolve dependencies first
      const resolvedDeps = {};
      for (const depName of dependencies) {
        try {
          resolvedDeps[depName] = this.resolve(depName, context);
        } catch (error) {
          logger.warn(`[DIContainer] Failed to resolve dependency ${depName} for ${name}: ${error.message}`);
          resolvedDeps[depName] = null; // Set to null if dependency fails
        }
      }

      // Create instance using factory
      const instance = factory({ ...context, ...resolvedDeps });

      // Cache singleton
      if (singleton) {
        this.singletons.set(name, instance);
      }

      logger.debug(`[DIContainer] Resolved service: ${name}`);
      return instance;

    } catch (error) {
      logger.error(`[DIContainer] Error resolving service ${name}:`, error.message);
      throw error;
    } finally {
      // Remove from resolving set
      this.resolving.delete(name);
    }
  }

  /**
   * Resolve multiple services at once
   * @param {Array<string>} names - Service names to resolve
   * @returns {Object} Map of service name to instance
   */
  resolveMany(names) {
    const services = {};
    for (const name of names) {
      try {
        services[name] = this.resolve(name);
      } catch (error) {
        logger.warn(`[DIContainer] Failed to resolve ${name}:`, error.message);
        services[name] = null;
      }
    }
    return services;
  }

  /**
   * Check if a service is registered
   * @param {string} name - Service name
   * @returns {boolean}
   */
  has(name) {
    return this.factories.has(name) || this.singletons.has(name);
  }

  /**
   * Get list of all registered services
   * @returns {Array<string>}
   */
  getRegisteredServices() {
    const factoryNames = Array.from(this.factories.keys());
    const singletonNames = Array.from(this.singletons.keys());
    return [...new Set([...factoryNames, ...singletonNames])];
  }

  /**
   * Clear a specific service instance (useful for testing)
   * @param {string} name - Service name
   */
  clear(name) {
    this.singletons.delete(name);
    logger.debug(`[DIContainer] Cleared service instance: ${name}`);
  }

  /**
   * Clear all service instances
   */
  clearAll() {
    this.singletons.clear();
    logger.info('[DIContainer] Cleared all service instances');
  }

  /**
   * Reset the container completely
   */
  reset() {
    this.services.clear();
    this.factories.clear();
    this.singletons.clear();
    this.resolving.clear();
    logger.info('[DIContainer] Container reset');
  }

  /**
   * Get container statistics
   * @returns {Object}
   */
  getStats() {
    return {
      registeredFactories: this.factories.size,
      activeSingletons: this.singletons.size,
      currentlyResolving: this.resolving.size,
      services: {
        factories: Array.from(this.factories.keys()),
        singletons: Array.from(this.singletons.keys()),
        resolving: Array.from(this.resolving)
      }
    };
  }
}

// Export singleton instance
const container = new DIContainer();

module.exports = container;
