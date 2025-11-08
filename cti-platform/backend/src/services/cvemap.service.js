const { spawn } = require('child_process');
const logger = require('../utils/logger');
const fs = require('fs').promises;
const path = require('path');
const { createCachedCircuitBreaker } = require('../utils/circuit-breaker-factory');
const { getServiceConfig } = require('../config/resilience-config');
const { withRetry } = require('../utils/resilience');

class CVEMapService {
  constructor() {
    this.binaryPath = process.env.CVEMAP_BINARY_PATH || 'vulnx';
    this.apiKey = process.env.PDCP_API_KEY || '';
    this.enabled = process.env.CVEMAP_ENABLED === 'true';
    this.serviceName = 'cvemap';

    // Get resilience configuration
    this.config = getServiceConfig(this.serviceName);
    this.timeout = this.config.timeout.default;

    // Initialize circuit breakers
    this.initializeCircuitBreakers();
  }

  /**
   * Initialize circuit breakers for CVEMap operations
   */
  initializeCircuitBreakers() {
    // Circuit breaker for general command execution
    this.executeCommandWithCircuitBreaker = createCachedCircuitBreaker(
      this.serviceName,
      'executeCommand',
      async (args, parseJson) => {
        return await this._executeCommandInternal(args, parseJson);
      }
    );

    // Circuit breaker for search operations (may take longer)
    this.searchWithCircuitBreaker = createCachedCircuitBreaker(
      this.serviceName,
      'search',
      async (args, parseJson) => {
        return await this._executeCommandInternal(args, parseJson, this.config.timeout.search);
      },
      { timeout: this.config.timeout.search }
    );

    // Circuit breaker for bulk operations
    this.bulkOperationWithCircuitBreaker = createCachedCircuitBreaker(
      this.serviceName,
      'bulk',
      async (args, parseJson) => {
        return await this._executeCommandInternal(args, parseJson, this.config.timeout.bulk);
      },
      { timeout: this.config.timeout.bulk }
    );
  }

  /**
   * Sanitize arguments to prevent command injection
   */
  _sanitizeArgs(args) {
    // Only allow alphanumeric, dashes, underscores, dots, colons, slashes, and spaces
    const allowedPattern = /^[a-zA-Z0-9\-._:\/ ]+$/;

    if (!allowedPattern.test(args)) {
      throw new Error('Invalid characters in CVEMap arguments');
    }

    // Split args and filter out any empty strings
    return args.split(' ').filter(arg => arg.trim().length > 0);
  }

  /**
   * Internal method to execute CVEMap command
   * This is wrapped by circuit breakers
   */
  async _executeCommandInternal(args, parseJson = true, timeoutMs = null) {
    if (!this.enabled) {
      throw new Error('CVEMap integration is not enabled');
    }

    const timeout = timeoutMs || this.timeout;

    // Sanitize and parse arguments
    const sanitizedArgs = this._sanitizeArgs(args);

    // Add JSON flag if needed
    if (parseJson) {
      sanitizedArgs.push('-json');
    }

    // Add API key if available
    const env = this.apiKey ? { ...process.env, PDCP_API_KEY: this.apiKey } : process.env;

    logger.debug(`Executing CVEMap command: ${this.binaryPath} ${sanitizedArgs.join(' ')}`, {
      timeout,
      parseJson
    });

    // Use spawn instead of exec to prevent command injection
    return new Promise((resolve, reject) => {
      const proc = spawn(this.binaryPath, sanitizedArgs, {
        env,
        timeout
      });

      let stdout = '';
      let stderr = '';

      proc.stdout.on('data', (data) => {
        stdout += data.toString();
      });

      proc.stderr.on('data', (data) => {
        stderr += data.toString();
      });

      proc.on('error', (error) => {
        reject(new Error(`CVEMap execution failed: ${error.message}`));
      });

      proc.on('close', (code) => {
        if (stderr && !stderr.includes('INFO')) {
          logger.warn('CVEMap stderr:', stderr);
        }

        if (code !== 0) {
          reject(new Error(`CVEMap exited with code ${code}: ${stderr}`));
          return;
        }

        if (parseJson && stdout.trim()) {
          try {
            // Parse JSONL (one JSON object per line)
            const lines = stdout.trim().split('\n').filter(line => line.trim());
            const results = lines.map(line => JSON.parse(line));
            resolve({ success: true, data: results, count: results.length });
          } catch (parseError) {
            logger.error('Failed to parse CVEMap JSON output:', parseError.message);
            reject(new Error('Failed to parse JSON output'));
            return;
          }
        }

        resolve({ success: true, data: stdout.trim() });
      });

      // Handle timeout
      const timeoutHandle = setTimeout(() => {
        proc.kill('SIGTERM');
        reject(new Error(`CVEMap command timed out after ${timeout}ms`));
      }, timeout);

      proc.on('close', () => {
        clearTimeout(timeoutHandle);
      });
    });
  }

  /**
   * Check if CVEMap/vulnx is available
   */
  async isAvailable() {
    if (!this.enabled) {
      return false;
    }

    try {
      const result = await this._executeCommandInternal('--version', false, 5000);
      logger.info(`CVEMap version: ${result.data}`);
      return true;
    } catch (error) {
      logger.warn('CVEMap/vulnx is not available:', error.message);
      return false;
    }
  }

  /**
   * Execute vulnx command with JSON output
   * Uses circuit breaker for resilience
   */
  async executeCommand(args, parseJson = true) {
    if (!this.enabled) {
      return { success: false, error: 'CVEMap integration is not enabled' };
    }

    try {
      const result = await this.executeCommandWithCircuitBreaker(args, parseJson);

      // Handle cached/fallback responses
      if (result.fallback) {
        logger.warn('CVEMap command returned fallback response');
        return result;
      }

      if (result.cached) {
        logger.info('CVEMap command returned cached response');
      }

      return result;
    } catch (error) {
      logger.error('CVEMap command failed:', error.message);
      return {
        success: false,
        error: error.message,
        stderr: error.stderr
      };
    }
  }

  /**
   * Search CVEs by keyword
   * Uses search-specific circuit breaker with longer timeout
   */
  async searchCVEs(keyword, options = {}) {
    if (!this.enabled) {
      return { success: false, error: 'CVEMap integration is not enabled' };
    }

    const {
      severity,
      cvssMin,
      cvssMax,
      limit = 50,
      kev = false,
      remoteExploitable = false
    } = options;

    let args = `search "${keyword}"`;

    if (severity) {
      args += ` -severity ${severity}`;
    }

    if (cvssMin !== undefined) {
      args += ` -cvss-score >=${cvssMin}`;
    }

    if (cvssMax !== undefined) {
      args += ` -cvss-score <=${cvssMax}`;
    }

    if (kev) {
      args += ' -kev';
    }

    if (remoteExploitable) {
      args += ' -remote-exploitable';
    }

    args += ` -limit ${limit}`;

    try {
      // Use search-specific circuit breaker with longer timeout
      const result = await this.searchWithCircuitBreaker(args, true);

      if (result.fallback) {
        logger.warn('CVEMap search returned fallback response');
        return result;
      }

      if (result.cached) {
        logger.info('CVEMap search returned cached response', { keyword });
      }

      return result;
    } catch (error) {
      logger.error('CVEMap search failed:', error.message);
      return {
        success: false,
        error: error.message
      };
    }
  }

  /**
   * Search CVEs for specific product and version
   */
  async searchProductCVEs(vendor, product, version = '', options = {}) {
    const query = version
      ? `${vendor} ${product} ${version}`
      : `${vendor} ${product}`;

    return this.searchCVEs(query, options);
  }

  /**
   * Get CVE details by ID
   */
  async getCVEById(cveId) {
    const args = `id ${cveId}`;
    return this.executeCommand(args);
  }

  /**
   * Get multiple CVEs by IDs
   */
  async getCVEsByIds(cveIds) {
    if (!Array.isArray(cveIds) || cveIds.length === 0) {
      return { success: false, error: 'Invalid CVE IDs array' };
    }

    const results = [];
    const errors = [];

    for (const cveId of cveIds) {
      const result = await this.getCVEById(cveId);
      if (result.success) {
        results.push(...(result.data || []));
      } else {
        errors.push({ cveId, error: result.error });
      }
    }

    return {
      success: true,
      data: results,
      count: results.length,
      errors: errors.length > 0 ? errors : null
    };
  }

  /**
   * Get Known Exploited Vulnerabilities (KEV)
   */
  async getKEVCVEs(options = {}) {
    return this.searchCVEs('*', { ...options, kev: true });
  }

  /**
   * Search CVEs by severity
   */
  async searchBySeverity(severity, options = {}) {
    return this.searchCVEs('*', { ...options, severity });
  }

  /**
   * Get critical CVEs
   */
  async getCriticalCVEs(limit = 100) {
    return this.searchBySeverity('critical', { limit });
  }

  /**
   * Search CVEs in date range
   */
  async searchByDateRange(startDate, endDate, options = {}) {
    // vulnx uses date format: YYYY-MM-DD
    const formatDate = (date) => {
      if (typeof date === 'string') return date;
      return date.toISOString().split('T')[0];
    };

    const start = formatDate(startDate);
    const end = formatDate(endDate);

    const args = `search "*" -published-after ${start} -published-before ${end}`;
    return this.executeCommand(args);
  }

  /**
   * Get CVEs for Windows with specific version
   */
  async getWindowsCVEs(version = '', options = {}) {
    return this.searchProductCVEs('Microsoft', 'Windows', version, options);
  }

  /**
   * Get CVEs for a network device
   */
  async getDeviceCVEs(device, options = {}) {
    const { vendor, product, version, osName, osVersion } = device;

    // Search for product CVEs
    const productQuery = version
      ? `${vendor} ${product} ${version}`
      : `${vendor} ${product}`;

    const productResults = await this.searchCVEs(productQuery, options);

    // If OS information is available, search for OS CVEs too
    let osResults = { success: true, data: [], count: 0 };
    if (osName) {
      const osQuery = osVersion ? `${osName} ${osVersion}` : osName;
      osResults = await this.searchCVEs(osQuery, options);
    }

    // Combine and deduplicate results
    const allCVEs = new Map();

    if (productResults.success && productResults.data) {
      productResults.data.forEach(cve => {
        const id = cve.cve_id || cve.id;
        if (id) allCVEs.set(id, cve);
      });
    }

    if (osResults.success && osResults.data) {
      osResults.data.forEach(cve => {
        const id = cve.cve_id || cve.id;
        if (id && !allCVEs.has(id)) {
          allCVEs.set(id, cve);
        }
      });
    }

    const combinedData = Array.from(allCVEs.values());

    return {
      success: true,
      data: combinedData,
      count: combinedData.length,
      sources: {
        product: productResults.count || 0,
        os: osResults.count || 0
      }
    };
  }

  /**
   * Get CVEs for multiple devices
   * Uses bulk operation circuit breaker with extended timeout
   */
  async getMultipleDevicesCVEs(devices, options = {}) {
    if (!this.enabled) {
      return { success: false, error: 'CVEMap integration is not enabled' };
    }

    const results = [];
    const errors = [];

    try {
      // Use retry logic with proper error handling
      for (const device of devices) {
        try {
          const result = await withRetry(
            async () => this.getDeviceCVEs(device, options),
            {
              retries: this.config.retry.retries,
              factor: this.config.retry.factor,
              minTimeout: this.config.retry.minTimeout,
              maxTimeout: this.config.retry.maxTimeout,
              onFailedAttempt: (error) => {
                logger.warn(`Retry attempt for device ${device.id}`, {
                  attempt: error.attemptNumber,
                  retriesLeft: error.retriesLeft,
                  error: error.message
                });
              }
            }
          );

          if (result.success) {
            results.push({
              deviceId: device.id,
              deviceName: device.name,
              cves: result.data,
              count: result.count,
              cached: result.cached || false
            });
          } else {
            errors.push({
              deviceId: device.id,
              deviceName: device.name,
              error: result.error
            });
          }
        } catch (error) {
          errors.push({
            deviceId: device.id,
            deviceName: device.name,
            error: error.message
          });
        }
      }

      return {
        success: true,
        results,
        totalDevices: devices.length,
        successfulDevices: results.length,
        failedDevices: errors.length,
        errors: errors.length > 0 ? errors : null
      };
    } catch (error) {
      logger.error('Bulk device CVE retrieval failed:', error.message);
      return {
        success: false,
        error: error.message,
        totalDevices: devices.length,
        processedDevices: results.length
      };
    }
  }

  /**
   * Normalize CVE data from vulnx to standard format
   */
  normalizeCVE(cveData) {
    return {
      cveId: cveData.cve_id || cveData.id,
      title: cveData.summary || cveData.description?.substring(0, 100),
      description: cveData.description || cveData.summary,
      severity: this.mapSeverity(cveData.severity || cveData.cvss_severity),
      cvssScore: cveData.cvss_score || cveData.cvss_v3_score || 0,
      published: cveData.published_date || cveData.published,
      modified: cveData.modified_date || cveData.modified,
      isKev: cveData.kev === true || cveData.cisa_kev === true,
      remoteExploitable: cveData.remote_exploitable || false,
      epss: cveData.epss_score,
      references: cveData.references || [],
      cwe: cveData.cwe_id || cveData.cwe,
      vendorAdvisory: cveData.vendor_advisory,
      source: 'CVEMap'
    };
  }

  /**
   * Map severity string to standard format
   */
  mapSeverity(severity) {
    if (!severity) return 'unknown';
    const s = severity.toLowerCase();
    if (s.includes('critical')) return 'critical';
    if (s.includes('high')) return 'high';
    if (s.includes('medium') || s.includes('moderate')) return 'medium';
    if (s.includes('low')) return 'low';
    return 'unknown';
  }

  /**
   * Get available search fields
   */
  async getSearchFields() {
    const args = 'filters';
    return this.executeCommand(args, false);
  }

  /**
   * Get circuit breaker status and statistics
   */
  getCircuitBreakerStatus() {
    const { getCircuitBreakerStats } = require('../utils/circuit-breaker-factory');

    if (!this.enabled) {
      return { enabled: false, message: 'CVEMap integration is not enabled' };
    }

    return {
      enabled: true,
      service: this.serviceName,
      circuitBreakers: getCircuitBreakerStats(this.serviceName)
    };
  }

  /**
   * Reset circuit breakers
   */
  resetCircuitBreakers() {
    const { resetServiceCircuitBreakers } = require('../utils/circuit-breaker-factory');

    if (!this.enabled) {
      return { success: false, error: 'CVEMap integration is not enabled' };
    }

    const count = resetServiceCircuitBreakers(this.serviceName);
    logger.info(`Reset ${count} circuit breakers for CVEMap`);

    return {
      success: true,
      message: `Reset ${count} circuit breakers`,
      count
    };
  }

  /**
   * Get cache statistics
   */
  getCacheStats() {
    const { getCacheStats } = require('../utils/circuit-breaker-factory');

    if (!this.enabled) {
      return { enabled: false, message: 'CVEMap integration is not enabled' };
    }

    return {
      enabled: true,
      service: this.serviceName,
      cache: getCacheStats()
    };
  }

  /**
   * Clear service cache
   */
  clearCache() {
    const { clearServiceCache } = require('../utils/circuit-breaker-factory');

    if (!this.enabled) {
      return { success: false, error: 'CVEMap integration is not enabled' };
    }

    clearServiceCache(this.serviceName);
    logger.info('Cleared cache for CVEMap');

    return {
      success: true,
      message: 'Cache cleared'
    };
  }

  /**
   * Get service health including circuit breaker status
   */
  async getServiceHealth() {
    if (!this.enabled) {
      return {
        healthy: false,
        enabled: false,
        error: 'CVEMap integration is not enabled'
      };
    }

    const circuitStatus = this.getCircuitBreakerStatus();
    const cacheStats = this.getCacheStats();

    // Check if any circuit breakers are open
    const hasOpenCircuits = Object.values(circuitStatus.circuitBreakers || {})
      .some(cb => cb.state === 'OPEN');

    // Check if binary is available
    let binaryAvailable = false;
    try {
      binaryAvailable = await this.isAvailable();
    } catch (error) {
      logger.error('Error checking CVEMap binary availability:', error.message);
    }

    return {
      healthy: !hasOpenCircuits && binaryAvailable,
      enabled: true,
      binaryPath: this.binaryPath,
      binaryAvailable,
      circuitBreakers: circuitStatus.circuitBreakers,
      cache: cacheStats.cache,
      config: {
        timeout: {
          default: this.config.timeout.default,
          search: this.config.timeout.search,
          bulk: this.config.timeout.bulk
        },
        retries: this.config.retry.retries,
        cacheEnabled: this.config.fallback.cacheEnabled,
        cacheTTL: this.config.fallback.cacheTTL
      }
    };
  }
}

module.exports = new CVEMapService();
