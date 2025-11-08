const axios = require('axios');
const axiosRetry = require('axios-retry').default;
const logger = require('../utils/logger');
const { createCachedCircuitBreaker } = require('../utils/circuit-breaker-factory');
const { getServiceConfig } = require('../config/resilience-config');

class DefectDojoService {
  constructor() {
    this.baseUrl = process.env.DEFECTDOJO_URL || '';
    this.apiKey = process.env.DEFECTDOJO_API_KEY || '';
    this.enabled = process.env.DEFECTDOJO_ENABLED === 'true';
    this.serviceName = 'defectdojo';

    if (this.enabled && (!this.baseUrl || !this.apiKey)) {
      logger.warn('DefectDojo is enabled but URL or API key is missing');
      this.enabled = false;
    }

    // Get resilience configuration
    this.config = getServiceConfig(this.serviceName);

    // Create axios client with retry configuration
    this.client = this.enabled ? this.createResilientClient() : null;

    // Initialize circuit breakers for critical methods
    this.initializeCircuitBreakers();
  }

  /**
   * Create axios client with retry and timeout configuration
   */
  createResilientClient() {
    const client = axios.create({
      baseURL: this.baseUrl,
      headers: {
        'Authorization': `Token ${this.apiKey}`,
        'Content-Type': 'application/json'
      },
      timeout: this.config.timeout.default
    });

    // Configure axios-retry
    if (this.config.axiosRetry) {
      axiosRetry(client, {
        retries: this.config.axiosRetry.retries,
        retryDelay: this.config.axiosRetry.retryDelay,
        retryCondition: this.config.axiosRetry.retryCondition,
        shouldResetTimeout: this.config.axiosRetry.shouldResetTimeout,
        onRetry: (retryCount, error, requestConfig) => {
          logger.warn(`DefectDojo retry attempt ${retryCount}`, {
            url: requestConfig.url,
            method: requestConfig.method,
            error: error.message
          });
        }
      });
    }

    // Add request interceptor for logging
    client.interceptors.request.use(
      (config) => {
        logger.debug(`DefectDojo request: ${config.method?.toUpperCase()} ${config.url}`);
        return config;
      },
      (error) => {
        logger.error('DefectDojo request error:', error.message);
        return Promise.reject(error);
      }
    );

    // Add response interceptor for logging
    client.interceptors.response.use(
      (response) => {
        logger.debug(`DefectDojo response: ${response.status} ${response.config.url}`);
        return response;
      },
      (error) => {
        const status = error.response?.status;
        const url = error.config?.url;
        logger.error(`DefectDojo response error: ${status} ${url}`, {
          error: error.message,
          data: error.response?.data
        });
        return Promise.reject(error);
      }
    );

    return client;
  }

  /**
   * Initialize circuit breakers for critical API methods
   */
  initializeCircuitBreakers() {
    // Circuit breaker for GET requests
    this.getWithCircuitBreaker = createCachedCircuitBreaker(
      this.serviceName,
      'get',
      async (url, options) => {
        const response = await this.client.get(url, options);
        return response.data;
      }
    );

    // Circuit breaker for POST requests
    this.postWithCircuitBreaker = createCachedCircuitBreaker(
      this.serviceName,
      'post',
      async (url, data, options) => {
        const response = await this.client.post(url, data, options);
        return response.data;
      }
    );

    // Circuit breaker for PATCH requests
    this.patchWithCircuitBreaker = createCachedCircuitBreaker(
      this.serviceName,
      'patch',
      async (url, data, options) => {
        const response = await this.client.patch(url, data, options);
        return response.data;
      }
    );
  }

  /**
   * Check if DefectDojo integration is available
   */
  isEnabled() {
    return this.enabled;
  }

  /**
   * Test connection to DefectDojo
   */
  async testConnection() {
    if (!this.enabled) {
      return { success: false, error: 'DefectDojo integration is not enabled' };
    }

    try {
      const response = await this.client.get('/api/v2/users/');
      return {
        success: true,
        message: 'Connection successful',
        version: response.headers['x-defectdojo-version'] || 'unknown'
      };
    } catch (error) {
      logger.error('DefectDojo connection test failed:', error.message);
      return {
        success: false,
        error: error.message,
        details: error.response?.data
      };
    }
  }

  /**
   * Execute GET request with circuit breaker protection
   */
  async executeGet(url, options = {}) {
    if (!this.enabled) {
      return { success: false, error: 'DefectDojo integration is not enabled' };
    }

    try {
      const data = await this.getWithCircuitBreaker(url, options);
      return { success: true, data };
    } catch (error) {
      logger.error(`DefectDojo GET failed: ${url}`, { error: error.message });

      // Check if fallback data was returned
      if (error.fallback || error.cached) {
        return error;
      }

      return {
        success: false,
        error: error.message,
        details: error.response?.data
      };
    }
  }

  /**
   * Execute POST request with circuit breaker protection
   */
  async executePost(url, data, options = {}) {
    if (!this.enabled) {
      return { success: false, error: 'DefectDojo integration is not enabled' };
    }

    try {
      const responseData = await this.postWithCircuitBreaker(url, data, options);
      return { success: true, data: responseData };
    } catch (error) {
      logger.error(`DefectDojo POST failed: ${url}`, { error: error.message });

      if (error.fallback || error.cached) {
        return error;
      }

      return {
        success: false,
        error: error.message,
        details: error.response?.data
      };
    }
  }

  /**
   * Execute PATCH request with circuit breaker protection
   */
  async executePatch(url, data, options = {}) {
    if (!this.enabled) {
      return { success: false, error: 'DefectDojo integration is not enabled' };
    }

    try {
      const responseData = await this.patchWithCircuitBreaker(url, data, options);
      return { success: true, data: responseData };
    } catch (error) {
      logger.error(`DefectDojo PATCH failed: ${url}`, { error: error.message });

      if (error.fallback || error.cached) {
        return error;
      }

      return {
        success: false,
        error: error.message,
        details: error.response?.data
      };
    }
  }

  /**
   * Get all products from DefectDojo
   */
  async getProducts(params = {}) {
    if (!this.enabled) {
      return { success: false, error: 'DefectDojo integration is not enabled' };
    }

    try {
      const data = await this.getWithCircuitBreaker('/api/v2/products/', { params });

      // Handle cached/fallback responses
      if (data.fallback) {
        return data;
      }

      return {
        success: true,
        data: data.results || [],
        count: data.count || 0,
        cached: data.cached || false
      };
    } catch (error) {
      logger.error('Failed to get DefectDojo products:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Create a product in DefectDojo
   */
  async createProduct(productData) {
    if (!this.enabled) {
      return { success: false, error: 'DefectDojo integration is not enabled' };
    }

    try {
      const response = await this.client.post('/api/v2/products/', productData);
      logger.info(`Created DefectDojo product: ${productData.name}`);
      return {
        success: true,
        data: response.data
      };
    } catch (error) {
      logger.error('Failed to create DefectDojo product:', error.message);
      return {
        success: false,
        error: error.message,
        details: error.response?.data
      };
    }
  }

  /**
   * Get findings (vulnerabilities) from DefectDojo
   */
  async getFindings(params = {}) {
    if (!this.enabled) {
      return { success: false, error: 'DefectDojo integration is not enabled' };
    }

    try {
      const defaultParams = {
        active: true,
        verified: true,
        limit: 100,
        ...params
      };

      const data = await this.getWithCircuitBreaker('/api/v2/findings/', {
        params: defaultParams
      });

      // Handle cached/fallback responses
      if (data.fallback) {
        return data;
      }

      return {
        success: true,
        data: data.results || [],
        count: data.count || 0,
        next: data.next,
        cached: data.cached || false
      };
    } catch (error) {
      logger.error('Failed to get DefectDojo findings:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Get findings by severity
   */
  async getFindingsBySeverity(severity) {
    return this.getFindings({ severity: severity.toUpperCase() });
  }

  /**
   * Get critical findings
   */
  async getCriticalFindings() {
    return this.getFindingsBySeverity('Critical');
  }

  /**
   * Get findings for a specific product
   */
  async getFindingsForProduct(productId) {
    return this.getFindings({ test__engagement__product: productId });
  }

  /**
   * Import findings from DefectDojo and map to network devices
   */
  async importFindingsForDevices(deviceMappings) {
    if (!this.enabled) {
      return { success: false, error: 'DefectDojo integration is not enabled' };
    }

    const imported = [];
    const errors = [];

    try {
      for (const mapping of deviceMappings) {
        const { deviceId, productId } = mapping;

        const result = await this.getFindingsForProduct(productId);

        if (result.success) {
          const findings = result.data.map(finding => ({
            deviceId,
            cveId: this.extractCVEFromFinding(finding),
            title: finding.title,
            severity: finding.severity,
            cvssScore: finding.cvssv3_score || finding.cvss_score,
            description: finding.description,
            defectdojoFindingId: finding.id,
            active: finding.active,
            verified: finding.verified,
            falsePositive: finding.false_p,
            mitigation: finding.mitigation,
            impact: finding.impact,
            references: finding.references
          }));

          imported.push(...findings);
        } else {
          errors.push({ deviceId, productId, error: result.error });
        }
      }

      return {
        success: true,
        imported: imported.length,
        findings: imported,
        errors: errors.length > 0 ? errors : null
      };
    } catch (error) {
      logger.error('Failed to import findings:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Extract CVE ID from finding
   */
  extractCVEFromFinding(finding) {
    // Try to extract CVE ID from title or description
    const cvePattern = /CVE-\d{4}-\d{4,7}/i;

    if (finding.cve) {
      return finding.cve;
    }

    const titleMatch = finding.title?.match(cvePattern);
    if (titleMatch) {
      return titleMatch[0].toUpperCase();
    }

    const descMatch = finding.description?.match(cvePattern);
    if (descMatch) {
      return descMatch[0].toUpperCase();
    }

    // If no CVE found, use finding ID
    return `DD-${finding.id}`;
  }

  /**
   * Create or update a finding in DefectDojo
   */
  async createFinding(findingData) {
    if (!this.enabled) {
      return { success: false, error: 'DefectDojo integration is not enabled' };
    }

    try {
      const response = await this.client.post('/api/v2/findings/', findingData);
      logger.info(`Created DefectDojo finding: ${findingData.title}`);
      return {
        success: true,
        data: response.data
      };
    } catch (error) {
      logger.error('Failed to create DefectDojo finding:', error.message);
      return {
        success: false,
        error: error.message,
        details: error.response?.data
      };
    }
  }

  /**
   * Update finding status
   */
  async updateFindingStatus(findingId, status) {
    if (!this.enabled) {
      return { success: false, error: 'DefectDojo integration is not enabled' };
    }

    try {
      const updateData = {
        active: status.active !== undefined ? status.active : true,
        verified: status.verified !== undefined ? status.verified : true,
        false_p: status.falsePositive !== undefined ? status.falsePositive : false,
        out_of_scope: status.outOfScope !== undefined ? status.outOfScope : false,
        mitigated: status.mitigated || null
      };

      const response = await this.client.patch(`/api/v2/findings/${findingId}/`, updateData);
      logger.info(`Updated DefectDojo finding ${findingId}`);
      return {
        success: true,
        data: response.data
      };
    } catch (error) {
      logger.error('Failed to update DefectDojo finding:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Get statistics from DefectDojo
   */
  async getStatistics() {
    if (!this.enabled) {
      return { success: false, error: 'DefectDojo integration is not enabled' };
    }

    try {
      const [critical, high, medium, low] = await Promise.all([
        this.getFindingsBySeverity('Critical'),
        this.getFindingsBySeverity('High'),
        this.getFindingsBySeverity('Medium'),
        this.getFindingsBySeverity('Low')
      ]);

      return {
        success: true,
        statistics: {
          critical: critical.success ? critical.count : 0,
          high: high.success ? high.count : 0,
          medium: medium.success ? medium.count : 0,
          low: low.success ? low.count : 0,
          total: (critical.count || 0) + (high.count || 0) + (medium.count || 0) + (low.count || 0)
        }
      };
    } catch (error) {
      logger.error('Failed to get DefectDojo statistics:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Sync device CVEs with DefectDojo
   */
  async syncDeviceCVEs(deviceId, cves, productId) {
    if (!this.enabled) {
      return { success: false, error: 'DefectDojo integration is not enabled' };
    }

    const synced = [];
    const errors = [];

    try {
      for (const cve of cves) {
        const findingData = {
          title: `${cve.cveId} - ${cve.title || 'Vulnerability'}`,
          description: cve.description || cve.summary || 'No description available',
          severity: cve.severity || 'Medium',
          cvssv3_score: cve.cvssScore,
          cve: cve.cveId,
          active: true,
          verified: cve.isKev || false,
          product: productId,
          test: cve.testId || null, // Need to create test/engagement first
          references: cve.references || ''
        };

        const result = await this.createFinding(findingData);

        if (result.success) {
          synced.push({ cveId: cve.cveId, findingId: result.data.id });
        } else {
          errors.push({ cveId: cve.cveId, error: result.error });
        }
      }

      return {
        success: true,
        synced: synced.length,
        findings: synced,
        errors: errors.length > 0 ? errors : null
      };
    } catch (error) {
      logger.error('Failed to sync device CVEs:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Get circuit breaker status and statistics
   */
  getCircuitBreakerStatus() {
    const { getCircuitBreakerStats } = require('../utils/circuit-breaker-factory');

    if (!this.enabled) {
      return { enabled: false, message: 'DefectDojo integration is not enabled' };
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
      return { success: false, error: 'DefectDojo integration is not enabled' };
    }

    const count = resetServiceCircuitBreakers(this.serviceName);
    logger.info(`Reset ${count} circuit breakers for DefectDojo`);

    return {
      success: true,
      message: `Reset ${count} circuit breakers`,
      count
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
        error: 'DefectDojo integration is not enabled'
      };
    }

    const circuitStatus = this.getCircuitBreakerStatus();

    // Check if any circuit breakers are open
    const hasOpenCircuits = Object.values(circuitStatus.circuitBreakers || {})
      .some(cb => cb.state === 'OPEN');

    return {
      healthy: !hasOpenCircuits,
      enabled: true,
      baseUrl: this.baseUrl,
      circuitBreakers: circuitStatus.circuitBreakers,
      config: {
        timeout: this.config.timeout.default,
        retries: this.config.retry.retries,
        cacheEnabled: this.config.fallback.cacheEnabled
      }
    };
  }
}

module.exports = new DefectDojoService();
