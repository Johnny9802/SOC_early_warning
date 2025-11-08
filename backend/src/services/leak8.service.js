const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


/**
 * Leak-Lookup (L8GT) Service - Data Breach Detection
 * Provides email/domain leak detection and breach intelligence
 */
class Leak8Service {
  constructor() {
    this.apiKey = config.l8gtKey;
    this.baseUrl = 'https://leak-lookup.com/api';
    this.enabled = !!this.apiKey;

    if (this.apiKey) {
      logger.info('✅ [LEAK8] Service enabled with API key');
    } else {
      logger.warn('⚠️  [LEAK8] API key not configured - service disabled');
    }
  }

  /**
   * Search for email in data breaches
   */
  async searchEmail(email) {
    if (!this.enabled) {
      logger.warn('⚠️  [LEAK8] API key not configured');
      return null;
    }

    try {
      logger.info(`🔍 [LEAK8] Searching breaches for email: ${email.substring(0, 5)}***`);

      const response = await axios.get(`${this.baseUrl}/search`, {
        params: {
          key: this.apiKey,
          type: 'email_address',
          query: email
        },
        timeout: 20000
      });

      const data = response.data;

      if (!data.error) {
        const breaches = Array.isArray(data.message) ? data.message : [];

        logger.info(`${breaches.length > 0 ? '🔴' : '✅'} [LEAK8] Email found in ${breaches.length} breaches`);

        return {
          email,
          found: breaches.length > 0,
          breach_count: breaches.length,
          breaches: breaches.map(breach => ({
            name: breach.name || 'Unknown breach',
            date: breach.date || null,
            records: breach.records || 0,
            data_types: breach.data_types || [],
            description: breach.description || null
          })),
          source: 'Leak-Lookup'
        };
      }

      logger.info(`✅ [LEAK8] Email not found in any breaches`);
      return {
        email,
        found: false,
        breach_count: 0,
        breaches: [],
        source: 'Leak-Lookup'
      };

    } catch (error) {
      if (error.response?.status === 404) {
        logger.info(`✅ [LEAK8] Email not found in breaches`);
        return {
          email,
          found: false,
          breach_count: 0,
          breaches: [],
          source: 'Leak-Lookup'
        };
      }

      logger.error(`❌ [LEAK8] Search error:`, error.message);
      return null;
    }
  }

  /**
   * Search for domain in data breaches
   */
  async searchDomain(domain) {
    if (!this.enabled) {
      logger.warn('⚠️  [LEAK8] API key not configured');
      return null;
    }

    try {
      logger.info(`🔍 [LEAK8] Searching breaches for domain: ${domain}`);

      const response = await axios.get(`${this.baseUrl}/search`, {
        params: {
          key: this.apiKey,
          type: 'domain',
          query: domain
        },
        timeout: 20000
      });

      const data = response.data;

      if (!data.error) {
        const breaches = Array.isArray(data.message) ? data.message : [];

        logger.info(`${breaches.length > 0 ? '🔴' : '✅'} [LEAK8] Domain found in ${breaches.length} breaches`);

        return {
          domain,
          found: breaches.length > 0,
          breach_count: breaches.length,
          total_records: breaches.reduce((sum, b) => sum + (b.records || 0), 0),
          breaches: breaches.map(breach => ({
            name: breach.name || 'Unknown breach',
            date: breach.date || null,
            records: breach.records || 0,
            data_types: breach.data_types || [],
            description: breach.description || null
          })),
          source: 'Leak-Lookup'
        };
      }

      logger.info(`✅ [LEAK8] Domain not found in any breaches`);
      return {
        domain,
        found: false,
        breach_count: 0,
        breaches: [],
        source: 'Leak-Lookup'
      };

    } catch (error) {
      if (error.response?.status === 404) {
        logger.info(`✅ [LEAK8] Domain not found in breaches`);
        return {
          domain,
          found: false,
          breach_count: 0,
          breaches: [],
          source: 'Leak-Lookup'
        };
      }

      logger.error(`❌ [LEAK8] Domain search error:`, error.message);
      return null;
    }
  }

  /**
   * Search for username in data breaches
   */
  async searchUsername(username) {
    if (!this.enabled) {
      logger.warn('⚠️  [LEAK8] API key not configured');
      return null;
    }

    try {
      logger.info(`🔍 [LEAK8] Searching breaches for username: ${username}`);

      const response = await axios.get(`${this.baseUrl}/search`, {
        params: {
          key: this.apiKey,
          type: 'username',
          query: username
        },
        timeout: 20000
      });

      const data = response.data;

      if (!data.error) {
        const breaches = Array.isArray(data.message) ? data.message : [];

        logger.info(`${breaches.length > 0 ? '🔴' : '✅'} [LEAK8] Username found in ${breaches.length} breaches`);

        return {
          username,
          found: breaches.length > 0,
          breach_count: breaches.length,
          breaches: breaches.map(breach => ({
            name: breach.name || 'Unknown breach',
            date: breach.date || null,
            records: breach.records || 0,
            data_types: breach.data_types || []
          })),
          source: 'Leak-Lookup'
        };
      }

      logger.info(`✅ [LEAK8] Username not found in any breaches`);
      return {
        username,
        found: false,
        breach_count: 0,
        breaches: [],
        source: 'Leak-Lookup'
      };

    } catch (error) {
      if (error.response?.status === 404) {
        return {
          username,
          found: false,
          breach_count: 0,
          breaches: [],
          source: 'Leak-Lookup'
        };
      }

      logger.error(`❌ [LEAK8] Username search error:`, error.message);
      return null;
    }
  }

  /**
   * Search for phone number in data breaches
   */
  async searchPhone(phone) {
    if (!this.enabled) {
      logger.warn('⚠️  [LEAK8] API key not configured');
      return null;
    }

    try {
      logger.info(`🔍 [LEAK8] Searching breaches for phone: ${phone.substring(0, 4)}***`);

      const response = await axios.get(`${this.baseUrl}/search`, {
        params: {
          key: this.apiKey,
          type: 'phone',
          query: phone
        },
        timeout: 20000
      });

      const data = response.data;

      if (!data.error) {
        const breaches = Array.isArray(data.message) ? data.message : [];

        logger.info(`${breaches.length > 0 ? '🔴' : '✅'} [LEAK8] Phone found in ${breaches.length} breaches`);

        return {
          phone,
          found: breaches.length > 0,
          breach_count: breaches.length,
          breaches: breaches.map(breach => ({
            name: breach.name || 'Unknown breach',
            date: breach.date || null,
            records: breach.records || 0
          })),
          source: 'Leak-Lookup'
        };
      }

      return {
        phone,
        found: false,
        breach_count: 0,
        breaches: [],
        source: 'Leak-Lookup'
      };

    } catch (error) {
      logger.error(`❌ [LEAK8] Phone search error:`, error.message);
      return null;
    }
  }

  /**
   * Get breach statistics
   */
  async getBreachStats() {
    if (!this.enabled) {
      logger.warn('⚠️  [LEAK8] API key not configured');
      return null;
    }

    try {
      logger.info(`🔍 [LEAK8] Getting breach statistics`);

      const response = await axios.get(`${this.baseUrl}/stats`, {
        params: {
          key: this.apiKey
        },
        timeout: 15000
      });

      const stats = response.data;

      logger.info(`✅ [LEAK8] Retrieved breach statistics`);

      return {
        total_breaches: stats.total_breaches || 0,
        total_records: stats.total_records || 0,
        latest_breach: stats.latest_breach || null,
        source: 'Leak-Lookup'
      };

    } catch (error) {
      logger.error(`❌ [LEAK8] Stats error:`, error.message);
      return null;
    }
  }

  /**
   * Check organization exposure (batch email check)
   */
  async checkOrganizationExposure(domain, sampleSize = 10) {
    if (!this.enabled) return null;

    try {
      logger.info(`🔍 [LEAK8] Checking organization exposure for: ${domain}`);

      // First check domain-level breaches
      const domainBreaches = await this.searchDomain(domain);

      // Generate common email patterns to check
      const commonNames = ['admin', 'info', 'support', 'sales', 'contact', 'hr', 'it', 'security'];
      const testEmails = commonNames.slice(0, sampleSize).map(name => `${name}@${domain}`);

      // Check sample emails
      const emailResults = await Promise.allSettled(
        testEmails.map(email => this.searchEmail(email))
      );

      const exposedEmails = emailResults
        .filter(r => r.status === 'fulfilled' && r.value?.found)
        .map(r => r.value);

      const totalExposedAccounts = exposedEmails.reduce(
        (sum, e) => sum + e.breach_count,
        0
      );

      logger.info(`🔴 [LEAK8] Organization exposure: ${exposedEmails.length}/${testEmails.length} emails compromised`);

      return {
        domain,
        domain_breaches: domainBreaches,
        sample_size: testEmails.length,
        exposed_emails_count: exposedEmails.length,
        exposed_emails: exposedEmails,
        total_account_breaches: totalExposedAccounts,
        risk_level: this.calculateOrgRisk(exposedEmails.length, testEmails.length),
        timestamp: new Date().toISOString(),
        source: 'Leak-Lookup'
      };

    } catch (error) {
      logger.error(`❌ [LEAK8] Organization exposure check error:`, error.message);
      return null;
    }
  }

  /**
   * Calculate organization risk level
   */
  calculateOrgRisk(exposedCount, totalSampled) {
    const exposureRate = (exposedCount / totalSampled) * 100;

    if (exposureRate >= 50) return 'critical';
    if (exposureRate >= 30) return 'high';
    if (exposureRate >= 10) return 'medium';
    if (exposureRate > 0) return 'low';
    return 'clean';
  }

  /**
   * Search with auto-detection of query type
   */
  async autoSearch(query) {
    if (!this.enabled) {
      logger.warn('⚠️  [LEAK8] API key not configured');
      return null;
    }

    // Detect query type
    let type = 'username';

    if (query.includes('@')) {
      type = 'email';
      return await this.searchEmail(query);
    } else if (/^[\d\-\+\(\)\s]+$/.test(query)) {
      type = 'phone';
      return await this.searchPhone(query);
    } else if (/^[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}$/.test(query)) {
      type = 'domain';
      return await this.searchDomain(query);
    } else {
      return await this.searchUsername(query);
    }
  }

  /**
   * Get service status
   */
  getStatus() {
    return {
      service: 'Leak-Lookup (L8GT)',
      enabled: this.enabled,
      configured: !!this.apiKey,
      endpoints: {
        search: `${this.baseUrl}/search`,
        stats: `${this.baseUrl}/stats`
      }
    };
  }
}

module.exports = new Leak8Service();
