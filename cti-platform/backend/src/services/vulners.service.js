const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


/**
 * Vulners API Service - Vulnerability Intelligence Database
 * Provides CVE data, exploits, security bulletins, and vulnerability scoring
 */
class VulnersService {
  constructor() {
    this.apiKey = config.vulnersKey;
    this.baseUrl = 'https://vulners.com/api/v3';
    this.enabled = !!this.apiKey;

    if (this.apiKey) {
      logger.info('✅ [VULNERS] Service enabled with API key');
    } else {
      logger.warn('⚠️  [VULNERS] API key not configured - service disabled');
    }
  }

  /**
   * Search for vulnerabilities
   */
  async searchVulnerabilities(query, limit = 20) {
    if (!this.enabled) {
      logger.warn('⚠️  [VULNERS] API key not configured');
      return null;
    }

    try {
      logger.info(`🔍 [VULNERS] Searching vulnerabilities: ${query}`);

      const response = await axios.post(
        `${this.baseUrl}/search/lucene/`,
        {
          query: query,
          skip: 0,
          size: limit,
          apiKey: this.apiKey
        },
        {
          headers: {
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      const results = response.data.data?.search || [];
      const total = response.data.data?.total || 0;

      logger.info(`✅ [VULNERS] Found ${results.length} vulnerabilities (${total} total)`);

      return {
        query,
        total,
        results: results.map(vuln => ({
          id: vuln._id,
          title: vuln._source?.title || 'No title',
          description: vuln._source?.description || 'No description',
          type: vuln._source?.type || 'unknown',
          published: vuln._source?.published || null,
          modified: vuln._source?.modified || null,
          cvss: {
            score: vuln._source?.cvss?.score || 0,
            vector: vuln._source?.cvss?.vector || null
          },
          references: vuln._source?.references || [],
          href: vuln._source?.href || `https://vulners.com/search?query=${vuln._id}`,
          source: 'Vulners'
        })),
        source: 'Vulners API'
      };
    } catch (error) {
      logger.error(`❌ [VULNERS] Search error:`, error.message);
      return null;
    }
  }

  /**
   * Get vulnerability details by ID (CVE, etc.)
   */
  async getVulnerabilityById(vulnId) {
    if (!this.enabled) {
      logger.warn('⚠️  [VULNERS] API key not configured');
      return null;
    }

    try {
      logger.info(`🔍 [VULNERS] Getting details for: ${vulnId}`);

      const response = await axios.post(
        `${this.baseUrl}/search/id/`,
        {
          id: vulnId,
          apiKey: this.apiKey
        },
        {
          headers: {
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      const data = response.data.data?.documents?.[vulnId] || null;

      if (!data) {
        logger.info(`ℹ️  [VULNERS] Vulnerability ${vulnId} not found`);
        return null;
      }

      logger.info(`✅ [VULNERS] Retrieved details for ${vulnId}`);

      return {
        id: vulnId,
        title: data.title || 'No title',
        description: data.description || 'No description',
        type: data.type || 'unknown',
        published: data.published || null,
        modified: data.modified || null,
        cvss: {
          score: data.cvss?.score || 0,
          vector: data.cvss?.vector || null
        },
        cvelist: data.cvelist || [],
        references: data.references || [],
        exploit: data.exploit || null,
        lastseen: data.lastseen || null,
        href: data.href || `https://vulners.com/search?query=${vulnId}`,
        source: 'Vulners API'
      };
    } catch (error) {
      logger.error(`❌ [VULNERS] Error getting vulnerability:`, error.message);
      return null;
    }
  }

  /**
   * Get CVE information
   */
  async getCVE(cveId) {
    return await this.getVulnerabilityById(cveId);
  }

  /**
   * Search for exploits
   */
  async searchExploits(query, limit = 20) {
    if (!this.enabled) return null;

    try {
      logger.info(`🔍 [VULNERS] Searching exploits: ${query}`);

      const response = await axios.post(
        `${this.baseUrl}/search/lucene/`,
        {
          query: `${query} AND type:exploit`,
          skip: 0,
          size: limit,
          apiKey: this.apiKey
        },
        {
          headers: {
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      const results = response.data.data?.search || [];

      logger.info(`✅ [VULNERS] Found ${results.length} exploits`);

      return {
        query,
        total: response.data.data?.total || 0,
        exploits: results.map(exploit => ({
          id: exploit._id,
          title: exploit._source?.title || 'No title',
          description: exploit._source?.description || 'No description',
          published: exploit._source?.published || null,
          cvelist: exploit._source?.cvelist || [],
          href: exploit._source?.href || `https://vulners.com/search?query=${exploit._id}`,
          source: 'Vulners'
        })),
        source: 'Vulners API'
      };
    } catch (error) {
      logger.error(`❌ [VULNERS] Exploit search error:`, error.message);
      return null;
    }
  }

  /**
   * Get software vulnerabilities by CPE
   */
  async getSoftwareVulnerabilities(software, version = null) {
    if (!this.enabled) return null;

    try {
      const query = version ? `${software} ${version}` : software;
      logger.info(`🔍 [VULNERS] Getting vulnerabilities for software: ${query}`);

      const response = await axios.post(
        `${this.baseUrl}/burp/software/`,
        {
          software: software,
          version: version,
          type: 'software',
          apiKey: this.apiKey
        },
        {
          headers: {
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      const vulns = response.data.data?.search || [];

      logger.info(`✅ [VULNERS] Found ${vulns.length} vulnerabilities for ${software}`);

      return {
        software,
        version,
        total: vulns.length,
        vulnerabilities: vulns.map(vuln => ({
          id: vuln._id,
          title: vuln._source?.title || 'No title',
          cvss: vuln._source?.cvss?.score || 0,
          published: vuln._source?.published || null,
          href: vuln._source?.href || null
        })),
        source: 'Vulners API'
      };
    } catch (error) {
      logger.error(`❌ [VULNERS] Software vulnerabilities error:`, error.message);
      return null;
    }
  }

  /**
   * Get AI-based vulnerability score
   */
  async getAIScore(cveId) {
    if (!this.enabled) return null;

    try {
      logger.info(`🔍 [VULNERS] Getting AI score for: ${cveId}`);

      const response = await axios.post(
        `${this.baseUrl}/ai/scoreVector/`,
        {
          cveList: [cveId],
          apiKey: this.apiKey
        },
        {
          headers: {
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      const score = response.data.data?.[cveId] || null;

      logger.info(`✅ [VULNERS] AI score for ${cveId}: ${score?.aiScore || 'N/A'}`);

      return {
        cve_id: cveId,
        ai_score: score?.aiScore || null,
        vector: score?.vector || null,
        source: 'Vulners AI'
      };
    } catch (error) {
      logger.error(`❌ [VULNERS] AI score error:`, error.message);
      return null;
    }
  }

  /**
   * Get bulletin information (security advisories)
   */
  async getBulletin(bulletinId) {
    return await this.getVulnerabilityById(bulletinId);
  }

  /**
   * Get recent vulnerabilities
   */
  async getRecentVulnerabilities(days = 7, limit = 50) {
    if (!this.enabled) return null;

    try {
      const date = new Date();
      date.setDate(date.getDate() - days);
      const dateStr = date.toISOString().split('T')[0];

      logger.info(`🔍 [VULNERS] Getting vulnerabilities from last ${days} days`);

      const response = await axios.post(
        `${this.baseUrl}/search/lucene/`,
        {
          query: `published:[${dateStr} TO NOW]`,
          skip: 0,
          size: limit,
          apiKey: this.apiKey
        },
        {
          headers: {
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      const results = response.data.data?.search || [];

      logger.info(`✅ [VULNERS] Found ${results.length} recent vulnerabilities`);

      return {
        days,
        total: response.data.data?.total || 0,
        vulnerabilities: results.map(vuln => ({
          id: vuln._id,
          title: vuln._source?.title || 'No title',
          cvss: vuln._source?.cvss?.score || 0,
          published: vuln._source?.published || null,
          type: vuln._source?.type || 'unknown',
          href: vuln._source?.href || null
        })),
        source: 'Vulners API'
      };
    } catch (error) {
      logger.error(`❌ [VULNERS] Recent vulnerabilities error:`, error.message);
      return null;
    }
  }

  /**
   * Get statistics
   */
  async getStatistics() {
    if (!this.enabled) return null;

    try {
      const response = await axios.post(
        `${this.baseUrl}/search/stats/`,
        {
          apiKey: this.apiKey
        },
        {
          headers: {
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      return {
        total_documents: response.data.data?.totalDocuments || 0,
        total_exploits: response.data.data?.totalExploits || 0,
        total_cve: response.data.data?.totalCVE || 0,
        source: 'Vulners API'
      };
    } catch (error) {
      logger.error(`❌ [VULNERS] Statistics error:`, error.message);
      return null;
    }
  }

  /**
   * Get service status
   */
  getStatus() {
    return {
      service: 'Vulners',
      enabled: this.enabled,
      configured: !!this.apiKey,
      endpoints: {
        search: `${this.baseUrl}/search/lucene/`,
        id: `${this.baseUrl}/search/id/`,
        software: `${this.baseUrl}/burp/software/`,
        aiScore: `${this.baseUrl}/ai/scoreVector/`
      }
    };
  }
}

module.exports = new VulnersService();
