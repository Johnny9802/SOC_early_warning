const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


/**
 * Abuse.ch Service - ThreatFox and URLhaus
 * Provides malware IOCs, malicious URLs, and threat intelligence
 */
class AbusechService {
  constructor() {
    this.apiKey = config.abusechKey;
    this.threatFoxUrl = 'https://threatfox-api.abuse.ch/api/v1/';
    this.urlHausUrl = 'https://urlhaus-api.abuse.ch/v1/';
    this.enabled = !!this.apiKey;

    if (this.apiKey) {
      logger.info('✅ [ABUSE.CH] Service enabled with API key');
    } else {
      logger.warn('⚠️  [ABUSE.CH] API key not configured - using public endpoints');
    }
  }

  /**
   * ThreatFox: Search IOCs by tag/malware
   */
  async searchThreatFoxIOCs(query, limit = 100) {
    try {
      logger.info(`🔍 [ThreatFox] Searching IOCs: ${query}`);

      const response = await axios.post(
        this.threatFoxUrl,
        {
          query: 'search_iocs',
          search_term: query,
          limit: limit
        },
        {
          headers: {
            'API-KEY': this.apiKey || '',
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      if (response.data.query_status === 'no_result') {
        logger.info(`ℹ️  [ThreatFox] No results for: ${query}`);
        return {
          query,
          total: 0,
          iocs: [],
          source: 'ThreatFox'
        };
      }

      const iocs = response.data.data || [];

      logger.info(`✅ [ThreatFox] Found ${iocs.length} IOCs`);

      return {
        query,
        total: iocs.length,
        iocs: iocs.map(ioc => ({
          id: ioc.id,
          ioc: ioc.ioc,
          ioc_type: ioc.ioc_type,
          threat_type: ioc.threat_type,
          malware: ioc.malware,
          malware_alias: ioc.malware_alias,
          malware_printable: ioc.malware_printable,
          confidence_level: ioc.confidence_level,
          first_seen: ioc.first_seen,
          last_seen: ioc.last_seen,
          reporter: ioc.reporter,
          tags: ioc.tags || [],
          reference: ioc.reference || null,
          source: 'ThreatFox'
        })),
        source: 'ThreatFox (Abuse.ch)'
      };
    } catch (error) {
      logger.error(`❌ [ThreatFox] Search error:`, error.message);
      return null;
    }
  }

  /**
   * ThreatFox: Get IOC details by ID
   */
  async getThreatFoxIOC(iocId) {
    try {
      logger.info(`🔍 [ThreatFox] Getting IOC: ${iocId}`);

      const response = await axios.post(
        this.threatFoxUrl,
        {
          query: 'ioc',
          ioc: iocId
        },
        {
          headers: {
            'API-KEY': this.apiKey || '',
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      if (response.data.query_status === 'no_result') {
        logger.info(`ℹ️  [ThreatFox] IOC ${iocId} not found`);
        return null;
      }

      const ioc = response.data.data?.[0] || null;

      logger.info(`✅ [ThreatFox] Retrieved IOC ${iocId}`);

      return {
        id: ioc.id,
        ioc: ioc.ioc,
        ioc_type: ioc.ioc_type,
        threat_type: ioc.threat_type,
        malware: ioc.malware,
        malware_alias: ioc.malware_alias,
        confidence_level: ioc.confidence_level,
        first_seen: ioc.first_seen,
        last_seen: ioc.last_seen,
        reporter: ioc.reporter,
        tags: ioc.tags || [],
        reference: ioc.reference || null,
        source: 'ThreatFox'
      };
    } catch (error) {
      logger.error(`❌ [ThreatFox] IOC lookup error:`, error.message);
      return null;
    }
  }

  /**
   * ThreatFox: Get recent IOCs
   */
  async getRecentThreatFoxIOCs(days = 7) {
    try {
      logger.info(`🔍 [ThreatFox] Getting IOCs from last ${days} days`);

      const response = await axios.post(
        this.threatFoxUrl,
        {
          query: 'get_iocs',
          days: days
        },
        {
          headers: {
            'API-KEY': this.apiKey || '',
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      if (response.data.query_status === 'no_result') {
        return { days, total: 0, iocs: [], source: 'ThreatFox' };
      }

      const iocs = response.data.data || [];

      logger.info(`✅ [ThreatFox] Found ${iocs.length} recent IOCs`);

      return {
        days,
        total: iocs.length,
        iocs: iocs.slice(0, 100).map(ioc => ({
          id: ioc.id,
          ioc: ioc.ioc,
          ioc_type: ioc.ioc_type,
          threat_type: ioc.threat_type,
          malware: ioc.malware,
          confidence_level: ioc.confidence_level,
          first_seen: ioc.first_seen,
          tags: ioc.tags || []
        })),
        source: 'ThreatFox'
      };
    } catch (error) {
      logger.error(`❌ [ThreatFox] Recent IOCs error:`, error.message);
      return null;
    }
  }

  /**
   * ThreatFox: Get malware families
   */
  async getThreatFoxMalware() {
    try {
      logger.info(`🔍 [ThreatFox] Getting malware families`);

      const response = await axios.post(
        this.threatFoxUrl,
        {
          query: 'malware_list'
        },
        {
          headers: {
            'API-KEY': this.apiKey || '',
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      const malware = response.data.data || [];

      logger.info(`✅ [ThreatFox] Found ${malware.length} malware families`);

      return {
        total: malware.length,
        malware: malware,
        source: 'ThreatFox'
      };
    } catch (error) {
      logger.error(`❌ [ThreatFox] Malware list error:`, error.message);
      return null;
    }
  }

  /**
   * URLhaus: Lookup URL
   */
  async lookupURL(url) {
    try {
      logger.info(`🔍 [URLhaus] Looking up URL: ${url}`);

      const response = await axios.post(
        `${this.urlHausUrl}url/`,
        `url=${encodeURIComponent(url)}`,
        {
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded'
          },
          timeout: 15000
        }
      );

      if (response.data.query_status === 'no_results') {
        logger.info(`ℹ️  [URLhaus] URL not found: ${url}`);
        return { url, found: false, source: 'URLhaus' };
      }

      const data = response.data;

      logger.info(`✅ [URLhaus] URL found: ${data.url_status}`);

      return {
        url: data.url,
        found: true,
        url_status: data.url_status,
        threat: data.threat,
        tags: data.tags || [],
        urlhaus_reference: data.urlhaus_reference,
        date_added: data.date_added,
        reporter: data.reporter,
        larted: data.larted,
        takedown_time_seconds: data.takedown_time_seconds,
        payloads: (data.payloads || []).map(p => ({
          file_type: p.file_type,
          filename: p.filename,
          signature: p.signature,
          virustotal: p.virustotal
        })),
        source: 'URLhaus'
      };
    } catch (error) {
      logger.error(`❌ [URLhaus] URL lookup error:`, error.message);
      return null;
    }
  }

  /**
   * URLhaus: Lookup domain/host
   */
  async lookupHost(host) {
    try {
      logger.info(`🔍 [URLhaus] Looking up host: ${host}`);

      const response = await axios.post(
        `${this.urlHausUrl}host/`,
        `host=${encodeURIComponent(host)}`,
        {
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded'
          },
          timeout: 15000
        }
      );

      if (response.data.query_status === 'no_results') {
        logger.info(`ℹ️  [URLhaus] Host not found: ${host}`);
        return { host, found: false, source: 'URLhaus' };
      }

      const data = response.data;

      logger.info(`✅ [URLhaus] Host found with ${data.url_count || 0} URLs`);

      return {
        host,
        found: true,
        firstseen: data.firstseen,
        url_count: data.url_count,
        blacklists: data.blacklists || {},
        urls: (data.urls || []).slice(0, 20).map(u => ({
          url: u.url,
          url_status: u.url_status,
          date_added: u.date_added,
          threat: u.threat,
          tags: u.tags || []
        })),
        source: 'URLhaus'
      };
    } catch (error) {
      logger.error(`❌ [URLhaus] Host lookup error:`, error.message);
      return null;
    }
  }

  /**
   * URLhaus: Get recent URLs
   */
  async getRecentURLs(limit = 50) {
    try {
      logger.info(`🔍 [URLhaus] Getting recent malicious URLs`);

      const response = await axios.get(`${this.urlHausUrl}urls/recent/`, {
        timeout: 15000
      });

      const urls = response.data.urls || [];

      logger.info(`✅ [URLhaus] Found ${urls.length} recent URLs`);

      return {
        total: urls.length,
        urls: urls.slice(0, limit).map(u => ({
          id: u.id,
          url: u.url,
          url_status: u.url_status,
          threat: u.threat,
          tags: u.tags || [],
          date_added: u.dateadded,
          reporter: u.reporter
        })),
        source: 'URLhaus'
      };
    } catch (error) {
      logger.error(`❌ [URLhaus] Recent URLs error:`, error.message);
      return null;
    }
  }

  /**
   * URLhaus: Download malware samples list
   */
  async getRecentPayloads(limit = 50) {
    try {
      logger.info(`🔍 [URLhaus] Getting recent payloads`);

      const response = await axios.get(`${this.urlHausUrl}payloads/recent/`, {
        timeout: 15000
      });

      const payloads = response.data.payloads || [];

      logger.info(`✅ [URLhaus] Found ${payloads.length} recent payloads`);

      return {
        total: payloads.length,
        payloads: payloads.slice(0, limit).map(p => ({
          md5_hash: p.md5_hash,
          sha256_hash: p.sha256_hash,
          file_type: p.file_type,
          file_size: p.file_size,
          signature: p.signature,
          firstseen: p.firstseen,
          virustotal: p.virustotal
        })),
        source: 'URLhaus'
      };
    } catch (error) {
      logger.error(`❌ [URLhaus] Recent payloads error:`, error.message);
      return null;
    }
  }

  /**
   * Get comprehensive threat intelligence for IOC
   */
  async getIOCIntelligence(ioc, type) {
    try {
      logger.info(`🔍 [ABUSE.CH] Getting comprehensive intelligence for ${type}: ${ioc}`);

      let results = {};

      // Check ThreatFox
      if (type === 'ip' || type === 'domain' || type === 'hash') {
        results.threatfox = await this.getThreatFoxIOC(ioc);
      }

      // Check URLhaus
      if (type === 'url') {
        results.urlhaus_url = await this.lookupURL(ioc);
      } else if (type === 'domain') {
        results.urlhaus_host = await this.lookupHost(ioc);
      }

      return {
        ioc,
        type,
        ...results,
        timestamp: new Date().toISOString(),
        source: 'Abuse.ch'
      };
    } catch (error) {
      logger.error(`❌ [ABUSE.CH] IOC intelligence error:`, error.message);
      return null;
    }
  }

  /**
   * Get service status
   */
  getStatus() {
    return {
      service: 'Abuse.ch',
      enabled: this.enabled,
      configured: !!this.apiKey,
      endpoints: {
        threatfox: this.threatFoxUrl,
        urlhaus: this.urlHausUrl
      },
      note: 'Public endpoints available without API key'
    };
  }
}

module.exports = new AbusechService();
