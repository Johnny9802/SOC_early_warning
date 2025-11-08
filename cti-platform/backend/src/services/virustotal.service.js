const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


class VirusTotalService {
  constructor() {
    this.apiKey = config.virusTotalKey || config.apis?.virusTotal?.apiKey;
    this.baseUrl = 'https://www.virustotal.com/api/v3';
    this.rateLimit = { maxRequests: 4, windowMs: 60000, requests: [] };
    logger.info(`🔑 [VT] API Key loaded: ${this.apiKey ? `${this.apiKey.substring(0,10)}...` : 'NOT FOUND'}`);
  }

  isConfigured() { return !!this.apiKey; }

  async waitForRateLimit() {
    const now = Date.now();
    this.rateLimit.requests = this.rateLimit.requests.filter(t => now - t < this.rateLimit.windowMs);
    if (this.rateLimit.requests.length >= this.rateLimit.maxRequests) {
      const wait = this.rateLimit.windowMs - (now - Math.min(...this.rateLimit.requests)) + 1000;
      logger.info(`⏳ [VT] Waiting ${Math.round(wait/1000)}s`);
      await new Promise(r => setTimeout(r, wait));
    }
    this.rateLimit.requests.push(Date.now());
  }

  async scanIP(ip) {
    await this.waitForRateLimit();
    const response = await axios.get(`${this.baseUrl}/ip_addresses/${ip}`, {
      headers: { 'x-apikey': this.apiKey },
      timeout: 10000,
    });
    const stats = response.data.data.attributes.last_analysis_stats;
    return {
      success: true,
      indicator: ip,
      type: 'ip',
      malicious: (stats.malicious || 0) > 0,
      stats: stats,
      last_analysis_stats: stats,
      last_analysis_results: response.data.data.attributes.last_analysis_results || {},
      detection_count: (stats.malicious || 0) + (stats.suspicious || 0),
      total_engines: Object.values(stats).reduce((a,b) => a+b, 0),
      source: 'VirusTotal',
    };
  }

  async scanHash(hash) {
    await this.waitForRateLimit();
    const response = await axios.get(`${this.baseUrl}/files/${hash}`, {
      headers: { 'x-apikey': this.apiKey },
      timeout: 10000,
    });
    const stats = response.data.data.attributes.last_analysis_stats;
    const results = response.data.data.attributes.last_analysis_results || {};
    return {
      success: true,
      indicator: hash,
      type: 'hash',
      hash: hash,
      malicious: (stats.malicious || 0) > 0,
      stats: stats,
      last_analysis_stats: stats,
      last_analysis_results: results,
      detection_count: (stats.malicious || 0) + (stats.suspicious || 0),
      total_engines: Object.values(stats).reduce((a,b) => a+b, 0),
      file_type: response.data.data.attributes.type_description,
      file_size: response.data.data.attributes.size,
      reputation: response.data.data.attributes.reputation || 0,
      source: 'VirusTotal',
    };
  }

  async scanDomain(domain) {
    await this.waitForRateLimit();
    const response = await axios.get(`${this.baseUrl}/domains/${domain}`, {
      headers: { 'x-apikey': this.apiKey },
      timeout: 10000,
    });
    const stats = response.data.data.attributes.last_analysis_stats;
    const results = response.data.data.attributes.last_analysis_results || {};
    return {
      success: true,
      indicator: domain,
      type: 'domain',
      domain: domain,
      malicious: (stats.malicious || 0) > 0,
      stats: stats,
      last_analysis_stats: stats,
      last_analysis_results: results,
      detection_count: (stats.malicious || 0) + (stats.suspicious || 0),
      total_engines: Object.values(stats).reduce((a,b) => a+b, 0),
      reputation: response.data.data.attributes.reputation || 0,
      categories: response.data.data.attributes.categories || {},
      source: 'VirusTotal',
    };
  }

  async scan(indicator, type) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ [VT] Not configured');
      return { success: false, malicious: false };
    }
    logger.info(`🔍 [VT] Scanning ${type}: ${indicator}`);
    try {
      let result;

      switch(type) {
        case 'ip':
          result = await this.scanIP(indicator);
          break;
        case 'hash':
          result = await this.scanHash(indicator);
          break;
        case 'domain':
          result = await this.scanDomain(indicator);
          break;
        default:
          logger.warn(`⚠️ [VT] Unsupported type: ${type}`);
          return { success: false, malicious: false, error: 'Unsupported type' };
      }

      logger.info(`${result.malicious ? '🔴 MALICIOUS' : '✅ CLEAN'} [VT] ${indicator}: ${result.detection_count || 0}/${result.total_engines || 0}`);
      return result;
    } catch (error) {
      if (error.response?.status === 404) {
        return {
          success: true,
          indicator,
          type,
          malicious: false,
          detection_count: 0,
          total_engines: 0,
          last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 0, undetected: 0, timeout: 0 },
          last_analysis_results: {},
          message: 'Not found in VirusTotal database',
          source: 'VirusTotal'
        };
      }
      logger.error(`❌ [VT] Error: ${error.message}`);
      return { success: false, malicious: false, error: error.message };
    }
  }
}

module.exports = new VirusTotalService();