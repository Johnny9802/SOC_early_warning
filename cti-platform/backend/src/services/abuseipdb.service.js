const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


class AbuseIPDBService {
  constructor() {
    this.apiKey = config.apis.abuseIPDB.apiKey;
    this.baseUrl = config.apis.abuseIPDB.baseUrl;
  }

  async checkIP(ip) {
    try {
      const response = await axios.get(`${this.baseUrl}/check`, {
        headers: {
          'Key': this.apiKey,
          'Accept': 'application/json'
        },
        params: {
          ipAddress: ip,
          maxAgeInDays: 90,
          verbose: true
        }
      });

      const data = response.data.data;

      return {
        ip: data.ipAddress,
        abuseConfidenceScore: data.abuseConfidenceScore,
        usageType: data.usageType || 'Unknown',
        isp: data.isp || 'Unknown',
        domain: data.domain || null,
        countryCode: data.countryCode || 'Unknown',
        countryName: data.countryName || 'Unknown',
        isWhitelisted: data.isWhitelisted || false,
        totalReports: data.totalReports || 0,
        numDistinctUsers: data.numDistinctUsers || 0,
        lastReportedAt: data.lastReportedAt || null,
        reports: data.reports || [],
        raw_data: data
      };
    } catch (error) {
      logger.error('AbuseIPDB check error:', error.message);

      // Return safe default if API fails
      if (error.response?.status === 429) {
        throw new Error('AbuseIPDB rate limit exceeded');
      }

      return {
        ip,
        abuseConfidenceScore: 0,
        usageType: 'Unknown',
        isp: 'Unknown',
        domain: null,
        countryCode: 'Unknown',
        countryName: 'Unknown',
        isWhitelisted: false,
        totalReports: 0,
        numDistinctUsers: 0,
        lastReportedAt: null,
        reports: [],
        error: error.message
      };
    }
  }

  getThreatLevel(abuseScore) {
    if (abuseScore >= 75) return 'high';
    if (abuseScore >= 50) return 'medium';
    if (abuseScore >= 25) return 'low';
    return 'clean';
  }

  async getBlacklist(confidenceMinimum = 90, limit = 100) {
    try {
      const response = await axios.get(`${this.baseUrl}/blacklist`, {
        headers: {
          'Key': this.apiKey,
          'Accept': 'application/json'
        },
        params: {
          confidenceMinimum,
          limit
        }
      });

      return response.data.data || [];
    } catch (error) {
      logger.error('AbuseIPDB blacklist error:', error.message);
      return [];
    }
  }
}

module.exports = AbuseIPDBService;
