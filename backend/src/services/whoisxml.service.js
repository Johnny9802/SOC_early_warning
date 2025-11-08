const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


/**
 * WhoisXML API Service - Domain/IP WHOIS and Reputation Data
 * Provides domain registration info, DNS records, IP geolocation, and reputation
 */
class WhoisXMLService {
  constructor() {
    this.apiKey = config.whoisxmlapiKey;
    this.baseUrl = 'https://www.whoisxmlapi.com';
    this.enabled = !!this.apiKey;

    if (this.apiKey) {
      logger.info('✅ [WHOISXML] Service enabled with API key');
    } else {
      logger.warn('⚠️  [WHOISXML] API key not configured - service disabled');
    }
  }

  /**
   * Get WHOIS information for a domain
   */
  async getDomainWhois(domain) {
    if (!this.enabled) {
      logger.warn('⚠️  [WHOISXML] API key not configured');
      return null;
    }

    try {
      logger.info(`🔍 [WHOISXML] Getting WHOIS for domain: ${domain}`);

      const response = await axios.get(`${this.baseUrl}/whoisserver/WhoisService`, {
        params: {
          apiKey: this.apiKey,
          domainName: domain,
          outputFormat: 'JSON'
        },
        timeout: 15000
      });

      const data = response.data.WhoisRecord || {};

      logger.info(`✅ [WHOISXML] WHOIS retrieved for ${domain}`);

      return {
        domain,
        registrar: data.registrarName || null,
        created_date: data.createdDate || null,
        updated_date: data.updatedDate || null,
        expires_date: data.expiresDate || null,
        registrant: {
          name: data.registrant?.name || null,
          organization: data.registrant?.organization || null,
          email: data.registrant?.email || null,
          country: data.registrant?.country || null,
          state: data.registrant?.state || null,
          city: data.registrant?.city || null
        },
        admin_contact: {
          name: data.administrativeContact?.name || null,
          email: data.administrativeContact?.email || null,
          organization: data.administrativeContact?.organization || null
        },
        technical_contact: {
          name: data.technicalContact?.name || null,
          email: data.technicalContact?.email || null,
          organization: data.technicalContact?.organization || null
        },
        name_servers: data.nameServers?.hostNames || [],
        status: data.status || [],
        dnssec: data.dnssec || null,
        raw_text: data.rawText || null,
        source: 'WhoisXML API'
      };
    } catch (error) {
      if (error.response?.status === 404) {
        logger.info(`ℹ️  [WHOISXML] Domain ${domain} not found`);
        return { domain, message: 'Domain not found', source: 'WhoisXML API' };
      }

      logger.error(`❌ [WHOISXML] Error:`, error.message);
      return null;
    }
  }

  /**
   * Get IP geolocation and WHOIS data
   */
  async getIPWhois(ip) {
    if (!this.enabled) {
      logger.warn('⚠️  [WHOISXML] API key not configured');
      return null;
    }

    try {
      logger.info(`🔍 [WHOISXML] Getting WHOIS for IP: ${ip}`);

      const response = await axios.get(`${this.baseUrl}/whoisserver/WhoisService`, {
        params: {
          apiKey: this.apiKey,
          ipAddress: ip,
          outputFormat: 'JSON'
        },
        timeout: 15000
      });

      const data = response.data.WhoisRecord || {};

      logger.info(`✅ [WHOISXML] IP WHOIS retrieved for ${ip}`);

      return {
        ip,
        isp: data.isp || null,
        organization: data.org || null,
        asn: data.as || null,
        country: data.registrant?.country || null,
        state: data.registrant?.state || null,
        city: data.registrant?.city || null,
        range: data.range || null,
        route: data.route || null,
        registrar: data.registrarName || null,
        created_date: data.createdDate || null,
        updated_date: data.updatedDate || null,
        raw_text: data.rawText || null,
        source: 'WhoisXML API'
      };
    } catch (error) {
      if (error.response?.status === 404) {
        logger.info(`ℹ️  [WHOISXML] IP ${ip} not found`);
        return { ip, message: 'IP not found', source: 'WhoisXML API' };
      }

      logger.error(`❌ [WHOISXML] Error:`, error.message);
      return null;
    }
  }

  /**
   * Get domain reputation score
   */
  async getDomainReputation(domain) {
    if (!this.enabled) return null;

    try {
      logger.info(`🔍 [WHOISXML] Checking reputation for: ${domain}`);

      const response = await axios.get(`${this.baseUrl}/reputation/v2/domain-reputation`, {
        params: {
          apiKey: this.apiKey,
          domainName: domain
        },
        timeout: 15000
      });

      const data = response.data;

      logger.info(`✅ [WHOISXML] Reputation score for ${domain}: ${data.reputationScore || 'N/A'}`);

      return {
        domain,
        reputation_score: data.reputationScore || 0,
        test_results: data.testResults || {},
        mode: data.mode || null,
        source: 'WhoisXML API'
      };
    } catch (error) {
      logger.error(`❌ [WHOISXML] Reputation check failed:`, error.message);
      return null;
    }
  }

  /**
   * Get DNS records for domain
   */
  async getDNSRecords(domain, recordType = 'A') {
    if (!this.enabled) return null;

    try {
      logger.info(`🔍 [WHOISXML] Getting DNS ${recordType} records for: ${domain}`);

      const response = await axios.get(`${this.baseUrl}/dnsService/DNSService`, {
        params: {
          apiKey: this.apiKey,
          domainName: domain,
          type: recordType,
          outputFormat: 'JSON'
        },
        timeout: 15000
      });

      const records = response.data.DNSData?.dnsRecords || [];

      logger.info(`✅ [WHOISXML] Found ${records.length} ${recordType} records for ${domain}`);

      return {
        domain,
        record_type: recordType,
        records: records.map(record => ({
          type: record.dnsType,
          value: record.address || record.target || record.strings,
          ttl: record.ttl
        })),
        source: 'WhoisXML API'
      };
    } catch (error) {
      logger.error(`❌ [WHOISXML] DNS lookup failed:`, error.message);
      return null;
    }
  }

  /**
   * Check if domain is recently registered (potentially suspicious)
   */
  async isNewDomain(domain, daysThreshold = 30) {
    const whois = await this.getDomainWhois(domain);

    if (!whois || !whois.created_date) {
      return null;
    }

    const createdDate = new Date(whois.created_date);
    const now = new Date();
    const daysSinceCreation = (now - createdDate) / (1000 * 60 * 60 * 24);

    const isNew = daysSinceCreation <= daysThreshold;

    logger.info(`🔍 [WHOISXML] Domain ${domain} is ${Math.floor(daysSinceCreation)} days old - ${isNew ? 'NEW' : 'ESTABLISHED'}`);

    return {
      domain,
      is_new: isNew,
      days_old: Math.floor(daysSinceCreation),
      created_date: whois.created_date,
      threshold_days: daysThreshold,
      risk_level: isNew ? 'medium' : 'low',
      source: 'WhoisXML API'
    };
  }

  /**
   * Get reverse IP lookup (domains hosted on same IP)
   */
  async getReverseIP(ip, limit = 100) {
    if (!this.enabled) return null;

    try {
      logger.info(`🔍 [WHOISXML] Reverse IP lookup for: ${ip}`);

      const response = await axios.get(`${this.baseUrl}/reverse-ip/v2`, {
        params: {
          apiKey: this.apiKey,
          ipAddress: ip,
          outputFormat: 'JSON'
        },
        timeout: 15000
      });

      const domains = (response.data.result || []).slice(0, limit);

      logger.info(`✅ [WHOISXML] Found ${domains.length} domains on IP ${ip}`);

      return {
        ip,
        total_domains: domains.length,
        domains: domains.map(d => ({
          name: d.name,
          first_seen: d.firstSeen,
          last_seen: d.lastSeen
        })),
        source: 'WhoisXML API'
      };
    } catch (error) {
      logger.error(`❌ [WHOISXML] Reverse IP failed:`, error.message);
      return null;
    }
  }

  /**
   * Get comprehensive domain intelligence
   */
  async getDomainIntelligence(domain) {
    if (!this.enabled) return null;

    try {
      logger.info(`🔍 [WHOISXML] Getting comprehensive intelligence for: ${domain}`);

      const [whois, reputation, dns] = await Promise.allSettled([
        this.getDomainWhois(domain),
        this.getDomainReputation(domain),
        this.getDNSRecords(domain, 'A')
      ]);

      return {
        domain,
        whois: whois.status === 'fulfilled' ? whois.value : null,
        reputation: reputation.status === 'fulfilled' ? reputation.value : null,
        dns: dns.status === 'fulfilled' ? dns.value : null,
        timestamp: new Date().toISOString(),
        source: 'WhoisXML API'
      };
    } catch (error) {
      logger.error(`❌ [WHOISXML] Domain intelligence failed:`, error.message);
      return null;
    }
  }

  /**
   * Get service status
   */
  getStatus() {
    return {
      service: 'WhoisXML API',
      enabled: this.enabled,
      configured: !!this.apiKey,
      endpoints: {
        whois: `${this.baseUrl}/whoisserver/WhoisService`,
        reputation: `${this.baseUrl}/reputation/v2/domain-reputation`,
        dns: `${this.baseUrl}/dnsService/DNSService`,
        reverseIP: `${this.baseUrl}/reverse-ip/v2`
      }
    };
  }
}

module.exports = new WhoisXMLService();
