/**
 * Multi-Source Threat Intelligence Aggregator
 *
 * Combines data from:
 * - OpenCTI (APT groups, campaigns, MITRE ATT&CK)
 * - AlienVault OTX (threat pulses, IOCs)
 * - VirusTotal (malware analysis, file reputation)
 * - GreyNoise (IP reputation, internet scanner classification)
 * - Shodan (exposed services, vulnerabilities)
 * - AbuseIPDB (IP blacklist, attack reports)
 * - IPInfo (geolocation, ASN data)
 * - WhoisXML (domain/IP WHOIS, reputation, DNS)
 * - Vulners (vulnerability intelligence, exploits, CVE scoring)
 * - Abuse.ch (ThreatFox IOCs, URLhaus malicious URLs)
 * - Leak-Lookup (data breach detection, email/domain leaks)
 *
 * NO MOCK DATA - All sources are real threat intelligence feeds
 */

const OpenCTIService = require('./opencti.service');
const otxService = require('./otx.service');
const virusTotalService = require('./virustotal.service');
const greynoiseService = require('./greynoise.service');
const shodanService = require('./shodan.service');
const ipinfoService = require('./ipinfo.service');
const whoisxmlService = require('./whoisxml.service');
const vulnersService = require('./vulners.service');
const abusechService = require('./abusech.service');
const leak8Service = require('./leak8.service');
const logger = require('../utils/logger');


class MultiSourceAggregator {
  constructor() {
    this.openCTIService = new OpenCTIService();

    // Service status cache
    this.serviceStatus = {
      opencti: { enabled: false, lastCheck: null, errors: 0 },
      otx: { enabled: false, lastCheck: null, errors: 0 },
      virustotal: { enabled: false, lastCheck: null, errors: 0 },
      greynoise: { enabled: false, lastCheck: null, errors: 0 },
      shodan: { enabled: false, lastCheck: null, errors: 0 },
      ipinfo: { enabled: false, lastCheck: null, errors: 0 },
      whoisxml: { enabled: false, lastCheck: null, errors: 0 },
      vulners: { enabled: false, lastCheck: null, errors: 0 },
      abusech: { enabled: false, lastCheck: null, errors: 0 },
      leak8: { enabled: false, lastCheck: null, errors: 0 }
    };

    // Check services on initialization
    this.checkAllServices();
  }

  /**
   * Check availability of all threat intelligence sources
   */
  async checkAllServices() {
    logger.info('[MultiSource] Checking all threat intelligence sources...');

    // OpenCTI
    try {
      this.serviceStatus.opencti.enabled = this.openCTIService.isConfigured();
    } catch (err) {
      logger.warn('[MultiSource] OpenCTI check failed:', err.message);
      this.serviceStatus.opencti.enabled = false;
    }
    this.serviceStatus.opencti.lastCheck = new Date().toISOString();

    // OTX
    try {
      this.serviceStatus.otx.enabled = otxService.getStatus ? otxService.getStatus().enabled : (otxService.isConfigured ? otxService.isConfigured() : false);
    } catch (err) {
      logger.warn('[MultiSource] OTX check failed:', err.message);
      this.serviceStatus.otx.enabled = false;
    }
    this.serviceStatus.otx.lastCheck = new Date().toISOString();

    // VirusTotal
    try {
      this.serviceStatus.virustotal.enabled = virusTotalService.isConfigured ? virusTotalService.isConfigured() : false;
    } catch (err) {
      logger.warn('[MultiSource] VirusTotal check failed:', err.message);
      this.serviceStatus.virustotal.enabled = false;
    }
    this.serviceStatus.virustotal.lastCheck = new Date().toISOString();

    // GreyNoise
    try {
      this.serviceStatus.greynoise.enabled = greynoiseService.getStatus ? greynoiseService.getStatus().enabled : (greynoiseService.isConfigured ? greynoiseService.isConfigured() : false);
    } catch (err) {
      logger.warn('[MultiSource] GreyNoise check failed:', err.message);
      this.serviceStatus.greynoise.enabled = false;
    }
    this.serviceStatus.greynoise.lastCheck = new Date().toISOString();

    // Shodan
    try {
      this.serviceStatus.shodan.enabled = shodanService.getStatus ? shodanService.getStatus().enabled : (shodanService.isConfigured ? shodanService.isConfigured() : false);
    } catch (err) {
      logger.warn('[MultiSource] Shodan check failed:', err.message);
      this.serviceStatus.shodan.enabled = false;
    }
    this.serviceStatus.shodan.lastCheck = new Date().toISOString();

    // IPInfo
    try {
      this.serviceStatus.ipinfo.enabled = ipinfoService.getStatus ? ipinfoService.getStatus().enabled : (ipinfoService.isConfigured ? ipinfoService.isConfigured() : false);
    } catch (err) {
      logger.warn('[MultiSource] IPInfo check failed:', err.message);
      this.serviceStatus.ipinfo.enabled = false;
    }
    this.serviceStatus.ipinfo.lastCheck = new Date().toISOString();

    // WhoisXML
    try {
      this.serviceStatus.whoisxml.enabled = whoisxmlService.getStatus ? whoisxmlService.getStatus().enabled : false;
    } catch (err) {
      logger.warn('[MultiSource] WhoisXML check failed:', err.message);
      this.serviceStatus.whoisxml.enabled = false;
    }
    this.serviceStatus.whoisxml.lastCheck = new Date().toISOString();

    // Vulners
    try {
      this.serviceStatus.vulners.enabled = vulnersService.getStatus ? vulnersService.getStatus().enabled : false;
    } catch (err) {
      logger.warn('[MultiSource] Vulners check failed:', err.message);
      this.serviceStatus.vulners.enabled = false;
    }
    this.serviceStatus.vulners.lastCheck = new Date().toISOString();

    // Abuse.ch
    try {
      this.serviceStatus.abusech.enabled = abusechService.getStatus ? abusechService.getStatus().enabled : false;
    } catch (err) {
      logger.warn('[MultiSource] Abuse.ch check failed:', err.message);
      this.serviceStatus.abusech.enabled = false;
    }
    this.serviceStatus.abusech.lastCheck = new Date().toISOString();

    // Leak8
    try {
      this.serviceStatus.leak8.enabled = leak8Service.getStatus ? leak8Service.getStatus().enabled : false;
    } catch (err) {
      logger.warn('[MultiSource] Leak8 check failed:', err.message);
      this.serviceStatus.leak8.enabled = false;
    }
    this.serviceStatus.leak8.lastCheck = new Date().toISOString();

    const enabledCount = Object.values(this.serviceStatus).filter(s => s.enabled).length;
    const totalCount = Object.keys(this.serviceStatus).length;

    logger.info(`[MultiSource] ${enabledCount}/${totalCount} services enabled`);
    logger.info('[MultiSource] Status:', JSON.stringify(this.serviceStatus, null, 2));

    return this.serviceStatus;
  }

  /**
   * Get service health status
   */
  getStatus() {
    const enabledServices = Object.entries(this.serviceStatus)
      .filter(([_, status]) => status.enabled)
      .map(([name, _]) => name);

    const disabledServices = Object.entries(this.serviceStatus)
      .filter(([_, status]) => !status.enabled)
      .map(([name, _]) => name);

    return {
      status: enabledServices.length > 0 ? 'operational' : 'degraded',
      enabled: enabledServices,
      disabled: disabledServices,
      total: Object.keys(this.serviceStatus).length,
      lastCheck: new Date().toISOString()
    };
  }

  /**
   * Aggregate threat data from all available sources
   * @param {Object} options - Query options (country, timeRange, limit, etc.)
   * @returns {Promise<Object>} - Aggregated threat intelligence
   */
  async aggregateThreats(options = {}) {
    const {
      country = null,
      timeRange = '30d',
      limit = 100,
      includeIOCs = true,
      includeAPTs = true,
      includeVulns = true
    } = options;

    logger.info(`[MultiSource] Aggregating threats (country=${country}, timeRange=${timeRange})`);
    const startTime = Date.now();

    const results = {
      threats: [],
      iocs: [],
      aptGroups: [],
      vulnerabilities: [],
      sources: [],
      metadata: {
        country,
        timeRange,
        timestamp: new Date().toISOString(),
        servicesUsed: []
      }
    };

    // Fetch from all available sources in parallel
    const promises = [];

    // 1. OpenCTI - APT groups, campaigns, vulnerabilities
    if (this.serviceStatus.opencti.enabled && (includeAPTs || includeVulns)) {
      promises.push(
        this.fetchOpenCTIData(limit).catch(err => {
          logger.error('[MultiSource] OpenCTI error:', err.message);
          this.serviceStatus.opencti.errors++;
          return null;
        })
      );
    }

    // 2. OTX - Threat pulses and IOCs
    if (this.serviceStatus.otx.enabled) {
      promises.push(
        this.fetchOTXData(limit).catch(err => {
          logger.error('[MultiSource] OTX error:', err.message);
          this.serviceStatus.otx.errors++;
          return null;
        })
      );
    }

    // Wait for all sources
    const responses = await Promise.all(promises);

    // Process OpenCTI data
    const openctiData = responses[0];
    if (openctiData) {
      results.aptGroups = openctiData.aptGroups || [];
      results.vulnerabilities = openctiData.vulnerabilities || [];
      results.threats.push(...(openctiData.threats || []));
      results.sources.push({
        name: 'OpenCTI',
        type: 'Threat Intelligence Platform',
        count: results.threats.length,
        status: 'active'
      });
      results.metadata.servicesUsed.push('OpenCTI');
    }

    // Process OTX data
    const otxData = responses[1];
    if (otxData) {
      results.iocs.push(...(otxData.iocs || []));
      results.threats.push(...(otxData.threats || []));
      results.sources.push({
        name: 'AlienVault OTX',
        type: 'Threat Pulse Feed',
        count: otxData.threats?.length || 0,
        status: 'active'
      });
      results.metadata.servicesUsed.push('OTX');
    }

    // Filter by country if specified
    if (country) {
      results.threats = results.threats.filter(threat =>
        threat.destinationCountry?.includes(country) ||
        threat.targetCountry?.includes(country) ||
        threat.targetedCountries?.includes(country)
      );
    }

    // Filter by time range
    const cutoffDate = this.getTimeRangeCutoff(timeRange);
    results.threats = results.threats.filter(threat => {
      const threatDate = new Date(threat.timestamp || threat.modified || threat.created);
      return threatDate >= cutoffDate;
    });

    // Sort by severity and date
    results.threats.sort((a, b) => {
      const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
      const severityDiff = (severityOrder[a.severity] || 2) - (severityOrder[b.severity] || 2);
      if (severityDiff !== 0) return severityDiff;
      return new Date(b.timestamp || b.modified) - new Date(a.timestamp || a.modified);
    });

    // Limit results
    results.threats = results.threats.slice(0, limit);

    const duration = Date.now() - startTime;
    results.metadata.responseTime = `${duration}ms`;
    results.metadata.totalThreats = results.threats.length;
    results.metadata.totalIOCs = results.iocs.length;
    results.metadata.totalAPTs = results.aptGroups.length;

    logger.info(`[MultiSource] Aggregation complete: ${results.threats.length} threats from ${results.sources.length} sources in ${duration}ms`);

    return results;
  }

  /**
   * Fetch data from OpenCTI
   */
  async fetchOpenCTIData(limit) {
    logger.info('[MultiSource] Fetching from OpenCTI...');

    const [aptGroups, vulnerabilities, indicators] = await Promise.all([
      this.openCTIService.getThreatActors(50).catch(() => []),
      this.openCTIService.getVulnerabilities(50).catch(() => []),
      this.openCTIService.getIndicators(limit).catch(() => [])
    ]);

    // Transform to unified threat format
    const threats = [];

    // Add indicators as threats
    indicators.forEach(indicator => {
      threats.push({
        id: `opencti-ind-${indicator.opencti_id}`,
        source: 'OpenCTI',
        type: 'indicator',
        name: indicator.name || 'Malicious activity detected',
        description: indicator.description,
        severity: this.mapConfidenceToSeverity(indicator.confidence),
        confidence: indicator.confidence || 50,
        timestamp: indicator.opencti_created_at,
        pattern: indicator.pattern,
        patternType: indicator.pattern_type,
        indicatorTypes: indicator.indicator_types,
        sources: [{
          name: 'OpenCTI',
          url: `${process.env.OPENCTI_URL || 'http://localhost:8080'}/dashboard/observations/indicators/${indicator.opencti_id}`,
          type: 'Indicator of Compromise',
          confidence: indicator.confidence || 75
        }]
      });
    });

    return {
      aptGroups,
      vulnerabilities,
      threats
    };
  }

  /**
   * Fetch data from AlienVault OTX
   */
  async fetchOTXData(limit) {
    logger.info('[MultiSource] Fetching from OTX...');

    const pulses = await otxService.getRecentPulses(limit).catch(err => {
      logger.error('[MultiSource] OTX fetch failed:', err.message);
      return [];
    });

    const threats = [];
    const iocs = [];

    pulses.forEach(pulse => {
      // Add pulse as threat
      threats.push({
        id: `otx-pulse-${pulse.id}`,
        source: 'AlienVault OTX',
        type: 'threat_pulse',
        name: pulse.name,
        description: pulse.description,
        severity: this.determinePulseSeverity(pulse),
        confidence: 80,
        timestamp: pulse.modified || pulse.created,
        adversary: pulse.adversary,
        targetedCountries: pulse.targeted_countries || [],
        malwareFamilies: pulse.malware_families || [],
        attackIds: pulse.attack_ids || [],
        indicatorCount: pulse.indicator_count || 0,
        sources: [{
          name: 'AlienVault OTX',
          url: `https://otx.alienvault.com/pulse/${pulse.id}`,
          type: 'Threat Pulse',
          confidence: 85
        }]
      });

      // Extract IOCs from pulse
      if (pulse.indicators && pulse.indicators.length > 0) {
        pulse.indicators.slice(0, 10).forEach(indicator => {
          iocs.push({
            type: indicator.type,
            value: indicator.indicator,
            source: 'OTX',
            pulseId: pulse.id,
            timestamp: pulse.created
          });
        });
      }
    });

    return {
      threats,
      iocs
    };
  }

  /**
   * Enrich IP address with multi-source intelligence
   * Uses: GreyNoise, Shodan, AbuseIPDB, IPInfo, VirusTotal
   */
  async enrichIP(ip) {
    logger.info(`[MultiSource] Enriching IP: ${ip}`);
    const results = {
      ip,
      reputation: 'unknown',
      classification: null,
      geolocation: null,
      asnInfo: null,
      openPorts: [],
      vulnerabilities: [],
      malwareAnalysis: null,
      sources: [],
      enrichedAt: new Date().toISOString()
    };

    const promises = [];

    // GreyNoise - Internet noise classification
    if (this.serviceStatus.greynoise.enabled) {
      promises.push(
        greynoiseService.quickCheck(ip)
          .then(data => {
            if (data) {
              results.classification = data.classification;
              results.reputation = data.classification === 'malicious' ? 'malicious' : 'benign';
              results.sources.push({ name: 'GreyNoise', data });
            }
          })
          .catch(err => logger.warn('[MultiSource] GreyNoise error:', err.message))
      );
    }

    // IPInfo - Geolocation and ASN
    if (this.serviceStatus.ipinfo.enabled) {
      promises.push(
        ipinfoService.lookup(ip)
          .then(data => {
            if (data) {
              results.geolocation = {
                country: data.country,
                city: data.city,
                latitude: data.location?.latitude,
                longitude: data.location?.longitude
              };
              results.asnInfo = {
                asn: data.asn,
                organization: data.organization
              };
              results.sources.push({ name: 'IPInfo', data });
            }
          })
          .catch(err => logger.warn('[MultiSource] IPInfo error:', err.message))
      );
    }

    // Shodan - Open ports and services
    if (this.serviceStatus.shodan.enabled) {
      promises.push(
        shodanService.lookup(ip)
          .then(data => {
            if (data && data.ports) {
              results.openPorts = data.ports;
              results.sources.push({ name: 'Shodan', data });
            }
          })
          .catch(err => logger.warn('[MultiSource] Shodan error:', err.message))
      );
    }

    // VirusTotal - Malware analysis
    if (this.serviceStatus.virustotal.enabled) {
      promises.push(
        virusTotalService.getIPReport(ip)
          .then(data => {
            if (data) {
              results.malwareAnalysis = {
                detectionRate: data.detectionRate,
                engines: data.engines,
                malicious: data.malicious > 0
              };
              if (data.malicious > 0) {
                results.reputation = 'malicious';
              }
              results.sources.push({ name: 'VirusTotal', data });
            }
          })
          .catch(err => logger.warn('[MultiSource] VirusTotal error:', err.message))
      );
    }

    await Promise.all(promises);

    logger.info(`[MultiSource] IP ${ip} enriched with ${results.sources.length} sources`);
    return results;
  }

  /**
   * Correlate threats across multiple sources
   * Finds relationships between IOCs, APT groups, and campaigns
   */
  async correlateThreats(options = {}) {
    logger.info('[MultiSource] Correlating threats across sources...');

    const data = await this.aggregateThreats(options);

    const correlations = {
      iocToAPT: [],
      aptToCampaign: [],
      campaignToVuln: [],
      relatedThreats: []
    };

    // Find IOCs linked to APT groups
    data.iocs.forEach(ioc => {
      data.aptGroups.forEach(apt => {
        // Check if IOC appears in APT description or aliases
        const aptText = `${apt.name} ${apt.description} ${apt.aliases?.join(' ')}`.toLowerCase();
        if (aptText.includes(ioc.value.toLowerCase())) {
          correlations.iocToAPT.push({
            ioc: ioc.value,
            iocType: ioc.type,
            aptGroup: apt.name,
            confidence: 75
          });
        }
      });
    });

    // Find campaigns linked to vulnerabilities
    data.threats.forEach(threat => {
      data.vulnerabilities.forEach(vuln => {
        // Check if threat mentions CVE
        if (threat.description?.includes(vuln.cve_id)) {
          correlations.campaignToVuln.push({
            campaignId: threat.id,
            campaignName: threat.name,
            cveId: vuln.cve_id,
            cvssScore: vuln.cvss_score,
            confidence: 85
          });
        }
      });
    });

    // Find related threats (same adversary, similar techniques)
    const threatsByAdversary = {};
    data.threats.forEach(threat => {
      if (threat.adversary) {
        if (!threatsByAdversary[threat.adversary]) {
          threatsByAdversary[threat.adversary] = [];
        }
        threatsByAdversary[threat.adversary].push(threat);
      }
    });

    Object.entries(threatsByAdversary).forEach(([adversary, threats]) => {
      if (threats.length > 1) {
        correlations.relatedThreats.push({
          adversary,
          threatCount: threats.length,
          threats: threats.map(t => ({ id: t.id, name: t.name, timestamp: t.timestamp }))
        });
      }
    });

    logger.info(`[MultiSource] Found ${correlations.iocToAPT.length} IOC-APT correlations, ${correlations.campaignToVuln.length} campaign-vuln links`);

    return {
      ...data,
      correlations,
      metadata: {
        ...data.metadata,
        correlationCount: correlations.iocToAPT.length + correlations.aptToCampaign.length + correlations.campaignToVuln.length
      }
    };
  }

  /**
   * Helper: Map confidence score to severity
   */
  mapConfidenceToSeverity(confidence) {
    if (confidence >= 90) return 'critical';
    if (confidence >= 75) return 'high';
    if (confidence >= 50) return 'medium';
    return 'low';
  }

  /**
   * Helper: Determine severity from OTX pulse
   */
  determinePulseSeverity(pulse) {
    const tags = (pulse.tags || []).map(t => t.toLowerCase());
    const indicatorCount = pulse.indicator_count || 0;

    if (indicatorCount > 100 || tags.some(t => ['critical', 'ransomware', 'apt'].includes(t))) {
      return 'critical';
    }
    if (indicatorCount > 50 || tags.some(t => ['high', 'exploit'].includes(t))) {
      return 'high';
    }
    if (indicatorCount > 10) {
      return 'medium';
    }
    return 'low';
  }

  /**
   * Helper: Get time range cutoff date
   */
  getTimeRangeCutoff(timeRange) {
    const now = Date.now();
    switch (timeRange) {
      case '1h': return new Date(now - 1 * 60 * 60 * 1000);
      case '24h': return new Date(now - 24 * 60 * 60 * 1000);
      case '7d': return new Date(now - 7 * 24 * 60 * 60 * 1000);
      case '30d': return new Date(now - 30 * 24 * 60 * 60 * 1000);
      case '90d': return new Date(now - 90 * 24 * 60 * 60 * 1000);
      case '1y': return new Date(now - 365 * 24 * 60 * 60 * 1000);
      default: return new Date('2000-01-01');
    }
  }
}

module.exports = new MultiSourceAggregator();
