const CVEFeedService = require('./cvefeed.service');
const OpenCTIService = require('./opencti.service');
const { scanOps } = require('../database/db');
const logger = require('../utils/logger');


class ThreatGraphService {
  constructor() {
    this.cveService = new CVEFeedService();
    this.openCTIService = new OpenCTIService();
    this.actorTechniqueFallback = {
      'APT28 (Fancy Bear)': ['T1210', 'T1059.003'],
      'APT29 (Cozy Bear)': ['T1566.002', 'T1059.001'],
      'Lazarus Group': ['T1105', 'T1204.002'],
      'APT41': ['T1195', 'T1059.003'],
      FIN7: ['T1055', 'T1078'],
      'Unknown Threat Actor': ['T1584', 'T1071.001']
    };
    this.malwareTechniqueFallback = {
      Emotet: ['T1204.002', 'T1105'],
      Ryuk: ['T1486', 'T1489'],
      TrickBot: ['T1059.003', 'T1047'],
      'Cobalt Strike': ['T1105', 'T1059.001'],
      LockBit: ['T1486', 'T1490']
    };
  }

  async buildThreatGraph() {
    try {
      logger.info('[ThreatGraph] Building threat intelligence graph...');

      // Fetch scan data with error handling
      let recentScans = [];
      try {
        recentScans = await scanOps.getRecentScans(100);
        logger.info(`[ThreatGraph] Retrieved ${recentScans.length} recent scans`);
      } catch (scanError) {
        logger.error('[ThreatGraph] Failed to fetch recent scans:', scanError.message);
        // Continue with empty scans - the graph can still be built
        recentScans = [];
      }

      const scanSummary = this.buildScanSummary(recentScans);

      // Fetch CVEs with error handling
      let cveContext = [];
      try {
        cveContext = await this.fetchFallbackCVEs();
        logger.info(`[ThreatGraph] Retrieved ${cveContext.length} CVEs`);
      } catch (cveError) {
        logger.error('[ThreatGraph] Failed to fetch CVEs:', cveError.message);
        // Use empty array if fetch fails
        cveContext = [];
      }

      const metadata = this.buildSourceMetadata(cveContext);
      const techniqueCatalog = this.extractTechniquesFromCVEs(cveContext);

      // Fetch threat actors with error handling
      let actorsRaw = [];
      try {
        actorsRaw = await this.openCTIService.getThreatActors();
        logger.info(`[ThreatGraph] Retrieved ${actorsRaw.length} threat actors`);
      } catch (actorError) {
        logger.error('[ThreatGraph] Failed to fetch threat actors:', actorError.message);
        actorsRaw = [];
      }

      // Fetch malware with error handling
      let malwareRaw = [];
      try {
        malwareRaw = await this.openCTIService.getMalware();
        logger.info(`[ThreatGraph] Retrieved ${malwareRaw.length} malware families`);
      } catch (malwareError) {
        logger.error('[ThreatGraph] Failed to fetch malware:', malwareError.message);
        malwareRaw = [];
      }

      const actors = this.enrichActors(actorsRaw, techniqueCatalog, scanSummary.hotspotRegions);
      const malware = this.enrichMalware(malwareRaw, techniqueCatalog);

      const relationships = this.buildRelationships({
        actors,
        malware,
        techniques: techniqueCatalog,
        cves: cveContext,
        regions: scanSummary.hotspotRegions
      });

      const recommendations = this.buildRecommendations({
        techniques: techniqueCatalog,
        actors,
        regions: scanSummary.hotspotRegions
      });

      logger.info('[ThreatGraph] Graph built successfully');

      return {
        summary: {
          totalScans: scanSummary.totalScans,
          maliciousScans: scanSummary.maliciousScans,
          hotspots: scanSummary.hotspotRegions.slice(0, 5),
          topIOCs: scanSummary.topIOCs.slice(0, 5),
          topTechniques: techniqueCatalog.slice(0, 5).map(tech => ({
            id: tech.id,
            name: tech.name,
            cveCount: tech.cves.length,
            severity: tech.severity
          }))
        },
        metadata,
        filters: {
          countries: scanSummary.hotspotRegions.map(region => region.code),
          actorCategories: Array.from(new Set(actors.map(actor => actor.category).filter(Boolean)))
        },
        nodes: {
          actors,
          malware,
          techniques: techniqueCatalog,
          cves: cveContext.map(cve => ({
            id: cve.id,
            summary: cve.summary || cve.description || '',
            cvss: cve.cvss || 0,
            severity: this.getSeverityLabel(cve.cvss),
            published: cve.published,
            mitre_attack: cve.mitre_attack || []
          })),
          regions: scanSummary.hotspotRegions,
          iocs: scanSummary.topIOCs
        },
        relationships,
        recommendations
      };
    } catch (error) {
      logger.error('[ThreatGraph] Critical error building graph:', error);
      throw new Error(`Failed to build threat graph: ${error.message}`);
    }
  }

  buildScanSummary(scans) {
    try {
      const geoCounts = {};
      const iocCounts = {};
      let maliciousCount = 0;

      if (!Array.isArray(scans)) {
        logger.warn('[ThreatGraph] Invalid scans data, using empty array');
        scans = [];
      }

      scans.forEach(scan => {
        if (!scan || typeof scan !== 'object') return;

        const vt = scan.result?.virusTotal;
        if (vt?.malicious > 0) {
          maliciousCount++;
          if (scan.ioc) {
            iocCounts[scan.ioc] = (iocCounts[scan.ioc] || 0) + 1;
          }
        }

        const countryCode = scan.result?.abuseIPDB?.countryCode || scan.result?.abuseIPDB?.country;
        if (countryCode) {
          geoCounts[countryCode] = (geoCounts[countryCode] || 0) + 1;
        }
      });

      const hotspotRegions = Object.entries(geoCounts)
        .map(([code, count]) => ({
          code,
          name: this.resolveCountryName(code),
          count,
          risk: this.getRiskLevel(count)
        }))
        .sort((a, b) => b.count - a.count);

      const topIOCs = Object.entries(iocCounts)
        .map(([value, count]) => ({ value, count }))
        .sort((a, b) => b.count - a.count);

      return {
        totalScans: scans.length,
        maliciousScans: maliciousCount,
        hotspotRegions,
        topIOCs
      };
    } catch (error) {
      logger.error('[ThreatGraph] Error building scan summary:', error.message);
      return {
        totalScans: 0,
        maliciousScans: 0,
        hotspotRegions: [],
        topIOCs: []
      };
    }
  }

  async fetchFallbackCVEs() {
    try {
      const windowsCves = await this.cveService.getWindowsCVEs(10);
      if (windowsCves && windowsCves.length > 0) {
        return windowsCves;
      }
    } catch (error) {
      logger.error('[ThreatGraph] Fallback CVE fetch failed:', error.message);
    }

    // No mock data fallback - return empty array
    logger.error('[ThreatGraph] No real CVE data available - returning empty array');
    return [];
  }

  extractTechniquesFromCVEs(cves) {
    try {
      const techniqueMap = new Map();

      if (!Array.isArray(cves)) {
        logger.warn('[ThreatGraph] Invalid CVEs data for technique extraction');
        cves = [];
      }

      cves.forEach(cve => {
        if (!cve || typeof cve !== 'object') return;

        const mitreEntries = Array.isArray(cve.mitre_attack) ? cve.mitre_attack : [];
        mitreEntries.forEach(entry => {
          if (!entry) return;
          const parsed = this.parseTechniqueEntry(entry);
          if (!parsed) return;

          const existing = techniqueMap.get(parsed.id);
          if (existing) {
            existing.cves.push(cve.id);
            existing.relatedProducts = Array.from(new Set([
              ...existing.relatedProducts,
              ...(cve.vulnerable_products || [])
            ]));
            existing.severity = this.mergeSeverity(existing.severity, this.getSeverityLabel(cve.cvss));
          } else {
            techniqueMap.set(parsed.id, {
              id: parsed.id,
              name: parsed.name,
              description: parsed.description,
              severity: this.getSeverityLabel(cve.cvss),
              cves: [cve.id],
              relatedProducts: cve.vulnerable_products || []
            });
          }
        });
      });

      // Fallback techniques if nothing extracted
      if (techniqueMap.size === 0) {
        [
          { id: 'T1210', name: 'Exploitation of Remote Services', severity: 'critical' },
          { id: 'T1059.003', name: 'Command and Scripting Interpreter: Windows Command Shell', severity: 'high' },
          { id: 'T1486', name: 'Data Encrypted for Impact', severity: 'high' }
        ].forEach(tech => techniqueMap.set(tech.id, {
          ...tech,
          description: '',
          cves: [],
          relatedProducts: []
        }));
      }

      return Array.from(techniqueMap.values()).sort((a, b) => {
        const severityOrder = ['low', 'medium', 'high', 'critical'];
        return severityOrder.indexOf(b.severity) - severityOrder.indexOf(a.severity);
      });
    } catch (error) {
      logger.error('[ThreatGraph] Error extracting techniques:', error.message);
      // Return fallback techniques
      return [
        {
          id: 'T1210',
          name: 'Exploitation of Remote Services',
          severity: 'critical',
          description: '',
          cves: [],
          relatedProducts: []
        }
      ];
    }
  }

  enrichActors(actors, techniques, hotspotRegions) {
    try {
      if (!Array.isArray(actors)) {
        logger.warn('[ThreatGraph] Invalid actors data');
        actors = [];
      }

      if (!Array.isArray(techniques)) {
        techniques = [];
      }

      if (!Array.isArray(hotspotRegions)) {
        hotspotRegions = [];
      }

      const techniqueIds = new Set(techniques.map(t => t.id));
      const topRegions = hotspotRegions.slice(0, 3).map(region => region.code);

      return actors.map((actor, idx) => {
        if (!actor || typeof actor !== 'object') {
          return null;
        }

        const fallbackTechniques = this.actorTechniqueFallback[actor.name] || this.actorTechniqueFallback['Unknown Threat Actor'];
        const assignedTechniques = (actor.techniques || fallbackTechniques || [])
          .filter(tech => techniqueIds.has(tech))
          .slice(0, 3);

        if (assignedTechniques.length === 0) {
          assignedTechniques.push(...fallbackTechniques.filter(tech => techniqueIds.has(tech)).slice(0, 2));
        }

        return {
          id: actor.id || `actor-${idx}`,
          name: actor.name || 'Unknown Actor',
          country: actor.country || 'Unknown',
          motivation: actor.primary_motivation || actor.motivation || 'Unknown',
          sophistication: actor.sophistication || 'unknown',
          aliases: actor.aliases || [],
          primaryTechniques: assignedTechniques,
          targetRegions: topRegions.length > 0 ? topRegions : ['GLOBAL'],
          category: this.getActorCategory(actor)
        };
      }).filter(actor => actor !== null);
    } catch (error) {
      logger.error('[ThreatGraph] Error enriching actors:', error.message);
      return [];
    }
  }

  enrichMalware(malwareList, techniques) {
    try {
      if (!Array.isArray(malwareList)) {
        logger.warn('[ThreatGraph] Invalid malware data');
        malwareList = [];
      }

      if (!Array.isArray(techniques)) {
        techniques = [];
      }

      const techniqueIds = new Set(techniques.map(t => t.id));

      return malwareList.slice(0, 6).map((mal, idx) => {
        if (!mal || typeof mal !== 'object') {
          return null;
        }

        const fallbackTechniques = this.malwareTechniqueFallback[mal.name] || [];
        const associatedTechniques = fallbackTechniques.filter(tech => techniqueIds.has(tech));

        return {
          id: mal.id || `malware-${idx}`,
          name: mal.name || 'Unknown Malware',
          types: mal.malware_types || mal.types || [],
          capabilities: mal.capabilities || [],
          associatedTechniques
        };
      }).filter(mal => mal !== null);
    } catch (error) {
      logger.error('[ThreatGraph] Error enriching malware:', error.message);
      return [];
    }
  }

  buildRelationships(data) {
    try {
      const relationships = [];

      if (!data || typeof data !== 'object') {
        logger.warn('[ThreatGraph] Invalid data for relationships');
        return [];
      }

      const { actors = [], malware = [], techniques = [], cves = [], regions = [] } = data;

      actors.forEach(actor => {
        if (!actor || !actor.name) return;

        (actor.primaryTechniques || []).forEach(techId => {
          relationships.push({
            sourceType: 'actor',
            source: actor.name,
            targetType: 'technique',
            target: techId,
            weight: 0.9
          });
        });

        (actor.targetRegions || []).forEach(regionCode => {
          relationships.push({
            sourceType: 'actor',
            source: actor.name,
            targetType: 'region',
            target: regionCode,
            weight: 0.6
          });
        });
      });

      malware.forEach(mal => {
        if (!mal || !mal.name) return;

        (mal.associatedTechniques || []).forEach(techId => {
          relationships.push({
            sourceType: 'malware',
            source: mal.name,
            targetType: 'technique',
            target: techId,
            weight: 0.7
          });
        });
      });

      techniques.forEach(tech => {
        if (!tech || !tech.id) return;

        (tech.cves || []).slice(0, 5).forEach(cveId => {
          relationships.push({
            sourceType: 'technique',
            source: tech.id,
            targetType: 'cve',
            target: cveId,
            weight: 0.8
          });
        });
      });

      regions.slice(0, 5).forEach(region => {
        if (!region || !region.code) return;

        const topTechnique = techniques[0];
        if (topTechnique) {
          relationships.push({
            sourceType: 'region',
            source: region.code,
            targetType: 'technique',
            target: topTechnique.id,
            weight: 0.5
          });
        }
      });

      return relationships;
    } catch (error) {
      logger.error('[ThreatGraph] Error building relationships:', error.message);
      return [];
    }
  }

  buildRecommendations({ techniques, actors, regions }) {
    try {
      const recs = [];

      techniques = techniques || [];
      actors = actors || [];
      regions = regions || [];

      const primaryTechnique = techniques[0];
      const primaryRegion = regions[0];
      const primaryActor = actors[0];

      if (primaryTechnique) {
        recs.push({
          title: `Harden controls against ${primaryTechnique.name}`,
          technique: primaryTechnique.id,
          actions: [
            'Validate coverage in EDR/SIEM detection rules for this technique',
            'Run purple-team simulations to confirm alert fidelity',
            'Update hardening guides and admin runbooks with the latest mitigations'
          ]
        });
      }

      if (primaryRegion) {
        recs.push({
          title: `Increase monitoring for traffic from ${primaryRegion.name}`,
          region: primaryRegion.code,
          actions: [
            'Enable geo-based alerting for high-risk services',
            'Correlate outbound connections from critical assets to this region',
            'Share indicators with network/security teams for blocking'
          ]
        });
      }

      if (primaryActor) {
        recs.push({
          title: `Prepare playbook for ${primaryActor.name}`,
          actor: primaryActor.name,
          actions: [
            'Review MITRE ATT&CK techniques linked to this actor',
            'Ensure incident response plans cover their known TTPs',
            'Brief SOC analysts on recent campaigns attributed to this actor'
          ]
        });
      }

      return recs;
    } catch (error) {
      logger.error('[ThreatGraph] Error building recommendations:', error.message);
      return [];
    }
  }

  parseTechniqueEntry(entry) {
    try {
      if (typeof entry !== 'string') return null;

      const idMatch = entry.match(/(T\d{4}(?:\.\d{3})?)/i);
      if (!idMatch) return null;

      const parts = entry.split(' - ');
      const id = idMatch[1].toUpperCase();
      const name = parts[1] || parts[0].replace(id, '').trim() || 'Unknown Technique';

      return {
        id,
        name,
        description: entry
      };
    } catch (error) {
      logger.error('[ThreatGraph] Error parsing technique entry:', error.message);
      return null;
    }
  }

  getSeverityLabel(score) {
    if (!score || isNaN(score)) return 'low';
    if (score >= 9.0) return 'critical';
    if (score >= 7.0) return 'high';
    if (score >= 4.0) return 'medium';
    return 'low';
  }

  mergeSeverity(existing, incoming) {
    const order = ['low', 'medium', 'high', 'critical'];
    return order[Math.max(order.indexOf(existing), order.indexOf(incoming))] || existing;
  }

  getRiskLevel(count) {
    if (count >= 10) return 'critical';
    if (count >= 6) return 'high';
    if (count >= 3) return 'medium';
    return 'low';
  }

  resolveCountryName(code) {
    const dictionary = {
      US: 'United States',
      IT: 'Italy',
      GB: 'United Kingdom',
      FR: 'France',
      DE: 'Germany',
      RU: 'Russia',
      CN: 'China',
      JP: 'Japan',
      IN: 'India',
      BR: 'Brazil',
      ES: 'Spain',
      NL: 'Netherlands',
      PL: 'Poland'
    };
    return dictionary[code] || code;
  }

  buildSourceMetadata(cves) {
    try {
      const summary = {};

      if (!Array.isArray(cves)) {
        cves = [];
      }

      cves.forEach(cve => {
        if (!cve || typeof cve !== 'object') return;

        const sourceLabel = (cve.source || 'Unknown').toUpperCase();
        if (!summary[sourceLabel]) {
          summary[sourceLabel] = {
            name: sourceLabel,
            count: 0,
            status: 'ONLINE',
            notes: new Set()
          };
        }
        const entry = summary[sourceLabel];
        entry.count += 1;
        const sourceValue = cve.source || '';
        if (/cooldown/i.test(sourceValue)) {
          entry.status = 'COOLDOWN';
        }
        if (/mock|fallback/i.test(sourceValue)) {
          entry.status = 'OFFLINE';
        }
        if (/cached/i.test(sourceValue)) {
          entry.notes.add('Cached');
        }
        if (/fallback/i.test(sourceValue)) {
          entry.notes.add('Fallback data');
        }
      });

      return {
        sources: Object.values(summary).map(item => ({
          name: item.name,
          status: item.status,
          count: item.count,
          notes: Array.from(item.notes)
        }))
      };
    } catch (error) {
      logger.error('[ThreatGraph] Error building source metadata:', error.message);
      return { sources: [] };
    }
  }

  getActorCategory(actor) {
    try {
      const motivation = (actor.primary_motivation || actor.motivation || '').toLowerCase();
      if (/espionage|nation|state|government/.test(motivation)) {
        return 'Nation-State';
      }
      if (/financial/.test(motivation)) {
        return 'Financial Crime';
      }
      if (/hacktivist|activist/.test(motivation)) {
        return 'Hacktivist';
      }
      if (/criminal|ransom/.test(motivation)) {
        return 'Organized Crime';
      }
      return 'Unclassified';
    } catch (error) {
      return 'Unclassified';
    }
  }
}

module.exports = ThreatGraphService;
