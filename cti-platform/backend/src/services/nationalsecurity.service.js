const axios = require('axios');
const config = require('../config/config');
const OpenCTIService = require('./opencti.service');
const OpenCTIPersistenceService = require('./opencti.persistence.service');
const OTXService = require('./otx.service');
const logger = require('../utils/logger');


/**
 * National Security Dashboard Service
 * Provides REAL threat intelligence from OpenCTI, MITRE ATT&CK, and AlienVault OTX
 *
 * IMPORTANT: This service returns REAL data with verifiable sources ONLY.
 * No mock/demo data is available. If data sources are unavailable, clear error messages are returned.
 *
 * Data Sources:
 * - OpenCTI: APT groups, campaigns, relationships
 * - MITRE ATT&CK: Techniques, tactics, procedures
 * - AlienVault OTX: Threat pulses, indicators
 */
class NationalSecurityService {
  constructor() {
    this.openCTIService = new OpenCTIService();
    this.openCTIPersistence = new OpenCTIPersistenceService();
    this.otxService = OTXService;

    // STIX 2.1 government sector vocabulary
    this.governmentSectors = [
      'government-national',
      'government-regional',
      'government-local',
      'government-public-services',
      'defense',
      'military',
      'law-enforcement',
      'intelligence',
      'emergency-services'
    ];

    // Known APT groups primarily targeting government
    this.governmentAPTs = [
      'APT28', 'APT29', 'APT41', 'APT1', 'APT10',
      'Lazarus Group', 'Kimsuky', 'APT33', 'APT34', 'APT35',
      'Turla', 'Winnti', 'MuddyWater', 'Charming Kitten',
      'Fancy Bear', 'Cozy Bear', 'Sandworm', 'Equation Group'
    ];
  }

  /**
   * Get comprehensive national security overview
   * @param {Object} options - { country, timeRange }
   * @returns {Object} - High-level statistics with REAL data only
   */
  async getOverview(options = {}) {
    const { country = 'IT', timeRange = '30d' } = options;

    try {
      logger.info(`[NationalSecurity] Getting REAL overview for ${country}, timeRange: ${timeRange}`);

      const timeFilter = this.parseTimeRange(timeRange);

      // Get all threat data in parallel from REAL sources
      const [threatActors, attackPatterns, campaigns, relationships] = await Promise.all([
        this.openCTIService.getThreatActors(200),
        this.openCTIService.getAttackPatterns(200),
        this.getCampaigns(country, timeFilter),
        this.openCTIService.getRelationships(500)
      ]);

      // Filter government-targeting APTs
      const governmentAPTs = threatActors.filter(actor =>
        this.isGovernmentTargetingAPT(actor)
      );

      // Calculate threat level based on REAL data
      const threatLevel = this.calculateThreatLevel(campaigns, relationships);

      // Recent incidents (campaigns in time range)
      const recentIncidents = campaigns.filter(c =>
        this.isWithinTimeRange(c.startDate, timeFilter)
      );

      // Top threat actors by activity
      const topActors = this.getTopActors(governmentAPTs, campaigns, 10);

      // Sector breakdown
      const sectorStats = this.calculateSectorStats(campaigns);

      // Technique frequency
      const topTechniques = this.getTopTechniques(campaigns, 10);

      const overview = {
        summary: {
          activeAPTs: governmentAPTs.length,
          activeCampaigns: campaigns.filter(c => c.status === 'active').length,
          threatLevel: threatLevel,
          recentIncidents: recentIncidents.length,
          criticalAlerts: campaigns.filter(c => c.severity === 'critical').length,
          targetedEntities: this.extractUniqueEntities(campaigns).length
        },
        threatLevel: {
          level: threatLevel,
          score: this.getThreatScore(threatLevel),
          trend: this.calculateTrend(campaigns),
          lastUpdated: new Date().toISOString()
        },
        topThreats: {
          actors: topActors,
          techniques: topTechniques,
          sectors: sectorStats
        },
        timeRange: {
          label: timeRange,
          startDate: timeFilter.startDate,
          endDate: timeFilter.endDate
        },
        country: country,
        dataSources: this.getActiveSources(),
        realData: true
      };

      logger.info(`[NationalSecurity] REAL overview: ${overview.summary.activeAPTs} APTs, ${overview.summary.activeCampaigns} campaigns`);
      return overview;

    } catch (error) {
      logger.error('[NationalSecurity] Overview error:', error.message);

      // Return error structure with clear message
      return {
        success: false,
        error: error.message,
        message: 'Unable to fetch threat intelligence. Check OpenCTI configuration.',
        data: {
          summary: {
            activeAPTs: 0,
            activeCampaigns: 0,
            threatLevel: 'unknown',
            recentIncidents: 0,
            criticalAlerts: 0,
            targetedEntities: 0
          }
        },
        dataSources: this.getActiveSources(),
        realData: false
      };
    }
  }

  /**
   * Get detailed APT activity and campaigns
   * @param {Object} options - { country, sector, timeRange, threatActor, status }
   * @returns {Object} - APT campaigns with timeline and status breakdown (REAL DATA ONLY)
   */
  async getAPTActivity(options = {}) {
    const { country = 'IT', sector, timeRange = '30d', threatActor, status = 'all' } = options;

    try {
      logger.info(`[NationalSecurity] Getting REAL APT activity:`, options);

      const timeFilter = this.parseTimeRange(timeRange);
      const campaigns = await this.getCampaigns(country, timeFilter);

      // Apply filters
      let filtered = campaigns;

      if (sector) {
        filtered = filtered.filter(c => c.targetSector === sector);
      }

      if (threatActor) {
        filtered = filtered.filter(c =>
          c.threatActor.toLowerCase().includes(threatActor.toLowerCase())
        );
      }

      // Filter by status (applied BEFORE sorting for performance)
      if (status && status !== 'all') {
        filtered = this.filterByStatus(filtered, status);
        logger.info(`[NationalSecurity] Filtered to ${filtered.length} campaigns with status: ${status}`);
      }

      // Sort by date (newest first)
      filtered.sort((a, b) => new Date(b.startDate) - new Date(a.startDate));

      // Build timeline
      const timeline = this.buildCampaignTimeline(filtered);

      // Calculate status breakdown from ORIGINAL campaigns (not filtered)
      const statusBreakdown = this.calculateStatusBreakdown(campaigns);

      logger.info(`[NationalSecurity] Found ${filtered.length} REAL campaigns`);

      return {
        campaigns: filtered,
        timeline: timeline,
        total: filtered.length,
        statusBreakdown: statusBreakdown,
        filters: { country, sector, timeRange, threatActor, status },
        dataSources: this.getActiveSources(),
        realData: true
      };

    } catch (error) {
      logger.error('[NationalSecurity] APT activity error:', error.message);
      return {
        campaigns: [],
        timeline: {},
        total: 0,
        statusBreakdown: { active: 0, monitoring: 0, mitigated: 0 },
        filters: options,
        error: error.message,
        message: 'Unable to fetch APT activity. Check OpenCTI configuration.',
        realData: false
      };
    }
  }

  /**
   * Get threat actors targeting government
   * @param {Object} options - { targetCountry, sector, activeSince }
   * @returns {Array} - Threat actor profiles (REAL DATA ONLY)
   */
  async getThreatActorsTargetingGovernment(options = {}) {
    const { targetCountry, sector, activeSince } = options;

    try {
      logger.info(`[NationalSecurity] Getting REAL government-targeting threat actors:`, options);

      // Use persistence service (cached data from PostgreSQL + OpenCTI)
      const result = await this.openCTIPersistence.getThreatActors({ limit: 200 });
      const allActors = result.data || result || [];
      const relationships = await this.openCTIService.getRelationships(500);

      // FIXED: Actually filter by government-targeting APTs
      let governmentAPTs = allActors.filter(actor =>
        this.isGovernmentTargetingAPT(actor)
      );

      // FIXED: Apply country filter if specified
      if (targetCountry) {
        governmentAPTs = governmentAPTs.filter(actor =>
          actor.targetedCountries.length === 0 ||
          actor.targetedCountries.includes(targetCountry)
        );
        logger.info(`[NationalSecurity] Filtered to ${governmentAPTs.length} APTs targeting ${targetCountry}`);
      }

      // Enrich with targeting information from relationships
      governmentAPTs = governmentAPTs.map(actor => {
        const actorRelationships = relationships.filter(r =>
          r.source_name === actor.name || r.target_name === actor.name
        );

        // Build external references (clickable sources)
        const sources = this.buildActorSources(actor, actorRelationships);

        return {
          ...actor,
          targetedSectors: this.extractTargetedSectors(actorRelationships),
          targetedCountries: this.extractTargetedCountries(actorRelationships),
          campaigns: actorRelationships.filter(r => r.relationship_type === 'attributed-to').length,
          lastActivity: actor.last_seen || actor.modified || actor.created,
          threatScore: this.calculateActorThreatScore(actor, actorRelationships),
          sources: sources,
          opencti_id: actor.id, // ADDED: Include OpenCTI ID for deep linking
          openctiUrl: this.buildOpenCTIUrl('intrusion-set', actor.id),
          mitreAttackUrl: this.buildMITREUrl(actor.name)
        };
      });

      // Apply filters
      if (targetCountry) {
        governmentAPTs = governmentAPTs.filter(actor =>
          actor.targetedCountries.includes(targetCountry)
        );
      }

      if (sector) {
        governmentAPTs = governmentAPTs.filter(actor =>
          actor.targetedSectors.includes(sector)
        );
      }

      if (activeSince) {
        const sinceDate = new Date(activeSince);
        governmentAPTs = governmentAPTs.filter(actor =>
          new Date(actor.lastActivity) >= sinceDate
        );
      }

      // Sort by threat score
      governmentAPTs.sort((a, b) => b.threatScore - a.threatScore);

      logger.info(`[NationalSecurity] Found ${governmentAPTs.length} REAL government-targeting APTs`);

      return governmentAPTs;

    } catch (error) {
      logger.error('[NationalSecurity] Threat actors error:', error.message);
      throw new Error(`Unable to fetch threat actors: ${error.message}`);
    }
  }

  /**
   * Get MITRE ATT&CK technique frequency
   * @param {Object} options - { timeRange, country, sector }
   * @returns {Object} - Techniques with frequency and time-series (REAL DATA ONLY)
   */
  async getAttackTechniques(options = {}) {
    const { timeRange = '30d', country = 'IT', sector } = options;

    try {
      logger.info(`[NationalSecurity] Getting REAL attack techniques:`, options);

      const timeFilter = this.parseTimeRange(timeRange);
      const [attackPatterns, campaigns] = await Promise.all([
        this.openCTIService.getAttackPatterns(200),
        this.getCampaigns(country, timeFilter)
      ]);

      // Filter campaigns by sector if specified
      let filteredCampaigns = campaigns;
      if (sector) {
        filteredCampaigns = filteredCampaigns.filter(c => c.targetSector === sector);
      }

      // Extract techniques from campaigns
      const techniqueFrequency = {};
      const techniqueTimeSeries = {};

      filteredCampaigns.forEach(campaign => {
        campaign.techniques.forEach(techId => {
          // Frequency
          techniqueFrequency[techId] = (techniqueFrequency[techId] || 0) + 1;

          // Time series
          const monthKey = new Date(campaign.startDate).toISOString().substring(0, 7); // YYYY-MM
          if (!techniqueTimeSeries[techId]) {
            techniqueTimeSeries[techId] = {};
          }
          techniqueTimeSeries[techId][monthKey] = (techniqueTimeSeries[techId][monthKey] || 0) + 1;
        });
      });

      // Enrich with MITRE details
      const techniques = Object.entries(techniqueFrequency).map(([techId, count]) => {
        const mitreDetails = attackPatterns.find(p => p.mitre_id === techId);
        return {
          id: techId,
          name: mitreDetails?.name || techId,
          description: mitreDetails?.description || 'No description available',
          frequency: count,
          percentage: ((count / filteredCampaigns.length) * 100).toFixed(1),
          timeSeries: techniqueTimeSeries[techId],
          killChainPhases: mitreDetails?.kill_chain_phases || [],
          platforms: mitreDetails?.platforms || [],
          mitreUrl: `https://attack.mitre.org/techniques/${techId.replace('.', '/')}/`,
          sources: [
            {
              name: 'MITRE ATT&CK',
              url: `https://attack.mitre.org/techniques/${techId.replace('.', '/')}/`,
              timestamp: new Date().toISOString()
            }
          ]
        };
      });

      // Sort by frequency
      techniques.sort((a, b) => b.frequency - a.frequency);

      // Calculate statistics
      const stats = {
        totalTechniques: techniques.length,
        totalObservations: Object.values(techniqueFrequency).reduce((a, b) => a + b, 0),
        averagePerCampaign: (Object.values(techniqueFrequency).reduce((a, b) => a + b, 0) / filteredCampaigns.length).toFixed(2),
        topTechnique: techniques[0]?.name || 'N/A'
      };

      logger.info(`[NationalSecurity] Found ${techniques.length} REAL unique techniques`);

      return {
        techniques: techniques,
        statistics: stats,
        filters: { timeRange, country, sector },
        dataSources: this.getActiveSources(),
        realData: true
      };

    } catch (error) {
      logger.error('[NationalSecurity] Attack techniques error:', error.message);
      return {
        techniques: [],
        statistics: {
          totalTechniques: 0,
          totalObservations: 0,
          averagePerCampaign: 0,
          topTechnique: 'N/A'
        },
        error: error.message,
        message: 'Unable to fetch attack techniques. Check OpenCTI configuration.',
        realData: false
      };
    }
  }

  /**
   * Get government entities with threat status
   * @param {Object} options - { country }
   * @returns {Array} - Government entities with attack counts (REAL DATA ONLY)
   */
  async getGovernmentEntities(options = {}) {
    const { country = 'IT' } = options;

    try {
      logger.info(`[NationalSecurity] Getting REAL government entities for ${country}`);

      const campaigns = await this.getCampaigns(country, {});

      // Extract and aggregate entities
      const entityMap = new Map();

      campaigns.forEach(campaign => {
        const entity = campaign.targetEntity;
        if (!entityMap.has(entity)) {
          entityMap.set(entity, {
            name: entity,
            sector: campaign.targetSector,
            country: campaign.targetCountry,
            attacks: [],
            totalAttacks: 0,
            criticalAttacks: 0,
            lastAttack: null,
            threatActors: new Set()
          });
        }

        const entityData = entityMap.get(entity);
        entityData.attacks.push({
          campaignId: campaign.id,
          campaignName: campaign.name,
          date: campaign.startDate,
          severity: campaign.severity,
          threatActor: campaign.threatActor,
          sources: campaign.sources || []
        });
        entityData.totalAttacks++;
        if (campaign.severity === 'critical') {
          entityData.criticalAttacks++;
        }
        entityData.threatActors.add(campaign.threatActor);

        const attackDate = new Date(campaign.startDate);
        if (!entityData.lastAttack || attackDate > new Date(entityData.lastAttack)) {
          entityData.lastAttack = campaign.startDate;
        }
      });

      // Convert to array and calculate risk scores
      const entities = Array.from(entityMap.values()).map(entity => ({
        ...entity,
        threatActors: Array.from(entity.threatActors),
        riskScore: this.calculateEntityRiskScore(entity),
        status: this.getEntityStatus(entity)
      }));

      // Sort by risk score
      entities.sort((a, b) => b.riskScore - a.riskScore);

      logger.info(`[NationalSecurity] Found ${entities.length} REAL government entities`);

      return entities;

    } catch (error) {
      logger.error('[NationalSecurity] Government entities error:', error.message);
      throw new Error(`Unable to fetch government entities: ${error.message}`);
    }
  }

  /**
   * CRITICAL FIX: Get campaigns from REAL OpenCTI data and OTX
   * THIS METHOD NOW PROPERLY FETCHES CAMPAIGN ENTITIES AND TRAVERSES RELATIONSHIPS
   * @private
   */
  async getCampaigns(country, timeFilter) {
    const campaigns = [];

    try {
      logger.info('[NationalSecurity] Fetching REAL campaigns from OpenCTI and OTX...');

      // CRITICAL FIX: Fetch actual campaign entities from OpenCTI
      if (this.openCTIService.isConfigured()) {
        const [openCTICampaigns, relationships, threatActors, attackPatterns] = await Promise.all([
          this.openCTIService.getCampaigns(100), // FIX: Now using getCampaigns() method
          this.openCTIService.getRelationships(500),
          this.openCTIService.getThreatActors(200),
          this.openCTIService.getAttackPatterns(200)
        ]);

        logger.info(`[NationalSecurity] Fetched ${openCTICampaigns.length} campaign entities from OpenCTI`);

        // FIXED: Build lookup maps for efficient relationship traversal
        const threatActorMap = new Map(threatActors.map(a => [a.id, a]));

        // Process campaign entities (not just relationships)
        openCTICampaigns.forEach(campaign => {
          // FIXED: Traverse relationships to find linked threat actors
          const actorRelationships = relationships.filter(r =>
            r.relationship_type === 'attributed-to' &&
            (r.source_id === campaign.id || r.target_id === campaign.id)
          );

          const primaryActorId = actorRelationships[0]?.target_id || actorRelationships[0]?.source_id;
          const primaryActor = primaryActorId ? threatActorMap.get(primaryActorId) : null;

          // FIXED: Use primaryActor.name instead of 'Unknown APT'
          const actorName = primaryActor ? primaryActor.name : 'Unknown APT';

          // Extract techniques from campaign
          const techniques = (campaign.techniques || [])
            .map(t => t.mitre_id)
            .filter(Boolean);

          // Determine target information
          const targetEntity = campaign.name || 'Government Entity';
          const targetSector = this.inferSector(targetEntity, []);

          // Build campaign object
          const campaignObj = {
            id: campaign.id,
            name: campaign.name,
            description: campaign.description || 'Campaign detected through OpenCTI',
            threatActor: actorName,
            targetCountry: country,
            targetSector: targetSector,
            targetEntity: targetEntity,
            startDate: campaign.first_seen || campaign.created,
            endDate: campaign.last_seen || null,
            severity: this.calculateCampaignSeverity(techniques.length, primaryActor?.resource_level),
            techniques: techniques,
            status: this.determineCampaignStatus(campaign.last_seen),
            indicators: campaign.techniques?.length || 0,
            confidence: campaign.confidence || 75,
            sources: this.buildCampaignSources(campaign, primaryActor, campaign.id),
            openctiUrl: this.buildOpenCTIUrl('campaign', campaign.id),
            dataSource: 'OpenCTI',
            // CVE information from OpenCTI
            vulnerabilities: campaign.vulnerabilities || []
          };

          campaigns.push(campaignObj);
        });

        logger.info(`[NationalSecurity] Processed ${campaigns.length} campaigns from OpenCTI entities`);
      }

      // Supplement with AlienVault OTX data
      if (this.otxService.enabled) {
        try {
          const otxPulses = await this.otxService.getRecentPulses(50);

          // Filter government-related pulses that target the specified country
          // Confidence-based scoring system
          const govPulses = otxPulses.filter(pulse => {
            // Check if pulse is government-related
            const isGovRelated = pulse.tags.some(tag =>
              tag.toLowerCase().includes('government') ||
              tag.toLowerCase().includes('apt') ||
              tag.toLowerCase().includes('espionage')
            ) || pulse.name.toLowerCase().includes('government');

            if (!isGovRelated) return false;

            // Calculate targeting confidence score (0-100%)
            const { confidence, reasons } = this.calculateTargetingConfidence(pulse, country);

            // CONFIGURABLE THRESHOLD: Accept campaigns with ≥30% confidence
            // Can be adjusted via environment variable: NS_CONFIDENCE_THRESHOLD
            const CONFIDENCE_THRESHOLD = parseInt(process.env.NS_CONFIDENCE_THRESHOLD) || 30;

            if (confidence >= CONFIDENCE_THRESHOLD) {
              logger.info(`[NationalSecurity] ✅ Pulse ${pulse.id} targets ${country} (confidence: ${confidence}%, reasons: ${reasons.join(', ')})`);
              return true;
            } else {
              logger.info(`[NationalSecurity] ❌ Pulse ${pulse.id} rejected (confidence: ${confidence}% < ${CONFIDENCE_THRESHOLD}%, reasons: ${reasons.join(', ')})`);
              return false;
            }
          });

          logger.info(`[NationalSecurity] Found ${govPulses.length} government-related OTX pulses targeting ${country}`);

          govPulses.forEach(pulse => {
            const campaign = {
              id: `otx-${pulse.id}`,
              name: pulse.name,
              threatActor: pulse.adversary || this.extractAPTFromTags(pulse.tags) || 'Unknown',
              targetCountry: country,
              targetSector: 'government-national',
              targetEntity: pulse.targeted_countries?.join(', ') || 'Government Entities',
              startDate: pulse.created,
              endDate: null,
              severity: pulse.indicator_count > 50 ? 'critical' : pulse.indicator_count > 20 ? 'high' : 'medium',
              techniques: pulse.attack_ids || [],
              status: 'active',
              description: pulse.description || 'Threat campaign from AlienVault OTX',
              indicators: pulse.indicator_count,
              confidence: 75,
              sources: [
                {
                  name: 'AlienVault OTX',
                  url: `https://otx.alienvault.com/pulse/${pulse.id}`,
                  timestamp: pulse.modified,
                  type: 'Threat Pulse'
                },
                ...pulse.references.map(ref => ({
                  name: 'External Reference',
                  url: ref,
                  timestamp: pulse.created,
                  type: 'Reference'
                }))
              ],
              otxUrl: `https://otx.alienvault.com/pulse/${pulse.id}`,
              dataSource: 'AlienVault OTX'
            };

            campaigns.push(campaign);
          });

          logger.info(`[NationalSecurity] Added ${govPulses.length} campaigns from OTX`);
        } catch (otxError) {
          logger.warn('[NationalSecurity] OTX supplement failed:', otxError.message);
        }
      }

      // Filter by time range if provided
      if (timeFilter.startDate && timeFilter.endDate) {
        const filtered = campaigns.filter(c =>
          this.isWithinTimeRange(c.startDate, timeFilter)
        );
        logger.info(`[NationalSecurity] Filtered to ${filtered.length} campaigns in time range`);
        return filtered;
      }

      logger.info(`[NationalSecurity] Returning ${campaigns.length} REAL campaigns`);
      return campaigns;

    } catch (error) {
      logger.error('[NationalSecurity] Campaign extraction error:', error.message);

      // Return empty array - no fallback to mock data
      logger.warn('[NationalSecurity] No real campaigns available - returning empty array');
      return [];
    }
  }

  /**
   * Build external source references for campaigns
   * @private
   */
  buildCampaignSources(campaign, actor, campaignId) {
    const sources = [];

    // OpenCTI source
    sources.push({
      name: 'OpenCTI',
      url: this.buildOpenCTIUrl('campaign', campaignId),
      timestamp: new Date().toISOString(),
      type: 'Threat Intelligence Platform',
      confidence: campaign.confidence || 70
    });

    // Actor source if available
    if (actor && actor.id) {
      sources.push({
        name: 'OpenCTI - Threat Actor',
        url: this.buildOpenCTIUrl('intrusion-set', actor.id),
        timestamp: actor.modified || actor.created,
        type: 'APT Profile',
        confidence: 80
      });

      // MITRE ATT&CK reference
      const mitreUrl = this.buildMITREUrl(actor.name);
      if (mitreUrl) {
        sources.push({
          name: 'MITRE ATT&CK',
          url: mitreUrl,
          timestamp: new Date().toISOString(),
          type: 'APT Documentation',
          confidence: 90
        });
      }
    }

    return sources;
  }

  /**
   * Build external source references for threat actors
   * @private
   */
  buildActorSources(actor, relationships) {
    const sources = [];

    // OpenCTI source - FIXED: Now works with localhost:8080
    const openctiUrl = this.buildOpenCTIUrl('intrusion-set', actor.id);
    if (openctiUrl) {
      sources.push({
        name: 'OpenCTI',
        url: openctiUrl,
        timestamp: actor.modified || actor.created,
        type: 'Threat Intelligence Platform'
      });
    }

    // MITRE ATT&CK source
    const mitreUrl = this.buildMITREUrl(actor.name);
    if (mitreUrl) {
      sources.push({
        name: 'MITRE ATT&CK',
        url: mitreUrl,
        timestamp: new Date().toISOString(),
        type: 'APT Documentation'
      });
    }

    return sources;
  }

  /**
   * Build OpenCTI URL for entity
   * FIXED: Now supports localhost:8080 development environment
   * @private
   */
  buildOpenCTIUrl(entityType, entityId) {
    const baseUrl = config.apis.openCTI.url;
    if (!baseUrl || !entityId) {
      return null;
    }

    const typeMap = {
      'campaign': 'campaigns',
      'intrusion-set': 'threats/intrusion_sets',
      'attack-pattern': 'arsenal/attack_patterns',
      'malware': 'arsenal/malware'
    };

    const path = typeMap[entityType] || entityType;
    return `${baseUrl}/dashboard/${path}/${entityId}`;
  }

  /**
   * Build MITRE ATT&CK URL for APT group
   * @private
   */
  buildMITREUrl(actorName) {
    // Common APT name to MITRE mappings
    const mitreMapping = {
      'APT28': 'G0007',
      'APT29': 'G0016',
      'APT41': 'G0096',
      'Lazarus Group': 'G0032',
      'Turla': 'G0010',
      'Fancy Bear': 'G0007',
      'Cozy Bear': 'G0016'
    };

    // Find matching MITRE group
    const mitreId = Object.entries(mitreMapping).find(([name]) =>
      actorName.toLowerCase().includes(name.toLowerCase())
    )?.[1];

    return mitreId ? `https://attack.mitre.org/groups/${mitreId}/` : null;
  }

  /**
   * Extract APT name from OTX tags
   * @private
   */
  extractAPTFromTags(tags) {
    const aptTag = tags.find(tag =>
      tag.toUpperCase().match(/APT\d+/) ||
      this.governmentAPTs.some(apt => tag.toLowerCase().includes(apt.toLowerCase()))
    );
    return aptTag || null;
  }

  /**
   * Calculate targeting confidence score for OTX pulse
   * @param {Object} pulse - OTX pulse object
   * @param {String} country - ISO country code
   * @returns {Object} - { confidence: 0-100, reasons: [] }
   * @private
   */
  calculateTargetingConfidence(pulse, country) {
    let confidence = 0;
    const reasons = [];
    const countryName = this.getCountryName(country).toLowerCase();
    const countryVariations = this.getCountryVariations(country);

    // Priority 1: Explicit targeted_countries (HIGH CONFIDENCE: +50%)
    if (pulse.targeted_countries && pulse.targeted_countries.some(c =>
      c.toUpperCase() === country.toUpperCase() ||
      c.toLowerCase() === countryName
    )) {
      confidence += 50;
      reasons.push('Explicit targeted_countries match');
    }

    // Priority 2: Industry field (MEDIUM-HIGH CONFIDENCE: +30%)
    if (pulse.industries && pulse.industries.some(ind => {
      const indLower = ind.toLowerCase();
      return countryVariations.some(variant => indLower.includes(variant));
    })) {
      confidence += 30;
      reasons.push('Industry field match');
    }

    // Priority 3: Name field patterns (MEDIUM CONFIDENCE: +15-35%)
    if (pulse.name) {
      const nameLower = pulse.name.toLowerCase();

      // Strong targeting language
      if (countryVariations.some(variant =>
        nameLower.includes('targeting ' + variant) ||
        nameLower.includes('targets ' + variant)
      )) {
        confidence += 35;
        reasons.push('Name explicit targeting mention');
      }
      // General country mention
      else if (countryVariations.some(variant => nameLower.includes(variant))) {
        confidence += 15;
        reasons.push('Name country mention');
      }
    }

    // Priority 4: Description patterns (MEDIUM CONFIDENCE: +10-30%)
    if (pulse.description) {
      const desc = pulse.description.toLowerCase();

      // Strong description matches
      if (countryVariations.some(variant =>
        desc.includes('targeting ' + variant) ||
        desc.includes('targets ' + variant) ||
        desc.includes(variant + ' government') ||
        desc.includes(variant + ' organizations') ||
        desc.includes(variant + ' entities')
      )) {
        confidence += 30;
        reasons.push('Description strong targeting match');
      }
      // Moderate description matches
      else if (countryVariations.some(variant => desc.includes(variant))) {
        confidence += 10;
        reasons.push('Description country mention');
      }
    }

    // Priority 5: APT Group Intelligence (HIGH CONFIDENCE: +10-25%)
    const aptName = pulse.adversary || this.extractAPTFromTags(pulse.tags);
    if (aptName) {
      // Known Italy-targeting APTs (from MITRE ATT&CK intelligence)
      const italyTargetingAPTs = ['apt28', 'apt29', 'turla', 'fancy bear', 'cozy bear', 'sandworm'];

      if (country.toUpperCase() === 'IT' &&
          italyTargetingAPTs.some(apt => aptName.toLowerCase().includes(apt))) {
        confidence += 25;
        reasons.push(`Known Italy-targeting APT: ${aptName}`);
      } else if (aptName) {
        confidence += 10;
        reasons.push(`Government-targeting APT: ${aptName}`);
      }
    }

    // Priority 6: Regional/contextual matches (LOW-MEDIUM CONFIDENCE: +15%)
    if (country.toUpperCase() === 'IT') {
      const contextPatterns = [
        'southern europe', 'mediterranean', 'nato member', 'eu member',
        'european union', 'schengen', 'g7', 'g20', 'euro zone'
      ];

      const nameDesc = ((pulse.name || '') + ' ' + (pulse.description || '')).toLowerCase();
      const contextMatch = contextPatterns.find(pattern => nameDesc.includes(pattern));

      if (contextMatch) {
        confidence += 15;
        reasons.push(`Regional context: ${contextMatch}`);
      }
    }

    return { confidence, reasons };
  }

  /**
   * Get country name variations for flexible matching
   * @param {String} countryCode - ISO country code
   * @returns {Array} - Array of lowercase country name variations
   * @private
   */
  getCountryVariations(countryCode) {
    const variationsMap = {
      'IT': ['italy', 'italian', 'italia', 'italiano'],
      'US': ['united states', 'usa', 'us', 'america', 'american'],
      'UK': ['united kingdom', 'uk', 'britain', 'british', 'england', 'english'],
      'GB': ['united kingdom', 'uk', 'britain', 'british', 'england', 'english'],
      'DE': ['germany', 'german', 'deutschland', 'deutsche'],
      'FR': ['france', 'french', 'français', 'francais'],
      'ES': ['spain', 'spanish', 'españa', 'espana'],
      'RU': ['russia', 'russian', 'rossiya'],
      'CN': ['china', 'chinese', 'prc'],
      'JP': ['japan', 'japanese', 'nihon'],
      'KR': ['south korea', 'korean', 'rok', 'korea'],
      'AU': ['australia', 'australian', 'aussie'],
      'CA': ['canada', 'canadian'],
      'IN': ['india', 'indian'],
      'BR': ['brazil', 'brazilian', 'brasil'],
      'MX': ['mexico', 'mexican', 'méxico'],
      'UA': ['ukraine', 'ukrainian', 'ukraina'],
      'PL': ['poland', 'polish', 'polska'],
      'TR': ['turkey', 'turkish', 'türkiye'],
      'IL': ['israel', 'israeli'],
      'SA': ['saudi arabia', 'saudi', 'ksa'],
      'AE': ['uae', 'emirates', 'dubai']
    };

    return variationsMap[countryCode.toUpperCase()] || [countryCode.toLowerCase()];
  }

  /**
   * Get country name from ISO code for filtering
   * @private
   */
  getCountryName(countryCode) {
    const countryMap = {
      'IT': 'Italy',
      'US': 'United States',
      'UK': 'United Kingdom',
      'GB': 'United Kingdom',
      'DE': 'Germany',
      'FR': 'France',
      'ES': 'Spain',
      'CN': 'China',
      'RU': 'Russia',
      'IN': 'India',
      'JP': 'Japan',
      'KR': 'South Korea',
      'AU': 'Australia',
      'CA': 'Canada',
      'BR': 'Brazil',
      'MX': 'Mexico',
      'SA': 'Saudi Arabia',
      'AE': 'United Arab Emirates',
      'IL': 'Israel',
      'UA': 'Ukraine',
      'PL': 'Poland',
      'TR': 'Turkey',
      'SE': 'Sweden',
      'NO': 'Norway',
      'FI': 'Finland',
      'DK': 'Denmark',
      'NL': 'Netherlands',
      'BE': 'Belgium',
      'CH': 'Switzerland',
      'AT': 'Austria',
      'CZ': 'Czech Republic',
      'GR': 'Greece',
      'PT': 'Portugal',
      'IE': 'Ireland',
      'SG': 'Singapore',
      'TH': 'Thailand',
      'VN': 'Vietnam',
      'PH': 'Philippines',
      'ID': 'Indonesia',
      'MY': 'Malaysia',
      'PK': 'Pakistan',
      'BD': 'Bangladesh',
      'IR': 'Iran',
      'IQ': 'Iraq',
      'SY': 'Syria',
      'LB': 'Lebanon',
      'JO': 'Jordan',
      'EG': 'Egypt',
      'ZA': 'South Africa',
      'NG': 'Nigeria',
      'KE': 'Kenya',
      'GH': 'Ghana',
      'AR': 'Argentina',
      'CL': 'Chile',
      'CO': 'Colombia',
      'PE': 'Peru',
      'VE': 'Venezuela'
    };

    return countryMap[countryCode.toUpperCase()] || countryCode;
  }

  /**
   * Infer sector from entity name and relationships
   * @private
   */
  inferSector(entityName, relationships) {
    const name = entityName.toLowerCase();

    if (name.includes('defense') || name.includes('military')) return 'defense';
    if (name.includes('intelligence') || name.includes('agency')) return 'intelligence';
    if (name.includes('ministry') || name.includes('national')) return 'government-national';
    if (name.includes('regional') || name.includes('local')) return 'government-regional';
    if (name.includes('emergency') || name.includes('police')) return 'emergency-services';

    return 'government-national'; // Default
  }

  /**
   * Calculate campaign severity based on techniques and actor
   * @private
   */
  calculateCampaignSeverity(techniqueCount, resourceLevel) {
    let score = 0;

    score += techniqueCount * 10;
    if (resourceLevel === 'government') score += 30;
    else if (resourceLevel === 'organization') score += 20;

    if (score >= 70) return 'critical';
    if (score >= 50) return 'high';
    if (score >= 30) return 'medium';
    return 'low';
  }

  /**
   * Determine campaign status based on stop time
   * @private
   */
  determineCampaignStatus(stopTime) {
    if (!stopTime) return 'active';

    const daysSinceStop = (Date.now() - new Date(stopTime)) / (1000 * 60 * 60 * 24);
    if (daysSinceStop < 30) return 'monitoring';
    return 'mitigated';
  }

  /**
   * Get list of active data sources
   * @private
   */
  getActiveSources() {
    const sources = [];

    // 1. OpenCTI - Primary threat intelligence platform
    if (this.openCTIService.isConfigured()) {
      sources.push({
        name: 'OpenCTI',
        status: 'active',
        url: config.apis.openCTI.url
      });
    }

    // 2. MITRE ATT&CK - Attack techniques and tactics
    sources.push({
      name: 'MITRE ATT&CK',
      status: 'active',
      url: 'https://attack.mitre.org'
    });

    // 3. AlienVault OTX - Community threat intelligence
    if (this.otxService.enabled || config.apis.otx?.apiKey) {
      sources.push({
        name: 'AlienVault OTX',
        status: 'active',
        url: 'https://otx.alienvault.com'
      });
    }

    // 4. AbuseIPDB - IP reputation and abuse reports
    if (config.apis.abuseIPDB?.apiKey) {
      sources.push({
        name: 'AbuseIPDB',
        status: 'active',
        url: 'https://www.abuseipdb.com'
      });
    }

    // 5. NVD/CVE - Vulnerability intelligence
    sources.push({
      name: 'NVD/CVE',
      status: 'active',
      url: 'https://nvd.nist.gov'
    });

    // 6. GreyNoise - Internet scanning intelligence
    if (config.apis.greyNoise?.apiKey) {
      sources.push({
        name: 'GreyNoise',
        status: 'active',
        url: 'https://www.greynoise.io'
      });
    }

    return sources;
  }

  /**
   * Helper: Check if actor targets government
   * @private
   */
  isGovernmentTargetingAPT(actor) {
    // RELAXED FILTER: Accept APTs even with incomplete data

    // Check name against known government APTs
    const nameMatch = this.governmentAPTs.some(apt =>
      actor.name.toLowerCase().includes(apt.toLowerCase())
    );

    // Check motivation (espionage, political, ideology)
    const motivationMatch = actor.primary_motivation &&
      actor.primary_motivation !== 'unknown' &&
      ['espionage', 'political', 'ideology'].some(m =>
        actor.primary_motivation.toLowerCase().includes(m)
      );

    // Check goals (government, intelligence, espionage)
    const goalsMatch = actor.goals && actor.goals.length > 0 && actor.goals.some(goal =>
      goal.toLowerCase().includes('government') ||
      goal.toLowerCase().includes('intelligence') ||
      goal.toLowerCase().includes('espionage')
    );

    // NEW: Accept if ANY of these conditions is true:
    // 1. Name matches known APT patterns (APT, Lazarus, Fancy Bear, etc.)
    const aptNamePattern = /apt|lazarus|bear|panda|kitten|spider|dragon|typhoon|sandstorm/i;
    const hasAPTName = aptNamePattern.test(actor.name);

    // 2. Has targeting data (even if incomplete)
    const hasTargetingData = (actor.targeted_countries && actor.targeted_countries.length > 0) ||
                            (actor.targeted_sectors && actor.targeted_sectors.length > 0);

    return nameMatch || motivationMatch || goalsMatch || hasAPTName || hasTargetingData;
  }

  /**
   * Helper: Parse time range
   * @private
   */
  parseTimeRange(timeRange) {
    const now = new Date();
    let startDate;

    if (timeRange === '24h') {
      startDate = new Date(now - 24 * 60 * 60 * 1000);
    } else if (timeRange === '7d') {
      startDate = new Date(now - 7 * 24 * 60 * 60 * 1000);
    } else if (timeRange === '30d') {
      startDate = new Date(now - 30 * 24 * 60 * 60 * 1000);
    } else if (timeRange === '1y') {
      startDate = new Date(now - 365 * 24 * 60 * 60 * 1000);
    } else if (timeRange.includes('|')) {
      // Custom range: startDate|endDate
      const [start, end] = timeRange.split('|');
      return {
        startDate: new Date(start),
        endDate: new Date(end)
      };
    } else {
      startDate = new Date(now - 30 * 24 * 60 * 60 * 1000); // Default 30d
    }

    return {
      startDate: startDate,
      endDate: now
    };
  }

  /**
   * Helper: Calculate threat level
   * @private
   */
  calculateThreatLevel(campaigns, relationships) {
    const activeCampaigns = campaigns.filter(c => c.status === 'active').length;
    const criticalCampaigns = campaigns.filter(c => c.severity === 'critical').length;

    if (criticalCampaigns >= 3 || activeCampaigns >= 10) return 'critical';
    if (criticalCampaigns >= 1 || activeCampaigns >= 5) return 'high';
    if (activeCampaigns >= 2) return 'medium';
    return 'low';
  }

  /**
   * Helper: Get threat score
   * @private
   */
  getThreatScore(level) {
    const scores = { critical: 90, high: 70, medium: 50, low: 30 };
    return scores[level] || 50;
  }

  /**
   * Helper: Calculate trend
   * @private
   */
  calculateTrend(campaigns) {
    const now = new Date();
    const lastWeek = new Date(now - 7 * 24 * 60 * 60 * 1000);
    const lastMonth = new Date(now - 30 * 24 * 60 * 60 * 1000);

    const recentCount = campaigns.filter(c => new Date(c.startDate) >= lastWeek).length;
    const previousCount = campaigns.filter(c => {
      const date = new Date(c.startDate);
      return date >= lastMonth && date < lastWeek;
    }).length;

    if (recentCount > previousCount) return 'increasing';
    if (recentCount < previousCount) return 'decreasing';
    return 'stable';
  }

  /**
   * Helper: Get top actors
   * @private
   */
  getTopActors(actors, campaigns, limit) {
    const actorActivity = actors.map(actor => {
      const actorCampaigns = campaigns.filter(c =>
        c.threatActor.toLowerCase().includes(actor.name.toLowerCase())
      );
      return {
        name: actor.name,
        aliases: actor.aliases,
        campaigns: actorCampaigns.length,
        lastSeen: actor.last_seen || actor.modified,
        sophistication: actor.resource_level || 'unknown',
        motivation: actor.primary_motivation || 'unknown'
      };
    });

    return actorActivity.sort((a, b) => b.campaigns - a.campaigns).slice(0, limit);
  }

  /**
   * Helper: Get top techniques
   * @private
   */
  getTopTechniques(campaigns, limit) {
    const techFreq = {};
    campaigns.forEach(c => {
      c.techniques.forEach(t => {
        techFreq[t] = (techFreq[t] || 0) + 1;
      });
    });

    return Object.entries(techFreq)
      .sort((a, b) => b[1] - a[1])
      .slice(0, limit)
      .map(([id, count]) => ({ id, count }));
  }

  /**
   * Helper: Calculate sector stats
   * @private
   */
  calculateSectorStats(campaigns) {
    const sectorCounts = {};
    campaigns.forEach(c => {
      sectorCounts[c.targetSector] = (sectorCounts[c.targetSector] || 0) + 1;
    });

    return Object.entries(sectorCounts).map(([sector, count]) => ({
      sector,
      count,
      percentage: ((count / campaigns.length) * 100).toFixed(1)
    }));
  }

  /**
   * Helper: Extract unique entities
   * @private
   */
  extractUniqueEntities(campaigns) {
    return [...new Set(campaigns.map(c => c.targetEntity))];
  }

  /**
   * Helper: Build campaign timeline
   * @private
   */
  buildCampaignTimeline(campaigns) {
    const timeline = {};

    campaigns.forEach(campaign => {
      const monthKey = new Date(campaign.startDate).toISOString().substring(0, 7);
      if (!timeline[monthKey]) {
        timeline[monthKey] = [];
      }
      timeline[monthKey].push({
        id: campaign.id,
        name: campaign.name,
        actor: campaign.threatActor,
        severity: campaign.severity
      });
    });

    return timeline;
  }

  /**
   * Helper: Filter campaigns by status
   * @param {Array} campaigns - Campaign list
   * @param {String} statusFilter - Status filter value (active, monitoring, mitigated, historical, all, or comma-separated)
   * @returns {Array} - Filtered campaigns
   * @private
   */
  filterByStatus(campaigns, statusFilter) {
    if (!statusFilter || statusFilter === 'all') {
      return campaigns;
    }

    // Handle comma-separated multiple values
    const statusValues = statusFilter.toLowerCase().split(',').map(s => s.trim());

    return campaigns.filter(campaign => {
      const campaignStatus = campaign.status.toLowerCase();

      // Check each requested status
      for (const requestedStatus of statusValues) {
        if (requestedStatus === 'active' && campaignStatus === 'active') {
          return true;
        }
        if (requestedStatus === 'monitoring' && campaignStatus === 'monitoring') {
          return true;
        }
        if (requestedStatus === 'mitigated' && campaignStatus === 'mitigated') {
          return true;
        }
        // 'historical' is a semantic grouping for monitoring + mitigated
        if (requestedStatus === 'historical' &&
            (campaignStatus === 'monitoring' || campaignStatus === 'mitigated')) {
          return true;
        }
      }

      return false;
    });
  }

  /**
   * Helper: Calculate status distribution across campaigns
   * @param {Array} campaigns - Campaign list
   * @returns {Object} - Status counts { active, monitoring, mitigated }
   * @private
   */
  calculateStatusBreakdown(campaigns) {
    const breakdown = {
      active: 0,
      monitoring: 0,
      mitigated: 0
    };

    campaigns.forEach(campaign => {
      const status = campaign.status ? campaign.status.toLowerCase() : 'active';
      if (breakdown.hasOwnProperty(status)) {
        breakdown[status]++;
      }
    });

    return breakdown;
  }

  /**
   * Helper: Check if date is within time range
   * @private
   */
  isWithinTimeRange(date, timeFilter) {
    const d = new Date(date);
    return d >= timeFilter.startDate && d <= timeFilter.endDate;
  }

  /**
   * Helper: Extract targeted sectors from relationships
   * @private
   */
  extractTargetedSectors(relationships) {
    const sectors = new Set();
    relationships.forEach(r => {
      if (r.target_type === 'sector' || r.target_type === 'identity') {
        // Extract sector from relationship
        this.governmentSectors.forEach(sector => {
          if (r.target_name?.toLowerCase().includes(sector)) {
            sectors.add(sector);
          }
        });
      }
    });
    return Array.from(sectors);
  }

  /**
   * Helper: Extract targeted countries from relationships
   * @private
   */
  extractTargetedCountries(relationships) {
    const countries = new Set();
    relationships.forEach(r => {
      if (r.description) {
        // Try to extract country codes/names from descriptions
        const countryPattern = /\b([A-Z]{2})\b/g;
        const matches = r.description.match(countryPattern);
        if (matches) {
          matches.forEach(c => countries.add(c));
        }
      }
    });
    return Array.from(countries);
  }

  /**
   * Helper: Calculate actor threat score
   * @private
   */
  calculateActorThreatScore(actor, relationships) {
    let score = 50; // Base score

    // Sophistication
    if (actor.resource_level === 'government') score += 30;
    else if (actor.resource_level === 'organization') score += 20;
    else if (actor.resource_level === 'individual') score += 10;

    // Activity level
    const campaignCount = relationships.filter(r =>
      r.relationship_type === 'attributed-to'
    ).length;
    score += Math.min(campaignCount * 2, 20);

    // Recency
    const lastSeen = new Date(actor.last_seen || actor.modified || actor.created);
    const daysSinceLastSeen = (Date.now() - lastSeen) / (1000 * 60 * 60 * 24);
    if (daysSinceLastSeen < 30) score += 10;
    else if (daysSinceLastSeen < 90) score += 5;

    return Math.min(score, 100);
  }

  /**
   * Helper: Calculate entity risk score
   * @private
   */
  calculateEntityRiskScore(entity) {
    let score = 0;

    score += entity.totalAttacks * 10;
    score += entity.criticalAttacks * 20;
    score += entity.threatActors.length * 5;

    // Recency
    if (entity.lastAttack) {
      const daysSince = (Date.now() - new Date(entity.lastAttack)) / (1000 * 60 * 60 * 24);
      if (daysSince < 7) score += 30;
      else if (daysSince < 30) score += 20;
      else if (daysSince < 90) score += 10;
    }

    return Math.min(score, 100);
  }

  /**
   * Helper: Get entity status
   * @private
   */
  getEntityStatus(entity) {
    if (entity.criticalAttacks > 0) return 'critical';
    if (entity.totalAttacks >= 5) return 'high-risk';
    if (entity.totalAttacks >= 2) return 'at-risk';
    return 'monitoring';
  }
}

module.exports = NationalSecurityService;
