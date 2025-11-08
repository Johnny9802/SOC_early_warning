const cisaKEVService = require('./cisa-kev.service');
const openCTIService = require('./opencti.service');
const { vulnerabilityOps } = require('../database/postgres');
const logger = require('../utils/logger');


/**
 * KEV Intelligence Enrichment Service
 * Cross-references CISA KEV with:
 * - User's CVE database
 * - OpenCTI threat intelligence (APT groups, malware)
 * - National security data
 */
class KEVIntelligenceService {
  /**
   * Enhanced cross-reference with full threat intelligence
   * @param {string} cveId - CVE identifier
   * @returns {Promise<Object>} Enriched intelligence report
   */
  async enrichedCrossReference(cveId) {
    try {
      // 1. Check if CVE is in CISA KEV catalog
      const kevResult = await cisaKEVService.getKEVByCVE(cveId);

      if (!kevResult.found) {
        return {
          success: true,
          inKEV: false,
          found: false,
          message: `${cveId} is not in the CISA KEV catalog`
        };
      }

      // 2. Query user's database
      const dbResult = await vulnerabilityOps.findByCveId(cveId);

      // 3. Get OpenCTI threat intelligence
      let openCTIData = null;
      try {
        openCTIData = await openCTIService.getVulnerability(cveId);
      } catch (error) {
        logger.warn(`⚠️  [KEV Intel] OpenCTI lookup failed for ${cveId}:`, error.message);
      }

      // 4. Build enriched response
      const enrichedData = {
        success: true,
        inKEV: true,
        found: !!dbResult,
        cveId: cveId,

        // KEV Data
        kevData: kevResult.data,

        // Database Entry
        databaseEntry: dbResult ? {
          cve_id: dbResult.cve_id,
          imported_at: dbResult.created_at,
          source: dbResult.source || 'Unknown',
          severity: dbResult.severity,
          cvss_score: dbResult.cvss_score,
          cvss_vector: dbResult.cvss_vector,
          epss_score: dbResult.epss_score,
          status: 'Active'
        } : null,

        // Threat Intelligence
        threatIntelligence: this.buildThreatIntelligence(dbResult, openCTIData),

        // Risk Assessment
        riskAssessment: this.calculateRiskAssessment(kevResult.data, dbResult, openCTIData),

        // Timeline
        timeline: this.buildTimeline(kevResult.data, dbResult),

        // Recommendations
        recommendations: this.generateRecommendations(kevResult.data, dbResult, openCTIData)
      };

      return enrichedData;
    } catch (error) {
      logger.error(`❌ [KEV Intel] Enrichment failed for ${cveId}:`, error.message);
      throw error;
    }
  }

  /**
   * Build threat intelligence section
   * @private
   */
  buildThreatIntelligence(dbResult, openCTIData) {
    const intel = {
      aptGroups: [],
      malwareFamilies: [],
      campaigns: [],
      targetingSectors: [],
      geographicTargeting: []
    };

    // From database (if exists)
    if (dbResult) {
      if (dbResult.apt_groups && Array.isArray(dbResult.apt_groups)) {
        intel.aptGroups = dbResult.apt_groups.map(apt => ({
          name: apt.name || apt,
          country: apt.country || 'Unknown',
          description: apt.description || null,
          aliases: apt.aliases || []
        }));
      }

      if (dbResult.malware_families && Array.isArray(dbResult.malware_families)) {
        intel.malwareFamilies = dbResult.malware_families.map(malware => ({
          name: malware.name || malware,
          type: malware.type || 'Unknown',
          description: malware.description || null
        }));
      }

      if (dbResult.targeting_sectors) {
        intel.targetingSectors = Array.isArray(dbResult.targeting_sectors)
          ? dbResult.targeting_sectors
          : [dbResult.targeting_sectors];
      }
    }

    // From OpenCTI (if available)
    if (openCTIData) {
      // Merge APT groups from OpenCTI
      if (openCTIData.intrusion_sets && Array.isArray(openCTIData.intrusion_sets)) {
        openCTIData.intrusion_sets.forEach(apt => {
          if (!intel.aptGroups.find(a => a.name === apt.name)) {
            intel.aptGroups.push({
              name: apt.name,
              country: apt.country || apt.origin_country || 'Unknown',
              description: apt.description,
              aliases: apt.aliases || []
            });
          }
        });
      }

      // Merge malware from OpenCTI
      if (openCTIData.malware && Array.isArray(openCTIData.malware)) {
        openCTIData.malware.forEach(malware => {
          if (!intel.malwareFamilies.find(m => m.name === malware.name)) {
            intel.malwareFamilies.push({
              name: malware.name,
              type: malware.malware_types?.[0] || 'Unknown',
              description: malware.description
            });
          }
        });
      }

      // Add campaigns
      if (openCTIData.campaigns && Array.isArray(openCTIData.campaigns)) {
        intel.campaigns = openCTIData.campaigns.map(campaign => ({
          name: campaign.name,
          description: campaign.description,
          first_seen: campaign.first_seen,
          last_seen: campaign.last_seen
        }));
      }
    }

    return intel;
  }

  /**
   * Calculate risk assessment
   * @private
   */
  calculateRiskAssessment(kevData, dbResult, openCTIData) {
    const factors = [];
    let riskScore = 0;

    // Factor 1: In CISA KEV (actively exploited)
    factors.push({
      factor: 'In CISA KEV Catalog',
      impact: 'HIGH',
      description: 'This vulnerability is actively exploited in the wild',
      score: 30
    });
    riskScore += 30;

    // Factor 2: Ransomware usage
    if (kevData.known_ransomware_campaign_use) {
      factors.push({
        factor: 'Known Ransomware Campaign',
        impact: 'CRITICAL',
        description: 'Used in ransomware attacks',
        score: 25
      });
      riskScore += 25;
    }

    // Factor 3: Overdue remediation
    if (kevData.due_date && new Date(kevData.due_date) < new Date()) {
      const daysOverdue = Math.floor((new Date() - new Date(kevData.due_date)) / (1000 * 60 * 60 * 24));
      factors.push({
        factor: 'Overdue Remediation',
        impact: 'HIGH',
        description: `${daysOverdue} days past CISA deadline`,
        score: 20
      });
      riskScore += 20;
    }

    // Factor 4: APT attribution
    if (dbResult?.apt_groups?.length > 0 || openCTIData?.intrusion_sets?.length > 0) {
      const aptCount = (dbResult?.apt_groups?.length || 0) + (openCTIData?.intrusion_sets?.length || 0);
      factors.push({
        factor: 'APT Attribution',
        impact: 'HIGH',
        description: `${aptCount} APT group(s) known to exploit this vulnerability`,
        score: 15
      });
      riskScore += 15;
    }

    // Factor 5: CVSS Score
    if (dbResult?.cvss_score) {
      const cvss = parseFloat(dbResult.cvss_score);
      if (cvss >= 9.0) {
        factors.push({
          factor: 'Critical CVSS Score',
          impact: 'CRITICAL',
          description: `CVSS ${cvss}/10`,
          score: 10
        });
        riskScore += 10;
      } else if (cvss >= 7.0) {
        factors.push({
          factor: 'High CVSS Score',
          impact: 'HIGH',
          description: `CVSS ${cvss}/10`,
          score: 5
        });
        riskScore += 5;
      }
    }

    // Factor 6: Present in user's database
    if (dbResult) {
      factors.push({
        factor: 'In Your Database',
        impact: 'CRITICAL',
        description: 'This vulnerability affects your imported CVE inventory',
        score: 0 // Doesn't increase score, but marks as relevant
      });
    }

    return {
      overallRisk: this.getRiskLevel(riskScore),
      riskScore: Math.min(riskScore, 100),
      factors: factors,
      recommendation: this.getRiskRecommendation(riskScore)
    };
  }

  /**
   * Get risk level based on score
   * @private
   */
  getRiskLevel(score) {
    if (score >= 80) return 'CRITICAL';
    if (score >= 60) return 'HIGH';
    if (score >= 40) return 'MEDIUM';
    if (score >= 20) return 'LOW';
    return 'INFO';
  }

  /**
   * Get risk recommendation
   * @private
   */
  getRiskRecommendation(score) {
    if (score >= 80) {
      return 'IMMEDIATE ACTION REQUIRED - Patch within 24 hours or isolate affected systems';
    }
    if (score >= 60) {
      return 'HIGH PRIORITY - Schedule remediation within 72 hours';
    }
    if (score >= 40) {
      return 'MEDIUM PRIORITY - Remediate within 1 week';
    }
    return 'Monitor and plan remediation according to normal patch cycle';
  }

  /**
   * Build timeline
   * @private
   */
  buildTimeline(kevData, dbResult) {
    const events = [];

    // CVE published (if in database)
    if (dbResult?.published_at) {
      events.push({
        date: dbResult.published_at,
        event: 'CVE Published',
        description: 'Vulnerability publicly disclosed',
        source: 'NVD/CVE.org'
      });
    }

    // Imported to user's database
    if (dbResult?.created_at) {
      events.push({
        date: dbResult.created_at,
        event: 'Imported to Your Database',
        description: 'CVE added to your vulnerability tracking',
        source: 'Your System'
      });
    }

    // Added to CISA KEV
    if (kevData.date_added) {
      events.push({
        date: kevData.date_added,
        event: 'Added to CISA KEV',
        description: 'Evidence of active exploitation detected',
        source: 'CISA'
      });
    }

    // Due date
    if (kevData.due_date) {
      const isPast = new Date(kevData.due_date) < new Date();
      events.push({
        date: kevData.due_date,
        event: isPast ? 'Remediation Overdue' : 'Remediation Due Date',
        description: isPast
          ? 'CISA deadline has passed - immediate action required'
          : 'CISA remediation deadline',
        source: 'CISA BOD 22-01'
      });
    }

    // Sort by date
    return events.sort((a, b) => new Date(a.date) - new Date(b.date));
  }

  /**
   * Generate actionable recommendations
   * @private
   */
  generateRecommendations(kevData, dbResult, openCTIData) {
    const recommendations = [];

    // Required action from CISA
    recommendations.push({
      priority: 'CRITICAL',
      action: 'CISA Required Action',
      description: kevData.required_action,
      deadline: kevData.due_date
    });

    // Verify affected systems
    if (dbResult) {
      recommendations.push({
        priority: 'HIGH',
        action: 'Identify Affected Systems',
        description: `Scan your environment for ${kevData.vendor_project} ${kevData.product}`,
        deadline: null
      });
    }

    // Apply patches
    recommendations.push({
      priority: 'HIGH',
      action: 'Apply Security Updates',
      description: 'Follow vendor remediation guidance or discontinue use if patches unavailable',
      deadline: kevData.due_date
    });

    // Monitor for APT activity
    if (openCTIData?.intrusion_sets?.length > 0 || dbResult?.apt_groups?.length > 0) {
      const aptNames = [
        ...(openCTIData?.intrusion_sets?.map(apt => apt.name) || []),
        ...(dbResult?.apt_groups?.map(apt => apt.name || apt) || [])
      ];

      recommendations.push({
        priority: 'MEDIUM',
        action: 'Monitor for APT Activity',
        description: `Watch for IOCs related to: ${aptNames.slice(0, 3).join(', ')}`,
        deadline: null
      });
    }

    // Check for exploitation attempts
    if (kevData.known_ransomware_campaign_use) {
      recommendations.push({
        priority: 'HIGH',
        action: 'Enhanced Monitoring',
        description: 'Review logs for exploitation attempts. Enable ransomware-specific detection rules.',
        deadline: null
      });
    }

    // Document for compliance
    recommendations.push({
      priority: 'MEDIUM',
      action: 'Document Remediation',
      description: 'Maintain records for compliance (BOD 22-01 for federal agencies)',
      deadline: null
    });

    return recommendations;
  }
}

module.exports = new KEVIntelligenceService();
