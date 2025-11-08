const logger = require('../utils/logger');

class RiskPrioritizationService {
  constructor() {
    // Configurable weights for risk calculation
    this.weights = {
      cvssScore: 0.40,      // 40% - Base vulnerability severity
      kevStatus: 0.30,      // 30% - Known exploited in the wild
      exposureLevel: 0.20,  // 20% - Device exposure to attacks
      attackVector: 0.10    // 10% - How the vulnerability can be exploited
    };

    // Exposure level multipliers
    this.exposureMultipliers = {
      'external': 1.0,   // Fully exposed to internet
      'dmz': 0.8,        // In DMZ with some protection
      'critical': 0.9,   // Critical infrastructure
      'internal': 0.5,   // Internal network only
      'isolated': 0.3    // Isolated/air-gapped
    };

    // Attack vector scores
    this.attackVectorScores = {
      'network': 1.0,    // Remotely exploitable
      'adjacent': 0.7,   // Adjacent network access required
      'local': 0.4,      // Local access required
      'physical': 0.2    // Physical access required
    };
  }

  /**
   * Calculate comprehensive risk score for a CVE on a device
   * Returns a score from 0-100
   */
  calculateRiskScore(cve, device) {
    try {
      // Base CVSS score (0-10) normalized to 0-100
      const cvssScore = this.normalizeCVSS(cve.cvssScore || cve.cvss_score || 0);

      // KEV (Known Exploited Vulnerability) boost
      const kevScore = this.calculateKEVScore(cve.isKev || cve.is_kev || cve.cisa_kev);

      // Device exposure level
      const exposureScore = this.calculateExposureScore(
        device.exposureLevel || device.exposure_level || 'internal',
        device.criticalityScore || device.criticality_score || 50
      );

      // Attack vector from CVE data
      const attackVectorScore = this.calculateAttackVectorScore(
        cve.attackVector || cve.attack_vector
      );

      // Weighted sum
      const riskScore =
        (cvssScore * this.weights.cvssScore) +
        (kevScore * this.weights.kevStatus) +
        (exposureScore * this.weights.exposureLevel) +
        (attackVectorScore * this.weights.attackVector);

      return {
        riskScore: Math.min(100, Math.round(riskScore)),
        components: {
          cvss: Math.round(cvssScore),
          kev: Math.round(kevScore),
          exposure: Math.round(exposureScore),
          attackVector: Math.round(attackVectorScore)
        },
        priority: this.determinePriority(riskScore)
      };
    } catch (error) {
      logger.error('Risk calculation failed:', error.message);
      return {
        riskScore: 0,
        components: { cvss: 0, kev: 0, exposure: 0, attackVector: 0 },
        priority: 'low'
      };
    }
  }

  /**
   * Normalize CVSS score (0-10) to 0-100 scale
   */
  normalizeCVSS(cvss) {
    const score = parseFloat(cvss) || 0;
    return Math.min(100, score * 10);
  }

  /**
   * Calculate KEV score
   * Known exploited vulnerabilities get high priority
   */
  calculateKEVScore(isKev) {
    if (isKev === true || isKev === 'true' || isKev === 1) {
      return 100; // Maximum urgency for KEV
    }
    return 0;
  }

  /**
   * Calculate exposure score based on device location and criticality
   */
  calculateExposureScore(exposureLevel, criticalityScore) {
    const multiplier = this.exposureMultipliers[exposureLevel] || 0.5;
    const criticality = parseFloat(criticalityScore) || 50;

    // Combine exposure level with device criticality
    return multiplier * criticality * 2; // Scale to 0-100
  }

  /**
   * Calculate attack vector score
   */
  calculateAttackVectorScore(attackVector) {
    if (!attackVector) {
      return 50; // Default medium score if unknown
    }

    const vector = attackVector.toLowerCase();
    const score = this.attackVectorScores[vector] || 0.5;

    return score * 100;
  }

  /**
   * Determine priority level from risk score
   */
  determinePriority(riskScore) {
    if (riskScore >= 80) return 'critical';
    if (riskScore >= 60) return 'high';
    if (riskScore >= 40) return 'medium';
    return 'low';
  }

  /**
   * Calculate risk scores for multiple CVEs on a device
   */
  calculateBulkRiskScores(cves, device) {
    return cves.map(cve => ({
      cveId: cve.cveId || cve.cve_id,
      deviceId: device.id,
      ...this.calculateRiskScore(cve, device),
      cve,
      device: {
        id: device.id,
        name: device.name,
        type: device.device_type || device.deviceType,
        exposureLevel: device.exposure_level || device.exposureLevel
      }
    }));
  }

  /**
   * Get prioritized CVE list across all devices
   * Returns CVEs sorted by risk score (highest first)
   */
  prioritizeCVEs(deviceCVEMappings) {
    try {
      const prioritizedList = [];

      for (const mapping of deviceCVEMappings) {
        const { device, cves } = mapping;

        const scored = cves.map(cve => ({
          cveId: cve.cveId || cve.cve_id,
          deviceId: device.id,
          deviceName: device.name,
          deviceType: device.device_type || device.deviceType,
          severity: cve.severity,
          cvssScore: cve.cvssScore || cve.cvss_score,
          isKev: cve.isKev || cve.is_kev,
          published: cve.published || cve.published_at,
          ...this.calculateRiskScore(cve, device)
        }));

        prioritizedList.push(...scored);
      }

      // Sort by risk score descending
      prioritizedList.sort((a, b) => b.riskScore - a.riskScore);

      return {
        success: true,
        prioritizedCVEs: prioritizedList,
        count: prioritizedList.length,
        statistics: this.calculatePriorityStatistics(prioritizedList)
      };
    } catch (error) {
      logger.error('CVE prioritization failed:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Calculate statistics for prioritized CVEs
   */
  calculatePriorityStatistics(cves) {
    const stats = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      kev: 0,
      averageRiskScore: 0,
      topCVEs: []
    };

    if (cves.length === 0) return stats;

    let totalRisk = 0;

    for (const cve of cves) {
      stats[cve.priority]++;
      if (cve.isKev) stats.kev++;
      totalRisk += cve.riskScore;
    }

    stats.averageRiskScore = Math.round(totalRisk / cves.length);
    stats.topCVEs = cves.slice(0, 10); // Top 10 highest risk

    return stats;
  }

  /**
   * Filter CVEs by priority level
   */
  filterByPriority(cves, priority) {
    return cves.filter(cve => cve.priority === priority);
  }

  /**
   * Get critical CVEs that need immediate attention
   * Criteria: Critical/High priority + KEV OR Critical priority + External exposure
   */
  getCriticalCVEs(deviceCVEMappings) {
    const prioritized = this.prioritizeCVEs(deviceCVEMappings);

    if (!prioritized.success) {
      return prioritized;
    }

    const critical = prioritized.prioritizedCVEs.filter(cve => {
      // KEV vulnerabilities are always critical
      if (cve.isKev) return true;

      // Critical priority with high exposure
      if (cve.priority === 'critical' && cve.components.exposure >= 70) return true;

      // High priority with KEV-like characteristics
      if (cve.priority === 'high' && cve.components.attackVector >= 80) return true;

      return false;
    });

    return {
      success: true,
      criticalCVEs: critical,
      count: critical.length,
      recommendedActions: this.generateRecommendations(critical)
    };
  }

  /**
   * Generate remediation recommendations
   */
  generateRecommendations(cves) {
    const recommendations = [];

    // Group by device
    const byDevice = {};
    for (const cve of cves) {
      if (!byDevice[cve.deviceId]) {
        byDevice[cve.deviceId] = {
          deviceId: cve.deviceId,
          deviceName: cve.deviceName,
          deviceType: cve.deviceType,
          cves: []
        };
      }
      byDevice[cve.deviceId].cves.push(cve);
    }

    // Generate device-specific recommendations
    for (const deviceId in byDevice) {
      const device = byDevice[deviceId];
      const kevCount = device.cves.filter(c => c.isKev).length;
      const criticalCount = device.cves.filter(c => c.priority === 'critical').length;

      let priority = 'medium';
      let action = 'Schedule patching';

      if (kevCount > 0) {
        priority = 'immediate';
        action = 'Apply patches immediately - actively exploited';
      } else if (criticalCount >= 3) {
        priority = 'urgent';
        action = 'Prioritize patching within 24-48 hours';
      } else if (criticalCount > 0) {
        priority = 'high';
        action = 'Apply patches within 1 week';
      }

      recommendations.push({
        deviceId: device.deviceId,
        deviceName: device.deviceName,
        deviceType: device.deviceType,
        vulnerabilityCount: device.cves.length,
        kevCount,
        criticalCount,
        priority,
        action,
        cveIds: device.cves.map(c => c.cveId)
      });
    }

    // Sort by priority
    const priorityOrder = { immediate: 0, urgent: 1, high: 2, medium: 3 };
    recommendations.sort((a, b) => priorityOrder[a.priority] - priorityOrder[b.priority]);

    return recommendations;
  }

  /**
   * Calculate risk trend over time
   */
  calculateRiskTrend(historicalData) {
    // historicalData: array of { date, riskScore, cveCount }
    if (!historicalData || historicalData.length < 2) {
      return { trend: 'stable', change: 0 };
    }

    const recent = historicalData[historicalData.length - 1];
    const previous = historicalData[historicalData.length - 2];

    const scoreChange = recent.riskScore - previous.riskScore;
    const percentChange = ((scoreChange / previous.riskScore) * 100).toFixed(1);

    let trend = 'stable';
    if (scoreChange > 5) trend = 'increasing';
    else if (scoreChange < -5) trend = 'decreasing';

    return {
      trend,
      change: scoreChange,
      percentChange: parseFloat(percentChange),
      current: recent.riskScore,
      previous: previous.riskScore
    };
  }

  /**
   * Generate executive summary
   */
  generateExecutiveSummary(prioritizedCVEs, devices) {
    const stats = this.calculatePriorityStatistics(prioritizedCVEs);

    const affectedDevices = new Set(prioritizedCVEs.map(c => c.deviceId)).size;
    const totalDevices = devices.length;
    const coveragePercent = ((affectedDevices / totalDevices) * 100).toFixed(1);

    return {
      overview: {
        totalVulnerabilities: prioritizedCVEs.length,
        affectedDevices,
        totalDevices,
        coveragePercent: parseFloat(coveragePercent),
        averageRiskScore: stats.averageRiskScore
      },
      breakdown: {
        critical: stats.critical,
        high: stats.high,
        medium: stats.medium,
        low: stats.low,
        kev: stats.kev
      },
      topRisks: stats.topCVEs.slice(0, 5),
      recommendation: this.getExecutiveRecommendation(stats)
    };
  }

  /**
   * Get executive recommendation based on statistics
   */
  getExecutiveRecommendation(stats) {
    if (stats.kev > 0) {
      return {
        level: 'critical',
        message: `${stats.kev} actively exploited vulnerabilities (KEV) detected. Immediate action required.`,
        actions: [
          'Apply patches for KEV vulnerabilities immediately',
          'Implement compensating controls if patches unavailable',
          'Monitor for signs of exploitation'
        ]
      };
    }

    if (stats.critical >= 10) {
      return {
        level: 'high',
        message: `${stats.critical} critical vulnerabilities identified across the infrastructure.`,
        actions: [
          'Prioritize patching critical vulnerabilities within 48 hours',
          'Review device exposure levels',
          'Consider temporary mitigation measures'
        ]
      };
    }

    if (stats.critical > 0 || stats.high > 5) {
      return {
        level: 'medium',
        message: 'Several high-priority vulnerabilities require attention.',
        actions: [
          'Schedule patching within 1-2 weeks',
          'Review and update vulnerability management policies',
          'Ensure monitoring is in place'
        ]
      };
    }

    return {
      level: 'low',
      message: 'Vulnerability posture is acceptable. Continue regular maintenance.',
      actions: [
        'Maintain regular patching schedule',
        'Continue monitoring for new vulnerabilities',
        'Review and update device inventory'
      ]
    };
  }
}

module.exports = new RiskPrioritizationService();
