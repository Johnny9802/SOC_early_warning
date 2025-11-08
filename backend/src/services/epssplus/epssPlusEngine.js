/**
 * EPSS-Plus Scoring Engine
 *
 * Core scoring logic that combines:
 * - EPSS baseline (prior probability)
 * - Real-world signals (KEV, Metasploit, PoC, Internet exposure)
 * - CVSS metrics (Attack Vector, Privileges, User Interaction, Scope)
 * - EPSS trends (7-day slope)
 *
 * Uses Bayesian likelihood ratios to update probability estimates
 */

const logger = require('../../utils/logger');
const { parseCVSSVector, calculateCVSSContribution } = require('../../utils/cvssParser');
const { getCVEEnrichment, getEPSSHistory } = require('./dbHelpers');

class EPSSPlusEngine {
  /**
   * Calculate EPSS-Plus Base Score (without actor pressure)
   *
   * @param {string} cveId - CVE identifier
   * @param {object} config - Configuration with weights
   * @returns {Promise<object>} { score: number, contributions: object }
   */
  static async calculateBaseScore(cveId, config) {
    try {
      // 1. Get CVE enrichment data
      const enrichment = await getCVEEnrichment(cveId);

      if (!enrichment) {
        throw new Error(`No data found for ${cveId}`);
      }

      // Check if we have EPSS score
      const rawEpssScore = enrichment.current_epss_score || enrichment.epss_score;
      const epssScore = parseFloat(rawEpssScore);

      if (!epssScore || epssScore === 0 || isNaN(epssScore)) {
        // No EPSS data - use conservative baseline
        logger.warn(`No EPSS data for ${cveId}, using baseline 0.001`);
        return {
          score: 10, // Low baseline score
          contributions: {
            base_epss: 0.001,
            warning: 'No EPSS data available, using conservative baseline',
            signals_applied: []
          }
        };
      }

      // 2. Start with EPSS prior (convert to odds)
      let odds = epssScore / (1 - epssScore);

      // Track contributions for explainability
      const contributions = {
        base_epss: parseFloat(epssScore.toFixed(4)),
        base_odds: parseFloat(odds.toFixed(4)),
        signals_applied: []
      };

      // 3. Apply Likelihood Ratios for each signal

      // Signal 1: CISA KEV (Known Exploited Vulnerability)
      if (enrichment.in_kev) {
        const LR_kev = config.weights.LR_kev || 20;
        odds *= LR_kev;
        contributions.signals_applied.push({
          signal: 'CISA KEV',
          description: 'Listed in CISA Known Exploited Vulnerabilities catalog',
          lr: LR_kev,
          impact: 'CRITICAL',
          impact_level: 5
        });
      }

      // Signal 2: Metasploit module available
      if (enrichment.has_metasploit) {
        const LR_metasploit = config.weights.LR_metasploit || 5;
        odds *= LR_metasploit;
        contributions.signals_applied.push({
          signal: 'Metasploit Module',
          description: 'Metasploit exploit module available',
          lr: LR_metasploit,
          impact: 'HIGH',
          impact_level: 4
        });
      }

      // Signal 3: Public PoC available
      if (enrichment.has_public_poc) {
        const LR_public_poc = config.weights.LR_public_poc || 3;
        odds *= LR_public_poc;
        contributions.signals_applied.push({
          signal: 'Public PoC',
          description: 'Proof-of-Concept exploit publicly available',
          lr: LR_public_poc,
          impact: 'MEDIUM',
          impact_level: 3
        });
      }

      // Signal 4: Internet exposure (organizational factor)
      // This is typically set at org level, but can be per-CVE if asset data available
      const internetExposure = enrichment.internet_exposure_pct || 0;
      if (internetExposure > 0) {
        const K_internet = config.weights.K_internet_exposed || 3;
        const exposureFactor = 1 + (K_internet * (internetExposure / 100));
        odds *= exposureFactor;
        contributions.signals_applied.push({
          signal: 'Internet Exposure',
          description: `${internetExposure.toFixed(1)}% of assets exposed to Internet`,
          factor: parseFloat(exposureFactor.toFixed(2)),
          exposure_pct: parseFloat(internetExposure.toFixed(1)),
          impact: internetExposure > 50 ? 'HIGH' : 'MEDIUM',
          impact_level: internetExposure > 50 ? 4 : 3
        });
      }

      // Signal 5: Low detection capability (gap in detection)
      if (enrichment.low_detection) {
        const LR_low_detection = config.weights.LR_low_detection || 2;
        odds *= LR_low_detection;
        contributions.signals_applied.push({
          signal: 'Low Detection Coverage',
          description: 'Limited detection capabilities for this vulnerability',
          lr: LR_low_detection,
          impact: 'MEDIUM',
          impact_level: 3
        });
      }

      // 4. Add CVSS component (exponential boost)
      const cvssVector = enrichment.cvss_vector;
      if (cvssVector) {
        try {
          const cvssContribution = calculateCVSSContribution(cvssVector, {
            AV: {
              NETWORK: config.weights.beta_av_network || 0.6,
              ADJACENT_NETWORK: config.weights.beta_av_adjacent || 0.3,
              LOCAL: config.weights.beta_av_local || 0.1,
              PHYSICAL: 0.0
            },
            PR: {
              NONE: config.weights.beta_pr_none || 0.5,
              LOW: config.weights.beta_pr_low || 0.2,
              HIGH: 0.0
            },
            UI: {
              NONE: config.weights.beta_ui_none || 0.3,
              REQUIRED: 0.0
            },
            S: {
              CHANGED: config.weights.beta_scope_changed || 0.2,
              UNCHANGED: 0.0
            }
          });

          if (cvssContribution.totalWeight > 0) {
            const cvssMultiplier = Math.exp(cvssContribution.totalWeight);
            odds *= cvssMultiplier;
            contributions.cvss_component = {
              total_weight: parseFloat(cvssContribution.totalWeight.toFixed(2)),
              multiplier: parseFloat(cvssMultiplier.toFixed(2)),
              components: cvssContribution.components
            };
          }
        } catch (error) {
          logger.warn(`Failed to parse CVSS vector for ${cveId}:`, error.message);
          contributions.cvss_warning = 'CVSS vector parse failed';
        }
      }

      // 5. Add EPSS trend component (slope)
      const epssSlope = enrichment.epss_7d_slope || 0;
      if (Math.abs(epssSlope) > 0.0001) { // Only apply if slope is significant
        const gamma = config.weights.gamma || 2.0;
        const trendFactor = Math.exp(gamma * epssSlope);
        odds *= trendFactor;

        contributions.trend_component = {
          slope_7d: parseFloat(epssSlope.toFixed(6)),
          trend: epssSlope > 0.001 ? 'INCREASING' : epssSlope < -0.001 ? 'DECREASING' : 'STABLE',
          gamma: gamma,
          multiplier: parseFloat(trendFactor.toFixed(2)),
          impact: epssSlope > 0.001 ? 'Exploit probability rising' : 'Exploit probability stable/declining'
        };
      }

      // 6. Convert odds back to probability
      const posterior = odds / (1 + odds);

      // 7. Scale to 0-100 and clamp
      let score = Math.round(100 * posterior);
      score = Math.min(100, Math.max(0, score));

      // Add final odds to contributions
      contributions.final_odds = parseFloat(odds.toFixed(4));
      contributions.final_probability = parseFloat(posterior.toFixed(4));

      return {
        score,
        contributions
      };

    } catch (error) {
      logger.error(`Error calculating base score for ${cveId}:`, error);
      throw error;
    }
  }

  /**
   * Combine EPSS-Plus base score with Actor Pressure Score
   *
   * @param {object} baseScore - Result from calculateBaseScore()
   * @param {number} aps - Actor Pressure Score (0.0 to 1.0)
   * @param {object} config - Configuration with lambda weight
   * @returns {object} { score, bucket, explainability }
   */
  static combineFinalScore(baseScore, aps, config) {
    try {
      const lambda = config.weights.lambda || 1.0;

      // Convert base score back to odds
      const baseProb = baseScore.score / 100;
      let odds = baseProb / (1 - baseProb);

      // Apply actor pressure (exponential boost)
      const actorMultiplier = Math.exp(lambda * aps);
      odds *= actorMultiplier;

      // Convert back to probability and scale
      const finalProb = odds / (1 + odds);
      let finalScore = Math.round(100 * finalProb);
      finalScore = Math.min(100, Math.max(0, finalScore));

      // Determine priority bucket
      const thresholds = config.thresholds;
      let bucket = 'P4';
      if (finalScore >= thresholds.P1_critical) {
        bucket = 'P1';
      } else if (finalScore >= thresholds.P2_high) {
        bucket = 'P2';
      } else if (finalScore >= thresholds.P3_medium) {
        bucket = 'P3';
      }

      // Build explainability object
      const explainability = {
        base_score: baseScore.score,
        base_contributions: baseScore.contributions,
        actor_pressure: {
          aps: parseFloat(aps.toFixed(4)),
          lambda: lambda,
          multiplier: parseFloat(actorMultiplier.toFixed(2)),
          impact: aps > 0.5 ? 'HIGH' : aps > 0.2 ? 'MEDIUM' : 'LOW'
        },
        final_calculation: {
          formula: `odds = (base_score/100) / (1 - base_score/100) * exp(lambda * aps)`,
          base_odds: parseFloat((baseProb / (1 - baseProb)).toFixed(4)),
          after_actor_odds: parseFloat(odds.toFixed(4)),
          final_probability: parseFloat(finalProb.toFixed(4)),
          final_score: finalScore
        },
        priority_bucket: bucket,
        remediation_timeline: this.getRemediationTimeline(bucket)
      };

      return {
        score: finalScore,
        bucket,
        explainability
      };

    } catch (error) {
      logger.error('Error combining final score:', error);
      throw error;
    }
  }

  /**
   * Get recommended remediation timeline for a priority bucket
   *
   * @param {string} bucket - Priority bucket (P1, P2, P3, P4)
   * @returns {object} { deadline, urgency }
   */
  static getRemediationTimeline(bucket) {
    const timelines = {
      P1: {
        deadline: '24-72 hours',
        urgency: 'CRITICAL - Immediate action required',
        description: 'Active exploitation or critical risk. Patch immediately.',
        max_days: 3
      },
      P2: {
        deadline: '≤ 7 days',
        urgency: 'HIGH - Schedule urgent patching',
        description: 'High likelihood of exploitation. Patch within one week.',
        max_days: 7
      },
      P3: {
        deadline: '≤ 30 days',
        urgency: 'MEDIUM - Include in next patching cycle',
        description: 'Moderate risk. Patch within monthly cycle.',
        max_days: 30
      },
      P4: {
        deadline: 'Quarterly or as convenient',
        urgency: 'LOW - Plan for next quarterly update',
        description: 'Low risk. Can be scheduled in quarterly maintenance.',
        max_days: 90
      }
    };

    return timelines[bucket] || timelines.P4;
  }

  /**
   * Batch calculate scores for multiple CVEs
   * Currently processes sequentially. See TODO.md #6 for batch optimization strategy.
   *
   * @param {Array<string>} cveIds - Array of CVE identifiers
   * @param {object} config - Configuration
   * @param {number} aps - Actor Pressure Score (same for all in batch, or 0 if varied)
   * @returns {Promise<Array>} Array of score objects
   */
  static async calculateBatchScores(cveIds, config, aps = 0) {
    const scores = [];

    // Sequential calculation (functional but can be optimized)
    // Performance optimization: see TODO.md for batch enrichment strategy
    for (const cveId of cveIds) {
      try {
        const baseScore = await this.calculateBaseScore(cveId, config);
        const finalScore = this.combineFinalScore(baseScore, aps, config);

        scores.push({
          cve_id: cveId,
          ...finalScore
        });
      } catch (error) {
        logger.error(`Failed to score ${cveId}:`, error.message);
        // Add error entry
        scores.push({
          cve_id: cveId,
          error: error.message,
          score: null,
          bucket: null
        });
      }
    }

    return scores;
  }

  /**
   * Validate configuration object
   *
   * @param {object} config - Configuration to validate
   * @returns {boolean} True if valid
   * @throws {Error} If configuration is invalid
   */
  static validateConfig(config) {
    if (!config || !config.weights || !config.thresholds) {
      throw new Error('Invalid config: missing weights or thresholds');
    }

    // Check required weights
    const requiredWeights = ['LR_kev', 'lambda'];
    for (const weight of requiredWeights) {
      if (config.weights[weight] === undefined) {
        throw new Error(`Invalid config: missing weight '${weight}'`);
      }
    }

    // Check thresholds
    const requiredThresholds = ['P1_critical', 'P2_high', 'P3_medium'];
    for (const threshold of requiredThresholds) {
      if (config.thresholds[threshold] === undefined) {
        throw new Error(`Invalid config: missing threshold '${threshold}'`);
      }
    }

    // Validate threshold ordering
    const { P1_critical, P2_high, P3_medium } = config.thresholds;
    if (P1_critical <= P2_high || P2_high <= P3_medium || P3_medium < 0 || P1_critical > 100) {
      throw new Error('Invalid config: thresholds must satisfy 0 < P3 < P2 < P1 <= 100');
    }

    return true;
  }
}

module.exports = EPSSPlusEngine;
