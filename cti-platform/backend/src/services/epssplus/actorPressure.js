/**
 * Actor Pressure Score (APS) Calculator
 *
 * Calculates how much threat actor activity increases the risk
 * of a CVE for a specific organization based on:
 * - Actor relevance to organization (sector/country targeting)
 * - Actor activity level
 * - Actor-CVE compatibility (historical evidence)
 */

const logger = require('../../utils/logger');
const { getRelevantActors, getActorCVELink } = require('./dbHelpers');

class ActorPressure {
  /**
   * Calculate Actor Pressure Score for a CVE and organization
   *
   * @param {string} cveId - CVE identifier
   * @param {object} orgProfile - Organization profile with sectors, country
   * @returns {Promise<number>} APS value between 0.0 and 1.0
   */
  static async calculate(cveId, orgProfile) {
    try {
      // 1. Get relevant actors for this organization
      const relevantActors = await getRelevantActors(orgProfile, 20);

      if (relevantActors.length === 0) {
        // No relevant actors - return minimal pressure
        return 0.0;
      }

      // 2. Calculate pressure from each actor
      let totalPressure = 0.0;

      for (const actor of relevantActors) {
        // Actor relevance to org (from database function)
        const relevance = parseFloat(actor.relevance_score) || 0.0;

        // Activity trend (0.0 to 1.0)
        const activityTrend = parseFloat(actor.activity_trend_score) || 0.5;

        // CVE-Actor compatibility
        const compatibility = await this.calculateCompatibility(actor, cveId);

        // Combined pressure from this actor
        const actorPressure = relevance * activityTrend * compatibility;

        totalPressure += actorPressure;
      }

      // 3. Normalize to [0, 1] range
      // Since we sum contributions from multiple actors, we need to cap it
      // Typical range: 0-3 (if 3+ high-relevance actors targeting this CVE)
      // Normalize using sigmoid-like function for smooth scaling
      const normalizedAPS = this.normalize(totalPressure);

      return normalizedAPS;

    } catch (error) {
      logger.error(`Error calculating Actor Pressure for ${cveId}:`, error);
      // On error, return low pressure (conservative)
      return 0.1;
    }
  }

  /**
   * Calculate compatibility between an actor and a CVE
   * Based on evidence of actor using/targeting this vulnerability
   *
   * @param {object} actor - Threat actor object
   * @param {string} cveId - CVE identifier
   * @returns {Promise<number>} Compatibility score (0.0 to 1.0)
   */
  static async calculateCompatibility(actor, cveId) {
    try {
      // 1. Check for direct evidence (actor-CVE link in database)
      const directLink = await getActorCVELink(actor.id, cveId);

      if (directLink) {
        if (directLink.evidence_type === 'direct') {
          // Direct evidence: actor explicitly linked to this CVE
          // Use confidence score from link (typically 0.8-1.0)
          return parseFloat(directLink.confidence_score) || 0.9;
        } else if (directLink.evidence_type === 'proxy') {
          // Proxy evidence: indirect link (e.g., vendor history)
          return Math.min(0.7, parseFloat(directLink.confidence_score) || 0.5);
        } else if (directLink.evidence_type === 'inferred') {
          // Inferred: ML or heuristic-based link
          return Math.min(0.5, parseFloat(directLink.confidence_score) || 0.3);
        }
      }

      // 2. No direct evidence - use heuristics

      // Check if CVE vendor matches actor's known targets
      // (This would require vendor extraction from CVE - skipping for MVP)

      // 3. Default: minimal compatibility
      // Even if no evidence, there's always a small chance actor could use it
      return 0.1;

    } catch (error) {
      logger.error(`Error calculating compatibility for actor ${actor.name} - ${cveId}:`, error);
      return 0.1;
    }
  }

  /**
   * Normalize APS value to [0, 1] range using modified sigmoid
   *
   * @param {number} rawScore - Raw summed pressure score
   * @returns {number} Normalized score (0.0 to 1.0)
   */
  static normalize(rawScore) {
    // Use a sigmoid-like function for smooth normalization
    // Formula: normalized = rawScore / (1 + rawScore)
    // This naturally caps at 1.0 and scales smoothly from 0

    if (rawScore <= 0) return 0.0;

    const normalized = rawScore / (1 + rawScore);

    // Ensure within bounds
    return Math.min(1.0, Math.max(0.0, normalized));
  }

  /**
   * Get top N actors most relevant to a CVE for an organization
   * Useful for explainability (showing which actors contribute most to risk)
   *
   * @param {string} cveId - CVE identifier
   * @param {object} orgProfile - Organization profile
   * @param {number} topN - Number of top actors to return
   * @returns {Promise<Array>} Array of actors with pressure scores
   */
  static async getTopActors(cveId, orgProfile, topN = 5) {
    try {
      const relevantActors = await getRelevantActors(orgProfile, 50);

      if (relevantActors.length === 0) {
        return [];
      }

      // Calculate pressure contribution from each actor
      const actorsWithPressure = [];

      for (const actor of relevantActors) {
        const relevance = parseFloat(actor.relevance_score) || 0.0;
        const activityTrend = parseFloat(actor.activity_trend_score) || 0.5;
        const compatibility = await this.calculateCompatibility(actor, cveId);

        const pressure = relevance * activityTrend * compatibility;

        // Only include if non-zero pressure
        if (pressure > 0.01) {
          actorsWithPressure.push({
            id: actor.id,
            name: actor.name,
            aliases: actor.aliases || [],
            origin_country: actor.origin_country,
            sophistication: actor.sophistication,
            relevance_to_org: parseFloat(relevance.toFixed(3)),
            activity_trend: parseFloat(activityTrend.toFixed(2)),
            cve_compatibility: parseFloat(compatibility.toFixed(2)),
            pressure_contribution: parseFloat(pressure.toFixed(4)),
            last_seen: actor.last_seen
          });
        }
      }

      // Sort by pressure contribution (highest first)
      actorsWithPressure.sort((a, b) => b.pressure_contribution - a.pressure_contribution);

      // Return top N
      return actorsWithPressure.slice(0, topN);

    } catch (error) {
      logger.error('Error getting top actors:', error);
      return [];
    }
  }

  /**
   * Calculate relevance score between actor and organization
   * (Client-side implementation of the database function for testing/validation)
   *
   * @param {object} actor - Threat actor with target_sectors, target_countries
   * @param {object} orgProfile - Organization profile with sectors, country
   * @returns {number} Relevance score (0.0 to 1.0)
   */
  static calculateRelevanceScore(actor, orgProfile) {
    let sectorMatchScore = 0.0;
    let countryMatchScore = 0.0;

    // Sector match (weight 60%)
    const actorSectors = actor.target_sectors || [];
    const orgSectors = orgProfile.sectors || [];

    if (actorSectors.length > 0 && orgSectors.length > 0) {
      const matchingSectors = actorSectors.filter(s => orgSectors.includes(s));
      sectorMatchScore = 0.6 * (matchingSectors.length / orgSectors.length);
    }

    // Country match (weight 40%)
    const actorCountries = actor.target_countries || [];
    const orgCountry = orgProfile.country || 'IT';

    if (actorCountries.includes(orgCountry)) {
      countryMatchScore = 0.4;
    } else if (actorCountries.includes('EU')) {
      // Special case: EU includes many countries
      const euCountries = ['IT', 'FR', 'DE', 'ES', 'NL', 'PL', 'BE', 'AT', 'SE', 'DK', 'FI', 'PT', 'GR', 'CZ', 'RO', 'HU', 'SK', 'BG', 'HR', 'SI', 'LT', 'LV', 'EE', 'IE', 'CY', 'LU', 'MT'];
      if (euCountries.includes(orgCountry)) {
        countryMatchScore = 0.3; // Slightly lower than exact match
      }
    }

    const finalScore = sectorMatchScore + countryMatchScore;

    return Math.min(1.0, finalScore);
  }

  /**
   * Get aggregated actor pressure statistics for an organization
   * Useful for dashboards and reporting
   *
   * @param {object} orgProfile - Organization profile
   * @returns {Promise<object>} Statistics about actor threats
   */
  static async getActorPressureStats(orgProfile) {
    try {
      const relevantActors = await getRelevantActors(orgProfile, 100);

      // Categorize actors by sophistication
      const bySophistication = {
        high: 0,
        medium: 0,
        low: 0,
        unknown: 0
      };

      // Categorize by origin
      const byOrigin = {};

      // Activity levels
      let highActivity = 0;
      let mediumActivity = 0;
      let lowActivity = 0;

      relevantActors.forEach(actor => {
        // Sophistication
        const soph = (actor.sophistication || 'unknown').toLowerCase();
        if (bySophistication[soph] !== undefined) {
          bySophistication[soph]++;
        } else {
          bySophistication.unknown++;
        }

        // Origin
        const origin = actor.origin_country || 'Unknown';
        byOrigin[origin] = (byOrigin[origin] || 0) + 1;

        // Activity
        const activity = parseFloat(actor.activity_trend_score) || 0.5;
        if (activity >= 0.7) highActivity++;
        else if (activity >= 0.4) mediumActivity++;
        else lowActivity++;
      });

      return {
        total_relevant_actors: relevantActors.length,
        by_sophistication: bySophistication,
        by_origin: byOrigin,
        by_activity: {
          high: highActivity,
          medium: mediumActivity,
          low: lowActivity
        },
        top_actors: relevantActors.slice(0, 10).map(a => ({
          name: a.name,
          relevance: parseFloat(a.relevance_score.toFixed(2)),
          origin: a.origin_country
        }))
      };

    } catch (error) {
      logger.error('Error getting actor pressure stats:', error);
      return {
        total_relevant_actors: 0,
        error: error.message
      };
    }
  }
}

module.exports = ActorPressure;
