/**
 * Database Helper Functions for EPSS-Plus
 *
 * Provides data access layer for:
 * - CVE enrichment data
 * - Organization profiles
 * - Configuration management
 * - EPSS history
 * - Actor intelligence
 */

const logger = require('../../utils/logger');
const db = require('../../database/db');

/**
 * Get CVE enrichment data (from cache or compute)
 *
 * @param {string} cveId - CVE identifier
 * @returns {Promise<object|null>} Enrichment data or null if not found
 */
async function getCVEEnrichment(cveId) {
  try {
    // First, try to get from cache
    const cacheQuery = `
      SELECT
        cve_id,
        in_kev,
        has_metasploit,
        has_public_poc,
        has_shodan_exposure,
        cvss_av,
        cvss_pr,
        cvss_ui,
        cvss_scope,
        current_epss_score,
        epss_7d_slope,
        epss_30d_slope,
        linked_actors_count,
        enriched_at,
        cache_valid_until
      FROM cve_enrichment_cache
      WHERE cve_id = $1
        AND cache_valid_until > NOW()
    `;

    const cacheResult = await db.query(cacheQuery, [cveId]);

    if (cacheResult.rows.length > 0) {
      return cacheResult.rows[0];
    }

    // Cache miss or expired - get from vulnerabilities table
    const vulnQuery = `
      SELECT
        v.cve_id,
        v.cvss_score,
        v.cvss_vector,
        v.epss_score,
        v.cisa_kev AS in_kev,
        v.exploit_available AS has_metasploit,
        false AS has_public_poc,
        false AS has_shodan_exposure
      FROM vulnerabilities v
      WHERE v.cve_id = $1
    `;

    const vulnResult = await db.query(vulnQuery, [cveId]);

    if (vulnResult.rows.length === 0) {
      return null;
    }

    const enrichment = vulnResult.rows[0];

    // Calculate EPSS slopes
    const slopes = await calculateEPSSSlopes(cveId);
    enrichment.epss_7d_slope = slopes.slope7d;
    enrichment.epss_30d_slope = slopes.slope30d;

    // Get linked actors count
    const actorCountQuery = `
      SELECT COUNT(DISTINCT actor_id) as count
      FROM actor_cve_links
      WHERE cve_id = $1
    `;
    const actorCountResult = await db.query(actorCountQuery, [cveId]);
    enrichment.linked_actors_count = parseInt(actorCountResult.rows[0].count) || 0;

    // Update cache asynchronously (don't await)
    updateEnrichmentCache(cveId, enrichment).catch(err =>
      logger.error(`Failed to update cache for ${cveId}:`, err)
    );

    return enrichment;
  } catch (error) {
    logger.error(`Error getting CVE enrichment for ${cveId}:`, error);
    throw error;
  }
}

/**
 * Get EPSS history for a CVE
 *
 * @param {string} cveId - CVE identifier
 * @param {number} days - Number of days to retrieve (default: 30)
 * @returns {Promise<Array>} Array of {recorded_date, epss_score} objects
 */
async function getEPSSHistory(cveId, days = 30) {
  try {
    const query = `
      SELECT
        recorded_date,
        epss_score,
        percentile
      FROM epss_history
      WHERE cve_id = $1
        AND recorded_date >= CURRENT_DATE - INTERVAL '${days} days'
      ORDER BY recorded_date ASC
    `;

    const result = await db.query(query, [cveId]);
    return result.rows;
  } catch (error) {
    logger.error(`Error getting EPSS history for ${cveId}:`, error);
    return [];
  }
}

/**
 * Calculate EPSS slopes (7-day and 30-day trends)
 *
 * @param {string} cveId - CVE identifier
 * @returns {Promise<object>} {slope7d, slope30d}
 */
async function calculateEPSSSlopes(cveId) {
  try {
    const query = `
      SELECT
        (SELECT CASE
          WHEN COUNT(*) >= 3 THEN
            REGR_SLOPE(epss_score::NUMERIC, EXTRACT(EPOCH FROM recorded_date)::NUMERIC)
          ELSE 0
        END
        FROM epss_history
        WHERE cve_id = $1
          AND recorded_date >= CURRENT_DATE - INTERVAL '7 days'
        ) AS slope_7d,

        (SELECT CASE
          WHEN COUNT(*) >= 7 THEN
            REGR_SLOPE(epss_score::NUMERIC, EXTRACT(EPOCH FROM recorded_date)::NUMERIC)
          ELSE 0
        END
        FROM epss_history
        WHERE cve_id = $1
          AND recorded_date >= CURRENT_DATE - INTERVAL '30 days'
        ) AS slope_30d
    `;

    const result = await db.query(query, [cveId]);

    if (result.rows.length > 0) {
      return {
        slope7d: parseFloat(result.rows[0].slope_7d) || 0,
        slope30d: parseFloat(result.rows[0].slope_30d) || 0
      };
    }

    return { slope7d: 0, slope30d: 0 };
  } catch (error) {
    logger.error(`Error calculating EPSS slopes for ${cveId}:`, error);
    return { slope7d: 0, slope30d: 0 };
  }
}

/**
 * Update enrichment cache for a CVE
 *
 * @param {string} cveId - CVE identifier
 * @param {object} enrichmentData - Enrichment data to cache
 * @returns {Promise<void>}
 */
async function updateEnrichmentCache(cveId, enrichmentData) {
  try {
    const query = `
      INSERT INTO cve_enrichment_cache (
        cve_id,
        in_kev,
        has_metasploit,
        has_public_poc,
        has_shodan_exposure,
        current_epss_score,
        epss_7d_slope,
        epss_30d_slope,
        linked_actors_count,
        enriched_at,
        cache_valid_until
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW(), NOW() + INTERVAL '24 hours')
      ON CONFLICT (cve_id) DO UPDATE SET
        in_kev = EXCLUDED.in_kev,
        has_metasploit = EXCLUDED.has_metasploit,
        has_public_poc = EXCLUDED.has_public_poc,
        has_shodan_exposure = EXCLUDED.has_shodan_exposure,
        current_epss_score = EXCLUDED.current_epss_score,
        epss_7d_slope = EXCLUDED.epss_7d_slope,
        epss_30d_slope = EXCLUDED.epss_30d_slope,
        linked_actors_count = EXCLUDED.linked_actors_count,
        enriched_at = NOW(),
        cache_valid_until = NOW() + INTERVAL '24 hours',
        updated_at = NOW()
    `;

    await db.query(query, [
      cveId,
      enrichmentData.in_kev || false,
      enrichmentData.has_metasploit || false,
      enrichmentData.has_public_poc || false,
      enrichmentData.has_shodan_exposure || false,
      enrichmentData.epss_score || enrichmentData.current_epss_score || null,
      enrichmentData.epss_7d_slope || 0,
      enrichmentData.epss_30d_slope || 0,
      enrichmentData.linked_actors_count || 0
    ]);
  } catch (error) {
    logger.error(`Error updating enrichment cache for ${cveId}:`, error);
    throw error;
  }
}

/**
 * Get organization profile
 *
 * @param {number} orgId - Organization ID
 * @returns {Promise<object|null>} Organization profile or null
 */
async function getOrgProfile(orgId) {
  try {
    const query = `
      SELECT
        id,
        org_name,
        sectors,
        country,
        internet_exposure_pct,
        has_siem,
        has_edr,
        has_ndr,
        has_waf,
        custom_config_id
      FROM org_profiles
      WHERE id = $1
    `;

    const result = await db.query(query, [orgId]);

    if (result.rows.length === 0) {
      return null;
    }

    return result.rows[0];
  } catch (error) {
    logger.error(`Error getting org profile for ${orgId}:`, error);
    throw error;
  }
}

/**
 * Get EPSS-Plus configuration for an organization
 *
 * @param {number} orgId - Organization ID (if null, returns default config)
 * @returns {Promise<object>} Configuration with weights and thresholds
 */
async function getConfig(orgId = null) {
  try {
    let query;
    let params;

    if (orgId) {
      // Try to get org-specific config first
      query = `
        SELECT
          id,
          org_id,
          config_name,
          weights,
          thresholds,
          is_default,
          is_active
        FROM epss_plus_config
        WHERE (org_id = $1 OR org_id IS NULL)
          AND is_active = true
        ORDER BY org_id DESC NULLS LAST
        LIMIT 1
      `;
      params = [orgId];
    } else {
      // Get default config
      query = `
        SELECT
          id,
          org_id,
          config_name,
          weights,
          thresholds,
          is_default,
          is_active
        FROM epss_plus_config
        WHERE is_default = true
          AND is_active = true
        LIMIT 1
      `;
      params = [];
    }

    const result = await db.query(query, params);

    if (result.rows.length === 0) {
      // Return hardcoded default if no config exists
      return {
        id: null,
        config_name: 'Hardcoded Default',
        weights: {
          LR_kev: 20,
          LR_metasploit: 5,
          LR_public_poc: 3,
          K_internet_exposed: 3,
          LR_low_detection: 2,
          beta_av_network: 0.6,
          beta_av_adjacent: 0.3,
          beta_av_local: 0.1,
          beta_pr_none: 0.5,
          beta_pr_low: 0.2,
          beta_ui_none: 0.3,
          beta_scope_changed: 0.2,
          gamma: 2.0,
          lambda: 1.0
        },
        thresholds: {
          P1_critical: 85,
          P2_high: 65,
          P3_medium: 35
        }
      };
    }

    return result.rows[0];
  } catch (error) {
    logger.error(`Error getting config for org ${orgId}:`, error);
    throw error;
  }
}

/**
 * Save EPSS-Plus score to database
 *
 * @param {object} scoreData - Score data to save
 * @param {number} orgId - Organization ID
 * @returns {Promise<number>} Inserted score ID
 */
async function saveScore(scoreData, orgId) {
  try {
    const query = `
      INSERT INTO cve_epss_plus_scores (
        cve_id,
        org_id,
        epss_score,
        epss_plus_base_score,
        actor_pressure_score,
        final_score,
        priority_bucket,
        explainability,
        model_version,
        config_id
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
      RETURNING id
    `;

    const result = await db.query(query, [
      scoreData.cve_id,
      orgId,
      scoreData.epss_score || null,
      scoreData.epss_plus_base_score,
      scoreData.actor_pressure_score,
      scoreData.final_score,
      scoreData.priority_bucket,
      JSON.stringify(scoreData.explainability || {}),
      scoreData.model_version || '1.0',
      scoreData.config_id || null
    ]);

    return result.rows[0].id;
  } catch (error) {
    logger.error(`Error saving score for ${scoreData.cve_id}:`, error);
    throw error;
  }
}

/**
 * Get stored score for a CVE and organization
 *
 * @param {string} cveId - CVE identifier
 * @param {number} orgId - Organization ID
 * @returns {Promise<object|null>} Stored score or null
 */
async function getStoredScore(cveId, orgId) {
  try {
    const query = `
      SELECT
        id,
        cve_id,
        org_id,
        epss_score,
        epss_plus_base_score,
        actor_pressure_score,
        final_score,
        priority_bucket,
        explainability,
        model_version,
        scored_at
      FROM cve_epss_plus_scores
      WHERE cve_id = $1
        AND org_id = $2
      ORDER BY scored_at DESC
      LIMIT 1
    `;

    const result = await db.query(query, [cveId, orgId]);

    if (result.rows.length === 0) {
      return null;
    }

    return result.rows[0];
  } catch (error) {
    logger.error(`Error getting stored score for ${cveId}:`, error);
    throw error;
  }
}

/**
 * Get relevant threat actors for an organization
 *
 * @param {object} orgProfile - Organization profile
 * @param {number} limit - Maximum number of actors to return
 * @returns {Promise<Array>} Array of threat actor objects with relevance scores
 */
async function getRelevantActors(orgProfile, limit = 20) {
  try {
    const query = `
      SELECT
        ta.id,
        ta.external_id,
        ta.name,
        ta.aliases,
        ta.origin_country,
        ta.target_sectors,
        ta.target_countries,
        ta.ttps,
        ta.mitre_id,
        ta.activity_trend_score,
        ta.sophistication,
        ta.last_seen,
        calculate_actor_relevance(
          ta.target_sectors,
          ta.target_countries,
          $1::TEXT[],
          $2::VARCHAR(10)
        ) AS relevance_score
      FROM threat_actors ta
      WHERE ta.target_sectors && $1::TEXT[]
         OR $2 = ANY(ta.target_countries)
         OR 'EU' = ANY(ta.target_countries) AND $2 IN ('IT', 'FR', 'DE', 'ES', 'NL', 'PL')
      ORDER BY relevance_score DESC
      LIMIT $3
    `;

    const result = await db.query(query, [
      orgProfile.sectors || [],
      orgProfile.country || 'IT',
      limit
    ]);

    return result.rows;
  } catch (error) {
    logger.error('Error getting relevant actors:', error);
    throw error;
  }
}

/**
 * Get actor-CVE link (evidence of actor using this CVE)
 *
 * @param {string} actorId - Actor UUID
 * @param {string} cveId - CVE identifier
 * @returns {Promise<object|null>} Link data or null
 */
async function getActorCVELink(actorId, cveId) {
  try {
    const query = `
      SELECT
        id,
        actor_id,
        cve_id,
        evidence_type,
        confidence_score,
        source,
        reference_url
      FROM actor_cve_links
      WHERE actor_id = $1
        AND cve_id = $2
      ORDER BY confidence_score DESC
      LIMIT 1
    `;

    const result = await db.query(query, [actorId, cveId]);

    if (result.rows.length === 0) {
      return null;
    }

    return result.rows[0];
  } catch (error) {
    logger.error(`Error getting actor-CVE link for ${actorId} - ${cveId}:`, error);
    return null;
  }
}

/**
 * Check if a score is stale (older than threshold)
 *
 * @param {Date} scoredAt - Timestamp when score was calculated
 * @param {number} thresholdHours - Staleness threshold in hours (default: 24)
 * @returns {boolean} True if score is stale
 */
function isStale(scoredAt, thresholdHours = 24) {
  if (!scoredAt) return true;

  const scoredTime = new Date(scoredAt).getTime();
  const now = Date.now();
  const thresholdMs = thresholdHours * 60 * 60 * 1000;

  return (now - scoredTime) > thresholdMs;
}

module.exports = {
  getCVEEnrichment,
  getEPSSHistory,
  calculateEPSSSlopes,
  updateEnrichmentCache,
  getOrgProfile,
  getConfig,
  saveScore,
  getStoredScore,
  getRelevantActors,
  getActorCVELink,
  isStale
};
