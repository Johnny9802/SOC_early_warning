/**
 * EPSS-Plus Prediction API Routes
 *
 * Endpoints for CVE risk scoring with Actor Intelligence
 */

const logger = require('../utils/logger');
const express = require('express');
const router = express.Router();
const { EPSSPlusEngine, ActorPressure, getOrgProfile, getConfig, saveScore, getStoredScore, isStale } = require('../services/epssplus');
const db = require('../database/db');

// Import rate limiter if available
let rateLimiter;
try {
  const { createRateLimiter } = require('../middleware/rateLimit');
  rateLimiter = createRateLimiter({
    windowMs: 60 * 1000, // 1 minute
    max: 20 // 20 requests per minute
  });
} catch (error) {
  logger.warn('Rate limiter not available, skipping');
  rateLimiter = (req, res, next) => next(); // No-op middleware
}

/**
 * Apply custom weights to config
 * Allows frontend to customize which signals are used and their weights
 */
function applyCustomWeights(baseConfig, customWeights) {
  const config = JSON.parse(JSON.stringify(baseConfig)); // Deep copy

  // Apply custom weights - only override what's provided
  const weightsMap = {
    // Signal toggles - if disabled, set weight to 0
    'useKEV': 'LR_kev',
    'useMetasploit': 'LR_metasploit',
    'usePublicPoC': 'LR_public_poc',
    'useInternetExposure': 'K_internet_exposed',
    'useLowDetection': 'LR_low_detection',
    'useEPSSTrend': 'gamma',
    'useActorPressure': 'lambda'
  };

  // Apply toggles
  for (const [toggleKey, weightKey] of Object.entries(weightsMap)) {
    if (customWeights[toggleKey] === false) {
      config.weights[weightKey] = 0; // Disable by setting to 0
    } else if (customWeights[weightKey] !== undefined) {
      config.weights[weightKey] = customWeights[weightKey];
    }
  }

  // Apply CVSS weights if CVSS is enabled
  if (customWeights.useCVSS !== false) {
    const cvssWeights = [
      'beta_av_network', 'beta_av_adjacent', 'beta_av_local',
      'beta_pr_none', 'beta_pr_low',
      'beta_ui_none',
      'beta_scope_changed'
    ];

    for (const key of cvssWeights) {
      if (customWeights[key] !== undefined) {
        config.weights[key] = customWeights[key];
      }
    }
  } else {
    // Disable all CVSS weights
    config.weights.beta_av_network = 0;
    config.weights.beta_av_adjacent = 0;
    config.weights.beta_av_local = 0;
    config.weights.beta_pr_none = 0;
    config.weights.beta_pr_low = 0;
    config.weights.beta_ui_none = 0;
    config.weights.beta_scope_changed = 0;
  }

  return config;
}

/**
 * Calculate score based on calculation type
 */
async function calculateScore(cveId, orgProfile, config, calculationType, customWeights = null) {
  const { getCVEEnrichment } = require('../services/epssplus/dbHelpers');

  if (calculationType === 'standard') {
    // Standard EPSS - just use base EPSS score
    const enrichment = await getCVEEnrichment(cveId);
    if (!enrichment || !enrichment.current_epss_score) {
      throw new Error('EPSS data not available');
    }

    const epssScore = parseFloat(enrichment.current_epss_score);
    const scaledScore = Math.round(epssScore * 100);

    // Determine priority based on EPSS score
    let bucket = 'P4';
    if (scaledScore >= 80) bucket = 'P1';
    else if (scaledScore >= 60) bucket = 'P2';
    else if (scaledScore >= 40) bucket = 'P3';

    return {
      cve_id: cveId,
      base_score: scaledScore,
      epss_score: epssScore,
      final_score: scaledScore,
      priority_bucket: bucket,
      explainability: {
        calculation_type: 'standard_epss',
        base_epss: epssScore,
        description: 'Score based directly on EPSS probability from FIRST.org'
      }
    };

  } else if (calculationType === 'safe') {
    // Safe Score - Weighted formula using guaranteed CVE data only
    // Formula: Score = 100 × (w₁·EPSS + w₂·CVSS/10 + w₃·AgeNormalized + w₄·KEV + w₅·SeverityWeight)
    const enrichment = await getCVEEnrichment(cveId);
    const { findByCveId } = require('../database/postgres').vulnerabilityOps;
    const cveDetails = await findByCveId(cveId);

    if (!cveDetails) {
      throw new Error('CVE data not available');
    }

    // Get custom weights or use defaults
    const weights = customWeights?.weights || {
      epss: 0.50,
      cvss: 0.20,
      age: 0.15,
      kev: 0.10,
      severity: 0.05
    };

    // Component 1: EPSS Score - default to 0 if missing
    const epssScore = enrichment?.current_epss_score ? parseFloat(enrichment.current_epss_score) : 0;
    const epssComponent = epssScore * weights.epss;

    // Component 2: CVSS Score - normalize to 0-1 scale
    const cvssScore = cveDetails.cvss_score || 0;
    const cvssComponent = (cvssScore / 10) * weights.cvss;

    // Component 3: Published Age - newer CVEs get higher scores
    const publishedDate = new Date(cveDetails.published_at);
    const ageInDays = (Date.now() - publishedDate.getTime()) / (1000 * 60 * 60 * 24);
    // Normalize age: 0 days = 1.0, 365 days = 0.5, 730+ days = 0
    const ageNormalized = Math.max(0, Math.min(1, 1 - (ageInDays / 730)));
    const ageComponent = ageNormalized * weights.age;

    // Component 4: KEV Status
    const inKEV = enrichment?.in_kev || cveDetails.cisa_kev || false;
    const kevComponent = inKEV ? weights.kev : 0;

    // Component 5: Severity Weight
    const severity = (cveDetails.severity || 'unknown').toLowerCase();
    const severityWeights = {
      'critical': 1.0,
      'gravissimo': 1.0,
      'high': 0.75,
      'alto': 0.75,
      'medium': 0.5,
      'medio': 0.5,
      'low': 0.25,
      'basso': 0.25,
      'unknown': 0.1
    };
    const severityWeight = severityWeights[severity] || 0.1;
    const severityComponent = severityWeight * weights.severity;

    // Calculate final score
    const score = Math.round((epssComponent + cvssComponent + ageComponent + kevComponent + severityComponent) * 100);

    // Determine priority based on score
    let bucket = 'P4';
    if (score >= 75) bucket = 'P1';
    else if (score >= 55) bucket = 'P2';
    else if (score >= 35) bucket = 'P3';

    return {
      cve_id: cveId,
      base_score: score,
      epss_score: epssScore,
      cvss_score: cvssScore,
      in_kev: inKEV,
      severity,
      published_date: cveDetails.published_at,
      age_in_days: Math.round(ageInDays),
      final_score: score,
      priority_bucket: bucket,
      explainability: {
        calculation_type: 'safe_score',
        formula: `100 × (${weights.epss.toFixed(2)}·EPSS + ${weights.cvss.toFixed(2)}·CVSS/10 + ${weights.age.toFixed(2)}·Age + ${weights.kev.toFixed(2)}·KEV + ${weights.severity.toFixed(2)}·Severity)`,
        components: {
          epss: { value: epssScore, weight: weights.epss, contribution: epssComponent },
          cvss: { value: cvssScore, weight: weights.cvss, contribution: cvssComponent },
          age: { days: Math.round(ageInDays), normalized: ageNormalized.toFixed(3), weight: weights.age, contribution: ageComponent },
          kev: { status: inKEV, weight: weights.kev, contribution: kevComponent },
          severity: { level: severity, weight_value: severityWeight, weight: weights.severity, contribution: severityComponent }
        },
        description: customWeights?.weights ? 'Weighted formula with custom weights using guaranteed CVE data fields.' : 'Weighted formula using guaranteed CVE data fields. All fields have safe fallbacks.',
        custom_weights: customWeights?.weights ? true : false
      }
    };

  } else if (calculationType === 'basic') {
    // Basic - CVSS + KEV with customizable parameters
    const enrichment = await getCVEEnrichment(cveId);
    const { findByCveId } = require('../database/postgres').vulnerabilityOps;
    const cveDetails = await findByCveId(cveId);

    // Try to get CVSS from either enrichment or cveDetails
    const cvssScore = enrichment?.cvss_score
      ? parseFloat(enrichment.cvss_score)
      : cveDetails?.cvss_score
        ? parseFloat(cveDetails.cvss_score)
        : null;

    if (!cvssScore) {
      throw new Error('CVSS data not available');
    }

    // Get KEV status from either source
    const inKEV = enrichment?.in_kev || cveDetails?.cisa_kev || false;

    // Get custom config or use defaults
    const cvssScaling = customWeights?.cvssScaling || 10;
    const kevMultiplier = customWeights?.kevMultiplier || 1.5;

    let score = cvssScore * cvssScaling; // Scale to 0-100

    // Apply KEV multiplier
    if (inKEV) {
      score = Math.min(100, score * kevMultiplier);
    }

    score = Math.round(score);

    // Determine priority based on score
    let bucket = 'P4';
    if (score >= 85) bucket = 'P1';
    else if (score >= 70) bucket = 'P2';
    else if (score >= 50) bucket = 'P3';

    return {
      cve_id: cveId,
      base_score: score,
      cvss_score: cvssScore,
      in_kev: inKEV,
      final_score: score,
      priority_bucket: bucket,
      explainability: {
        calculation_type: 'basic_risk',
        cvss_score: cvssScore,
        cvss_scaling: cvssScaling,
        kev_multiplier: inKEV ? kevMultiplier : 1.0,
        formula: `Score = min(100, CVSS × ${cvssScaling}${inKEV ? ` × ${kevMultiplier}` : ''})`,
        description: customWeights ? 'Simple risk score with custom CVSS scaling and KEV multiplier' : 'Simple risk score based on CVSS severity and KEV status',
        custom_config: customWeights ? true : false
      }
    };

  } else {
    // Advanced EPSS-Plus - full algorithm
    const baseScore = await EPSSPlusEngine.calculateBaseScore(cveId, config);
    const aps = await ActorPressure.calculate(cveId, orgProfile);
    const finalScore = EPSSPlusEngine.combineFinalScore(baseScore, aps, config);

    return {
      cve_id: cveId,
      epss_score: baseScore.contributions.base_epss,
      epss_plus_base_score: baseScore.score,
      actor_pressure_score: aps,
      final_score: finalScore.score,
      priority_bucket: finalScore.bucket,
      explainability: finalScore.explainability
    };
  }
}

/**
 * Input validation helpers
 */
function validateCVEIds(cveIds) {
  if (!cveIds || !Array.isArray(cveIds)) {
    return { valid: false, error: 'cve_ids must be an array' };
  }

  if (cveIds.length === 0) {
    return { valid: false, error: 'cve_ids array cannot be empty' };
  }

  if (cveIds.length > 100) {
    return { valid: false, error: 'Maximum 100 CVEs per request' };
  }

  // Validate CVE ID format
  const cveRegex = /^CVE-\d{4}-\d{4,}$/;
  const invalidCVEs = cveIds.filter(id => !cveRegex.test(id));

  if (invalidCVEs.length > 0) {
    return {
      valid: false,
      error: `Invalid CVE ID format: ${invalidCVEs.slice(0, 5).join(', ')}${invalidCVEs.length > 5 ? '...' : ''}`
    };
  }

  return { valid: true };
}

function validateOrgId(orgId) {
  if (!orgId) {
    return { valid: false, error: 'org_id is required' };
  }

  const id = parseInt(orgId);
  if (isNaN(id) || id <= 0) {
    return { valid: false, error: 'org_id must be a positive integer' };
  }

  return { valid: true, orgId: id };
}

/**
 * POST /api/epss-plus/score
 *
 * Score a batch of CVEs for an organization
 *
 * Request body:
 * {
 *   "cve_ids": ["CVE-2024-1234", "CVE-2024-5678"],
 *   "org_id": 1,
 *   "recalculate": false  // Optional: force recalculation even if cached
 * }
 *
 * Response:
 * {
 *   "success": true,
 *   "scores": [
 *     {
 *       "cve_id": "CVE-2024-1234",
 *       "epss_plus_base_score": 75,
 *       "actor_pressure_score": 0.65,
 *       "final_score": 82,
 *       "priority_bucket": "P2",
 *       "explainability": { ... }
 *     }
 *   ],
 *   "stats": {
 *     "total": 2,
 *     "p1": 0,
 *     "p2": 1,
 *     "p3": 1,
 *     "p4": 0
 *   }
 * }
 */
router.post('/score', rateLimiter, async (req, res) => {
  const startTime = Date.now();

  try {
    const { cve_ids, org_id, recalculate = false, custom_weights, calculation_type = 'advanced' } = req.body;

    // Validate inputs
    const cveValidation = validateCVEIds(cve_ids);
    if (!cveValidation.valid) {
      return res.status(400).json({
        success: false,
        error: cveValidation.error
      });
    }

    const orgValidation = validateOrgId(org_id);
    if (!orgValidation.valid) {
      return res.status(400).json({
        success: false,
        error: orgValidation.error
      });
    }

    const validOrgId = orgValidation.orgId;

    // Get org profile and config
    const orgProfile = await getOrgProfile(validOrgId);
    if (!orgProfile) {
      return res.status(404).json({
        success: false,
        error: `Organization ${validOrgId} not found`
      });
    }

    let config = await getConfig(validOrgId);

    // Apply custom weights if provided
    if (custom_weights) {
      config = applyCustomWeights(config, custom_weights);
    }

    // Validate config
    try {
      EPSSPlusEngine.validateConfig(config);
    } catch (error) {
      return res.status(500).json({
        success: false,
        error: `Configuration error: ${error.message}`
      });
    }

    // Score each CVE
    const scores = [];
    const stats = { total: 0, p1: 0, p2: 0, p3: 0, p4: 0 };

    for (const cveId of cve_ids) {
      try {
        let scoreData;

        // Check if we have a cached score (unless recalculate is forced)
        // Only use cache for advanced mode to keep it simple
        if (!recalculate && calculation_type === 'advanced') {
          const cachedScore = await getStoredScore(cveId, validOrgId);
          if (cachedScore && !isStale(cachedScore.scored_at)) {
            // Use cached score
            scoreData = {
              cve_id: cachedScore.cve_id,
              epss_plus_base_score: cachedScore.epss_plus_base_score,
              actor_pressure_score: parseFloat(cachedScore.actor_pressure_score),
              final_score: cachedScore.final_score,
              priority_bucket: cachedScore.priority_bucket,
              explainability: cachedScore.explainability,
              cached: true,
              scored_at: cachedScore.scored_at
            };

            scores.push(scoreData);
            stats.total++;
            const bucket = scoreData.priority_bucket.toLowerCase();
            if (stats[bucket] !== undefined) stats[bucket]++;
            continue;
          }
        }

        // Calculate new score using appropriate method
        scoreData = await calculateScore(cveId, orgProfile, config, calculation_type, custom_weights);
        scoreData.cached = false;

        // Save to database (async, don't wait) - only for advanced mode
        if (calculation_type === 'advanced') {
          saveScore(scoreData, validOrgId).catch(err =>
            logger.error(`Failed to save score for ${cveId}:`, err)
          );
        }

        scores.push(scoreData);
        stats.total++;
        const bucket = scoreData.priority_bucket.toLowerCase();
        if (stats[bucket] !== undefined) stats[bucket]++;

      } catch (error) {
        logger.error(`Error scoring ${cveId}:`, error);
        scores.push({
          cve_id: cveId,
          error: error.message,
          final_score: null,
          priority_bucket: null
        });
      }
    }

    const duration = Date.now() - startTime;

    res.json({
      success: true,
      scores,
      stats,
      metadata: {
        org_id: validOrgId,
        org_name: orgProfile.org_name,
        config_used: config.config_name,
        duration_ms: duration,
        timestamp: new Date().toISOString()
      }
    });

  } catch (error) {
    logger.error('Error in batch scoring:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/epss-plus/score/:cveId
 *
 * Get detailed score for a single CVE
 *
 * Query params:
 * - org_id: Organization ID (required)
 * - recalculate: Force recalculation (optional, default: false)
 *
 * Response:
 * {
 *   "success": true,
 *   "score": {
 *     "cve_id": "CVE-2024-1234",
 *     "final_score": 82,
 *     "priority_bucket": "P2",
 *     "explainability": { ... },
 *     "top_actors": [ ... ],
 *     "remediation_timeline": { ... }
 *   }
 * }
 */
router.get('/score/:cveId', async (req, res) => {
  try {
    const { cveId } = req.params;
    const { org_id, recalculate = 'false' } = req.query;

    // Validate CVE ID
    const cveValidation = validateCVEIds([cveId]);
    if (!cveValidation.valid) {
      return res.status(400).json({
        success: false,
        error: 'Invalid CVE ID format'
      });
    }

    // Validate org ID
    const orgValidation = validateOrgId(org_id);
    if (!orgValidation.valid) {
      return res.status(400).json({
        success: false,
        error: orgValidation.error
      });
    }

    const validOrgId = orgValidation.orgId;
    const forceRecalc = recalculate === 'true';

    // Get org profile and config
    const orgProfile = await getOrgProfile(validOrgId);
    if (!orgProfile) {
      return res.status(404).json({
        success: false,
        error: `Organization ${validOrgId} not found`
      });
    }

    const config = await getConfig(validOrgId);

    let scoreData;

    // Check cache first (unless forced recalculation)
    if (!forceRecalc) {
      const cachedScore = await getStoredScore(cveId, validOrgId);
      if (cachedScore && !isStale(cachedScore.scored_at, 24)) {
        scoreData = cachedScore;
        scoreData.cached = true;
      }
    }

    // Calculate if no cache or forced
    if (!scoreData) {
      const baseScore = await EPSSPlusEngine.calculateBaseScore(cveId, config);
      const aps = await ActorPressure.calculate(cveId, orgProfile);
      const finalScore = EPSSPlusEngine.combineFinalScore(baseScore, aps, config);

      // Get top contributing actors
      const topActors = await ActorPressure.getTopActors(cveId, orgProfile, 5);

      scoreData = {
        cve_id: cveId,
        epss_score: baseScore.contributions.base_epss,
        epss_plus_base_score: baseScore.score,
        actor_pressure_score: aps,
        final_score: finalScore.score,
        priority_bucket: finalScore.bucket,
        explainability: finalScore.explainability,
        top_actors: topActors,
        remediation_timeline: EPSSPlusEngine.getRemediationTimeline(finalScore.bucket),
        cached: false
      };

      // Save to database (async)
      saveScore(scoreData, validOrgId).catch(err =>
        logger.error(`Failed to save score:`, err)
      );
    } else {
      // Get top actors even for cached scores
      const topActors = await ActorPressure.getTopActors(cveId, orgProfile, 5);
      scoreData.top_actors = topActors;
      scoreData.remediation_timeline = EPSSPlusEngine.getRemediationTimeline(scoreData.priority_bucket);
    }

    res.json({
      success: true,
      score: scoreData
    });

  } catch (error) {
    logger.error('Error getting CVE score:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/epss-plus/actors/relevant
 *
 * Get threat actors relevant to an organization
 *
 * Query params:
 * - org_id: Organization ID (required)
 * - limit: Max actors to return (optional, default: 10)
 *
 * Response:
 * {
 *   "success": true,
 *   "actors": [ ... ],
 *   "stats": { ... }
 * }
 */
router.get('/actors/relevant', async (req, res) => {
  try {
    const { org_id, limit = 10 } = req.query;

    const orgValidation = validateOrgId(org_id);
    if (!orgValidation.valid) {
      return res.status(400).json({
        success: false,
        error: orgValidation.error
      });
    }

    const validOrgId = orgValidation.orgId;
    const validLimit = Math.min(100, Math.max(1, parseInt(limit) || 10));

    const orgProfile = await getOrgProfile(validOrgId);
    if (!orgProfile) {
      return res.status(404).json({
        success: false,
        error: `Organization ${validOrgId} not found`
      });
    }

    // Get relevant actors
    const { getRelevantActors } = require('../services/epssplus/dbHelpers');
    const actors = await getRelevantActors(orgProfile, validLimit);

    // Get aggregate stats
    const stats = await ActorPressure.getActorPressureStats(orgProfile);

    res.json({
      success: true,
      actors,
      stats,
      org_profile: {
        org_name: orgProfile.org_name,
        sectors: orgProfile.sectors,
        country: orgProfile.country
      }
    });

  } catch (error) {
    logger.error('Error getting relevant actors:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/epss-plus/config/:orgId
 *
 * Get EPSS-Plus configuration for an organization
 *
 * Response:
 * {
 *   "success": true,
 *   "config": {
 *     "id": 1,
 *     "config_name": "Default Config",
 *     "weights": { ... },
 *     "thresholds": { ... }
 *   }
 * }
 */
router.get('/config/:orgId', async (req, res) => {
  try {
    const { orgId } = req.params;

    const orgValidation = validateOrgId(orgId);
    if (!orgValidation.valid) {
      return res.status(400).json({
        success: false,
        error: orgValidation.error
      });
    }

    const config = await getConfig(orgValidation.orgId);

    res.json({
      success: true,
      config
    });

  } catch (error) {
    logger.error('Error getting config:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/epss-plus/config
 *
 * Create or update EPSS-Plus configuration
 *
 * Request body:
 * {
 *   "org_id": 1,
 *   "config_name": "Custom Config",
 *   "weights": { ... },
 *   "thresholds": { ... }
 * }
 *
 * Response:
 * {
 *   "success": true,
 *   "config_id": 2
 * }
 */
router.post('/config', async (req, res) => {
  try {
    const { org_id, config_name, weights, thresholds } = req.body;

    // Validate org ID
    const orgValidation = validateOrgId(org_id);
    if (!orgValidation.valid) {
      return res.status(400).json({
        success: false,
        error: orgValidation.error
      });
    }

    // Validate config name
    if (!config_name || typeof config_name !== 'string' || config_name.trim().length === 0) {
      return res.status(400).json({
        success: false,
        error: 'config_name is required and must be a non-empty string'
      });
    }

    // Validate weights and thresholds
    try {
      EPSSPlusEngine.validateConfig({ weights, thresholds });
    } catch (error) {
      return res.status(400).json({
        success: false,
        error: `Invalid configuration: ${error.message}`
      });
    }

    // Save config to database
    const db = require('../database/db');
    const query = `
      INSERT INTO epss_plus_config (org_id, config_name, weights, thresholds, is_active)
      VALUES ($1, $2, $3, $4, true)
      ON CONFLICT (org_id, config_name) DO UPDATE SET
        weights = EXCLUDED.weights,
        thresholds = EXCLUDED.thresholds,
        is_active = true,
        updated_at = NOW()
      RETURNING id
    `;

    const result = await db.query(query, [
      orgValidation.orgId,
      config_name.trim(),
      JSON.stringify(weights),
      JSON.stringify(thresholds)
    ]);

    const configId = result.rows[0].id;

    res.json({
      success: true,
      config_id: configId,
      message: 'Configuration saved successfully'
    });

  } catch (error) {
    logger.error('Error saving config:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/epss-plus/orgs
 *
 * Get list of organizations
 *
 * Response:
 * {
 *   "success": true,
 *   "orgs": [
 *     { "id": 1, "org_name": "Default Organization", "country": "IT", "sectors": [...] }
 *   ]
 * }
 */
router.get('/orgs', async (req, res) => {
  try {
    const db = require('../database/db');
    const query = `
      SELECT id, org_name, sectors, country, internet_exposure_pct, has_siem, has_edr
      FROM org_profiles
      ORDER BY org_name ASC
    `;

    const result = await db.query(query);

    res.json({
      success: true,
      orgs: result.rows
    });

  } catch (error) {
    logger.error('Error getting organizations:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/epss-plus/top-cves
 * Get top critical CVEs for scoring
 *
 * Query params:
 * - limit: Number of CVEs to return (default: 50)
 * - min_cvss: Minimum CVSS score (default: 7.0)
 */
router.get('/top-cves', async (req, res) => {
  try {
    const limit = parseInt(req.query.limit) || 50;
    const minCvss = parseFloat(req.query.min_cvss) || 7.0;

    // Prioritize CVEs with rich data (EPSS, KEV, exploits)
    const query = `
      SELECT cve_id, cvss_score, severity, epss_score, cisa_kev, exploit_available
      FROM vulnerabilities
      WHERE cvss_score >= $1
      ORDER BY
        -- Prioritize CVEs with EPSS data
        CASE WHEN epss_score IS NOT NULL AND epss_score > 0 THEN 0 ELSE 1 END,
        -- Then by KEV
        CASE WHEN cisa_kev THEN 0 ELSE 1 END,
        -- Then by CVSS score
        cvss_score DESC,
        -- Finally by EPSS score
        epss_score DESC NULLS LAST
      LIMIT $2
    `;

    const result = await db.query(query, [minCvss, limit]);

    res.json({
      success: true,
      cves: result.rows.map(row => row.cve_id),
      total: result.rows.length,
      stats: {
        with_epss: result.rows.filter(r => r.epss_score > 0).length,
        with_kev: result.rows.filter(r => r.cisa_kev).length,
        with_exploit: result.rows.filter(r => r.exploit_available).length
      }
    });

  } catch (error) {
    logger.error('Error getting top CVEs:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

module.exports = router;
