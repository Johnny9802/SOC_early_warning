/**
 * CVSS Vector Parser Utility
 *
 * Parses CVSS v3.x vector strings to extract individual metric values
 * Used by EPSS-Plus scoring engine to calculate CVSS-based weights
 *
 * Example input: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
 * Example output: { AV: 'NETWORK', AC: 'LOW', PR: 'NONE', ... }
 */

/**
 * Mapping of CVSS metric abbreviations to full names
 */
const logger = require('./logger');
const METRIC_NAMES = {
  // Base Metrics
  AV: 'Attack Vector',
  AC: 'Attack Complexity',
  PR: 'Privileges Required',
  UI: 'User Interaction',
  S: 'Scope',
  C: 'Confidentiality',
  I: 'Integrity',
  A: 'Availability',

  // Temporal Metrics (optional)
  E: 'Exploit Code Maturity',
  RL: 'Remediation Level',
  RC: 'Report Confidence'
};

/**
 * Mapping of CVSS metric values (short form to long form)
 */
const METRIC_VALUES = {
  // Attack Vector
  N: 'NETWORK',
  A: 'ADJACENT_NETWORK',
  L: 'LOCAL',
  P: 'PHYSICAL',

  // Attack Complexity
  // L: 'LOW',  // Conflicts with Local
  // H: 'HIGH', // Conflicts with High in other metrics

  // Privileges Required
  // N: 'NONE',
  // L: 'LOW',
  // H: 'HIGH',

  // User Interaction
  // N: 'NONE',
  R: 'REQUIRED',

  // Scope
  U: 'UNCHANGED',
  C: 'CHANGED',

  // Impact Metrics (Confidentiality, Integrity, Availability)
  // N: 'NONE',
  // L: 'LOW',
  // H: 'HIGH',

  // Exploit Code Maturity
  X: 'NOT_DEFINED',
  // U: 'UNPROVEN',  // Conflicts
  POC: 'PROOF_OF_CONCEPT',
  F: 'FUNCTIONAL',
  // H: 'HIGH',

  // Remediation Level
  O: 'OFFICIAL_FIX',
  T: 'TEMPORARY_FIX',
  W: 'WORKAROUND',
  // U: 'UNAVAILABLE',

  // Report Confidence
  // U: 'UNKNOWN',
  // R: 'REASONABLE',
  // C: 'CONFIRMED'
};

/**
 * Context-aware value expansion
 * Since many abbreviations conflict, we need to know the metric name
 */
const CONTEXT_VALUES = {
  AV: { N: 'NETWORK', A: 'ADJACENT_NETWORK', L: 'LOCAL', P: 'PHYSICAL' },
  AC: { L: 'LOW', H: 'HIGH' },
  PR: { N: 'NONE', L: 'LOW', H: 'HIGH' },
  UI: { N: 'NONE', R: 'REQUIRED' },
  S: { U: 'UNCHANGED', C: 'CHANGED' },
  C: { N: 'NONE', L: 'LOW', H: 'HIGH' },
  I: { N: 'NONE', L: 'LOW', H: 'HIGH' },
  A: { N: 'NONE', L: 'LOW', H: 'HIGH' },
  E: { X: 'NOT_DEFINED', U: 'UNPROVEN', P: 'PROOF_OF_CONCEPT', F: 'FUNCTIONAL', H: 'HIGH' },
  RL: { X: 'NOT_DEFINED', O: 'OFFICIAL_FIX', T: 'TEMPORARY_FIX', W: 'WORKAROUND', U: 'UNAVAILABLE' },
  RC: { X: 'NOT_DEFINED', U: 'UNKNOWN', R: 'REASONABLE', C: 'CONFIRMED' }
};

/**
 * Parse a CVSS vector string into a structured object
 *
 * @param {string} vectorString - CVSS vector string (e.g., "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
 * @param {boolean} expandValues - If true, expand abbreviated values to full names (default: true)
 * @returns {object} Parsed CVSS metrics
 *
 * @example
 * parseCVSSVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
 * // Returns:
 * // {
 * //   version: "3.1",
 * //   AV: "NETWORK",
 * //   AC: "LOW",
 * //   PR: "NONE",
 * //   UI: "NONE",
 * //   S: "CHANGED",
 * //   C: "HIGH",
 * //   I: "HIGH",
 * //   A: "HIGH"
 * // }
 */
function parseCVSSVector(vectorString, expandValues = true) {
  if (!vectorString || typeof vectorString !== 'string') {
    throw new Error('Invalid CVSS vector: must be a non-empty string');
  }

  const parsed = {};

  // Split by forward slash
  const parts = vectorString.trim().split('/');

  if (parts.length === 0) {
    throw new Error('Invalid CVSS vector: empty or malformed');
  }

  // First part should be CVSS version (e.g., "CVSS:3.1")
  const versionPart = parts[0];
  if (versionPart.startsWith('CVSS:')) {
    parsed.version = versionPart.split(':')[1];
  }

  // Parse each metric
  for (let i = 1; i < parts.length; i++) {
    const part = parts[i].trim();
    if (!part) continue;

    const [metricKey, metricValue] = part.split(':');

    if (!metricKey || !metricValue) {
      logger.warn(`Skipping invalid metric: ${part}`);
      continue;
    }

    // Store the value (expanded or raw)
    if (expandValues && CONTEXT_VALUES[metricKey]) {
      parsed[metricKey] = CONTEXT_VALUES[metricKey][metricValue] || metricValue;
    } else {
      parsed[metricKey] = metricValue;
    }
  }

  return parsed;
}

/**
 * Validate if a CVSS vector string is well-formed
 *
 * @param {string} vectorString - CVSS vector to validate
 * @returns {boolean} True if valid, false otherwise
 */
function isValidCVSSVector(vectorString) {
  try {
    const parsed = parseCVSSVector(vectorString);

    // Must have version
    if (!parsed.version) return false;

    // Must have at least the base metrics
    const requiredMetrics = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
    const hasAllRequired = requiredMetrics.every(metric => parsed[metric]);

    return hasAllRequired;
  } catch (error) {
    return false;
  }
}

/**
 * Extract only the base metrics from a parsed CVSS vector
 *
 * @param {object} parsedVector - Parsed CVSS vector from parseCVSSVector()
 * @returns {object} Base metrics only
 */
function getBaseMetrics(parsedVector) {
  const baseMetrics = {};
  const baseKeys = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];

  baseKeys.forEach(key => {
    if (parsedVector[key]) {
      baseMetrics[key] = parsedVector[key];
    }
  });

  return baseMetrics;
}

/**
 * Get numeric weight for a specific CVSS metric value
 * Used by EPSS-Plus scoring engine
 *
 * @param {string} metric - Metric key (e.g., 'AV', 'PR')
 * @param {string} value - Metric value (e.g., 'NETWORK', 'NONE')
 * @param {object} weights - Custom weight configuration (optional)
 * @returns {number} Numeric weight for the metric value
 */
function getMetricWeight(metric, value, weights = {}) {
  // Default weights (from EPSS-Plus specification)
  const defaultWeights = {
    AV: {
      NETWORK: 0.6,
      ADJACENT_NETWORK: 0.3,
      LOCAL: 0.1,
      PHYSICAL: 0.0
    },
    PR: {
      NONE: 0.5,
      LOW: 0.2,
      HIGH: 0.0
    },
    UI: {
      NONE: 0.3,
      REQUIRED: 0.0
    },
    S: {
      CHANGED: 0.2,
      UNCHANGED: 0.0
    }
  };

  // Merge with custom weights
  const finalWeights = { ...defaultWeights, ...weights };

  if (!finalWeights[metric]) {
    return 0.0;
  }

  return finalWeights[metric][value] || 0.0;
}

/**
 * Calculate total CVSS contribution for EPSS-Plus scoring
 *
 * @param {string} vectorString - CVSS vector string
 * @param {object} customWeights - Custom weight configuration (optional)
 * @returns {object} Total weight and component breakdown
 *
 * @example
 * calculateCVSSContribution("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
 * // Returns:
 * // {
 * //   totalWeight: 1.6,
 * //   components: [
 * //     { metric: 'Attack Vector', value: 'NETWORK', weight: 0.6 },
 * //     { metric: 'Privileges Required', value: 'NONE', weight: 0.5 },
 * //     { metric: 'User Interaction', value: 'NONE', weight: 0.3 },
 * //     { metric: 'Scope', value: 'CHANGED', weight: 0.2 }
 * //   ]
 * // }
 */
function calculateCVSSContribution(vectorString, customWeights = {}) {
  const parsed = parseCVSSVector(vectorString);

  let totalWeight = 0.0;
  const components = [];

  // Metrics we care about for EPSS-Plus
  const relevantMetrics = ['AV', 'PR', 'UI', 'S'];

  relevantMetrics.forEach(metricKey => {
    const value = parsed[metricKey];
    if (!value) return;

    const weight = getMetricWeight(metricKey, value, customWeights);

    if (weight > 0) {
      totalWeight += weight;
      components.push({
        metric: METRIC_NAMES[metricKey],
        value: value,
        weight: weight
      });
    }
  });

  return {
    totalWeight,
    components
  };
}

/**
 * Convert CVSS base score to severity level
 *
 * @param {number} baseScore - CVSS base score (0.0 - 10.0)
 * @returns {string} Severity level ('NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
 */
function scoreToSeverity(baseScore) {
  if (baseScore === 0.0) return 'NONE';
  if (baseScore >= 0.1 && baseScore <= 3.9) return 'LOW';
  if (baseScore >= 4.0 && baseScore <= 6.9) return 'MEDIUM';
  if (baseScore >= 7.0 && baseScore <= 8.9) return 'HIGH';
  if (baseScore >= 9.0 && baseScore <= 10.0) return 'CRITICAL';
  return 'UNKNOWN';
}

module.exports = {
  parseCVSSVector,
  isValidCVSSVector,
  getBaseMetrics,
  getMetricWeight,
  calculateCVSSContribution,
  scoreToSeverity,
  METRIC_NAMES,
  CONTEXT_VALUES
};
