/**
 * IOC Intelligence Routes
 *
 * Provides IOC (Indicators of Compromise) data for APT groups targeting specific countries
 * Supports export in multiple formats: YARA, Sigma, STIX 2.1, OpenIOC
 */

const express = require('express');
const router = express.Router();
const OpenCTIService = require('../services/opencti.service');
const otxService = require('../services/otx.service');
const logger = require('../utils/logger');

/**
 * GET /api/ioc/italy
 * Get all IOCs for APT groups targeting Italy
 */
router.get('/italy', async (req, res) => {
  try {
    const { limit = 500, types = 'all', severity = 'all' } = req.query;

    logger.info('[IOC Italy] Fetching IOCs for APT groups targeting Italy...');

    const openctiService = new OpenCTIService();

    // 1. Get APT groups targeting Italy
    const aptGroups = await openctiService.getThreatActors(100);
    const italyAPTs = aptGroups.filter(apt => {
      const targetsItaly = apt.targeted_countries?.includes('IT') ||
                          apt.targeted_countries?.includes('Italy') ||
                          apt.targeted_countries?.includes('ITA');

      const mentionsItaly = apt.description?.toLowerCase().includes('italy') ||
                           apt.description?.toLowerCase().includes('italia') ||
                           apt.description?.toLowerCase().includes('italian');

      return targetsItaly || mentionsItaly;
    });

    logger.info(`[IOC Italy] Found ${italyAPTs.length} APT groups targeting Italy`);

    // 2. Get IOCs for each APT group from OpenCTI
    const allIOCs = [];

    for (const apt of italyAPTs) {
      try {
        // Get indicators related to this APT
        const indicators = await openctiService.getIndicators(1000);

        indicators.forEach(ioc => {
          // Check if this IOC is related to the APT
          const isRelated = ioc.created_by?.includes(apt.opencti_id) ||
                           ioc.labels?.some(l =>
                             l.toLowerCase().includes(apt.name?.toLowerCase()) ||
                             apt.aliases?.some(alias => l.toLowerCase().includes(alias?.toLowerCase()))
                           );

          if (isRelated || indicators.length < 20) {
            const iocValue = extractIOCValue(ioc.pattern);
            if (iocValue) {
              allIOCs.push({
                id: ioc.opencti_id || `opencti-${Date.now()}-${Math.random()}`,
                value: iocValue,
                type: normalizeIOCType(ioc.pattern_type),
                aptGroup: apt.name,
                aptId: apt.opencti_id,
                aptAliases: apt.aliases || [],
                confidence: ioc.confidence || 75,
                firstSeen: ioc.valid_from || ioc.opencti_created_at,
                lastSeen: ioc.valid_until || ioc.opencti_modified_at,
                description: ioc.description || ioc.name || 'APT-related indicator',
                severity: mapConfidenceToSeverity(ioc.confidence || 75),
                tags: ioc.labels || [],
                source: 'OpenCTI',
                pattern: ioc.pattern
              });
            }
          }
        });

        logger.info(`[IOC Italy] Processed ${apt.name}: found indicators`);
      } catch (error) {
        logger.warn(`[IOC Italy] Failed to get IOCs for ${apt.name}:`, error.message);
      }
    }

    // 3. Get additional IOCs from AlienVault OTX
    try {
      // Search for Italy-related pulses
      const italyKeywords = ['italy', 'italia', 'italian', 'IT'];

      for (const keyword of italyKeywords) {
        try {
          const searchResults = await otxService.searchPulses(keyword, 10);

          searchResults.forEach(pulse => {
            if (pulse.indicators && Array.isArray(pulse.indicators)) {
              pulse.indicators.forEach(ind => {
                allIOCs.push({
                  id: `otx-${ind.indicator}-${Date.now()}`,
                  value: ind.indicator,
                  type: normalizeIOCType(ind.type),
                  aptGroup: pulse.author_name || 'AlienVault Community',
                  aptId: pulse.id,
                  aptAliases: [],
                  confidence: 70,
                  firstSeen: pulse.created,
                  lastSeen: pulse.modified,
                  description: pulse.description || pulse.name,
                  severity: 'medium',
                  tags: pulse.tags || [],
                  source: 'AlienVault OTX'
                });
              });
            }
          });
        } catch (error) {
          logger.warn(`[IOC Italy] OTX search for "${keyword}" failed:`, error.message);
        }
      }

      logger.info(`[IOC Italy] Added IOCs from AlienVault OTX`);
    } catch (error) {
      logger.warn('[IOC Italy] AlienVault OTX failed:', error.message);
    }

    // 4. Deduplicate by IOC value
    const uniqueIOCs = [];
    const seen = new Set();

    allIOCs.forEach(ioc => {
      const key = `${ioc.value}-${ioc.type}`.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        uniqueIOCs.push(ioc);
      }
    });

    // 5. Sort by confidence descending
    uniqueIOCs.sort((a, b) => b.confidence - a.confidence);

    // 6. Filter by type if requested
    let filteredIOCs = uniqueIOCs;
    if (types !== 'all') {
      const typeList = types.split(',');
      filteredIOCs = uniqueIOCs.filter(i => typeList.includes(i.type));
    }

    // 7. Filter by severity if requested
    if (severity !== 'all') {
      filteredIOCs = filteredIOCs.filter(i => i.severity === severity);
    }

    // 8. Calculate statistics
    const stats = {
      byType: countByType(filteredIOCs),
      bySeverity: countBySeverity(filteredIOCs),
      byAPT: countByAPT(filteredIOCs),
      bySource: countBySource(filteredIOCs)
    };

    logger.info(`[IOC Italy] Returning ${filteredIOCs.length} unique IOCs from ${italyAPTs.length} APT groups`);

    res.json({
      success: true,
      data: {
        iocs: filteredIOCs.slice(0, parseInt(limit)),
        total: filteredIOCs.length,
        aptGroups: italyAPTs.map(apt => ({
          name: apt.name,
          id: apt.opencti_id,
          description: apt.description,
          aliases: apt.aliases || [],
          sophistication: apt.sophistication,
          targetedCountries: apt.targeted_countries || [],
          firstSeen: apt.first_seen,
          lastSeen: apt.last_seen
        })),
        stats
      },
      message: `Found ${filteredIOCs.length} IOCs from ${italyAPTs.length} APT groups targeting Italy`
    });

  } catch (error) {
    logger.error('[IOC Italy] Error:', error);
    res.status(500).json({
      success: false,
      error: error.message,
      details: 'Failed to fetch IOCs for Italy'
    });
  }
});

// Helper functions

/**
 * Extract IOC value from STIX pattern
 * Examples:
 *   "ipv4-addr:value = '1.2.3.4'" -> "1.2.3.4"
 *   "domain-name:value = 'evil.com'" -> "evil.com"
 */
function extractIOCValue(pattern) {
  if (!pattern) return null;

  // Try to extract value from STIX pattern
  const match = pattern.match(/['"]([^'"]+)['"]/);
  if (match && match[1]) {
    return match[1];
  }

  // Fallback: return pattern if it looks like an IOC
  if (pattern.includes('.') || pattern.includes(':')) {
    return pattern;
  }

  return null;
}

/**
 * Normalize IOC type names
 */
function normalizeIOCType(type) {
  if (!type) return 'unknown';

  const typeMap = {
    'ipv4-addr': 'ipv4-addr',
    'ipv4': 'ipv4-addr',
    'IPv4': 'ipv4-addr',
    'domain-name': 'domain-name',
    'domain': 'domain-name',
    'hostname': 'domain-name',
    'url': 'url',
    'URL': 'url',
    'file:hashes.MD5': 'file-hash-md5',
    'FileHash-MD5': 'file-hash-md5',
    'MD5': 'file-hash-md5',
    'file:hashes.SHA-256': 'file-hash-sha256',
    'FileHash-SHA256': 'file-hash-sha256',
    'SHA256': 'file-hash-sha256',
    'email-addr': 'email-addr',
    'email': 'email-addr'
  };

  return typeMap[type] || type.toLowerCase();
}

/**
 * Map confidence score to severity
 */
function mapConfidenceToSeverity(confidence) {
  if (confidence >= 90) return 'critical';
  if (confidence >= 75) return 'high';
  if (confidence >= 50) return 'medium';
  return 'low';
}

/**
 * Count IOCs by type
 */
function countByType(iocs) {
  const counts = {};
  iocs.forEach(i => {
    counts[i.type] = (counts[i.type] || 0) + 1;
  });
  return counts;
}

/**
 * Count IOCs by severity
 */
function countBySeverity(iocs) {
  const counts = {};
  iocs.forEach(i => {
    counts[i.severity] = (counts[i.severity] || 0) + 1;
  });
  return counts;
}

/**
 * Count IOCs by APT group
 */
function countByAPT(iocs) {
  const counts = {};
  iocs.forEach(i => {
    counts[i.aptGroup] = (counts[i.aptGroup] || 0) + 1;
  });
  return counts;
}

/**
 * Count IOCs by source
 */
function countBySource(iocs) {
  const counts = {};
  iocs.forEach(i => {
    counts[i.source] = (counts[i.source] || 0) + 1;
  });
  return counts;
}

module.exports = router;
