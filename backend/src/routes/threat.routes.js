const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const CVEFeedService = require('../services/cvefeed.service');
const OpenCTIService = require('../services/opencti.service');
const OpenCTIPersistenceService = require('../services/opencti.persistence.service');
const ThreatGraphService = require('../services/threatgraph.service');
const { cveLimiter } = require('../middleware/rateLimit');
const { parseAndValidateFilters, applyFiltersToArray } = require('../utils/filters');
const axios = require('axios');

const cveService = new CVEFeedService();
const openCTIService = new OpenCTIService();
const openctiPersistenceService = new OpenCTIPersistenceService();
const threatGraphService = new ThreatGraphService();

// Get Windows CVEs (with rate limiting and filters)
router.get('/cve/windows', cveLimiter, async (req, res) => {
  try {
    const { limit = 10, provider = 'nvd', startDate, endDate, status, country } = req.query;

    // Validate filters
    const filterValidation = parseAndValidateFilters({ startDate, endDate, status, country });
    if (!filterValidation.valid) {
      return res.status(400).json({
        success: false,
        error: 'Invalid filter parameters',
        details: filterValidation.errors
      });
    }

    const cves = await cveService.getWindowsCVEs(parseInt(limit, 10), provider);

    // Apply filters to results
    const filtered = applyFiltersToArray(cves, filterValidation.filters, {
      date: 'published',
      status: 'status',
      country: 'country_code'
    });

    res.json({
      success: true,
      data: filtered,
      count: filtered.length,
      total: cves.length,
      filters: filterValidation.filters
    });
  } catch (error) {
    logger.error('[ThreatRoutes] CVE error:', error);
    res.status(error.message.includes('Rate limit') ? 429 : 500).json({
      success: false,
      error: error.message || 'Failed to fetch CVEs'
    });
  }
});

// Search CVEs by keyword (with filters)
router.get('/cve/search/:keyword', cveLimiter, async (req, res) => {
  try {
    const { keyword } = req.params;
    const { limit = 20, provider = 'nvd', startDate, endDate, status, country } = req.query;

    // Validate filters
    const filterValidation = parseAndValidateFilters({ startDate, endDate, status, country });
    if (!filterValidation.valid) {
      return res.status(400).json({
        success: false,
        error: 'Invalid filter parameters',
        details: filterValidation.errors
      });
    }

    const cves = await cveService.searchCVEsByKeyword(keyword, parseInt(limit, 10), provider);

    // Apply filters
    const filtered = applyFiltersToArray(cves, filterValidation.filters, {
      date: 'published',
      status: 'status',
      country: 'country_code'
    });

    res.json({
      success: true,
      data: filtered,
      count: filtered.length,
      total: cves.length,
      keyword,
      filters: filterValidation.filters
    });
  } catch (error) {
    logger.error('[ThreatRoutes] CVE search error:', error);
    res.status(error.message.includes('Rate limit') ? 429 : 500).json({
      success: false,
      error: error.message || 'Failed to search CVEs'
    });
  }
});

// Get specific CVE details
router.get('/cve/:cveId', cveLimiter, async (req, res) => {
  try {
    const { provider } = req.query;
    const cve = await cveService.getCVEDetails(req.params.cveId, provider);

    res.json({
      success: true,
      data: cve
    });
  } catch (error) {
    logger.error('[ThreatRoutes] CVE details error:', error);
    res.status(error.message.includes('Rate limit') ? 429 : 500).json({
      success: false,
      error: error.message || 'Failed to fetch CVE details'
    });
  }
});

// Get threat actors (with filters and persistence)
router.get('/actors', async (req, res) => {
  try {
    const { startDate, endDate, status, state, country, nation, forceRefresh } = req.query;

    // Validate filters
    const filterValidation = parseAndValidateFilters({
      startDate,
      endDate,
      status: status || state,
      country: country || nation
    });
    if (!filterValidation.valid) {
      return res.status(400).json({
        success: false,
        error: 'Invalid filter parameters',
        details: filterValidation.errors
      });
    }

    if (!openCTIService.isConfigured()) {
      return res.json({
        success: true,
        data: [],
        message: 'OpenCTI not configured',
        filters: filterValidation.filters
      });
    }

    // Use persistence service for caching and DB storage
    const result = await openctiPersistenceService.getThreatActors({
      limit: 100,
      forceRefresh: forceRefresh === 'true'
    });

    // Apply filters to threat actors
    const filtered = applyFiltersToArray(result.data, filterValidation.filters, {
      date: 'created',
      status: 'status',
      country: 'country'
    });

    res.json({
      success: true,
      data: filtered,
      count: filtered.length,
      total: result.data.length,
      source: result.source,
      cached: result.cached,
      filters: filterValidation.filters
    });
  } catch (error) {
    logger.error('[ThreatRoutes] Threat actors error:', error);

    // Determine appropriate status code
    let statusCode = 500;
    if (error.message.includes('not configured') || error.message.includes('unavailable')) {
      statusCode = 503; // Service Unavailable
    } else if (error.message.includes('timeout')) {
      statusCode = 504; // Gateway Timeout
    }

    res.status(statusCode).json({
      success: false,
      error: 'Failed to fetch threat actors',
      details: error.message
    });
  }
});

// Get malware families - MULTI-TIER DATA SOURCE INTEGRATION
router.get('/malware', async (req, res) => {
  try {
    const { family, limit = 50, orderBy = 'created_at', orderMode = 'desc' } = req.query;

    logger.info('🦠 [Malware Endpoint] Fetching malware from multiple sources...');

    const allMalware = [];
    const sources = [];
    const errors = [];

    // SOURCE 1: OpenCTI (primary - high confidence)
    try {
      logger.info('🔍 [Source 1] Attempting OpenCTI...');
      const openctiData = await openctiPersistenceService.getMalware({ limit: parseInt(limit) });

      if (openctiData && openctiData.data && openctiData.data.length > 0) {
        logger.info(`✅ [OpenCTI] Retrieved ${openctiData.data.length} malware families`);

        allMalware.push(...openctiData.data.map(m => ({
          id: m.opencti_id || m.id,
          name: m.name,
          description: m.description || 'No description available',
          aliases: m.aliases || [],
          malware_types: m.malware_types || ['unknown'],
          platforms: m.platforms || [],
          capabilities: m.capabilities || [],
          threat_actors: m.threat_actors || [],
          first_seen: m.first_seen,
          last_seen: m.last_seen,
          modified: m.modified || m.last_seen,
          confidence: m.confidence_score || 80,
          source: 'OpenCTI',
          is_family: m.is_family || false
        })));

        sources.push('OpenCTI');
      } else {
        logger.warn('⚠️  [OpenCTI] No data returned');
      }
    } catch (err) {
      logger.warn('⚠️  [OpenCTI] Failed:', err.message);
      errors.push({ source: 'OpenCTI', error: err.message });
    }

    // SOURCE 2: AlienVault OTX (secondary - medium confidence)
    if (allMalware.length < limit) {
      try {
        logger.info('🔍 [Source 2] Attempting AlienVault OTX...');
        const otxService = require('../services/otx.service');

        // Get recent pulses tagged with malware
        const otxPulses = await otxService.getRecentPulses(parseInt(limit));

        if (otxPulses && otxPulses.length > 0) {
          // Filter for malware-related pulses
          const malwarePulses = otxPulses.filter(pulse => {
            const malwareTags = ['malware', 'trojan', 'ransomware', 'backdoor', 'rat', 'rootkit', 'spyware', 'worm'];
            return pulse.tags?.some(tag =>
              malwareTags.some(mt => tag.toLowerCase().includes(mt))
            ) || pulse.malware_families?.length > 0;
          });

          logger.info(`✅ [AlienVault OTX] Found ${malwarePulses.length} malware-related pulses`);

          // Transform OTX pulses to malware format
          const transformed = malwarePulses.map(pulse => {
            // Extract malware family name from tags or name
            const malwareName = pulse.malware_families?.[0] ||
                               pulse.name.split(' ')[0] ||
                               pulse.tags?.find(t => t.length > 3) ||
                               'Unknown';

            return {
              id: `otx-${pulse.id}`,
              name: malwareName,
              description: pulse.description || `Malware intelligence from OTX pulse: ${pulse.name}`,
              aliases: pulse.tags?.slice(0, 5) || [],
              malware_types: pulse.malware_families ||
                            (pulse.tags?.filter(t => ['trojan', 'ransomware', 'backdoor', 'rat'].includes(t.toLowerCase())) || ['unknown']),
              platforms: [],
              capabilities: [],
              threat_actors: pulse.adversary ? [pulse.adversary] : [],
              first_seen: pulse.created,
              last_seen: pulse.modified,
              modified: pulse.modified,
              confidence: 60, // OTX has lower confidence than OpenCTI
              source: 'AlienVault OTX',
              is_family: true,
              indicators: pulse.indicators?.slice(0, 5) || [],
              pulse_count: 1
            };
          });

          allMalware.push(...transformed);
          sources.push('AlienVault OTX');
        } else {
          logger.warn('⚠️  [AlienVault OTX] No malware pulses found');
        }
      } catch (err) {
        logger.warn('⚠️  [AlienVault OTX] Failed:', err.message);
        errors.push({ source: 'AlienVault OTX', error: err.message });
      }
    }

    // SOURCE 3: ThreatFox (abuse.ch) (tertiary - IOC-based)
    if (allMalware.length < limit) {
      try {
        logger.info('🔍 [Source 3] Attempting ThreatFox (abuse.ch)...');

        const threatFoxResponse = await axios.post(
          'https://threatfox-api.abuse.ch/api/v1/',
          { query: 'get_iocs', days: 30 },
          { timeout: 5000 }
        );

        if (threatFoxResponse.data?.query_status === 'ok') {
          const iocs = threatFoxResponse.data.data || [];

          logger.info(`✅ [ThreatFox] Retrieved ${iocs.length} IOCs`);

          // Group by malware family
          const families = {};
          iocs.forEach(ioc => {
            const family = ioc.malware || 'Unknown';

            if (!families[family]) {
              families[family] = {
                id: `threatfox-${family.toLowerCase().replace(/[^a-z0-9]/g, '-')}`,
                name: family,
                description: `${family} malware family tracked by ThreatFox with active IOCs`,
                aliases: [],
                malware_types: [ioc.malware_malpedia || 'unknown'],
                platforms: [],
                capabilities: [],
                threat_actors: ioc.threat_type ? [ioc.threat_type] : [],
                first_seen: ioc.first_seen || ioc.first_seen_utc,
                last_seen: ioc.last_seen || ioc.last_seen_utc,
                modified: ioc.last_seen || ioc.last_seen_utc || ioc.first_seen,
                confidence: 70, // Medium confidence for ThreatFox
                source: 'ThreatFox',
                is_family: true,
                indicators: [],
                ioc_count: 0
              };
            }

            families[family].indicators.push({
              type: ioc.ioc_type,
              value: ioc.ioc,
              confidence: ioc.confidence_level || 50,
              malware_printable: ioc.malware_printable
            });
            families[family].ioc_count++;

            // Update last_seen if newer
            if (ioc.last_seen && ioc.last_seen > families[family].last_seen) {
              families[family].last_seen = ioc.last_seen;
              families[family].modified = ioc.last_seen;
            }
          });

          const threatFoxMalware = Object.values(families).slice(0, parseInt(limit));

          logger.info(`✅ [ThreatFox] Aggregated ${threatFoxMalware.length} malware families from ${iocs.length} IOCs`);

          allMalware.push(...threatFoxMalware);
          sources.push('ThreatFox');
        } else {
          logger.warn('⚠️  [ThreatFox] API returned non-OK status');
        }
      } catch (err) {
        logger.warn('⚠️  [ThreatFox] Failed:', err.message);
        errors.push({ source: 'ThreatFox', error: err.message });
      }
    }

    // DEDUPLICATE by name (keep highest confidence)
    logger.info(`📊 [Deduplication] Processing ${allMalware.length} total entries...`);

    const deduplicated = {};
    allMalware.forEach(malware => {
      const key = malware.name.toLowerCase().trim();

      if (!deduplicated[key] || deduplicated[key].confidence < malware.confidence) {
        deduplicated[key] = malware;
      } else {
        // Merge additional data from duplicate
        if (malware.indicators?.length > 0) {
          deduplicated[key].indicators = [
            ...(deduplicated[key].indicators || []),
            ...malware.indicators
          ].slice(0, 10); // Keep max 10 indicators
        }

        // Merge sources
        if (malware.source !== deduplicated[key].source) {
          deduplicated[key].source = `${deduplicated[key].source}, ${malware.source}`;
        }
      }
    });

    let result = Object.values(deduplicated);

    logger.info(`✅ [Deduplication] Reduced to ${result.length} unique malware families`);

    // FILTER by family if requested
    if (family && family !== 'all') {
      const beforeFilter = result.length;
      result = result.filter(m =>
        m.malware_types?.some(type =>
          type.toLowerCase().includes(family.toLowerCase())
        ) || m.name.toLowerCase().includes(family.toLowerCase())
      );
      logger.info(`🔍 [Filter] Family filter '${family}': ${beforeFilter} -> ${result.length} results`);
    }

    // SORT
    result.sort((a, b) => {
      const aVal = a[orderBy] || '';
      const bVal = b[orderBy] || '';

      if (orderMode === 'desc') {
        return bVal > aVal ? 1 : -1;
      } else {
        return aVal > bVal ? 1 : -1;
      }
    });

    // LIMIT
    result = result.slice(0, parseInt(limit));

    logger.info(`📊 [Final] Returning ${result.length} malware families from sources: ${sources.join(', ')}`);

    res.json({
      success: true,
      count: result.length,
      total: allMalware.length,
      unique: Object.keys(deduplicated).length,
      data: result,
      sources: sources,
      cached: false,
      errors: errors.length > 0 ? errors : undefined,
      filters: { family, limit, orderBy, orderMode },
      timestamp: new Date().toISOString()
    });

  } catch (error) {
    logger.error('❌ [Malware Endpoint] Critical error:', error);
    res.status(500).json({
      success: false,
      error: error.message,
      data: [],
      sources: [],
      timestamp: new Date().toISOString()
    });
  }
});

const deriveCountryInfo = (scan) => {
  const result = scan.result || {};
  const candidates = [
    result.abuseIPDB?.countryCode
      ? {
          code: result.abuseIPDB.countryCode,
          name: result.abuseIPDB.countryName || result.abuseIPDB.countryCode,
        }
      : null,
    result.shodan?.country_code
      ? {
          code: result.shodan.country_code,
          name: result.shodan.country_name || result.shodan.country_code,
        }
      : null,
    result.greynoise?.metadata?.country_code
      ? {
          code: result.greynoise.metadata.country_code,
          name: result.greynoise.metadata.country || result.greynoise.metadata.country_code,
        }
      : null,
  ];

  return candidates.find(Boolean) || null;
};

const deriveOrganizationInfo = (scan) => {
  const result = scan.result || {};
  const normalize = (value) => {
    if (!value) return null;
    const trimmed = value.trim();
    if (!trimmed || trimmed.toLowerCase() === 'unknown') return null;
    return trimmed;
  };

  const candidates = [
    normalize(result.shodan?.org),
    normalize(result.greynoise?.metadata?.organization),
    normalize(result.abuseIPDB?.isp),
    normalize(result.abuseIPDB?.domain),
  ];

  const name = candidates.find(Boolean);
  return name ? { name } : null;
};

const buildFilterOptions = (scans) => {
  const countryMap = new Map();
  const orgMap = new Map();

  scans.forEach((scan) => {
    const countryInfo = deriveCountryInfo(scan);
    const orgInfo = deriveOrganizationInfo(scan);

    if (countryInfo) {
      if (!countryMap.has(countryInfo.code)) {
        countryMap.set(countryInfo.code, {
          code: countryInfo.code,
          name: countryInfo.name,
          count: 0,
          organizations: new Set(),
        });
      }
      const entry = countryMap.get(countryInfo.code);
      entry.count += 1;
      if (orgInfo) {
        entry.organizations.add(orgInfo.name);
      }
    }

    if (orgInfo) {
      if (!orgMap.has(orgInfo.name)) {
        orgMap.set(orgInfo.name, {
          name: orgInfo.name,
          count: 0,
          countries: new Set(),
        });
      }
      const entry = orgMap.get(orgInfo.name);
      entry.count += 1;
      if (countryInfo) {
        entry.countries.add(countryInfo.code);
      }
    }
  });

  const countries = Array.from(countryMap.values())
    .map((entry) => ({
      code: entry.code,
      name: entry.name,
      count: entry.count,
      organizations: Array.from(entry.organizations),
    }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));

  const organizations = Array.from(orgMap.values())
    .map((entry) => ({
      name: entry.name,
      count: entry.count,
      countries: Array.from(entry.countries),
    }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));

  const countryToOrganizations = {};
  countries.forEach((entry) => {
    countryToOrganizations[entry.code] = entry.organizations;
  });

  return {
    countries,
    organizations,
    countryToOrganizations,
  };
};

const matchesFilters = (scan, countryFilter, organizationFilter, dateFilter) => {
  // Country and organization filters
  if (countryFilter || organizationFilter) {
    const countryInfo = deriveCountryInfo(scan);
    const organizationInfo = deriveOrganizationInfo(scan);

    const countryMatch =
      !countryFilter ||
      (countryInfo &&
        (countryInfo.code === countryFilter ||
          countryInfo.name.toLowerCase() === countryFilter.toLowerCase()));

    const organizationMatch =
      !organizationFilter ||
      (organizationInfo && organizationInfo.name === organizationFilter);

    if (!countryMatch || !organizationMatch) {
      return false;
    }
  }

  // Date filter
  if (dateFilter && (dateFilter.startDate || dateFilter.endDate)) {
    const scanDate = new Date(scan.scanned_at || scan.created_at);
    if (isNaN(scanDate.getTime())) return false;

    if (dateFilter.startDate && scanDate < dateFilter.startDate) return false;
    if (dateFilter.endDate && scanDate > dateFilter.endDate) return false;
  }

  return true;
};

// Get threat analytics (with enhanced filters)
router.get('/analytics', async (req, res) => {
  try {
    const { scanOps } = require('../database/db');
    const { country, organization, startDate, endDate, status } = req.query;

    // Validate filters
    const filterValidation = parseAndValidateFilters({ startDate, endDate, status, country });
    if (!filterValidation.valid) {
      return res.status(400).json({
        success: false,
        error: 'Invalid filter parameters',
        details: filterValidation.errors
      });
    }

    const selectedCountry = country ? country.trim() : '';
    const selectedOrganization = organization ? organization.trim() : '';

    let recentScans = [];
    try {
      recentScans = await scanOps.getRecentScans(200);
    } catch (dbError) {
      logger.error('[ThreatRoutes] Database error fetching scans:', dbError);
      return res.status(503).json({
        success: false,
        error: 'Database temporarily unavailable',
        details: 'Unable to fetch scan data'
      });
    }

    const filterOptions = buildFilterOptions(recentScans);

    const filteredScans = recentScans.filter((scan) =>
      matchesFilters(scan, selectedCountry, selectedOrganization, {
        startDate: filterValidation.filters.startDate,
        endDate: filterValidation.filters.endDate
      })
    );

    const analytics = {
      totalScans: filteredScans.length,
      byType: {},
      maliciousCount: 0,
      topThreats: [],
      geographicData: {},
      organizations: {},
    };

    filteredScans.forEach((scan) => {
      const result = scan.result;

      // Count by type
      analytics.byType[scan.type] = (analytics.byType[scan.type] || 0) + 1;

      // Count malicious
      if (result?.virusTotal?.malicious > 0) {
        analytics.maliciousCount++;
      }

      const countryInfo = deriveCountryInfo(scan);
      if (countryInfo) {
        analytics.geographicData[countryInfo.code] =
          (analytics.geographicData[countryInfo.code] || 0) + 1;
      }

      const orgInfo = deriveOrganizationInfo(scan);
      if (orgInfo) {
        analytics.organizations[orgInfo.name] =
          (analytics.organizations[orgInfo.name] || 0) + 1;
      }
    });

    res.json({
      success: true,
      data: analytics,
      filters: filterOptions,
      applied: {
        country: selectedCountry || null,
        organization: selectedOrganization || null,
        startDate: filterValidation.filters.startDate,
        endDate: filterValidation.filters.endDate,
        status: filterValidation.filters.status,
        totalSamples: recentScans.length,
        filteredSamples: filteredScans.length,
      },
    });
  } catch (error) {
    logger.error('[ThreatRoutes] Analytics error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to generate analytics',
      details: error.message
    });
  }
});

// Export detection rules
router.post('/export', async (req, res) => {
  try {
    const { format, ioc, type, details } = req.body;

    if (!format || !ioc || !type) {
      return res.status(400).json({
        success: false,
        error: 'Format, IOC, and type are required'
      });
    }

    let rule = '';

    if (format === 'yara') {
      rule = `rule Suspicious_${type}_${ioc.replace(/[^a-zA-Z0-9]/g, '_')} {
    meta:
        description = "Detection rule for ${ioc}"
        type = "${type}"
        generated = "${new Date().toISOString()}"
    strings:
        $ioc = "${ioc}"
    condition:
        $ioc
}`;
    } else if (format === 'sigma') {
      rule = `title: Suspicious ${type} - ${ioc}
id: ${require('crypto').randomUUID()}
status: experimental
description: Detection rule for ${ioc}
logsource:
    category: network
detection:
    selection:
        ${type === 'ip' ? 'destination_ip' : type === 'domain' ? 'domain' : 'hash'}: '${ioc}'
    condition: selection
falsepositives:
    - Unknown
level: high`;
    } else if (format === 'trellix') {
      rule = `<?xml version="1.0" encoding="UTF-8"?>
<rule id="${require('crypto').randomUUID()}" name="Suspicious ${type} - ${ioc}">
    <description>Detection rule for ${ioc}</description>
    <condition>
        <${type === 'ip' ? 'ip' : type === 'domain' ? 'domain' : 'hash'}>${ioc}</${type === 'ip' ? 'ip' : type === 'domain' ? 'domain' : 'hash'}>
    </condition>
    <action>alert</action>
</rule>`;
    } else {
      return res.status(400).json({
        success: false,
        error: 'Invalid format. Must be yara, sigma, or trellix'
      });
    }

    res.json({
      success: true,
      data: {
        format,
        rule
      }
    });
  } catch (error) {
    logger.error('[ThreatRoutes] Export error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to generate export rule',
      details: error.message
    });
  }
});

// Get threat intelligence graph (with filters and comprehensive error handling)
router.get('/graph', async (req, res) => {
  try {
    logger.info('[ThreatRoutes] Threat graph endpoint called');
    const { startDate, endDate, status, country } = req.query;

    // Validate filters
    const filterValidation = parseAndValidateFilters({ startDate, endDate, status, country });
    if (!filterValidation.valid) {
      logger.warn('[ThreatRoutes] Invalid filter parameters:', filterValidation.errors);
      return res.status(400).json({
        success: false,
        error: 'Invalid filter parameters',
        details: filterValidation.errors
      });
    }

    // Build threat graph with comprehensive error handling
    let graph;
    try {
      graph = await threatGraphService.buildThreatGraph();
      logger.info('[ThreatRoutes] Threat graph built successfully');
    } catch (graphError) {
      logger.error('[ThreatRoutes] Failed to build threat graph:', graphError);

      // Determine appropriate status code based on error type
      let statusCode = 500;
      let errorMessage = 'Failed to build threat intelligence graph';

      if (graphError.message.includes('database') || graphError.message.includes('connection')) {
        statusCode = 503; // Service Unavailable
        errorMessage = 'Database service temporarily unavailable';
      } else if (graphError.message.includes('timeout')) {
        statusCode = 504; // Gateway Timeout
        errorMessage = 'Request timeout while building graph';
      } else if (graphError.message.includes('not configured')) {
        statusCode = 503; // Service Unavailable
        errorMessage = 'Required external services not configured';
      }

      return res.status(statusCode).json({
        success: false,
        error: errorMessage,
        details: graphError.message,
        timestamp: new Date().toISOString()
      });
    }

    // Validate graph structure
    if (!graph || typeof graph !== 'object') {
      logger.error('[ThreatRoutes] Invalid graph structure returned');
      return res.status(500).json({
        success: false,
        error: 'Invalid graph data structure',
        details: 'The threat graph service returned invalid data'
      });
    }

    // Apply filters to graph nodes if applicable
    try {
      if (filterValidation.filters.startDate || filterValidation.filters.endDate ||
          filterValidation.filters.status || filterValidation.filters.country) {

        // Filter nodes
        if (graph.nodes && Array.isArray(graph.nodes)) {
          graph.nodes = applyFiltersToArray(graph.nodes, filterValidation.filters, {
            date: 'created_at',
            status: 'status',
            country: 'country'
          });
        }

        // Filter edges to only include those connecting filtered nodes
        if (graph.edges && Array.isArray(graph.edges)) {
          const nodeIds = new Set(graph.nodes.map(n => n.id));
          graph.edges = graph.edges.filter(e =>
            nodeIds.has(e.source) && nodeIds.has(e.target)
          );
        }
      }
    } catch (filterError) {
      logger.error('[ThreatRoutes] Error applying filters to graph:', filterError);
      // Continue without filtering - better to return unfiltered data than fail
    }

    // Count nodes and edges safely
    const nodeCount = graph.nodes?.actors?.length || 0 +
                      graph.nodes?.malware?.length || 0 +
                      graph.nodes?.techniques?.length || 0 +
                      graph.nodes?.cves?.length || 0 +
                      graph.nodes?.regions?.length || 0;

    const edgeCount = graph.relationships?.length || 0;

    logger.info(`[ThreatRoutes] Returning graph with ${nodeCount} nodes and ${edgeCount} edges`);

    res.json({
      success: true,
      data: graph,
      generatedAt: new Date().toISOString(),
      filters: filterValidation.filters,
      nodeCount,
      edgeCount
    });
  } catch (error) {
    logger.error('[ThreatRoutes] Unexpected error in threat graph endpoint:', error);

    // Log full error stack for debugging
    if (error.stack) {
      logger.error('[ThreatRoutes] Error stack:', error.stack);
    }

    res.status(500).json({
      success: false,
      error: 'An unexpected error occurred while building the threat graph',
      details: error.message,
      timestamp: new Date().toISOString()
    });
  }
});

module.exports = router;
