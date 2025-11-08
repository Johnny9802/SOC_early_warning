const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const config = require('../config/config');
const vtService = require('../services/virustotal.service'); // ✅ Already a singleton instance
const AbuseIPDBService = require('../services/abuseipdb.service');
const shodanService = require('../services/shodan.service'); // Already an instance
const greynoiseService = require('../services/greynoise.service'); // Already an instance
const otxService = require('../services/otx.service'); // Already an instance
const maxmindService = require('../services/maxmind.service'); // MaxMind geolocation
const { scanOps, apiUsageOps } = require('../database/db');
const { parseAndValidateFilters, applyFiltersToArray } = require('../utils/filters');

// ✅ Day 4: CacheService Integration
const cacheService = require('../services/cache.service');
const { getTTL, buildKey } = require('../config/cache-ttl');

const abuseService = new AbuseIPDBService();

const SERVICE_USAGE = {
  virustotal: { name: 'VirusTotal', configKey: 'virusTotal' },
  abuseipdb: { name: 'AbuseIPDB', configKey: 'abuseIPDB' },
  shodan: { name: 'Shodan', configKey: 'shodan' },
  greynoise: { name: 'GreyNoise', configKey: 'greyNoise' },
  otx: { name: 'AlienVault OTX', configKey: 'otx' },
  maxmind: { name: 'MaxMind GeoIP2', configKey: 'maxmind' }
};

const getDailyQuota = (configKey) => {
  const entry = config.apis?.[configKey];
  const quota = entry?.dailyQuota;
  return Number.isFinite(quota) ? quota : null;
};

// Fallback function to generate API usage summary without database
const generateFallbackUsageSummary = () => {
  const services = [
    { name: 'VirusTotal', configKey: 'virusTotal', icon: '🛡️' },
    { name: 'AbuseIPDB', configKey: 'abuseIPDB', icon: '🚫' },
    { name: 'Shodan', configKey: 'shodan', icon: '🔍' },
    { name: 'GreyNoise', configKey: 'greyNoise', icon: '🎯' },
    { name: 'AlienVault OTX', configKey: 'otx', icon: '👽' },
    { name: 'MaxMind GeoIP2', configKey: 'maxmind', icon: '🌍' }
  ];

  return services.map(service => {
    const apiConfig = config.apis?.[service.configKey];
    const quota = apiConfig?.dailyQuota || null;
    const apiKey = apiConfig?.apiKey;
    const configured = Boolean(apiKey && apiKey.length > 0);

    return {
      service: service.name,
      used: 0, // Unknown without DB
      quota: quota,
      remaining: quota !== null ? quota : null,
      configured: configured,
      lastUsed: null,
      metadata: {
        icon: service.icon,
        status: configured ? 'available' : 'not_configured',
        note: 'Database offline - quota tracking unavailable'
      }
    };
  });
};

const trackApiUsage = async (serviceKey, metadata = {}) => {
  const mapping = SERVICE_USAGE[serviceKey];
  if (!mapping) return null;

  try {
    const quota = getDailyQuota(mapping.configKey);
    const configured = Boolean(config.apis?.[mapping.configKey]?.apiKey);
    return await apiUsageOps.increment(mapping.name, {
      amount: 1,
      quota,
      metadata: {
        configured,
        ...metadata,
      }
    });
  } catch (error) {
    logger.error(`Failed to record API usage for ${mapping.name}:`, error.message);
    return null;
  }
};

// Scan IOC (IP, Domain, or Hash)
router.post('/scan', async (req, res) => {
  try {
    const { ioc, type, platform = 'all', selectedApis = [] } = req.body;

    if (!ioc || !type) {
      return res.status(400).json({
        success: false,
        error: 'IOC and type are required'
      });
    }

    if (!['ip', 'domain', 'hash'].includes(type)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid type. Must be ip, domain, or hash'
      });
    }

    // ✅ Day 4: Cache-aside pattern for IOC scans
    const cacheKey = buildKey('ioc', type, ioc);

    const cachedResult = await cacheService.get(cacheKey);
    if (cachedResult) {
      logger.info(`✅ [IOC Scan] Cache hit for ${type}:${ioc}`);
      return res.json({
        success: true,
        data: {
          ...cachedResult,
          cached: true,
          cache_hit: true
        }
      });
    }

    logger.debug(`[IOC Scan] Cache miss for ${type}:${ioc}, performing scan...`);

    let vtResult = null;
    let abuseResult = null;
    let shodanResult = null;
    let greynoiseResult = null;
    let otxResult = null;
    let maxmindResult = null;
    const sources = [];
    const usageMetadata = { indicator: ioc, type, platform, selectedApis };

    // Determine which platforms to query based on selection
    // Support both legacy 'platform' parameter and new 'selectedApis' array
    const isApiSelected = (apiId) => {
      // If selectedApis array is provided and not empty, use it
      if (Array.isArray(selectedApis) && selectedApis.length > 0) {
        return selectedApis.includes(apiId);
      }
      // Fallback to legacy platform parameter
      return platform === 'all' || platform === apiId;
    };

    const shouldQueryVT = isApiSelected('virustotal');
    const shouldQueryAbuse = isApiSelected('abuseipdb') && type === 'ip';
    const shouldQueryShodan = isApiSelected('shodan') && type === 'ip';
    const shouldQueryGreyNoise = isApiSelected('greynoise') && type === 'ip';
    const shouldQueryOTX = isApiSelected('otx');
    const shouldQueryMaxMind = (isApiSelected('maxmind') || platform === 'all') && type === 'ip';

    // ✅ WEEK 2 OPTIMIZATION: Parallel API calls using Promise.allSettled
    // Instead of sequential awaits, execute all API calls in parallel for 40-60% latency reduction
    const apiPromises = [];

    // === VirusTotal ===
    if (shouldQueryVT && vtService.isConfigured()) {
      apiPromises.push(
        vtService.scan(ioc, type)
          .then(async (scanResult) => {
            if (scanResult.success) {
              vtResult = scanResult;
              sources.push('VirusTotal');
              await trackApiUsage('virustotal', usageMetadata);
              return { service: 'virustotal', success: true };
            } else {
              logger.warn('⚠️ VirusTotal scan returned no data');
              vtResult = null;
              return { service: 'virustotal', success: false };
            }
          })
          .catch((error) => {
            logger.error('VirusTotal scan failed:', error.message);
            vtResult = null;
            return { service: 'virustotal', success: false, error: error.message };
          })
      );
    } else if (shouldQueryVT) {
      logger.warn('⚠️ VirusTotal API key not configured - skipping');
    }

    // === AbuseIPDB (IP only) ===
    if (shouldQueryAbuse && abuseService.apiKey) {
      apiPromises.push(
        abuseService.checkIP(ioc)
          .then(async (result) => {
            abuseResult = result;
            sources.push('AbuseIPDB');
            await trackApiUsage('abuseipdb', usageMetadata);
            return { service: 'abuseipdb', success: true };
          })
          .catch((error) => {
            logger.error('AbuseIPDB scan failed:', error.message);
            abuseResult = null;
            return { service: 'abuseipdb', success: false, error: error.message };
          })
      );
    } else if (shouldQueryAbuse) {
      logger.warn('⚠️ AbuseIPDB API key not configured - skipping');
    }

    // === Shodan (IP only) ===
    if (shouldQueryShodan && shodanService.apiKey) {
      apiPromises.push(
        shodanService.getHost(ioc)
          .then(async (result) => {
            if (result) {
              shodanResult = result;
              sources.push('Shodan');
              await trackApiUsage('shodan', usageMetadata);
              return { service: 'shodan', success: true };
            }
            return { service: 'shodan', success: false };
          })
          .catch((error) => {
            logger.error('Shodan scan failed:', error.message);
            shodanResult = null;
            return { service: 'shodan', success: false, error: error.message };
          })
      );
    } else if (shouldQueryShodan) {
      logger.warn('⚠️ Shodan API key not configured');
    }

    // === GreyNoise (IP only) ===
    if (shouldQueryGreyNoise && greynoiseService.apiKey) {
      apiPromises.push(
        greynoiseService.quickCheck(ioc)
          .then(async (result) => {
            if (result) {
              greynoiseResult = result;
              sources.push('GreyNoise');
              await trackApiUsage('greynoise', usageMetadata);
              return { service: 'greynoise', success: true };
            }
            return { service: 'greynoise', success: false };
          })
          .catch((error) => {
            logger.error('GreyNoise scan failed:', error.message);
            greynoiseResult = null;
            return { service: 'greynoise', success: false, error: error.message };
          })
      );
    } else if (shouldQueryGreyNoise) {
      logger.warn('⚠️ GreyNoise API key not configured');
    }

    // === AlienVault OTX ===
    if (shouldQueryOTX && otxService.apiKey) {
      const otxTypeMap = {
        ip: 'IPv4',
        domain: 'domain',
        hash: 'file'
      };
      const otxType = otxTypeMap[type] || 'IPv4';

      apiPromises.push(
        otxService.getIndicators(ioc, otxType)
          .then(async (result) => {
            if (result) {
              otxResult = result;
              sources.push('AlienVault OTX');
              await trackApiUsage('otx', usageMetadata);
              return { service: 'otx', success: true };
            }
            return { service: 'otx', success: false };
          })
          .catch((error) => {
            logger.error('OTX scan failed:', error.message);
            otxResult = null;
            return { service: 'otx', success: false, error: error.message };
          })
      );
    } else if (shouldQueryOTX) {
      logger.warn('⚠️ OTX API key not configured');
    }

    // === MaxMind GeoIP2 (IP only) ===
    if (shouldQueryMaxMind && maxmindService.isConfigured()) {
      apiPromises.push(
        maxmindService.geolocateIP(ioc)
          .then(async (result) => {
            if (result) {
              maxmindResult = result;
              sources.push('MaxMind GeoIP2');
              await trackApiUsage('maxmind', usageMetadata);

              // Add risk assessment
              maxmindResult.riskAssessment = require('../services/maxmind.service').constructor.assessRisk(maxmindResult);
              maxmindResult.locationString = require('../services/maxmind.service').constructor.getLocationString(maxmindResult);
              return { service: 'maxmind', success: true };
            }
            return { service: 'maxmind', success: false };
          })
          .catch((error) => {
            logger.error('MaxMind geolocation failed:', error.message);
            maxmindResult = null;
            return { service: 'maxmind', success: false, error: error.message };
          })
      );
    } else if (shouldQueryMaxMind) {
      logger.warn('⚠️ MaxMind API key not configured');
    }

    // ✅ Execute all API calls in parallel (40-60% faster than sequential)
    const startTime = Date.now();
    const apiResults = await Promise.allSettled(apiPromises);
    const elapsedTime = Date.now() - startTime;

    // Log performance metrics
    const successCount = apiResults.filter(r => r.status === 'fulfilled' && r.value?.success).length;
    const failureCount = apiResults.filter(r => r.status === 'rejected' || (r.status === 'fulfilled' && !r.value?.success)).length;
    logger.info(`✅ [IOC Scan] Parallel execution complete: ${successCount} successful, ${failureCount} failed, ${elapsedTime}ms elapsed`, {
      ioc,
      type,
      apiCount: apiPromises.length,
      successCount,
      failureCount,
      elapsedMs: elapsedTime
    });

    // Combine results - NO MOCKUP DATA
    const result = {
      ioc,
      type,
      platform,
      timestamp: new Date().toISOString(),
      virusTotal: vtResult,
      abuseIPDB: abuseResult,
      shodan: shodanResult,
      greynoise: greynoiseResult,
      otx: otxResult,
      maxmind: maxmindResult,
      sources: sources.length > 0 ? sources.join(' + ') : 'No Data Available'
    };

    // Persist enriched scan in PostgreSQL
    try {
      const vtStats = vtResult?.last_analysis_stats || {};
      const vtCounts = {
        malicious: vtStats.malicious || 0,
        suspicious: vtStats.suspicious || 0,
        harmless: vtStats.harmless || 0,
        undetected: vtStats.undetected || 0,
        timeout: vtStats.timeout || 0
      };

      const detectionCount = vtCounts.malicious + vtCounts.suspicious;
      const totalEngines =
        vtCounts.harmless +
        vtCounts.undetected +
        vtCounts.malicious +
        vtCounts.suspicious +
        vtCounts.timeout ||
        Object.keys(vtResult?.last_analysis_results || {}).length ||
        0;

      const confidenceScore = detectionCount > 0
        ? Math.min(100, detectionCount * 20)
        : vtCounts.harmless > 0
        ? 5
        : null;

      const storedScan = await scanOps.create({
        scan_type: type,
        indicator: ioc,
        malicious: detectionCount > 0,
        detection_count: detectionCount,
        total_engines: totalEngines,
        source: result.sources,
        confidence_score: confidenceScore,
        vendor_results: { virusTotal: vtResult },
        geo_data: {
          abuseIPDB: abuseResult,
          maxmind: maxmindResult
        },
        whois_data: {
          shodan: shodanResult,
          greynoise: greynoiseResult,
          otx: otxResult
        },
        full_result: result
      });

      if (storedScan?.id) {
        result.id = storedScan.id;
        result.confidenceScore = storedScan.confidence_score;
      }
    } catch (dbError) {
      logger.warn('Database save failed:', dbError.message);
      result.id = result.id || Date.now(); // fallback ID
    }

    // Load updated API usage summary (persisted daily)
    let usageSummary = [];
    try {
      usageSummary = await apiUsageOps.getSummary();
    } catch (usageError) {
      logger.warn('Failed to load API usage summary from DB:', usageError.message);
      // Fallback: Generate usage summary from config (no DB required)
      usageSummary = generateFallbackUsageSummary();
    }

    result.apiUsage = usageSummary;
    result.cached = false;

    // ✅ Day 4: Cache the IOC scan results
    await cacheService.set(cacheKey, result, getTTL('IOC_SCAN'));

    res.json({
      success: true,
      data: result
    });
  } catch (error) {
    logger.error('Scan error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to scan IOC',
      details: 'The server encountered an error. Please check API keys and try again.'
    });
  }
});

/**
 * Get scan history with filters
 * GET /api/scan/history?limit=50&startDate=2024-01-01&endDate=2024-12-31&country=US
 */
router.get('/history', async (req, res) => {
  try {
    const {
      limit = 50,
      startDate,
      endDate,
      status,
      country
    } = req.query;

    // Validate filters
    const filterValidation = parseAndValidateFilters({
      startDate,
      endDate,
      status,
      country
    });

    if (!filterValidation.valid) {
      return res.status(400).json({
        success: false,
        error: 'Invalid filter parameters',
        details: filterValidation.errors
      });
    }

    const scans = await scanOps.getRecentScans(parseInt(limit, 10));

    // Apply filters to scan history
    const filtered = applyFiltersToArray(scans, filterValidation.filters, {
      date: 'scanned_at',
      status: 'status',
      country: 'country_code'
    });

    res.json({
      success: true,
      count: filtered.length,
      total: scans.length,
      data: filtered,
      filters: filterValidation.filters
    });
  } catch (error) {
    logger.error('History error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch scan history'
    });
  }
});

// API usage summary (daily)
router.get('/usage', async (req, res) => {
  try {
    const { services } = req.query;
    const serviceList = typeof services === 'string' && services.length > 0
      ? services.split(',').map(s => s.trim()).filter(Boolean)
      : null;

    let summary = [];

    try {
      // Try to use PostgreSQL for accurate usage tracking
      const keysToEnsure = (serviceList && serviceList.length > 0
        ? serviceList
        : Object.keys(SERVICE_USAGE)).filter((key) => SERVICE_USAGE[key]);

      await Promise.all(keysToEnsure.map(async (key) => {
        const mapping = SERVICE_USAGE[key];
        if (!mapping) return;
        const quota = getDailyQuota(mapping.configKey);
        const metadata = {
          configured: Boolean(config.apis?.[mapping.configKey]?.apiKey),
        };
        await apiUsageOps.setQuota(mapping.name, quota, metadata);
      }));

      const serviceNamesFilter = serviceList
        ? serviceList.map((key) => SERVICE_USAGE[key]?.name).filter(Boolean)
        : null;

      summary = await apiUsageOps.getSummary(serviceNamesFilter);
    } catch (dbError) {
      // Fallback if PostgreSQL is offline
      logger.warn('PostgreSQL unavailable, using fallback API usage summary');
      summary = generateFallbackUsageSummary();

      // Filter by requested services if specified
      if (serviceList && serviceList.length > 0) {
        const serviceNames = serviceList.map((key) => SERVICE_USAGE[key]?.name).filter(Boolean);
        summary = summary.filter(item => serviceNames.includes(item.service));
      }
    }

    res.json({
      success: true,
      data: summary,
      metadata: {
        database: summary[0]?.metadata?.note ? 'offline' : 'online',
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    logger.error('API usage summary error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to load API usage summary'
    });
  }
});

// Get scan by ID
router.get('/:id', async (req, res) => {
  try {
    const scan = await scanOps.findById(req.params.id);

    if (!scan) {
      return res.status(404).json({
        success: false,
        error: 'Scan not found'
      });
    }

    res.json({
      success: true,
      data: scan
    });
  } catch (error) {
    logger.error('Get scan error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch scan'
    });
  }
});

module.exports = router;
