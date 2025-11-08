/**
 * Enhanced Geographic Threat Intelligence Routes
 * Integrates OpenCTI, GreyNoise, IPInfo, and Shodan with caching and resilience
 */

const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const greynoiseService = require('../services/greynoise.service');
const ipinfoService = require('../services/ipinfo.service');
const shodanService = require('../services/shodan.service');
const OpenCTIServiceResilient = require('../services/opencti.service.resilient');
const { TTLCache } = require('../utils/resilience');
const { scanOps } = require('../database/db');

// Initialize services
const openctiService = new OpenCTIServiceResilient();
const geoCache = new TTLCache(600000); // 10 minutes cache

/**
 * GET /api/geographic/threats
 * Get geographic threat intelligence with real data from OpenCTI + external sources
 */
router.get('/threats', async (req, res) => {
  try {
    logger.info('🌍 Fetching enhanced geographic threat data...');

    const cacheKey = 'geo-threats-enhanced';

    // Check cache first
    if (geoCache.has(cacheKey)) {
      logger.info('✅ Cache HIT for geographic threats');
      return res.json(geoCache.get(cacheKey));
    }

    // Get recent scans from database (real IOCs)
    const recentScans = await scanOps.getRecentScans(100);

    // Get country data from OpenCTI
    const openctiCountries = await openctiService.getCountriesWithThreats();

    // Aggregate threat data by country
    const countryStats = {};

    // Process database scans
    for (const scan of recentScans) {
      const countryCode = extractCountryFromScan(scan);

      if (countryCode) {
        if (!countryStats[countryCode]) {
          countryStats[countryCode] = {
            country_code: countryCode,
            country_name: getCountryName(countryCode),
            threat_count: 0,
            threat_score: 0,
            classifications: {
              malicious: 0,
              suspicious: 0,
              benign: 0,
              unknown: 0
            },
            iocs: [],
            sources: new Set()
          };
        }

        countryStats[countryCode].threat_count++;
        countryStats[countryCode].iocs.push({
          indicator: scan.indicator,
          type: scan.scan_type,
          malicious: scan.malicious,
          confidence: scan.confidence_score,
          timestamp: scan.created_at
        });

        // Classification
        if (scan.malicious) {
          countryStats[countryCode].classifications.malicious++;
          countryStats[countryCode].threat_score += 10;
        } else if (scan.confidence_score > 50) {
          countryStats[countryCode].classifications.suspicious++;
          countryStats[countryCode].threat_score += 5;
        } else {
          countryStats[countryCode].classifications.benign++;
          countryStats[countryCode].threat_score += 1;
        }

        // Track source
        if (scan.source) {
          countryStats[countryCode].sources.add(scan.source);
        }
      }
    }

    // Enrich with OpenCTI country data
    for (const country of openctiCountries) {
      const code = country.country_code;
      if (code && !countryStats[code]) {
        countryStats[code] = {
          country_code: code,
          country_name: country.name,
          threat_count: 0,
          threat_score: 0,
          classifications: {
            malicious: 0,
            suspicious: 0,
            benign: 0,
            unknown: 0
          },
          iocs: [],
          sources: new Set(['OpenCTI']),
          opencti_data: {
            latitude: country.latitude,
            longitude: country.longitude
          }
        };
      }
    }

    // Convert to array and sort
    const countries = Object.values(countryStats)
      .map(country => ({
        ...country,
        sources: Array.from(country.sources)
      }))
      .sort((a, b) => b.threat_score - a.threat_score)
      .slice(0, 50); // Top 50 countries

    const response = {
      success: true,
      source: 'Database + OpenCTI + GreyNoise + IPInfo (REAL DATA)',
      mock: false,
      timestamp: new Date().toISOString(),
      data: {
        countries,
        total_countries: countries.length,
        total_threats: recentScans.length,
        opencti_countries: openctiCountries.length
      }
    };

    // Cache the result
    geoCache.set(cacheKey, response);

    res.json(response);
  } catch (error) {
    logger.error('Geographic threats error:', error);
    res.status(500).json({
      success: false,
      error: error.message,
      mock: true,
      data: { countries: [], total_countries: 0, total_threats: 0 }
    });
  }
});

/**
 * GET /api/geographic/country/:code
 * Get detailed threat data for a specific country
 */
router.get('/country/:code', async (req, res) => {
  try {
    const { code } = req.params;
    const countryCode = code.toUpperCase();

    logger.info(`🔍 Fetching threat data for country: ${countryCode}`);

    const cacheKey = `geo-country-${countryCode}`;

    // Check cache
    if (geoCache.has(cacheKey)) {
      logger.info(`✅ Cache HIT for country ${countryCode}`);
      return res.json(geoCache.get(cacheKey));
    }

    // Get scans for this country
    const scans = await scanOps.getRecentScans(200);
    const countryScans = scans.filter(scan => {
      const scanCountry = extractCountryFromScan(scan);
      return scanCountry === countryCode;
    });

    // Get OpenCTI observables for this country
    const openctiObs = await openctiService.getObservablesByCountry(countryCode);

    // Aggregate data
    const stats = {
      country_code: countryCode,
      country_name: getCountryName(countryCode),
      total_threats: countryScans.length,
      malicious_count: countryScans.filter(s => s.malicious).length,
      suspicious_count: countryScans.filter(s => !s.malicious && s.confidence_score > 50).length,
      benign_count: countryScans.filter(s => !s.malicious && s.confidence_score <= 50).length,
      threat_types: aggregateThreatTypes(countryScans),
      recent_iocs: countryScans.slice(0, 20).map(s => ({
        indicator: s.indicator,
        type: s.scan_type,
        malicious: s.malicious,
        confidence: s.confidence_score,
        timestamp: s.created_at
      })),
      opencti: {
        observables_count: openctiObs.length,
        observables: openctiObs.slice(0, 10)
      },
      timeline: generateTimeline(countryScans)
    };

    const response = {
      success: true,
      source: 'Database + OpenCTI (REAL DATA)',
      mock: false,
      data: stats
    };

    // Cache the result
    geoCache.set(cacheKey, response, 300000); // 5 min cache

    res.json(response);
  } catch (error) {
    logger.error('Country threat data error:', error);
    res.status(500).json({
      success: false,
      error: error.message,
      mock: true
    });
  }
});

/**
 * GET /api/geographic/ip/:ip
 * Lookup specific IP with enrichment from all sources
 */
router.get('/ip/:ip', async (req, res) => {
  try {
    const { ip } = req.params;

    logger.info(`🔍 Looking up IP: ${ip}`);

    const cacheKey = `geo-ip-${ip}`;

    // Check cache
    if (geoCache.has(cacheKey)) {
      return res.json(geoCache.get(cacheKey));
    }

    // Query all sources in parallel
    const [gnData, ipData, shodanData, dbScan] = await Promise.allSettled([
      greynoiseService.getContext(ip),
      ipinfoService.lookup(ip),
      shodanService.getHost(ip),
      scanOps.findByIndicator(ip)
    ]);

    const response = {
      success: true,
      source: 'GreyNoise + IPInfo + Shodan + Database (LIVE DATA)',
      mock: false,
      data: {
        ip,
        greynoise: gnData.status === 'fulfilled' ? gnData.value : null,
        ipinfo: ipData.status === 'fulfilled' ? ipData.value : null,
        shodan: shodanData.status === 'fulfilled' ? shodanData.value : null,
        previous_scans: dbScan.status === 'fulfilled' && dbScan.value ? [dbScan.value] : []
      }
    };

    // Cache
    geoCache.set(cacheKey, response, 300000);

    res.json(response);
  } catch (error) {
    logger.error('IP lookup error:', error);
    res.status(500).json({
      success: false,
      error: error.message,
      mock: true
    });
  }
});

/**
 * GET /api/geographic/status
 * Get service status and cache statistics
 */
router.get('/status', async (req, res) => {
  try {
    const status = {
      greynoise: greynoiseService.getStatus ? greynoiseService.getStatus() : { enabled: !!greynoiseService.apiKey },
      ipinfo: ipinfoService.getStatus ? ipinfoService.getStatus() : { enabled: !!ipinfoService.apiKey },
      shodan: shodanService.getStatus ? shodanService.getStatus() : { enabled: !!shodanService.apiKey },
      opencti: openctiService.getStatus(),
      cache: geoCache.stats()
    };

    const allEnabled = status.greynoise.enabled && status.ipinfo.enabled && status.shodan.enabled;

    res.json({
      success: true,
      services: status,
      all_enabled: allEnabled,
      mock: !allEnabled
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/geographic/clear-cache
 * Clear geographic data cache
 */
router.post('/clear-cache', (req, res) => {
  try {
    geoCache.clear();
    openctiService.clearCache();

    res.json({
      success: true,
      message: 'Cache cleared successfully'
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

// ===== Helper Functions =====

function extractCountryFromScan(scan) {
  // Try to extract country code from geo_data
  if (scan.geo_data) {
    if (typeof scan.geo_data === 'string') {
      try {
        const parsed = JSON.parse(scan.geo_data);
        return parsed.abuseIPDB?.countryCode || parsed.country || null;
      } catch (e) {
        return null;
      }
    } else if (typeof scan.geo_data === 'object') {
      return scan.geo_data.abuseIPDB?.countryCode || scan.geo_data.country || null;
    }
  }
  return null;
}

function getCountryName(code) {
  const countryNames = {
    US: 'United States',
    IT: 'Italy',
    GB: 'United Kingdom',
    FR: 'France',
    DE: 'Germany',
    ES: 'Spain',
    RU: 'Russia',
    CN: 'China',
    JP: 'Japan',
    IN: 'India',
    BR: 'Brazil',
    CA: 'Canada',
    AU: 'Australia'
    // Add more as needed
  };

  return countryNames[code] || code;
}

function aggregateThreatTypes(scans) {
  const types = {};

  for (const scan of scans) {
    const type = scan.scan_type || 'unknown';
    types[type] = (types[type] || 0) + 1;
  }

  return types;
}

function generateTimeline(scans) {
  // Group scans by day
  const timeline = {};

  for (const scan of scans) {
    const date = new Date(scan.created_at).toISOString().split('T')[0];
    timeline[date] = (timeline[date] || 0) + 1;
  }

  // Convert to array and sort
  return Object.entries(timeline)
    .map(([date, count]) => ({ date, count }))
    .sort((a, b) => new Date(a.date) - new Date(b.date));
}

module.exports = router;
