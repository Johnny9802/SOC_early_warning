const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const greynoiseService = require('../services/greynoise.service');
const ipinfoService = require('../services/ipinfo.service');
const shodanService = require('../services/shodan.service');
const AbuseIPDBService = require('../services/abuseipdb.service');
const { scanOps, geoThreatOps } = require('../database/db');

// Initialize AbuseIPDB service
const abuseIPDB = new AbuseIPDBService();

/**
 * Get geographic threat intelligence from real database scans
 * GET /api/geographic/threats
 */
router.get('/threats', async (req, res) => {
  try {
    const { limit = 50 } = req.query;

    logger.info('🌍 Fetching geographic threat data from database...');

    // Get recent scans from database - filter for IP type only
    const recentScans = await scanOps.getRecentScans(500);

    // Filter for IP scans only and malicious ones
    const ipScans = recentScans.filter(scan =>
      scan.scan_type === 'ip' && scan.indicator
    );

    logger.info(`Found ${ipScans.length} IP scans in database`);

    if (ipScans.length === 0) {
      return res.json({
        success: true,
        source: 'Database (NO DATA YET)',
        mock: false,
        data: {
          countries: [],
          sample_ips: [],
          total_countries: 0,
          total_threats: 0,
          message: 'No IP scans found in database. Run some IP scans first via /api/scan/ip endpoint.'
        }
      });
    }

    // Extract unique IPs (top 50 most recent)
    const uniqueIPs = [...new Set(ipScans.map(scan => scan.indicator))].slice(0, parseInt(limit));

    logger.info(`Analyzing ${uniqueIPs.length} unique IPs for geographic data...`);

    const results = [];
    const countryStats = {};
    let enrichedCount = 0;

    // Enrich each IP with geolocation data
    for (const ip of uniqueIPs) {
      try {
        // Find scan data for this IP
        const scanData = ipScans.find(s => s.indicator === ip);

        // Try to get geolocation from multiple sources
        const [gnData, ipData] = await Promise.allSettled([
          greynoiseService.quickCheck(ip),
          ipinfoService.lookup(ip)
        ]);

        const greynoise = gnData.status === 'fulfilled' ? gnData.value : null;
        const ipinfo = ipData.status === 'fulfilled' ? ipData.value : null;

        // Extract country code from available sources
        const country = greynoise?.metadata?.country_code ||
                       ipinfo?.country ||
                       extractCountryFromScan(scanData) ||
                       'Unknown';

        // Initialize country stats if not exists
        if (!countryStats[country]) {
          countryStats[country] = {
            country_code: country,
            country_name: ipinfo?.country_name || getCountryName(country),
            threat_count: 0,
            threat_score: 0,
            classifications: {
              malicious: 0,
              benign: 0,
              unknown: 0
            },
            ips: []
          };
        }

        // Update country statistics
        countryStats[country].threat_count++;

        // Classification logic
        const classification = greynoise?.classification ||
                             (scanData.malicious ? 'malicious' : 'unknown');

        if (classification === 'malicious' || scanData.malicious) {
          countryStats[country].classifications.malicious++;
          countryStats[country].threat_score += 10;
        } else if (classification === 'benign') {
          countryStats[country].classifications.benign++;
          countryStats[country].threat_score += 1;
        } else {
          countryStats[country].classifications.unknown++;
          countryStats[country].threat_score += 3;
        }

        // Store IP details
        countryStats[country].ips.push({
          ip,
          city: ipinfo?.city || null,
          classification,
          noise: greynoise?.noise || false,
          malicious: scanData.malicious,
          detection_count: scanData.detection_count,
          confidence: scanData.confidence_score,
          last_seen: greynoise?.last_seen || scanData.scanned_at
        });

        // Add to results for frontend
        results.push({
          ip,
          country,
          city: ipinfo?.city,
          classification,
          malicious: scanData.malicious,
          detection_count: scanData.detection_count,
          greynoise: greynoise,
          ipinfo: ipinfo
        });

        enrichedCount++;
      } catch (err) {
        logger.error(`Error processing ${ip}:`, err.message);
      }
    }

    // Convert to array and sort by threat score
    const countries = Object.values(countryStats)
      .sort((a, b) => b.threat_score - a.threat_score)
      .slice(0, 50); // Top 50 countries

    logger.info(`✅ Successfully enriched ${enrichedCount}/${uniqueIPs.length} IPs`);
    logger.info(`📊 Found threats in ${countries.length} countries`);

    res.json({
      success: true,
      source: 'Database + GreyNoise + IPInfo (REAL DATA)',
      mock: false,
      data: {
        countries,
        sample_ips: results,
        total_countries: countries.length,
        total_threats: uniqueIPs.length,
        enriched_count: enrichedCount,
        database_scans: ipScans.length,
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    logger.error('Geographic threats error:', error);
    res.status(500).json({
      success: false,
      error: error.message,
      mock: false,
      data: { countries: [], sample_ips: [] }
    });
  }
});

/**
 * Seed geographic threats from AbuseIPDB
 * POST /api/geographic/seed
 */
router.post('/seed', async (req, res) => {
  try {
    const { limit = 100, confidenceMinimum = 90 } = req.body;

    logger.info(`🌱 Seeding geographic threats from AbuseIPDB (limit: ${limit}, confidence: ${confidenceMinimum}%)...`);

    // Fetch blacklist from AbuseIPDB
    const blacklist = await abuseIPDB.getBlacklist(confidenceMinimum, limit);

    if (!blacklist || blacklist.length === 0) {
      return res.status(500).json({
        success: false,
        error: 'No IPs returned from AbuseIPDB. Check API key configuration.'
      });
    }

    logger.info(`✅ Retrieved ${blacklist.length} malicious IPs from AbuseIPDB`);

    // Insert IPs into database
    let insertedCount = 0;
    let errorCount = 0;
    const insertedIPs = [];

    for (const entry of blacklist) {
      try {
        // Get full details for this IP
        const ipDetails = await abuseIPDB.checkIP(entry.ipAddress);

        // Calculate confidence score
        const confidenceScore = Math.min(
          100,
          (ipDetails.abuseConfidenceScore * 0.7) +
          (Math.min(ipDetails.totalReports, 100) * 0.3)
        );

        // Prepare scan data
        const scanData = {
          scan_type: 'ip',
          indicator: entry.ipAddress,
          malicious: ipDetails.abuseConfidenceScore >= 75,
          detection_count: ipDetails.totalReports,
          total_engines: 1,
          source: 'AbuseIPDB',
          confidence_score: Math.round(confidenceScore),
          geo_data: {
            country_code: ipDetails.countryCode,
            country_name: ipDetails.countryName,
            isp: ipDetails.isp,
            usage_type: ipDetails.usageType,
            domain: ipDetails.domain
          },
          vendor_results: {
            abuseIPDB: {
              abuse_confidence_score: ipDetails.abuseConfidenceScore,
              total_reports: ipDetails.totalReports,
              num_distinct_users: ipDetails.numDistinctUsers,
              last_reported_at: ipDetails.lastReportedAt,
              is_whitelisted: ipDetails.isWhitelisted
            }
          },
          full_result: {
            abuseIPDB: ipDetails,
            sources: ['AbuseIPDB']
          }
        };

        // Insert into database
        await scanOps.create(scanData);
        insertedCount++;
        insertedIPs.push({
          ip: entry.ipAddress,
          country: ipDetails.countryCode,
          abuse_score: ipDetails.abuseConfidenceScore,
          threat_level: abuseIPDB.getThreatLevel(ipDetails.abuseConfidenceScore)
        });

        logger.info(
          `  ✓ ${entry.ipAddress.padEnd(16)} | ${ipDetails.countryCode} | ` +
          `Score: ${ipDetails.abuseConfidenceScore}% | Reports: ${ipDetails.totalReports}`
        );

        // Rate limiting
        if (insertedCount % 10 === 0) {
          await new Promise(resolve => setTimeout(resolve, 1000));
        }

      } catch (error) {
        errorCount++;
        logger.error(`  ✗ ${entry.ipAddress}: ${error.message}`);
      }
    }

    logger.info(`✅ Seeding complete: ${insertedCount} IPs inserted, ${errorCount} errors`);

    res.json({
      success: true,
      message: `Successfully seeded ${insertedCount} malicious IPs from AbuseIPDB`,
      data: {
        total_requested: limit,
        total_retrieved: blacklist.length,
        inserted_count: insertedCount,
        error_count: errorCount,
        success_rate: ((insertedCount / blacklist.length) * 100).toFixed(1) + '%',
        sample_ips: insertedIPs.slice(0, 10),
        timestamp: new Date().toISOString()
      }
    });

  } catch (error) {
    logger.error('Geographic seed error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * Get threat origins from geographic threat data
 * GET /api/geographic/threat-origins
 */
router.get('/threat-origins', async (req, res) => {
  try {
    const { timeRange = '30d' } = req.query;

    logger.info(`🌍 Fetching threat origins for timeRange: ${timeRange}`);

    // Get recent scans
    const recentScans = await scanOps.getRecentScans(200);

    // Group by country of origin
    const origins = {};

    for (const scan of recentScans) {
      const country = extractCountryFromScan(scan) || 'Unknown';

      if (!origins[country]) {
        origins[country] = {
          country,
          country_name: getCountryName(country),
          indicators: 0,
          types: new Set(),
          malicious_count: 0,
          benign_count: 0
        };
      }

      origins[country].indicators++;
      origins[country].types.add(scan.scan_type);

      if (scan.malicious) {
        origins[country].malicious_count++;
      } else {
        origins[country].benign_count++;
      }
    }

    // Convert to array and format
    const originsArray = Object.values(origins).map(o => ({
      ...o,
      types: Array.from(o.types),
      threat_ratio: o.indicators > 0 ? (o.malicious_count / o.indicators * 100).toFixed(1) : 0
    }));

    res.json({
      success: true,
      source: 'Database (REAL DATA)',
      mock: false,
      data: originsArray.sort((a, b) => b.indicators - a.indicators),
      timeRange,
      total_origins: originsArray.length,
      timestamp: new Date().toISOString()
    });

  } catch (error) {
    logger.error('Threat origins error:', error);
    res.status(500).json({
      success: false,
      error: error.message,
      mock: false
    });
  }
});

/**
 * Get detailed geographic data for specific country
 * GET /api/geographic/country/:code
 */
router.get('/country/:code', async (req, res) => {
  try {
    const { code } = req.params;
    const countryCode = code.toUpperCase();

    logger.info(`🔍 Fetching threat data for country: ${countryCode}`);

    // Get all recent scans
    const recentScans = await scanOps.getRecentScans(500);

    // Filter for this country
    const countryScans = recentScans.filter(scan => {
      const scanCountry = extractCountryFromScan(scan);
      return scanCountry === countryCode;
    });

    if (countryScans.length === 0) {
      return res.json({
        success: true,
        source: 'Database',
        mock: false,
        data: {
          country_code: countryCode,
          country_name: getCountryName(countryCode),
          total_threats: 0,
          message: `No threat data found for ${countryCode}`
        }
      });
    }

    // Aggregate statistics
    const stats = {
      country_code: countryCode,
      country_name: getCountryName(countryCode),
      total_threats: countryScans.length,
      malicious_count: countryScans.filter(s => s.malicious).length,
      benign_count: countryScans.filter(s => !s.malicious).length,
      threat_types: aggregateThreatTypes(countryScans),
      recent_indicators: countryScans.slice(0, 20).map(s => ({
        indicator: s.indicator,
        type: s.scan_type,
        malicious: s.malicious,
        confidence: s.confidence_score,
        detection_count: s.detection_count,
        timestamp: s.created_at
      })),
      timeline: generateTimeline(countryScans)
    };

    res.json({
      success: true,
      source: 'Database (REAL DATA)',
      mock: false,
      data: stats
    });

  } catch (error) {
    logger.error('Country threat data error:', error);
    res.status(500).json({
      success: false,
      error: error.message,
      mock: false
    });
  }
});

/**
 * Lookup specific IP with full enrichment
 * GET /api/geographic/ip/:ip
 */
router.get('/ip/:ip', async (req, res) => {
  try {
    const { ip } = req.params;

    logger.info(`🔍 Looking up IP: ${ip}`);

    // Query all sources in parallel
    const [gnData, ipData, shodanData, dbScans] = await Promise.allSettled([
      greynoiseService.getContext(ip),
      ipinfoService.lookup(ip),
      shodanService.getHost(ip),
      scanOps.getRecentScans(500).then(scans =>
        scans.filter(s => s.indicator === ip)
      )
    ]);

    res.json({
      success: true,
      source: 'GreyNoise + IPInfo + Shodan + Database (LIVE DATA)',
      mock: false,
      data: {
        ip,
        greynoise: gnData.status === 'fulfilled' ? gnData.value : null,
        ipinfo: ipData.status === 'fulfilled' ? ipData.value : null,
        shodan: shodanData.status === 'fulfilled' ? shodanData.value : null,
        previous_scans: dbScans.status === 'fulfilled' ? dbScans.value : []
      }
    });
  } catch (error) {
    logger.error('IP lookup error:', error);
    res.status(500).json({
      success: false,
      error: error.message,
      mock: false
    });
  }
});

/**
 * Get geographic threat heatmap data
 * GET /api/geographic/heatmap
 */
router.get('/heatmap', async (req, res) => {
  try {
    const { days = 30 } = req.query;

    logger.info(`🗺️ Generating threat heatmap for last ${days} days`);

    // Get geographic threats from database
    const heatmapData = await geoThreatOps.getHeatmap(parseInt(days));

    res.json({
      success: true,
      source: 'Database (REAL DATA)',
      mock: false,
      data: {
        points: heatmapData,
        total_points: heatmapData.length,
        days: parseInt(days),
        timestamp: new Date().toISOString()
      }
    });

  } catch (error) {
    logger.error('Heatmap generation error:', error);
    res.status(500).json({
      success: false,
      error: error.message,
      mock: false
    });
  }
});

/**
 * Get service status
 * GET /api/geographic/status
 */
router.get('/status', async (req, res) => {
  try {
    // Get database statistics
    const recentScans = await scanOps.getRecentScans(100);
    const ipScans = recentScans.filter(s => s.scan_type === 'ip');

    const status = {
      greynoise: greynoiseService.getStatus(),
      ipinfo: ipinfoService.getStatus(),
      shodan: shodanService.getStatus(),
      database: {
        connected: true,
        total_scans: recentScans.length,
        ip_scans: ipScans.length,
        malicious_scans: recentScans.filter(s => s.malicious).length
      }
    };

    const allEnabled = status.greynoise.enabled &&
                       status.ipinfo.enabled &&
                       status.shodan.enabled;

    res.json({
      success: true,
      services: status,
      all_enabled: allEnabled,
      mock: false,
      database_available: ipScans.length > 0,
      message: ipScans.length === 0
        ? 'No geographic data available yet. Run IP scans first.'
        : `${ipScans.length} IPs available for geographic analysis`
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      error: error.message,
      mock: false
    });
  }
});

// ===== Helper Functions =====

/**
 * Extract country code from scan geo_data
 */
function extractCountryFromScan(scan) {
  if (!scan || !scan.result) return null;

  // Try multiple sources in scan result
  try {
    const result = typeof scan.result === 'string'
      ? JSON.parse(scan.result)
      : scan.result;

    // Check AbuseIPDB data
    if (result.abuseIPDB?.countryCode) {
      return result.abuseIPDB.countryCode;
    }

    // Check GreyNoise metadata
    if (result.greynoise?.metadata?.country_code) {
      return result.greynoise.metadata.country_code;
    }

    // Check IPInfo data
    if (result.ipinfo?.country) {
      return result.ipinfo.country;
    }

    // Check direct country field
    if (result.country) {
      return result.country;
    }

  } catch (e) {
    // Ignore parse errors
  }

  return null;
}

/**
 * Get country name from country code
 */
function getCountryName(code) {
  const countryNames = {
    US: 'United States',
    IT: 'Italy',
    GB: 'United Kingdom',
    FR: 'France',
    DE: 'Germany',
    ES: 'Spain',
    NL: 'Netherlands',
    RU: 'Russia',
    CN: 'China',
    JP: 'Japan',
    IN: 'India',
    BR: 'Brazil',
    CA: 'Canada',
    AU: 'Australia',
    KR: 'South Korea',
    MX: 'Mexico',
    SE: 'Sweden',
    NO: 'Norway',
    FI: 'Finland',
    DK: 'Denmark',
    PL: 'Poland',
    Unknown: 'Unknown Location'
  };

  return countryNames[code] || code;
}

/**
 * Aggregate threat types from scans
 */
function aggregateThreatTypes(scans) {
  const types = {};

  for (const scan of scans) {
    const type = scan.scan_type || 'unknown';
    types[type] = (types[type] || 0) + 1;
  }

  return types;
}

/**
 * Generate timeline of threats by day
 */
function generateTimeline(scans) {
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
