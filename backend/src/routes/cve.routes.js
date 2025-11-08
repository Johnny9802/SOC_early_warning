/**
 * CVE Storage API Routes
 * Provides endpoints for storing, retrieving, and managing CVE data
 * Integrates with OpenCTI, NVD API, and PostgreSQL
 */

const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const CVEStore = require('../services/cve.store');
const CVEFeedService = require('../services/cvefeed.service');
const OpenCTIService = require('../services/opencti.service');
const CVEAggregatorService = require('../services/cve.aggregator.service');
const { vulnerabilityOps } = require('../database/postgres');
const axios = require('axios');
const config = require('../config/config');
const { getDeduplicator, createCVEKey, createSearchKey } = require('../utils/requestDeduplicator');
const { getInstance: getJobManager } = require('../services/jobManager.service');

// ✅ Day 4: CacheService Integration
const cacheService = require('../services/cache.service');
const { getTTL, buildKey } = require('../config/cache-ttl');

const cveStore = CVEStore.getInstance();
const cveFeedService = new CVEFeedService();
const openctiService = new OpenCTIService();
const aggregatorService = new CVEAggregatorService();
const deduplicator = getDeduplicator({ ttl: 30000, maxCacheSize: 500 }); // 30 second TTL

logger.info('✅ CVE Routes loaded - /api/cve/search endpoint registered with request deduplication');

/**
 * GET /api/cve/search
 * Search CVEs with advanced filters including year
 * Query params:
 *   - year: Filter by publication year (2025, 2024, etc.)
 *   - severity: Filter by severity (critical, high, medium, low)
 *   - keyword: Search in CVE ID or description (optional when year is provided)
 *   - limit: Maximum results (default: 50)
 *   - source: Data source preference (opencti, nvd, postgres, redis)
 */
router.get('/search', async (req, res) => {
  try {
    const {
      year,
      severity,
      keyword,
      limit = 100,
      source = 'all',
      exploited_in_wild,
      min_cvss
    } = req.query;

    logger.info(`🔍 [CVE Search] year=${year}, severity=${severity}, keyword=${keyword || 'NONE'}, source=${source}, limit=${limit}`);

    // INCREASED LIMIT: Allow up to 10000 CVEs per request for bulk operations
    // Default: 100, Min: 1, Max: 10000
    const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 100, 1), 10000);

    // ✅ Day 4: Cache-aside pattern for CVE search
    const cacheKey = `cve:search:${JSON.stringify({ year, severity, keyword, source, exploited_in_wild, min_cvss, limit: sanitizedLimit })}`;

    const cachedResult = await cacheService.get(cacheKey);
    if (cachedResult) {
      logger.info(`✅ [CVE Search] Cache hit for key: ${cacheKey.substring(0, 100)}...`);
      return res.json({
        ...cachedResult,
        cached: true,
        cache_hit: true
      });
    }

    logger.debug(`[CVE Search] Cache miss, executing search...`);

    let results = [];
    let sources = [];

    // PRIORITY 1: Try PostgreSQL first (most complete data with enrichment)
    if (source === 'all' || source === 'postgres') {
      try {
        const pgFilters = {};

        // ✅ FIXED: Keyword is now optional - can search by year alone or get all CVEs
        if (keyword && keyword.trim()) {
          pgFilters.keyword = keyword.trim();
        }

        if (severity) {
          pgFilters.severity = Array.isArray(severity) ? severity : [severity];
        }

        if (exploited_in_wild !== undefined) {
          pgFilters.exploited_in_wild = exploited_in_wild === 'true';
        }

        if (min_cvss) {
          pgFilters.min_priority = parseFloat(min_cvss) * 10; // Convert CVSS to priority score
        }

        pgFilters.limit = sanitizedLimit;

        // ✅ FIXED: Year filter correctly passed to PostgreSQL
        if (year && year !== 'all') {
          pgFilters.year = year;
        }

        const pgResults = await vulnerabilityOps.search(pgFilters);

        if (pgResults.length > 0) {
          logger.info(`✅ [CVE Search] Found ${pgResults.length} CVEs in PostgreSQL`);
          results = pgResults.map(vuln => formatPostgresCVE(vuln));
          sources.push('PostgreSQL');
        }
      } catch (pgError) {
        logger.error('PostgreSQL CVE search error:', pgError.message);
      }
    }

    // PRIORITY 2: Try OpenCTI (ALWAYS include OpenCTI in search)
    // ✅ FIXED: Don't skip OpenCTI even if PostgreSQL has results - merge data instead
    if ((source === 'all' || source === 'opencti') && openctiService.isConfigured()) {
      try {
        logger.info('🔍 [CVE Search] Querying OpenCTI for vulnerabilities...');
        const openctiResults = await openctiService.getVulnerabilities(sanitizedLimit * 2);

        let filteredResults = openctiResults;

        // Apply filters
        if (year && year !== 'all') {
          const targetYear = parseInt(year, 10);
          filteredResults = filteredResults.filter(vuln => {
            if (!vuln.created && !vuln.published) return false;
            const vulnYear = new Date(vuln.published || vuln.created).getFullYear();
            return vulnYear === targetYear;
          });
        }

        if (severity) {
          const severities = Array.isArray(severity) ? severity.map(s => s.toLowerCase()) : [severity.toLowerCase()];
          filteredResults = filteredResults.filter(vuln =>
            vuln.severity && severities.includes(vuln.severity.toLowerCase())
          );
        }

        if (keyword) {
          const searchTerm = keyword.toLowerCase();
          filteredResults = filteredResults.filter(vuln =>
            (vuln.cve_id && vuln.cve_id.toLowerCase().includes(searchTerm)) ||
            (vuln.id && vuln.id.toLowerCase().includes(searchTerm)) ||
            (vuln.description && vuln.description.toLowerCase().includes(searchTerm))
          );
        }

        if (min_cvss) {
          const minScore = parseFloat(min_cvss);
          filteredResults = filteredResults.filter(vuln =>
            (vuln.cvss_score || 0) >= minScore
          );
        }

        if (exploited_in_wild === 'true') {
          // OpenCTI vulnerabilities with APT groups are considered exploited
          filteredResults = filteredResults.filter(vuln =>
            vuln.apt_groups && vuln.apt_groups.length > 0
          );
        }

        logger.info(`✅ [CVE Search] Found ${filteredResults.length} CVEs in OpenCTI`);

        if (filteredResults.length > 0) {
          // ✅ ENHANCED: Persist OpenCTI data to PostgreSQL for caching
          let storedCount = 0;
          for (const vuln of filteredResults.slice(0, sanitizedLimit)) {
            try {
              await vulnerabilityOps.upsert({
                cve_id: vuln.cve_id || vuln.id,
                summary: vuln.description?.substring(0, 500),
                description: vuln.description,
                cvss_score: vuln.cvss_score || 0,
                cvss_vector: vuln.cvss_vector || 'N/A',
                severity: vuln.severity || 'unknown',
                vulnerable_products: vuln.vulnerable_products || [],
                references: vuln.references || [],
                source: 'OpenCTI',
                published_at: vuln.published || vuln.created || new Date().toISOString(),
                modified_at: vuln.modified || new Date().toISOString(),
                // ✅ NEW: Store APT group information
                apt_groups: vuln.apt_groups || [],
                exploited_in_wild: vuln.apt_groups && vuln.apt_groups.length > 0
              });
              storedCount++;
            } catch (err) {
              logger.error(`Failed to store ${vuln.cve_id || vuln.id}:`, err.message);
            }
          }
          logger.info(`💾 [OpenCTI] Stored ${storedCount}/${filteredResults.length} CVEs to PostgreSQL`);

          // ✅ MERGE OpenCTI results with existing results
          const openctiFormatted = filteredResults.slice(0, sanitizedLimit).map(vuln => formatOpenCTICVE(vuln));

          if (results.length === 0) {
            // No PostgreSQL results, use OpenCTI exclusively
            results = openctiFormatted;
            sources = ['OpenCTI'];
          } else {
            // Merge: deduplicate by CVE ID
            const existingIds = new Set(results.map(r => r.cve_id || r.id));
            const newResults = openctiFormatted.filter(r => !existingIds.has(r.cve_id || r.id));

            if (newResults.length > 0) {
              results = [...results, ...newResults].slice(0, sanitizedLimit);
              if (!sources.includes('OpenCTI')) {
                sources.push('OpenCTI');
              }
              logger.info(`🔀 [CVE Search] Merged ${newResults.length} unique OpenCTI CVEs with existing results`);
            }
          }
        } else {
          logger.info('⚠️ [CVE Search] OpenCTI returned 0 vulnerabilities - database may be empty');
        }
      } catch (openctiError) {
        logger.error('OpenCTI CVE search error:', openctiError.message);
        logger.warn('⚠️ [CVE Search] OpenCTI query failed - continuing with other sources');
      }
    }

    // PRIORITY 3: Try NVD API if still no results
    if ((source === 'all' || source === 'nvd') && results.length === 0 && keyword) {
      try {
        logger.info('🔍 [CVE Search] Trying NVD API...');
        const nvdResults = await cveFeedService.searchCVEsByKeyword(keyword, sanitizedLimit, 'nvd', year);

        if (nvdResults.length > 0) {
          logger.info(`✅ [CVE Search] Found ${nvdResults.length} CVEs from NVD`);

          // Apply additional filters
          let filteredResults = nvdResults;

          if (severity) {
            const targetSeverity = severity.toLowerCase();
            filteredResults = filteredResults.filter(cve =>
              cve.severity && cve.severity.toLowerCase() === targetSeverity
            );
          }

          if (min_cvss) {
            const minScore = parseFloat(min_cvss);
            filteredResults = filteredResults.filter(cve =>
              cve.cvss >= minScore
            );
          }

          results = filteredResults.map(cve => formatNVDCVE(cve));
          sources.push('NVD');
        }
      } catch (nvdError) {
        logger.error('NVD CVE search error:', nvdError.message);
      }
    }

    // PRIORITY 4: Try Redis cache as fallback
    if ((source === 'all' || source === 'redis') && results.length === 0) {
      try {
        logger.info('🔍 [CVE Search] Trying Redis cache...');
        const redisResults = await cveStore.getRecent(null, sanitizedLimit * 2);

        let filteredResults = redisResults;

        // Apply filters
        if (year && year !== 'all') {
          const targetYear = parseInt(year, 10);
          filteredResults = filteredResults.filter(cve => {
            if (!cve.published) return false;
            const cveYear = new Date(cve.published).getFullYear();
            return cveYear === targetYear;
          });
        }

        if (severity) {
          const targetSeverity = severity.toLowerCase();
          filteredResults = filteredResults.filter(cve =>
            cve.severity && cve.severity.toLowerCase() === targetSeverity
          );
        }

        if (keyword) {
          const searchTerm = keyword.toLowerCase();
          filteredResults = filteredResults.filter(cve =>
            (cve.cve_id && cve.cve_id.toLowerCase().includes(searchTerm)) ||
            (cve.id && cve.id.toLowerCase().includes(searchTerm)) ||
            (cve.summary && cve.summary.toLowerCase().includes(searchTerm))
          );
        }

        if (min_cvss) {
          const minScore = parseFloat(min_cvss);
          filteredResults = filteredResults.filter(cve =>
            cve.cvss >= minScore
          );
        }

        if (filteredResults.length > 0) {
          logger.info(`✅ [CVE Search] Found ${filteredResults.length} CVEs in Redis`);
          results = filteredResults.slice(0, sanitizedLimit);
          sources.push('Redis');
        }
      } catch (redisError) {
        logger.error('Redis CVE search error:', redisError.message);
      }
    }

    // Return results
    const responseData = {
      success: true,
      count: results.length,
      filters: {
        year: year || 'all',
        severity: severity || 'all',
        keyword: keyword || null,
        min_cvss: min_cvss || null,
        exploited_in_wild: exploited_in_wild || null
      },
      sources: sources,
      data: results.slice(0, sanitizedLimit),
      cached: false
    };

    // ✅ Day 4: Cache the search results
    await cacheService.set(cacheKey, responseData, getTTL('CVE_SEARCH'));

    res.json(responseData);

  } catch (error) {
    logger.error('❌ [CVE Search] Error:', error.message);
    res.status(500).json({
      success: false,
      error: error.message,
      count: 0,
      data: []
    });
  }
});

// ✅ FIXED CRITICAL #1: Redis-based job storage (persistent across restarts)
const jobManager = getJobManager();

// ✅ Automated cleanup of old jobs (runs every hour)
setInterval(async () => {
  try {
    const removed = await jobManager.cleanupOldJobs();
    if (removed > 0) {
      logger.info(`🧹 [Job Cleanup] Removed ${removed} old import jobs from Redis`);
    }
  } catch (error) {
    logger.error('❌ [Job Cleanup] Failed:', error);
  }
}, 60 * 60 * 1000); // Run every hour

/**
 * POST /api/cve/import
 * Start async CVE import job from NVD API
 * ⚡ RETURNS IMMEDIATELY with job ID - poll /api/cve/import/:jobId for status
 */
router.post('/import', async (req, res) => {
  try {
    const { platform = 'all', timeRange = '30d', country, year, provider = 'nvd' } = req.body;

    // Generate unique job ID
    const jobId = `import_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;

    // ✅ FIXED: Create job in Redis (persistent storage)
    await jobManager.createJob(jobId, {
      params: { platform, timeRange, year, country, provider }
    });

    logger.info(`🚀 [CVE Import] Job ${jobId} created: platform=${platform}, year=${year || 'all'}, provider=${provider}`);

    // Return immediately with job ID
    res.json({
      success: true,
      message: 'Import job started. Poll /api/cve/import/' + jobId + ' for status.',
      jobId: jobId,
      statusUrl: `/api/cve/import/${jobId}`
    });

    // Start async import in background (don't await)
    performAsyncImport(jobId, { platform, timeRange, country, year, provider }).catch(async (error) => {
      logger.error(`❌ [CVE Import] Job ${jobId} failed:`, error.message);
      await jobManager.failJob(jobId, error.message);
    });

  } catch (error) {
    logger.error('❌ [CVE Import] Failed to create job:', error.message);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/cve/import/:jobId
 * Check status of async import job
 */
router.get('/import/:jobId', async (req, res) => {
  try {
    const { jobId } = req.params;

    // ✅ FIXED: Get job from Redis (persistent storage)
    const job = await jobManager.getJob(jobId);

    if (!job) {
      return res.status(404).json({
        success: false,
        error: 'Job not found',
        jobId
      });
    }

    res.json({
      success: true,
      job
    });
  } catch (error) {
    logger.error(`❌ [CVE Import] Failed to get job status:`, error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * Async function that performs the actual CVE import
 */
async function performAsyncImport(jobId, params) {
  const { platform = 'all', timeRange = '30d', country, year, provider = 'nvd' } = params;

  logger.info(`🌊 [CVE Import] Job ${jobId} starting async import with provider=${provider}...`);

  try {
    // Note: User can import any year range. Large imports will take time but won't crash.
    // The streaming architecture prevents memory overflow.

    // Calculate date range
    const endDate = new Date();
    const startDate = new Date();

    // If year is specified, override timeRange
    if (year && year !== 'all') {
      const yearNum = parseInt(year, 10);
      startDate.setFullYear(yearNum, 0, 1);
      startDate.setHours(0, 0, 0, 0);
      endDate.setFullYear(yearNum, 11, 31);
      endDate.setHours(23, 59, 59, 999);
    } else {
      const timeRangeMap = {
        '7d': 7,
        '30d': 30,
        '90d': 90,
        '365d': 365,
        '1y': 365
      };

      const days = timeRangeMap[timeRange] || 30;
      startDate.setDate(startDate.getDate() - days);
    }

    // Format dates for NVD API (ISO 8601)
    const pubStartDate = startDate.toISOString();
    const pubEndDate = endDate.toISOString();

    logger.info(`📅 [CVE Import] Date range: ${pubStartDate} to ${pubEndDate}`);

    // NVD API configuration
    const nvdApiKey = process.env.NVD_API_KEY || config.apis.cveFeed?.apiKey;
    const nvdBaseUrl = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

    // ✅ FIX: Don't use 'res' in async function - throw error instead
    if (!nvdApiKey) {
      throw new Error('NVD API key not configured. Please set NVD_API_KEY in environment variables');
    }

    // ✅ STREAMING CONFIGURATION
    const BATCH_SIZE = 500; // Fetch 500 CVEs at a time from NVD
    const MAX_TOTAL_CVES = Infinity; // No limit: import everything in the selected range
    const BASE_DELAY = 1000; // Base delay in ms between batches
    const MAX_DELAY = 5000; // Maximum delay between batches

    // Build API request parameters
    const requestParams = {
      pubStartDate,
      pubEndDate,
      resultsPerPage: BATCH_SIZE // Use batch size for NVD requests
    };

    // Add platform filter if not "all"
    if (platform && platform !== 'all') {
      requestParams.keywordSearch = platform;
      logger.info(`🔍 [CVE Import] Job ${jobId} Filtering by platform: ${platform}`);
    }

    // ⚡ STREAMING VARIABLES (no array accumulation)
    let totalImported = 0;
    let totalFailed = 0;
    let startIndex = 0;
    let totalAvailable = 0;
    let currentBatch = 1;
    let rateLimitHit = false;

    // Statistics for each storage backend
    const stats = {
      postgres: { succeeded: 0, failed: 0 },
      redis: { succeeded: 0, failed: 0 }
    };

    // ✅ IMPROVED: Track failed CVEs with details for debugging
    const failedCves = [];

    // ⚡ STREAMING IMPORT: Process and store each batch immediately
    logger.info(`🌊 [CVE Import] Starting streaming import with batch size: ${BATCH_SIZE}, max total: ${MAX_TOTAL_CVES}`);

    do {
      try {
        // ✅ Exponential backoff: Increase delay with each batch to avoid rate limits
        if (currentBatch > 1) {
          const delay = Math.min(BASE_DELAY * Math.pow(1.5, currentBatch - 1), MAX_DELAY);
          logger.info(`⏳ [CVE Import] Batch ${currentBatch}: Waiting ${Math.round(delay)}ms before next request (exponential backoff)...`);
          await new Promise(resolve => setTimeout(resolve, delay));
        }

        logger.info(`📡 [CVE Import] Batch ${currentBatch}: Fetching CVEs ${startIndex}-${startIndex + BATCH_SIZE - 1}...`);

        // Fetch batch from NVD
        const response = await axios.get(nvdBaseUrl, {
          params: {
            pubStartDate: requestParams.pubStartDate,
            pubEndDate: requestParams.pubEndDate,
            resultsPerPage: BATCH_SIZE,
            keywordSearch: requestParams.keywordSearch,
            startIndex
          },
          timeout: 600000, // 10 minutes for large imports
          headers: {
            'User-Agent': 'CTI-Platform/1.0',
            'apiKey': nvdApiKey
          }
        });

        if (!response.data) {
          logger.warn(`⚠️ [CVE Import] Batch ${currentBatch}: Empty response from NVD API`);
          break;
        }

        const vulnerabilities = response.data.vulnerabilities || [];
        totalAvailable = response.data.totalResults || 0;

        logger.info(`📥 [CVE Import] Batch ${currentBatch}: Retrieved ${vulnerabilities.length} CVEs (total available: ${totalAvailable}, imported so far: ${totalImported})`);

        if (vulnerabilities.length === 0) {
          logger.info(`✅ [CVE Import] Batch ${currentBatch}: No more CVEs to fetch`);
          break;
        }

        // ✅ FIXED CRITICAL #6: BATCH PROCESSING (50 at a time) to prevent N+1 queries
        const BATCH_UPSERT_SIZE = 50;
        const formattedCves = [];

        // Format all CVEs first
        for (const item of vulnerabilities) {
          const cve = formatNvdCveForStorage(item.cve);
          if (!cve) {
            totalFailed++;
            failedCves.push({
              cve_id: item.cve?.id || 'UNKNOWN',
              error: 'Failed to format CVE data',
              timestamp: new Date().toISOString(),
              batch: currentBatch
            });
            continue;
          }
          formattedCves.push(cve);
        }

        // Process in batches of 50
        for (let i = 0; i < formattedCves.length; i += BATCH_UPSERT_SIZE) {
          const batch = formattedCves.slice(i, i + BATCH_UPSERT_SIZE);
          const batchData = batch.map(cve => ({
            cve_id: cve.cve_id || cve.id,
            summary: cve.summary || cve.description,
            description: cve.description || cve.summary,
            cvss_score: cve.cvss || 0,
            cvss_vector: cve.cvss_v3_vector || 'N/A',
            severity: cve.severity || 'unknown',
            vulnerable_products: cve.vulnerable_products || [],
            references: cve.references || [],
            cwe: cve.cwe || 'Unknown',
            source: 'NVD',
            patch_available: cve.patch_available || false,
            published_at: cve.published || new Date().toISOString(),
            modified_at: cve.modified || new Date().toISOString()
          }));

          // Batch upsert to PostgreSQL (single query for 50 CVEs)
          try {
            const result = await vulnerabilityOps.bulkUpsert(batchData);
            stats.postgres.succeeded += result.successCount;
            stats.postgres.failed += result.failedCount;
            totalImported += result.successCount;
            totalFailed += result.failedCount;

            if (result.errors.length > 0) {
              result.errors.forEach(err => {
                failedCves.push({
                  cve_id: err.cve_id,
                  error: err.error,
                  errorType: 'PostgreSQL',
                  timestamp: new Date().toISOString(),
                  batch: currentBatch
                });
              });
            }
          } catch (pgError) {
            logger.error(`Batch upsert failed for batch ${currentBatch}:`, pgError.message);
            stats.postgres.failed += batch.length;
            totalFailed += batch.length;
            batch.forEach(cve => {
              failedCves.push({
                cve_id: cve.cve_id,
                error: pgError.message,
                errorType: 'PostgreSQL',
                timestamp: new Date().toISOString(),
                batch: currentBatch
              });
            });
          }

          // Store in Redis cache (batch)
          for (const cve of batch) {
            try {
              const success = await cveStore.push(country, cve);
              if (success) {
                stats.redis.succeeded++;
              } else {
                stats.redis.failed++;
              }
            } catch (redisError) {
              logger.error(`Failed to store ${cve.cve_id} in Redis:`, redisError.message);
              stats.redis.failed++;
            }
          }
        }

        // ⚡ UPDATE JOB STATUS in Redis
        await jobManager.updateJob(jobId, {
          progress: {
            current: totalImported,
            total: totalAvailable,
            percentage: totalAvailable > 0 ? Math.round((totalImported / totalAvailable) * 100) : 0
          },
          stats: {
            imported: totalImported,
            failed: totalFailed,
            batches: currentBatch
          }
        });

        const job = await jobManager.getJob(jobId);
        logger.info(`✅ [CVE Import] Job ${jobId} Batch ${currentBatch}: Processed ${vulnerabilities.length} CVEs (${totalImported}/${totalAvailable} - ${job?.progress.percentage}%)`);

        // Update pagination
        startIndex += vulnerabilities.length;
        currentBatch++;

        // Check if we've hit the safety limit
        if (totalImported >= MAX_TOTAL_CVES) {
          logger.warn(`⚠️ [CVE Import] Safety limit reached: ${MAX_TOTAL_CVES} CVEs. Stopping import.`);
          break;
        }

      } catch (batchError) {
        logger.error(`❌ [CVE Import] Error processing batch ${currentBatch}:`, batchError.message);

        // Handle rate limiting gracefully
        if (batchError.response?.status === 429 || /rate limit/i.test(batchError.message)) {
          logger.warn(`⚠️ [CVE Import] Rate limited after ${totalImported} CVEs. Returning results collected so far.`);
          rateLimitHit = true;
          break;
        }

        // For other errors, continue if we have some results
        if (totalImported > 0) {
          logger.warn(`⚠️ [CVE Import] Continuing with ${totalImported} CVEs collected so far`);
          break;
        }

        throw batchError;
      }

    } while (startIndex < totalAvailable && totalImported < MAX_TOTAL_CVES);

    logger.info(`✅ [CVE Import] Job ${jobId} STREAMING IMPORT COMPLETE: ${totalImported} CVEs imported`);
    logger.info(`📊 [CVE Import] PostgreSQL: ${stats.postgres.succeeded} succeeded, ${stats.postgres.failed} failed`);
    logger.info(`📊 [CVE Import] Redis: ${stats.redis.succeeded} succeeded, ${stats.redis.failed} failed`);

    // ✅ Sync with OpenCTI (limited to avoid memory issues)
    let openctiSynced = false;
    let openctiSyncedCount = 0;

    if (openctiService.isConfigured()) {
      logger.info(`🔄 [CVE Import] Syncing CVEs from OpenCTI (limited to 100)...`);
      try {
        const openctiCves = await openctiService.getVulnerabilities(100);

        for (const vuln of openctiCves) {
          try {
            await vulnerabilityOps.upsert({
              cve_id: vuln.cve_id || vuln.id,
              summary: vuln.description?.substring(0, 500),
              description: vuln.description,
              cvss_score: vuln.cvss_score || 0,
              cvss_vector: vuln.cvss_vector || 'N/A',
              severity: vuln.severity || 'unknown',
              vulnerable_products: vuln.vulnerable_products || [],
              references: vuln.references || [],
              source: 'OpenCTI',
              published_at: vuln.published || vuln.created || new Date().toISOString(),
              modified_at: vuln.modified || new Date().toISOString()
            });
            openctiSyncedCount++;
          } catch (err) {
            logger.error(`Failed to sync ${vuln.cve_id}:`, err.message);
          }
        }

        openctiSynced = true;
        logger.info(`✅ [CVE Import] OpenCTI sync complete: ${openctiSyncedCount} CVEs`);
      } catch (openctiError) {
        logger.warn(`⚠️ [CVE Import] OpenCTI sync failed:`, openctiError.message);
      }
    }

    // ⚡ MARK JOB AS COMPLETED with final results in Redis
    await jobManager.completeJob(jobId, {
        success: true,
        streaming: true,
        imported: {
          total: totalImported + openctiSyncedCount,
          nvd: totalImported,
          opencti: openctiSyncedCount,
          failed: totalFailed
        },
        storage: {
          postgres: stats.postgres,
          redis: stats.redis
        },
        limits: {
          batchSize: BATCH_SIZE,
          maxTotal: MAX_TOTAL_CVES,
          limitReached: totalImported >= MAX_TOTAL_CVES
        },
        provider: provider || 'NVD',
        platform: platform,
        timeRange: timeRange,
        year: year || null,
        dateRange: {
          start: pubStartDate,
          end: pubEndDate
        },
        country: country?.toUpperCase() || 'GLOBAL',
        totalAvailable: totalAvailable,
        batchesProcessed: currentBatch - 1,
        openctiSynced: openctiSynced,
        rateLimitHit: rateLimitHit,
        // ✅ IMPROVED: Include detailed error tracking
        failedCves: failedCves.length > 0 ? failedCves : undefined,
        errorSummary: failedCves.length > 0 ? {
          total: failedCves.length,
          byType: failedCves.reduce((acc, err) => {
            acc[err.errorType || 'Unknown'] = (acc[err.errorType || 'Unknown'] || 0) + 1;
            return acc;
          }, {}),
          byBatch: failedCves.reduce((acc, err) => {
            acc[err.batch] = (acc[err.batch] || 0) + 1;
            return acc;
          }, {})
        } : undefined,
        message: totalImported >= MAX_TOTAL_CVES
          ? `Safety limit reached. Imported ${totalImported} out of ${totalAvailable} available CVEs.`
          : rateLimitHit
          ? `Rate limit encountered. Successfully imported ${totalImported} CVEs before limit.`
          : failedCves.length > 0
          ? `Imported ${totalImported} CVEs with ${failedCves.length} failures. Check failedCves array for details.`
          : `Successfully imported ${totalImported} CVEs using streaming architecture.`
    });

    // Update progress to 100%
    await jobManager.updateJob(jobId, {
      progress: {
        current: totalImported,
        total: totalAvailable,
        percentage: 100
      },
      stats: {
        imported: totalImported,
        failed: totalFailed,
        batches: currentBatch - 1
      }
    });

    logger.info(`✅ [CVE Import] Job ${jobId} completed successfully`);

  } catch (error) {
    logger.error('❌ [CVE Import] Import failed:', error.message);

    // ✅ FIXED: Update job status in Redis
    await jobManager.failJob(jobId, error.message);

    // Throw error to be caught by the caller
    throw error;
  }
}

/**
 * GET /api/cve/recent
 * Get recent CVEs (global or by country) with optional year filter
 * Query params: country (optional), limit (default: 100), year (optional)
 */
router.get('/recent', async (req, res) => {
  try {
    const { country, limit = 100, year } = req.query;

    logger.info(`🔍 [CVE Recent] country=${country || 'GLOBAL'}, limit=${limit}, year=${year || 'all'}`);

    // ✅ FIX: If year is specified, use search with year filter instead
    if (year && year !== 'all') {
      const filters = { year, limit: parseInt(limit, 10) };
      const cves = await vulnerabilityOps.search(filters);
      return res.json({
        success: true,
        data: cves.map(vuln => formatPostgresCVE(vuln)),
        count: cves.length,
        source: 'PostgreSQL (filtered by year)',
        country: country?.toUpperCase() || 'GLOBAL',
        year: year
      });
    }

    // Otherwise use regular recent logic (Redis cache)
    const cves = await cveStore.getRecent(country, parseInt(limit, 10));

    res.json({
      success: true,
      count: cves.length,
      country: country?.toUpperCase() || 'GLOBAL',
      source: 'Redis',
      data: cves
    });
  } catch (error) {
    logger.error('GET /recent error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/cve/database/search
 * Search CVEs in local database with keyword
 * Query params: keyword, year, limit
 * ✅ NEW: Enable database search functionality
 */
router.get('/database/search', async (req, res) => {
  try {
    const { keyword, year, limit = 100 } = req.query;

    logger.info(`🔍 [Database Search] keyword="${keyword}", year=${year || 'all'}, limit=${limit}`);

    const filters = {
      keyword: keyword || '',
      year: year && year !== 'all' ? year : undefined,
      limit: parseInt(limit, 10),
      offset: 0
    };

    const cves = await vulnerabilityOps.search(filters);

    res.json({
      success: true,
      data: cves.map(vuln => formatPostgresCVE(vuln)),
      count: cves.length,
      source: 'PostgreSQL (database search)',
      keyword: keyword || '',
      year: year || 'all'
    });
  } catch (error) {
    logger.error('GET /database/search error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/cve/all
 * Get all CVEs with pagination
 * Query params: country (optional), offset (default: 0), limit (default: 50)
 */
router.get('/all', async (req, res) => {
  try {
    const { country, offset = 0, limit = 50 } = req.query;
    const cves = await cveStore.getAll(country, parseInt(offset, 10), parseInt(limit, 10));
    const total = await cveStore.count(country);

    res.json({
      success: true,
      count: cves.length,
      total,
      country: country?.toUpperCase() || 'GLOBAL',
      pagination: {
        offset: parseInt(offset, 10),
        limit: parseInt(limit, 10)
      },
      data: cves
    });
  } catch (error) {
    logger.error('GET /all error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/cve/count
 * Get count of stored CVEs
 * Query params: country (optional)
 */
router.get('/count', async (req, res) => {
  try {
    const { country } = req.query;
    const count = await cveStore.count(country);

    res.json({
      success: true,
      count,
      country: country?.toUpperCase() || 'GLOBAL'
    });
  } catch (error) {
    logger.error('GET /count error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/cve/countries
 * Get list of all countries with stored CVEs
 */
router.get('/countries', async (req, res) => {
  try {
    const countries = await cveStore.getCountries();

    res.json({
      success: true,
      count: countries.length,
      data: countries
    });
  } catch (error) {
    logger.error('GET /countries error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/cve/stats
 * Get statistics about CVE storage
 */
router.get('/stats', async (req, res) => {
  try {
    const stats = await cveStore.getStats();

    res.json({
      success: true,
      data: stats
    });
  } catch (error) {
    logger.error('GET /stats error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/cve/metadata
 * Get metadata for a country
 * Query params: country (optional)
 */
router.get('/metadata', async (req, res) => {
  try {
    const { country } = req.query;
    const metadata = await cveStore.getMetadata(country);

    res.json({
      success: true,
      country: country?.toUpperCase() || 'GLOBAL',
      data: metadata
    });
  } catch (error) {
    logger.error('GET /metadata error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/cve/health
 * Health check for CVE store
 */
router.get('/health', async (req, res) => {
  try {
    const health = await cveStore.healthCheck();

    res.json({
      success: health.status === 'healthy',
      ...health
    });
  } catch (error) {
    res.status(503).json({
      success: false,
      status: 'unhealthy',
      error: error.message
    });
  }
});

/**
 * POST /api/cve/push
 * Store a new CVE entry
 * Body: { country (optional), cve_id, description, severity, ... }
 */
router.post('/push', async (req, res) => {
  try {
    const { country, ...cveData } = req.body;

    if (!cveData.cve_id && !cveData.id) {
      return res.status(400).json({
        success: false,
        error: 'cve_id or id is required'
      });
    }

    const success = await cveStore.push(country, cveData);

    if (success) {
      res.json({
        success: true,
        message: 'CVE stored successfully',
        country: country?.toUpperCase() || 'GLOBAL'
      });
    } else {
      res.status(500).json({
        success: false,
        error: 'Failed to store CVE'
      });
    }
  } catch (error) {
    logger.error('POST /push error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/cve/bulk
 * Bulk store CVEs
 * Body: { country (optional), cves: [...] }
 */
router.post('/bulk', async (req, res) => {
  try {
    const { country, cves } = req.body;

    if (!Array.isArray(cves) || cves.length === 0) {
      return res.status(400).json({
        success: false,
        error: 'cves array is required and must not be empty'
      });
    }

    const result = await cveStore.bulkPush(country, cves);

    res.json({
      success: result.succeeded > 0,
      message: `Stored ${result.succeeded} out of ${result.total} CVEs`,
      country: country?.toUpperCase() || 'GLOBAL',
      ...result
    });
  } catch (error) {
    logger.error('POST /bulk error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * DELETE /api/cve/clear
 * Clear all CVEs for a country or globally
 * Query params: country (optional)
 * IMPORTANT: This is a destructive operation!
 */
router.delete('/clear', async (req, res) => {
  try {
    const { country } = req.query;

    // Safety check - require confirmation header
    const confirmation = req.headers['x-confirm-clear'];
    if (confirmation !== 'yes') {
      return res.status(400).json({
        success: false,
        error: 'This is a destructive operation. Include header: X-Confirm-Clear: yes'
      });
    }

    const success = await cveStore.clear(country);

    res.json({
      success,
      message: success ? 'CVEs cleared successfully' : 'Failed to clear CVEs',
      country: country?.toUpperCase() || 'GLOBAL'
    });
  } catch (error) {
    logger.error('DELETE /clear error:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/cve/:cveId
 * Get specific CVE by ID with OpenCTI link
 * IMPORTANT: This route MUST be defined LAST to avoid matching specific routes like /recent, /count, etc.
 */
router.get('/:cveId', async (req, res) => {
  try {
    const { cveId } = req.params;

    if (!cveId || !/^CVE-\d{4}-\d{4,}$/i.test(cveId)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid CVE ID format. Expected: CVE-YYYY-NNNNN'
      });
    }

    logger.info(`🔍 [CVE Lookup] ${cveId}`);

    // ✅ Day 4: Cache-aside pattern for CVE details
    const cacheKey = buildKey('cve', cveId.toUpperCase());

    const cachedResult = await cacheService.get(cacheKey);
    if (cachedResult) {
      logger.info(`✅ [CVE Lookup] Cache hit for ${cveId}`);
      return res.json({
        ...cachedResult,
        cached: true,
        cache_hit: true
      });
    }

    logger.debug(`[CVE Lookup] Cache miss for ${cveId}, fetching from sources...`);

    // ✅ IMPROVED: Use request deduplication to prevent duplicate lookups
    const dedupeKey = createCVEKey(cveId, 'all');
    const result = await deduplicator.deduplicate(dedupeKey, async () => {
      let cveData = null;
      let source = null;

      // Try PostgreSQL first
      try {
        const pgResult = await vulnerabilityOps.findByCveId(cveId.toUpperCase());
        if (pgResult) {
          cveData = formatPostgresCVE(pgResult);
          source = 'PostgreSQL';
          logger.info(`✅ [CVE Lookup] Found ${cveId} in PostgreSQL`);
        }
      } catch (pgError) {
        logger.error('PostgreSQL lookup error:', pgError.message);
      }

      // Try OpenCTI if not in PostgreSQL
      if (!cveData && openctiService.isConfigured()) {
        try {
          const openctiResult = await openctiService.getCVEById(cveId.toUpperCase());
          if (openctiResult) {
            cveData = formatOpenCTICVE(openctiResult);
            source = 'OpenCTI';
            logger.info(`✅ [CVE Lookup] Found ${cveId} in OpenCTI`);
          }
        } catch (openctiError) {
          logger.error('OpenCTI lookup error:', openctiError.message);
        }
      }

      // Try CVE Feed Service (NVD)
      if (!cveData) {
        try {
          const nvdResult = await cveFeedService.getCVEDetails(cveId.toUpperCase(), 'nvd');
          if (nvdResult) {
            cveData = formatNVDCVE(nvdResult);
            source = 'NVD';
            logger.info(`✅ [CVE Lookup] Found ${cveId} in NVD`);
          }
        } catch (nvdError) {
          logger.error('NVD lookup error:', nvdError.message);
        }
      }

      // Try Redis cache as last resort
      if (!cveData) {
        try {
          const redisResults = await cveStore.searchByCVE(cveId.toUpperCase());
          if (redisResults && redisResults.length > 0) {
            cveData = redisResults[0];
            source = 'Redis';
            logger.info(`✅ [CVE Lookup] Found ${cveId} in Redis`);
          }
        } catch (redisError) {
          logger.error('Redis lookup error:', redisError.message);
        }
      }

      if (!cveData) {
        throw new Error(`CVE ${cveId} not found in any data source`);
      }

      return {
        success: true,
        source: source,
        data: cveData,
        cached: false
      };
    });

    // ✅ Day 4: Cache the CVE details
    await cacheService.set(cacheKey, result, getTTL('CVE_DETAILS'));

    res.json(result);

  } catch (error) {
    logger.error('❌ [CVE Lookup] Error:', error.message);

    if (error.message.includes('not found')) {
      res.status(404).json({
        success: false,
        error: error.message,
        cve_id: req.params.cveId
      });
    } else {
      res.status(500).json({
        success: false,
        error: error.message
      });
    }
  }
});

/**
 * Helper function to format NVD CVE for storage
 */
function formatNvdCveForStorage(vuln) {
  if (!vuln || !vuln.id) {
    return null;
  }

  try {
    // Extract CVSS data
    const cvssData = vuln.metrics?.cvssMetricV31?.[0]?.cvssData ||
                     vuln.metrics?.cvssMetricV30?.[0]?.cvssData ||
                     {};

    const baseScore = cvssData.baseScore || 0;

    // Extract description
    const description = vuln.descriptions?.find(d => d.lang === 'en')?.value ||
                       vuln.descriptions?.[0]?.value ||
                       'No description available';

    // Extract severity
    const severity = vuln.metrics?.cvssMetricV31?.[0]?.baseSeverity?.toLowerCase() ||
                    vuln.metrics?.cvssMetricV30?.[0]?.baseSeverity?.toLowerCase() ||
                    getSeverityFromScore(baseScore);

    // Extract products
    const products = extractProductsFromConfigurations(vuln);

    // Extract references
    const references = vuln.references?.slice(0, 10).map(r => r.url) || [];

    // Extract CWE
    const cwe = vuln.weaknesses?.[0]?.description?.[0]?.value || 'Unknown';

    // Check for patch availability
    const patchAvailable = vuln.references?.some(r =>
      r.tags?.includes('Patch') ||
      /patch|advisory|update/i.test(r.url)
    ) || false;

    return {
      cve_id: vuln.id,
      id: vuln.id,
      summary: description,
      description: description,
      published: vuln.published,
      modified: vuln.lastModified,
      cvss: baseScore,
      severity: severity,
      vulnerable_products: products,
      references: references,
      cwe: cwe,
      patch_available: patchAvailable,
      source: 'NVD',
      cvss_v3_vector: cvssData.vectorString || 'N/A',
      imported_at: new Date().toISOString()
    };
  } catch (error) {
    logger.error(`❌ Failed to format CVE ${vuln.id}:`, error.message);
    return null;
  }
}

/**
 * Extract products from CVE configurations
 */
function extractProductsFromConfigurations(vuln) {
  if (!vuln?.configurations?.nodes) {
    return [];
  }

  const products = new Set();

  const traverseNodes = (nodes) => {
    if (!Array.isArray(nodes)) return;

    nodes.forEach(node => {
      if (Array.isArray(node?.cpeMatch)) {
        node.cpeMatch.forEach(match => {
          const formatted = formatProductFromCpe(match);
          if (formatted) {
            products.add(formatted);
          }
        });
      }

      if (Array.isArray(node?.children)) {
        traverseNodes(node.children);
      }
    });
  };

  traverseNodes(vuln.configurations.nodes);
  return Array.from(products).slice(0, 15);
}

/**
 * Format product from CPE string
 */
function formatProductFromCpe(match) {
  if (!match?.criteria) {
    return null;
  }

  try {
    const parts = match.criteria.split(':');
    if (parts.length < 6) {
      return null;
    }

    const vendor = cleanCpeComponent(parts[3]);
    const product = cleanCpeComponent(parts[4]);
    const version = cleanCpeComponent(parts[5]);

    if (!vendor && !product) {
      return null;
    }

    let result = [];
    if (vendor) result.push(vendor);
    if (product) result.push(product);
    if (version && version !== '*') result.push(version);

    return result.join(' ');
  } catch (error) {
    return null;
  }
}

/**
 * Clean CPE component
 */
function cleanCpeComponent(value) {
  if (!value || value === '*' || value === '-') {
    return '';
  }

  try {
    return decodeURIComponent(value.replace(/\+/g, ' '))
      .replace(/_/g, ' ')
      .trim();
  } catch (error) {
    return value.replace(/_/g, ' ').trim();
  }
}

/**
 * Get severity from CVSS score
 */
function getSeverityFromScore(score) {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score >= 0.1) return 'low';
  return 'none';
}

/**
 * Format PostgreSQL CVE for API response
 */
function formatPostgresCVE(vuln) {
  const openctiUrl = vuln.opencti_id
    ? `${config.apis.openCTI.url}/dashboard/entities/vulnerabilities/${vuln.opencti_id}`
    : `${config.apis.openCTI.url}/dashboard/search/vulnerabilities?query=${vuln.cve_id}`;

  return {
    id: vuln.cve_id,
    cve_id: vuln.cve_id,
    summary: vuln.summary || vuln.description,
    description: vuln.description || vuln.summary,
    cvss: vuln.cvss_score || 0,
    cvss_vector: vuln.cvss_vector,
    severity: vuln.severity,
    published: vuln.published_at,
    modified: vuln.modified_at,
    vulnerable_products: vuln.vulnerable_products || [],
    references: vuln.references || [],
    official_links: {
      nvd: `https://nvd.nist.gov/vuln/detail/${vuln.cve_id}`,
      mitre: `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${vuln.cve_id}`,
      cve_org: `https://www.cve.org/CVERecord?id=${vuln.cve_id}`
    },
    cwe: vuln.cwe,
    patch_available: vuln.patch_available,
    exploited_in_wild: vuln.exploited_in_wild,
    cisa_kev: vuln.cisa_kev,
    epss_score: vuln.epss_score,
    epss_percentile: vuln.epss_percentile,
    priority_score: vuln.priority_score,
    source: 'PostgreSQL',
    opencti_url: openctiUrl
  };
}

/**
 * Format OpenCTI CVE for API response
 * ✅ ENHANCED: Include APT group information
 */
function formatOpenCTICVE(vuln) {
  const openctiUrl = `${config.apis.openCTI.url}/dashboard/entities/vulnerabilities/${vuln.opencti_id || vuln.id}`;

  return {
    id: vuln.cve_id || vuln.id,
    cve_id: vuln.cve_id || vuln.id,
    summary: vuln.description,
    description: vuln.description,
    cvss: vuln.cvss_score || 0,
    cvss_score: vuln.cvss_score || 0,
    cvss_vector: vuln.cvss_vector || 'N/A',
    severity: vuln.severity,
    published: vuln.published || vuln.created,
    modified: vuln.modified,
    vulnerable_products: vuln.vulnerable_products || [],
    references: vuln.references || [],
    official_links: {
      nvd: `https://nvd.nist.gov/vuln/detail/${vuln.cve_id || vuln.id}`,
      mitre: `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${vuln.cve_id || vuln.id}`,
      cve_org: `https://www.cve.org/CVERecord?id=${vuln.cve_id || vuln.id}`
    },
    status: vuln.status,
    impact: vuln.impact,
    source: 'OpenCTI',
    opencti_url: openctiUrl,
    // ✅ NEW: APT group information from OpenCTI
    apt_groups: vuln.apt_groups || [],
    apt_details: vuln.apt_details || [],
    exploited_in_wild: vuln.apt_groups && vuln.apt_groups.length > 0
  };
}

/**
 * Format NVD CVE for API response
 */
function formatNVDCVE(cve) {
  const openctiUrl = `${config.apis.openCTI.url}/dashboard/search/vulnerabilities?query=${cve.id}`;

  return {
    id: cve.id,
    cve_id: cve.id,
    summary: cve.summary || cve.description,
    description: cve.description || cve.summary,
    cvss: cve.cvss || 0,
    cvss_vector: cve.cvss_v3_vector || 'N/A',
    severity: cve.severity,
    published: cve.published,
    modified: cve.modified,
    vulnerable_products: cve.vulnerable_products || [],
    references: cve.references || [],
    official_links: {
      nvd: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
      mitre: `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cve.id}`,
      cve_org: `https://www.cve.org/CVERecord?id=${cve.id}`
    },
    cwe: cve.cwe,
    source: 'NVD',
    opencti_url: openctiUrl
  };
}

// ===== NEW AGGREGATOR ENDPOINTS =====

/**
 * GET /api/cve/unified/search
 * Unified search endpoint using CVE Aggregator
 * This is the NEW recommended endpoint for all CVE searches
 *
 * Query params:
 *   - keyword: Search term (CVE ID, product, vendor)
 *   - year: Year filter (2025, 2024, 2023, 'all')
 *   - severity: Comma-separated severity levels (critical,high)
 *   - source: Data source ('auto', 'database', 'nvd', 'opencti')
 *   - limit: Max results (default: 50)
 *   - forceRealTime: Force API call, skip database (default: false)
 */
router.get('/unified/search', async (req, res) => {
  try {
    const {
      keyword = '',
      year = 'all',
      severity = '',
      source = 'auto',
      limit = 50,
      forceRealTime = 'false'
    } = req.query;

    logger.info(`🔍 [Unified Search] keyword="${keyword}", year=${year}, severity=${severity}, source=${source}`);

    const result = await aggregatorService.searchCVEs({
      keyword: keyword.trim(),
      year,
      severity: severity ? severity.split(',').map(s => s.trim().toLowerCase()) : [],
      source,
      limit: parseInt(limit) || 50,
      forceRealTime: forceRealTime === 'true'
    });

    res.json(result);
  } catch (error) {
    logger.error('❌ [Unified Search] Error:', error.message);
    res.status(500).json({
      success: false,
      error: error.message,
      data: [],
      count: 0
    });
  }
});

/**
 * GET /api/cve/unified/:cveId
 * Get CVE by ID using smart fallback (database → NVD → OpenCTI → CIRCL)
 */
router.get('/unified/:cveId', async (req, res) => {
  try {
    const { cveId } = req.params;

    logger.info(`🔍 [Unified Get] Fetching ${cveId}`);

    const result = await aggregatorService.getCVEById(cveId);

    if (result.success) {
      res.json(result);
    } else {
      res.status(404).json(result);
    }
  } catch (error) {
    logger.error(`❌ [Unified Get] Error:`, error.message);
    res.status(500).json({
      success: false,
      error: error.message,
      data: null
    });
  }
});

/**
 * GET /api/cve/unified/stats
 * Get database statistics via aggregator
 */
router.get('/unified/stats', async (req, res) => {
  try {
    const stats = await aggregatorService.getDatabaseStats();
    res.json(stats);
  } catch (error) {
    logger.error('❌ [Unified Stats] Error:', error.message);
    res.status(500).json({
      success: false,
      error: error.message,
      data: null
    });
  }
});

/**
 * GET /api/cve/opencti/diagnostics
 * OpenCTI integration diagnostics - check connection, data availability, and configuration
 */
router.get('/opencti/diagnostics', async (req, res) => {
  try {
    logger.info('🔍 [OpenCTI Diagnostics] Running comprehensive diagnostics...');

    const diagnostics = {
      timestamp: new Date().toISOString(),
      opencti_configured: openctiService.isConfigured(),
      opencti_url: config.apis.openCTI.url,
      token_configured: !!config.apis.openCTI.token && config.apis.openCTI.token !== 'your_opencti_token_here',
      tests: {}
    };

    if (!diagnostics.opencti_configured) {
      diagnostics.status = 'not_configured';
      diagnostics.message = 'OpenCTI is not configured. Set OPENCTI_URL and OPENCTI_TOKEN in .env file.';
      return res.json(diagnostics);
    }

    // Test 1: GraphQL endpoint accessibility
    try {
      const testQuery = `
        query HealthCheck {
          about {
            version
          }
        }
      `;

      const response = await axios.post(
        `${config.apis.openCTI.url}/graphql`,
        { query: testQuery },
        {
          headers: {
            'Authorization': `Bearer ${config.apis.openCTI.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 5000
        }
      );

      diagnostics.tests.connectivity = {
        status: 'success',
        message: 'OpenCTI GraphQL endpoint is accessible',
        opencti_version: response.data.data?.about?.version || 'unknown'
      };
    } catch (error) {
      diagnostics.tests.connectivity = {
        status: 'failed',
        message: `Cannot connect to OpenCTI: ${error.message}`,
        error_code: error.code,
        http_status: error.response?.status
      };
      diagnostics.status = 'connection_failed';
      return res.status(503).json(diagnostics);
    }

    // Test 2: Authentication
    try {
      const authQuery = `
        query TestAuth {
          me {
            id
            name
          }
        }
      `;

      const response = await axios.post(
        `${config.apis.openCTI.url}/graphql`,
        { query: authQuery },
        {
          headers: {
            'Authorization': `Bearer ${config.apis.openCTI.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 5000
        }
      );

      if (response.data.errors) {
        diagnostics.tests.authentication = {
          status: 'failed',
          message: 'Authentication failed - token may be invalid',
          errors: response.data.errors
        };
      } else {
        diagnostics.tests.authentication = {
          status: 'success',
          message: 'Authentication successful',
          user: response.data.data?.me?.name || 'authenticated'
        };
      }
    } catch (error) {
      diagnostics.tests.authentication = {
        status: 'failed',
        message: `Authentication error: ${error.message}`,
        http_status: error.response?.status
      };
    }

    // Test 3: Vulnerability data availability
    try {
      const vulnQuery = `
        query GetVulnerabilityCount {
          vulnerabilities(first: 1) {
            edges {
              node {
                id
                name
              }
            }
            pageInfo {
              globalCount
            }
          }
        }
      `;

      const response = await axios.post(
        `${config.apis.openCTI.url}/graphql`,
        { query: vulnQuery },
        {
          headers: {
            'Authorization': `Bearer ${config.apis.openCTI.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 10000
        }
      );

      const vulnCount = response.data.data?.vulnerabilities?.pageInfo?.globalCount ||
                       response.data.data?.vulnerabilities?.edges?.length || 0;

      diagnostics.tests.vulnerability_data = {
        status: vulnCount > 0 ? 'success' : 'warning',
        message: vulnCount > 0
          ? `Found ${vulnCount} vulnerabilities in OpenCTI database`
          : 'OpenCTI database contains 0 vulnerabilities - CVE data not imported',
        vulnerability_count: vulnCount,
        sample_cve: response.data.data?.vulnerabilities?.edges?.[0]?.node?.name || null
      };

      if (vulnCount === 0) {
        diagnostics.tests.vulnerability_data.recommendations = [
          'Import CVE data via OpenCTI connectors',
          'Configure NVD CVE connector in OpenCTI settings',
          'Enable CVE import feeds in OpenCTI: Data > Connectors',
          'Wait for connector synchronization (may take several hours)',
          'Workaround: Use other CVE sources (NVD, CIRCL, PostgreSQL)'
        ];
      }
    } catch (error) {
      diagnostics.tests.vulnerability_data = {
        status: 'failed',
        message: `Failed to query vulnerability data: ${error.message}`,
        http_status: error.response?.status
      };
    }

    // Test 4: Other entity counts (to verify OpenCTI has data)
    try {
      const entityQuery = `
        query GetEntityCounts {
          intrusionSets(first: 1) {
            pageInfo {
              globalCount
            }
          }
          malwares(first: 1) {
            pageInfo {
              globalCount
            }
          }
          indicators(first: 1) {
            pageInfo {
              globalCount
            }
          }
        }
      `;

      const response = await axios.post(
        `${config.apis.openCTI.url}/graphql`,
        { query: entityQuery },
        {
          headers: {
            'Authorization': `Bearer ${config.apis.openCTI.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 10000
        }
      );

      diagnostics.tests.other_data = {
        status: 'success',
        message: 'Successfully queried other entity types',
        counts: {
          threat_actors: response.data.data?.intrusionSets?.pageInfo?.globalCount || 0,
          malware: response.data.data?.malwares?.pageInfo?.globalCount || 0,
          indicators: response.data.data?.indicators?.pageInfo?.globalCount || 0
        }
      };
    } catch (error) {
      diagnostics.tests.other_data = {
        status: 'failed',
        message: `Failed to query other entities: ${error.message}`
      };
    }

    // Overall status determination
    const allTestsPassed = Object.values(diagnostics.tests).every(test => test.status === 'success');
    const hasWarnings = Object.values(diagnostics.tests).some(test => test.status === 'warning');

    if (allTestsPassed) {
      diagnostics.status = 'healthy';
      diagnostics.message = 'OpenCTI integration is fully operational';
    } else if (hasWarnings) {
      diagnostics.status = 'degraded';
      diagnostics.message = 'OpenCTI is accessible but has data availability issues';
    } else {
      diagnostics.status = 'unhealthy';
      diagnostics.message = 'OpenCTI integration has errors';
    }

    logger.info(`✅ [OpenCTI Diagnostics] Status: ${diagnostics.status}`);
    res.json(diagnostics);

  } catch (error) {
    logger.error('❌ [OpenCTI Diagnostics] Error:', error.message);
    res.status(500).json({
      success: false,
      error: error.message,
      timestamp: new Date().toISOString()
    });
  }
});

module.exports = router;
