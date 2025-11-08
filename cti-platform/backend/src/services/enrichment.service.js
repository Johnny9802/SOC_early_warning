const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


/**
 * CVE Enrichment Service
 * Multi-source vulnerability intelligence enrichment
 * NO MOCK DATA - All data from real sources
 */
class EnrichmentService {
  constructor() {
    this.sources = {
      epss: config.apis.epss.baseUrl,
      cisaKev: config.apis.cisaKev.baseUrl,
      greyNoise: config.apis.greyNoise.baseUrl,
      shodan: config.apis.shodan.baseUrl,
      threatFox: config.apis.threatFox.baseUrl,
    };

    // Cache for CISA KEV list (refresh daily)
    this.cisaKevCache = {
      data: null,
      timestamp: 0,
      ttl: 24 * 60 * 60 * 1000, // 24 hours
    };
  }

  /**
   * Calculate priority score (0-100) based on multiple factors
   */
  calculatePriorityScore(enrichmentData) {
    const {
      cvss_score = 0,
      epss_score = 0,
      exploit_available = false,
      exploited_in_wild = false,
      cisa_kev = false,
    } = enrichmentData;

    // Weighted scoring algorithm
    const cvssWeight = 0.30;
    const epssWeight = 0.25;
    const exploitAvailableWeight = 0.15;
    const wildExploitationWeight = 0.20;
    const assetExposureWeight = 0.10; // Reserved for asset scanning (see TODO.md #2)

    let score = 0;

    // CVSS contribution (0-30 points)
    score += (cvss_score / 10) * 100 * cvssWeight;

    // EPSS contribution (0-25 points)
    score += epss_score * 100 * epssWeight;

    // Exploit availability (0-15 points)
    if (exploit_available) {
      score += 100 * exploitAvailableWeight;
    }

    // Wild exploitation (0-20 points)
    if (exploited_in_wild || cisa_kev) {
      score += 100 * wildExploitationWeight;
    }

    // Asset exposure (placeholder - 0-10 points)
    // Note: Asset scanning integration pending (see TODO.md #2 for implementation plan)
    score += 0 * assetExposureWeight;

    return Math.min(100, Math.round(score));
  }

  /**
   * Fetch EPSS score for a CVE
   * EPSS = Exploit Prediction Scoring System
   * Predicts likelihood of exploitation in next 30 days
   */
  async fetchEPSS(cveId) {
    try {
      logger.info(`[EPSS] Fetching for ${cveId}...`);

      const response = await axios.get(`${this.sources.epss}`, {
        params: {
          cve: cveId,
        },
        timeout: 10000,
      });

      if (response.data && response.data.data && response.data.data.length > 0) {
        const epssData = response.data.data[0];
        logger.info(`✅ [EPSS] ${cveId}: ${epssData.epss} (percentile: ${epssData.percentile})`);

        return {
          epss_score: parseFloat(epssData.epss),
          epss_percentile: parseFloat(epssData.percentile),
        };
      }

      logger.info(`⚠️  [EPSS] No data for ${cveId}`);
      return null;
    } catch (error) {
      logger.error(`❌ [EPSS] Error for ${cveId}:`, error.message);
      return null;
    }
  }

  /**
   * Check if CVE is in CISA Known Exploited Vulnerabilities (KEV) catalog
   * This indicates active exploitation in the wild
   */
  async checkCISA_KEV(cveId) {
    try {
      // Check cache first
      const now = Date.now();
      if (
        this.cisaKevCache.data &&
        now - this.cisaKevCache.timestamp < this.cisaKevCache.ttl
      ) {
        const inKev = this.cisaKevCache.data.some(
          (vuln) => vuln.cveID === cveId
        );
        logger.info(`[CISA KEV] ${cveId}: ${inKev ? 'YES (cache)' : 'NO (cache)'}`);
        return inKev;
      }

      // Fetch fresh data
      logger.info('[CISA KEV] Fetching catalog...');
      const response = await axios.get(this.sources.cisaKev, {
        timeout: 15000,
      });

      if (response.data && response.data.vulnerabilities) {
        this.cisaKevCache = {
          data: response.data.vulnerabilities,
          timestamp: now,
          ttl: this.cisaKevCache.ttl,
        };

        const inKev = this.cisaKevCache.data.some(
          (vuln) => vuln.cveID === cveId
        );
        logger.info(`✅ [CISA KEV] ${cveId}: ${inKev ? 'YES' : 'NO'}`);
        return inKev;
      }

      return false;
    } catch (error) {
      logger.error(`❌ [CISA KEV] Error:`, error.message);
      return false;
    }
  }

  /**
   * Check GreyNoise for scanning activity related to CVE
   * Indicates if CVE is being actively scanned/exploited
   */
  async checkGreyNoise(cveId) {
    if (!config.apis.greyNoise.apiKey || config.apis.greyNoise.apiKey === 'demo_key') {
      logger.info(`⚠️  [GreyNoise] Skipped (no API key)`);
      return null;
    }

    try {
      logger.info(`[GreyNoise] Checking ${cveId}...`);

      const response = await axios.get(
        `${this.sources.greyNoise}/quick/${cveId}`,
        {
          headers: {
            key: config.apis.greyNoise.apiKey,
          },
          timeout: 10000,
        }
      );

      if (response.data) {
        const isScanning = response.data.noise === true;
        logger.info(`✅ [GreyNoise] ${cveId}: ${isScanning ? 'Active scanning detected' : 'No activity'}`);
        return {
          scanning_detected: isScanning,
          classification: response.data.classification,
          riot: response.data.riot,
        };
      }

      return null;
    } catch (error) {
      if (error.response && error.response.status === 404) {
        logger.info(`[GreyNoise] ${cveId}: No data`);
        return null;
      }
      logger.error(`❌ [GreyNoise] Error:`, error.message);
      return null;
    }
  }

  /**
   * Check Shodan for exposed hosts vulnerable to CVE
   */
  async checkShodan(cveId) {
    if (!config.apis.shodan.apiKey || config.apis.shodan.apiKey === 'demo_key') {
      logger.info(`⚠️  [Shodan] Skipped (no API key)`);
      return null;
    }

    try {
      logger.info(`[Shodan] Searching ${cveId}...`);

      const response = await axios.get(
        `${this.sources.shodan}/shodan/host/count`,
        {
          params: {
            key: config.apis.shodan.apiKey,
            query: `vuln:${cveId}`,
          },
          timeout: 10000,
        }
      );

      if (response.data) {
        const exposedHosts = response.data.total || 0;
        logger.info(`✅ [Shodan] ${cveId}: ${exposedHosts} exposed hosts`);
        return {
          exposed_hosts: exposedHosts,
        };
      }

      return null;
    } catch (error) {
      logger.error(`❌ [Shodan] Error:`, error.message);
      return null;
    }
  }

  /**
   * Check ThreatFox for malware using this CVE
   */
  async checkThreatFox(cveId) {
    try {
      logger.info(`[ThreatFox] Searching ${cveId}...`);

      const response = await axios.post(
        this.sources.threatFox,
        {
          query: 'search_ioc',
          search_term: cveId,
        },
        {
          timeout: 10000,
        }
      );

      if (response.data && response.data.query_status === 'ok') {
        const results = response.data.data || [];
        logger.info(`✅ [ThreatFox] ${cveId}: ${results.length} related IoCs`);

        return {
          malware_count: results.length,
          malware_families: [
            ...new Set(results.map((r) => r.malware).filter(Boolean)),
          ],
        };
      }

      return null;
    } catch (error) {
      logger.error(`❌ [ThreatFox] Error:`, error.message);
      return null;
    }
  }

  /**
   * Search GitHub for public exploits
   * Uses GitHub Code Search API
   */
  async checkGitHubExploits(cveId) {
    try {
      logger.info(`[GitHub] Searching exploits for ${cveId}...`);

      // Search GitHub code for PoC exploits
      const response = await axios.get(
        'https://api.github.com/search/code',
        {
          params: {
            q: `${cveId} exploit OR poc in:file language:python OR language:c`,
            per_page: 5,
          },
          headers: {
            Accept: 'application/vnd.github.v3+json',
          },
          timeout: 10000,
        }
      );

      if (response.data && response.data.total_count > 0) {
        logger.info(`✅ [GitHub] ${cveId}: ${response.data.total_count} exploit repositories`);

        return {
          exploit_available: true,
          exploit_count: response.data.total_count,
          exploit_repos: response.data.items
            .slice(0, 3)
            .map((item) => item.html_url),
        };
      }

      logger.info(`[GitHub] ${cveId}: No public exploits`);
      return {
        exploit_available: false,
        exploit_count: 0,
      };
    } catch (error) {
      logger.error(`❌ [GitHub] Error:`, error.message);
      return null;
    }
  }

  /**
   * Full enrichment pipeline for a CVE
   * Fetches data from all sources and calculates priority
   */
  async enrichCVE(cveData) {
    const { cve_id, cvss_score } = cveData;

    logger.info(`\n🔍 Starting enrichment for ${cve_id}...`);

    // Fetch from all sources in parallel
    const [epss, cisaKev, greyNoise, shodan, threatFox, githubExploits] =
      await Promise.allSettled([
        this.fetchEPSS(cve_id),
        this.checkCISA_KEV(cve_id),
        this.checkGreyNoise(cve_id),
        this.checkShodan(cve_id),
        this.checkThreatFox(cve_id),
        this.checkGitHubExploits(cve_id),
      ]);

    // Aggregate enrichment data
    const enrichment = {
      cvss_score: cvss_score || 0,
      epss_score: epss.status === 'fulfilled' && epss.value ? epss.value.epss_score : null,
      epss_percentile: epss.status === 'fulfilled' && epss.value ? epss.value.epss_percentile : null,
      cisa_kev: cisaKev.status === 'fulfilled' ? cisaKev.value : false,
      exploited_in_wild: cisaKev.status === 'fulfilled' ? cisaKev.value : false,
      exploit_available:
        githubExploits.status === 'fulfilled' && githubExploits.value
          ? githubExploits.value.exploit_available
          : false,
      exploit_count:
        githubExploits.status === 'fulfilled' && githubExploits.value
          ? githubExploits.value.exploit_count
          : 0,
      exploit_repos:
        githubExploits.status === 'fulfilled' && githubExploits.value
          ? githubExploits.value.exploit_repos
          : [],
      scanning_detected:
        greyNoise.status === 'fulfilled' && greyNoise.value
          ? greyNoise.value.scanning_detected
          : false,
      exposed_hosts:
        shodan.status === 'fulfilled' && shodan.value
          ? shodan.value.exposed_hosts
          : 0,
      malware_families:
        threatFox.status === 'fulfilled' && threatFox.value
          ? threatFox.value.malware_families
          : [],
    };

    // Calculate priority score
    enrichment.priority_score = this.calculatePriorityScore(enrichment);

    logger.info(`✅ Enrichment complete for ${cve_id}:`);
    logger.info(`   Priority Score: ${enrichment.priority_score}/100`);
    logger.info(`   EPSS: ${enrichment.epss_score || 'N/A'}`);
    logger.info(`   CISA KEV: ${enrichment.cisa_kev ? 'YES' : 'NO'}`);
    logger.info(`   Exploits: ${enrichment.exploit_count} found`);
    logger.info(`   Exposed hosts: ${enrichment.exposed_hosts || 0}`);

    return enrichment;
  }

  /**
   * Batch enrichment for multiple CVEs
   */
  async enrichBatch(cveList, concurrency = 3) {
    logger.info(`\n📦 Starting batch enrichment for ${cveList.length} CVEs...`);

    const results = [];

    // Process in batches to avoid rate limiting
    for (let i = 0; i < cveList.length; i += concurrency) {
      const batch = cveList.slice(i, i + concurrency);
      logger.info(`\nProcessing batch ${Math.floor(i / concurrency) + 1}/${Math.ceil(cveList.length / concurrency)}...`);

      const batchResults = await Promise.allSettled(
        batch.map((cve) => this.enrichCVE(cve))
      );

      results.push(...batchResults.map((r) => r.status === 'fulfilled' ? r.value : null));

      // Rate limiting delay between batches
      if (i + concurrency < cveList.length) {
        await new Promise((resolve) => setTimeout(resolve, 2000));
      }
    }

    logger.info(`\n✅ Batch enrichment complete. Processed ${results.filter(Boolean).length}/${cveList.length} CVEs`);

    return results;
  }
}

module.exports = new EnrichmentService();
