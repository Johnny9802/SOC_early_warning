/**
 * Vendor CVE Aggregator Service
 *
 * Unified service for aggregating CVE data from multiple vendor sources:
 * - Microsoft Exchange
 * - Palo Alto Networks
 * - Splunk
 * - Cisco ESA
 * - Cisco Firepower
 *
 * Features:
 * - Fetch from all vendors in parallel
 * - Merge and deduplicate CVE data
 * - Enrich with vendor-specific context
 * - Handle vendor unavailability gracefully
 */

const paloaltoService = require('./paloalto.service');
const splunkService = require('./splunk.service');
const microsoftExchangeService = require('./microsoft_exchange.service');
const CiscoESAService = require('./cisco-esa.service');
const CiscoFirepowerService = require('./cisco-firepower.service');
const PaloAltoService = require('./palo-alto.service');
const F5BigIPService = require('./f5-bigip.service');
const logger = require('../../utils/logger');


class VendorAggregatorService {
  constructor() {
    // Initialize new vendor services
    const ciscoESA = new CiscoESAService();
    const ciscoFirepower = new CiscoFirepowerService();
    const paloAltoNew = new PaloAltoService();
    const f5BigIP = new F5BigIPService();

    this.vendors = {
      paloalto: paloaltoService,
      f5: f5BigIP,
      splunk: splunkService,
      microsoft_exchange: microsoftExchangeService,
      cisco_esa: ciscoESA,
      cisco_firepower: ciscoFirepower,
      palo_alto_new: paloAltoNew
    };

    logger.info(`[VendorAggregator] Initialized with ${Object.keys(this.vendors).length} vendor sources`);
  }

  /**
   * Get CVE enriched with all available vendor data
   */
  async getEnrichedCVE(cveId, options = {}) {
    const {
      vendors = Object.keys(this.vendors),
      timeout = 15000
    } = options;

    logger.info(`[VendorAggregator] Enriching ${cveId} with ${vendors.length} vendors`);

    const result = {
      cve_id: cveId,
      vendor_enrichments: {},
      vendor_sources: [],
      errors: [],
      metadata: {
        enriched_at: new Date().toISOString(),
        vendors_queried: vendors.length,
        vendors_responded: 0
      }
    };

    // Fetch from all vendors in parallel
    const promises = vendors.map(async vendorKey => {
      const vendor = this.vendors[vendorKey];
      if (!vendor) {
        return {
          vendor: vendorKey,
          status: 'not_found',
          data: null
        };
      }

      // Check if vendor has isConfigured method (legacy services)
      if (vendor.isConfigured && !vendor.isConfigured()) {
        return {
          vendor: vendorKey,
          status: 'not_configured',
          data: null
        };
      }

      try {
        let data;
        // Check if vendor has getCVEById method (legacy) or fetchCVEs (new)
        if (vendor.getCVEById) {
          data = await Promise.race([
            vendor.getCVEById(cveId),
            new Promise((_, reject) =>
              setTimeout(() => reject(new Error('Timeout')), timeout)
            )
          ]);
        } else if (vendor.fetchCVEs) {
          // New vendor services don't have getCVEById, skip enrichment
          return {
            vendor: vendorKey,
            status: 'not_supported',
            data: null
          };
        }

        return {
          vendor: vendorKey,
          status: 'success',
          data
        };
      } catch (error) {
        return {
          vendor: vendorKey,
          status: 'error',
          error: error.message
        };
      }
    });

    const responses = await Promise.all(promises);

    // Process responses
    responses.forEach(response => {
      if (response.status === 'success' && response.data) {
        const vendorData = response.data.vendor_specific_data?.[response.vendor] || {};
        result.vendor_enrichments[response.vendor] = vendorData;
        result.vendor_sources.push(response.data.source);
        result.metadata.vendors_responded++;
      } else if (response.status === 'error') {
        result.errors.push({
          vendor: response.vendor,
          error: response.error
        });
      }
    });

    logger.info(`[VendorAggregator] ${cveId}: ${result.metadata.vendors_responded}/${result.metadata.vendors_queried} vendors responded`);

    return result;
  }

  /**
   * Search CVEs across multiple vendors by product name
   */
  async searchByProduct(productName, options = {}) {
    const {
      vendors = Object.keys(this.vendors),
      limit = 50,
      severity = ['CRITICAL', 'HIGH']
    } = options;

    logger.info(`[VendorAggregator] Searching "${productName}" across ${vendors.length} vendors`);

    const results = {
      product: productName,
      cves: [],
      vendor_breakdown: {},
      total: 0
    };

    // Map product names to vendor-specific searches
    const vendorSearches = this.mapProductToVendors(productName, vendors);

    const promises = vendorSearches.map(async ({ vendorKey, searchParams }) => {
      const vendor = this.vendors[vendorKey];
      if (!vendor) {
        return { vendor: vendorKey, cves: [] };
      }

      // Check if configured (for legacy services)
      if (vendor.isConfigured && !vendor.isConfigured()) {
        return { vendor: vendorKey, cves: [] };
      }

      try {
        let cves;
        // Check if vendor has searchCVEs method
        if (vendor.searchCVEs) {
          cves = await vendor.searchCVEs({
            ...searchParams,
            severity,
            limit
          });
        } else if (vendor.fetchCVEs) {
          // New vendor services use fetchCVEs
          cves = await vendor.fetchCVEs({
            ...searchParams,
            severity: severity.join(',').toLowerCase(),
            limit
          });
        } else {
          return { vendor: vendorKey, cves: [] };
        }
        return { vendor: vendorKey, cves };
      } catch (error) {
        logger.error(`[VendorAggregator] ${vendorKey} search failed:`, error.message);
        return { vendor: vendorKey, cves: [] };
      }
    });

    const responses = await Promise.all(promises);

    // Merge and deduplicate results
    const cveMap = new Map();

    responses.forEach(({ vendor, cves }) => {
      results.vendor_breakdown[vendor] = cves.length;

      cves.forEach(cve => {
        if (cveMap.has(cve.cve_id)) {
          // Merge vendor enrichments
          const existing = cveMap.get(cve.cve_id);
          existing.vendor_sources = [...new Set([...existing.vendor_sources, cve.source])];
          existing.vendor_specific_data = {
            ...existing.vendor_specific_data,
            ...cve.vendor_specific_data
          };
          // Use highest CVSS score
          if (cve.cvss_score > existing.cvss_score) {
            existing.cvss_score = cve.cvss_score;
          }
          // Use most severe severity
          const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
          if (severities.indexOf(cve.severity) < severities.indexOf(existing.severity)) {
            existing.severity = cve.severity;
          }
        } else {
          cveMap.set(cve.cve_id, cve);
        }
      });
    });

    results.cves = Array.from(cveMap.values())
      .sort((a, b) => b.cvss_score - a.cvss_score)
      .slice(0, limit);

    results.total = results.cves.length;

    logger.info(`[VendorAggregator] Found ${results.total} unique CVEs for "${productName}"`);

    return results;
  }

  /**
   * Get all available CVEs from all vendors
   */
  async getAllVendorCVEs(options = {}) {
    const {
      vendors = Object.keys(this.vendors),
      limit = 100,
      severity = ['CRITICAL', 'HIGH']
    } = options;

    logger.info(`[VendorAggregator] Fetching CVEs from ${vendors.length} vendors`);

    const promises = vendors.map(async vendorKey => {
      const vendor = this.vendors[vendorKey];
      if (!vendor) {
        return { vendor: vendorKey, cves: [] };
      }

      // Check if configured (for legacy services)
      if (vendor.isConfigured && !vendor.isConfigured()) {
        return { vendor: vendorKey, cves: [] };
      }

      try {
        let cves;
        if (vendor.searchCVEs) {
          cves = await vendor.searchCVEs({ severity, limit });
        } else if (vendor.fetchCVEs) {
          cves = await vendor.fetchCVEs({
            severity: severity.join(',').toLowerCase(),
            limit
          });
        } else {
          return { vendor: vendorKey, cves: [] };
        }
        return { vendor: vendorKey, cves };
      } catch (error) {
        logger.error(`[VendorAggregator] ${vendorKey} failed:`, error.message);
        return { vendor: vendorKey, cves: [] };
      }
    });

    const responses = await Promise.all(promises);

    // Merge and deduplicate
    const cveMap = new Map();
    const breakdown = {};

    responses.forEach(({ vendor, cves }) => {
      breakdown[vendor] = cves.length;

      cves.forEach(cve => {
        if (cveMap.has(cve.cve_id)) {
          const existing = cveMap.get(cve.cve_id);
          existing.vendor_sources = [...new Set([...existing.vendor_sources, cve.source])];
          existing.vendor_specific_data = {
            ...existing.vendor_specific_data,
            ...cve.vendor_specific_data
          };
        } else {
          cveMap.set(cve.cve_id, cve);
        }
      });
    });

    const allCVEs = Array.from(cveMap.values())
      .sort((a, b) => b.cvss_score - a.cvss_score)
      .slice(0, limit);

    logger.info(`[VendorAggregator] Found ${allCVEs.length} unique CVEs across all vendors`);

    return {
      cves: allCVEs,
      vendor_breakdown: breakdown,
      total: allCVEs.length
    };
  }

  /**
   * Map product name to vendor-specific search parameters
   */
  mapProductToVendors(productName, vendors) {
    const normalized = productName.toLowerCase();
    const searches = [];

    // Palo Alto Networks
    if (vendors.includes('paloalto') &&
        (normalized.includes('pan-os') || normalized.includes('palo alto') ||
         normalized.includes('panorama') || normalized.includes('globalprotect'))) {
      searches.push({
        vendorKey: 'paloalto',
        searchParams: {
          product: 'pan-os'
        }
      });
    }

    // New Palo Alto service
    if (vendors.includes('palo_alto_new') &&
        (normalized.includes('pan-os') || normalized.includes('palo alto'))) {
      searches.push({
        vendorKey: 'palo_alto_new',
        searchParams: {
          product: 'pan-os'
        }
      });
    }

    // Microsoft Exchange
    if (vendors.includes('microsoft_exchange') &&
        (normalized.includes('exchange') || normalized.includes('microsoft'))) {
      searches.push({
        vendorKey: 'microsoft_exchange',
        searchParams: {
          product: 'exchange'
        }
      });
    }

    // Splunk
    if (vendors.includes('splunk') && normalized.includes('splunk')) {
      searches.push({
        vendorKey: 'splunk',
        searchParams: {
          product: 'splunk'
        }
      });
    }

    // Cisco ESA
    if (vendors.includes('cisco_esa') &&
        (normalized.includes('email security') || normalized.includes('esa') || normalized.includes('cisco'))) {
      searches.push({
        vendorKey: 'cisco_esa',
        searchParams: {
          product: 'email security'
        }
      });
    }

    // Cisco Firepower
    if (vendors.includes('cisco_firepower') &&
        (normalized.includes('firepower') || normalized.includes('ftd') || normalized.includes('cisco'))) {
      searches.push({
        vendorKey: 'cisco_firepower',
        searchParams: {
          product: 'firepower'
        }
      });
    }

    // If no specific vendor matched, search all configured vendors
    if (searches.length === 0) {
      vendors.forEach(vendorKey => {
        searches.push({
          vendorKey,
          searchParams: {}
        });
      });
    }

    return searches;
  }

  /**
   * Get status of all vendors
   */
  async getAllVendorStatus() {
    const statuses = await Promise.all(
      Object.entries(this.vendors).map(async ([key, vendor]) => {
        try {
          // Check if vendor has getStatus method (legacy)
          if (vendor.getStatus) {
            const status = await vendor.getStatus();
            return { [key]: status };
          } else {
            // New vendor services - basic status
            return {
              [key]: {
                name: key,
                vendor: key,
                configured: true,
                status: 'operational'
              }
            };
          }
        } catch (error) {
          return {
            [key]: {
              name: key,
              vendor: key,
              configured: false,
              status: 'error',
              error: error.message
            }
          };
        }
      })
    );

    return Object.assign({}, ...statuses);
  }

  /**
   * Get available vendors
   */
  getAvailableVendors() {
    return Object.keys(this.vendors).map(key => {
      const vendor = this.vendors[key];
      return {
        key,
        name: vendor.displayName || key,
        configured: vendor.isConfigured ? vendor.isConfigured() : true
      };
    });
  }
}

module.exports = new VendorAggregatorService();
