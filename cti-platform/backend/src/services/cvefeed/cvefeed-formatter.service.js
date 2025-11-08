const logger = require('../../utils/logger');

/**
 * CVEFeedFormatterService
 *
 * Responsible for formatting CVE data from different providers into a unified format
 * Handles:
 * - NVD data formatting
 * - CVE.org data formatting
 * - CIRCL data formatting (both legacy and CVE 5.0 formats)
 * - Product name extraction and formatting
 * - CPE parsing
 */
class CVEFeedFormatterService {
  constructor() {
    // No configuration needed for formatter
  }

  /**
   * Format NVD CVE data
   * @param {Object} vuln - NVD vulnerability object
   * @returns {Object|null} Formatted CVE data
   */
  formatNvdCVE(vuln) {
    if (!vuln) {
      logger.warn(`⚠️ [Formatter] Cannot format null/undefined CVE`);
      return null;
    }

    if (!vuln.id) {
      logger.warn(`⚠️ [Formatter] CVE missing ID field`);
      return null;
    }

    const cvssData = vuln.metrics?.cvssMetricV31?.[0]?.cvssData || vuln.metrics?.cvssMetricV30?.[0]?.cvssData;
    const baseScore = cvssData?.baseScore || 0;
    const description = vuln.descriptions?.find(d => d.lang === 'en')?.value || vuln.descriptions?.[0]?.value || 'No description';
    const products = this.extractProductsFromConfigurations(vuln);

    const formatted = {
      id: vuln.id,
      summary: description.substring(0, 400),
      published: vuln.published,
      modified: vuln.lastModified,
      cvss: baseScore,
      severity: this.getSeverity(baseScore),
      vulnerable_products: products,
      references: vuln.references?.slice(0, 5).map(r => r.url) || [],
      source: 'NVD',
      cwe: vuln.weaknesses?.[0]?.description?.[0]?.value,
      mitre_attack: []
    };

    logger.info(`✅ [Formatter] Formatted NVD ${vuln.id}: ${description.substring(0, 50)}...`);
    return formatted;
  }

  /**
   * Format CVE.org record
   * @param {Object} record - CVE.org record
   * @returns {Object|null} Formatted CVE data
   */
  formatCveOrgRecord(record) {
    if (!record) {
      logger.warn(`⚠️ [Formatter] Cannot format null/undefined record`);
      return null;
    }

    const actualRecord = record.cveRecord || record;
    const meta = actualRecord.cveMetadata || {};
    const cna = actualRecord.containers?.cna || {};

    const identifier = meta.cveId || meta.ID || meta.id || actualRecord.id;

    if (!identifier) {
      logger.warn(`⚠️ [Formatter] Record missing CVE ID`);
      return null;
    }

    const descriptions = cna.descriptions || [];
    const description = descriptions.find(d => d.lang === 'en')?.value || descriptions[0]?.value || 'No description';

    const metrics = (cna.metrics || []).find(metric =>
      metric.cvssV3_1 || metric.cvssV3 || metric.cvssV31 || metric.cvssV30
    ) || {};
    const cvssData = metrics.cvssV3_1 || metrics.cvssV3 || metrics.cvssV31 || metrics.cvssV30 || {};
    const baseScore = cvssData.baseScore || cvssData.base_score || 0;

    const affected = [];
    (cna.affected || []).forEach(item => {
      const vendor = item.vendor || item.vendor_name;
      const product = item.product || item.product_name;
      const versions = (item.versions || []).map(v => v.version || v.version_value).filter(Boolean);

      if (vendor && product) {
        if (versions.length) {
          versions.forEach(version => affected.push(`${vendor} ${product} ${version}`.trim()));
        } else {
          affected.push(`${vendor} ${product}`.trim());
        }
      }
    });

    const formatted = {
      id: identifier,
      summary: description.substring(0, 400),
      published: meta.datePublished || meta.dateReserved || meta.dateUpdated,
      modified: meta.dateUpdated || meta.datePublished,
      cvss: baseScore,
      severity: this.getSeverity(baseScore),
      vulnerable_products: Array.from(new Set(affected)),
      references: (cna.references || []).map(ref => ref.url).filter(Boolean),
      source: 'CVE.ORG',
      cwe: (cna.problemTypes?.[0]?.descriptions || []).find(d => d.lang === 'en')?.cweId,
      mitre_attack: (cna.exploits || []).map(exp => exp.id).filter(Boolean)
    };

    logger.info(`✅ [Formatter] Formatted CVE.ORG ${identifier}: ${description.substring(0, 50)}...`);
    return formatted;
  }

  /**
   * Format CIRCL record (handles both legacy and CVE 5.0 formats)
   * @param {Object} entry - CIRCL entry
   * @returns {Object|null} Formatted CVE data
   */
  formatCirclRecord(entry) {
    if (!entry) {
      logger.warn(`⚠️ [Formatter] Cannot format null/undefined entry`);
      return null;
    }

    // Check if this is CVE 5.0/5.1 format
    if (entry.dataType === 'CVE_RECORD' || entry.cveMetadata) {
      return this.formatCirclCve5Record(entry);
    }

    // Legacy CIRCL format
    const identifier = entry.id || entry.cve_id || entry.CVE || entry.cve;

    if (!identifier) {
      logger.warn(`⚠️ [Formatter] Entry missing CVE ID`);
      return null;
    }

    // Validate CVE ID format
    const cvePattern = /^CVE-\d{4}-\d{4,}$/i;
    if (!cvePattern.test(identifier)) {
      logger.warn(`⚠️ [Formatter] Invalid CVE ID format: ${identifier}`);
      return null;
    }

    const baseScore = parseFloat(entry.cvss || entry.cvss3 || entry.cvss2 || 0) || 0;
    const summary = entry.summary || entry.description || entry.Description || 'No description';

    let vulnerableProducts = [];
    if (entry.vulnerable_product) {
      vulnerableProducts = Array.isArray(entry.vulnerable_product)
        ? entry.vulnerable_product
        : [entry.vulnerable_product];
    } else if (entry.vulnerable_configuration) {
      vulnerableProducts = Array.isArray(entry.vulnerable_configuration)
        ? entry.vulnerable_configuration
        : [entry.vulnerable_configuration];
    }

    let references = [];
    if (entry.references) {
      references = Array.isArray(entry.references) ? entry.references : [entry.references];
    }

    const formatted = {
      id: identifier,
      summary: summary.substring(0, 400),
      published: entry.Published || entry.published || entry.publishedDate,
      modified: entry.Modified || entry.modified || entry.lastModifiedDate,
      cvss: baseScore,
      severity: this.getSeverity(baseScore),
      vulnerable_products: vulnerableProducts.slice(0, 15),
      references: references.slice(0, 5),
      source: 'CIRCL',
      cwe: entry.cwe || entry.CWE,
      mitre_attack: []
    };

    logger.info(`✅ [Formatter] Formatted CIRCL ${identifier}: ${summary.substring(0, 50)}...`);
    return formatted;
  }

  /**
   * Format CVE 5.0/5.1 records from CIRCL
   * @param {Object} record - CVE 5.0 record
   * @returns {Object|null} Formatted CVE data
   */
  formatCirclCve5Record(record) {
    if (!record) {
      logger.warn(`⚠️ [Formatter] Cannot format null/undefined CVE 5.0 record`);
      return null;
    }

    const meta = record.cveMetadata || {};
    const cna = record.containers?.cna || {};

    const identifier = meta.cveId || meta.ID || meta.id;

    if (!identifier) {
      logger.warn(`⚠️ [Formatter] CVE 5.0 record missing CVE ID`);
      return null;
    }

    const cvePattern = /^CVE-\d{4}-\d{4,}$/i;
    if (!cvePattern.test(identifier)) {
      logger.warn(`⚠️ [Formatter] Invalid CVE ID format: ${identifier}`);
      return null;
    }

    const descriptions = cna.descriptions || [];
    const description = descriptions.find(d => d.lang === 'en')?.value ||
                       descriptions[0]?.value ||
                       cna.title ||
                       'No description';

    let baseScore = 0;
    let vectorString = '';

    // Try CNA metrics first
    const cnaMetrics = (cna.metrics || []).find(metric =>
      metric.cvssV3_1 || metric.cvssV3 || metric.cvssV31 || metric.cvssV30
    ) || {};
    const cnaCvss = cnaMetrics.cvssV3_1 || cnaMetrics.cvssV3 || cnaMetrics.cvssV31 || cnaMetrics.cvssV30;

    if (cnaCvss?.baseScore) {
      baseScore = cnaCvss.baseScore;
      vectorString = cnaCvss.vectorString || '';
    }

    // Fallback to ADP metrics
    if (!baseScore && record.containers?.adp) {
      const adpContainers = Array.isArray(record.containers.adp) ? record.containers.adp : [record.containers.adp];
      for (const adp of adpContainers) {
        const adpMetrics = (adp.metrics || []).find(metric =>
          metric.cvssV3_1 || metric.cvssV3 || metric.cvssV31 || metric.cvssV30
        ) || {};
        const adpCvss = adpMetrics.cvssV3_1 || adpMetrics.cvssV3 || adpMetrics.cvssV31 || adpMetrics.cvssV30;
        if (adpCvss?.baseScore) {
          baseScore = adpCvss.baseScore;
          vectorString = adpCvss.vectorString || '';
          break;
        }
      }
    }

    const affected = [];
    (cna.affected || []).forEach(item => {
      const vendor = item.vendor || item.vendor_name;
      const product = item.product || item.product_name;
      const versions = (item.versions || []).map(v => v.version || v.version_value).filter(Boolean);

      if (vendor && product) {
        if (versions.length) {
          versions.forEach(version => affected.push(`${vendor} ${product} ${version}`.trim()));
        } else {
          affected.push(`${vendor} ${product}`.trim());
        }
      }
    });

    const references = (cna.references || []).map(ref => ref.url).filter(Boolean);

    let cweId = null;
    const problemTypes = cna.problemTypes || [];
    for (const pt of problemTypes) {
      const cwes = pt.descriptions || [];
      const cwe = cwes.find(d => d.cweId);
      if (cwe?.cweId) {
        cweId = cwe.cweId;
        break;
      }
    }

    const formatted = {
      id: identifier,
      summary: description.substring(0, 400),
      published: meta.datePublished || meta.dateReserved || meta.dateUpdated,
      modified: meta.dateUpdated || meta.datePublished,
      cvss: baseScore,
      severity: this.getSeverity(baseScore),
      vulnerable_products: Array.from(new Set(affected)),
      references: references,
      source: 'CIRCL',
      cwe: cweId,
      cvss_v3_vector: vectorString,
      mitre_attack: []
    };

    logger.info(`✅ [Formatter] Formatted CIRCL CVE 5.0 ${identifier}: ${description.substring(0, 50)}...`);
    return formatted;
  }

  /**
   * Normalize detail for list view
   * @param {Object} detail - CVE detail object
   * @returns {Object|null} Normalized object
   */
  normalizeDetailForList(detail) {
    if (!detail || !detail.id) {
      return null;
    }

    const summary = detail.summary || detail.description || 'No description';
    const score = typeof detail.cvss === 'number' ? detail.cvss : parseFloat(detail.cvss || 0) || 0;

    return {
      id: detail.id,
      summary: summary.substring(0, 400),
      published: detail.published || null,
      modified: detail.modified || null,
      cvss: score,
      severity: this.getSeverity(score),
      vulnerable_products: detail.vulnerable_products || [],
      references: detail.references || [],
      source: detail.source || 'CVE'
    };
  }

  /**
   * Extract products from NVD configurations
   * @param {Object} vuln - Vulnerability object
   * @returns {Array} Array of product strings
   */
  extractProductsFromConfigurations(vuln) {
    if (!vuln?.configurations?.nodes) {
      return [];
    }

    const products = new Set();

    const traverseNodes = (nodes) => {
      if (!Array.isArray(nodes)) return;

      nodes.forEach(node => {
        if (Array.isArray(node?.cpeMatch)) {
          node.cpeMatch.forEach(match => {
            const formatted = this.formatProductFromCpe(match);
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
    return Array.from(products).slice(0, 10);
  }

  /**
   * Format product from CPE match
   * @param {Object} match - CPE match object
   * @returns {string|null} Formatted product string
   */
  formatProductFromCpe(match) {
    if (!match?.criteria) {
      return null;
    }

    const criteria = match.criteria;
    const parts = criteria.split(':');

    if (parts.length < 6) {
      return null;
    }

    const vendorRaw = this.cleanCpeComponent(parts[3]);
    const productRaw = this.cleanCpeComponent(parts[4]);
    const versionRaw = this.cleanCpeComponent(parts[5]);

    const vendor = this.formatVendorName(vendorRaw);
    const product = this.formatProductName(productRaw);
    const version = this.formatVersionLabel(match, versionRaw);

    if (!vendor && !product) {
      return null;
    }

    let displayName = '';

    if (vendor) {
      displayName += vendor;
    }

    if (product) {
      if (vendor && !product.toLowerCase().startsWith(vendor.toLowerCase())) {
        displayName += ` ${product}`;
      } else if (!vendor) {
        displayName += product;
      } else {
        const escapeVendor = vendor.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const regex = new RegExp(`^${escapeVendor}\\s*`, 'i');
        displayName += product.replace(regex, '');
      }
    }

    if (version) {
      displayName += ` ${version}`;
    }

    return displayName.trim();
  }

  /**
   * Clean CPE component
   * @param {string} value - CPE component value
   * @returns {string} Cleaned value
   */
  cleanCpeComponent(value) {
    if (!value || value === '*' || value === '-') {
      return '';
    }

    try {
      const decoded = decodeURIComponent(value.replace(/\+/g, ' '));
      return decoded.replace(/_/g, ' ').replace(/\s+/g, ' ').trim();
    } catch (error) {
      return value.replace(/_/g, ' ').replace(/\s+/g, ' ').trim();
    }
  }

  /**
   * Format vendor name
   * @param {string} vendor - Vendor name
   * @returns {string} Formatted vendor name
   */
  formatVendorName(vendor) {
    if (!vendor) return '';

    const normalized = vendor.toLowerCase();
    const overrides = {
      microsoft: 'Microsoft',
      'palo alto networks': 'Palo Alto Networks',
      paloalto: 'Palo Alto Networks',
      'palo alto': 'Palo Alto Networks',
      cisco: 'Cisco',
      fortinet: 'Fortinet',
      vmware: 'VMware',
      apache: 'Apache',
      nginx: 'Nginx',
      docker: 'Docker'
    };

    if (overrides[normalized]) {
      return overrides[normalized];
    }

    return this.titleCase(vendor);
  }

  /**
   * Format product name
   * @param {string} product - Product name
   * @returns {string} Formatted product name
   */
  formatProductName(product) {
    if (!product) return '';
    return this.titleCase(product);
  }

  /**
   * Format version label
   * @param {Object} match - CPE match object
   * @param {string} versionFromCriteria - Version from criteria
   * @returns {string} Formatted version
   */
  formatVersionLabel(match, versionFromCriteria) {
    if (
      match?.versionEndExcluding ||
      match?.versionEndIncluding ||
      match?.versionStartIncluding ||
      match?.versionStartExcluding
    ) {
      const segments = [];

      if (match.versionStartIncluding) {
        segments.push(`>= ${match.versionStartIncluding}`);
      } else if (match.versionStartExcluding) {
        segments.push(`> ${match.versionStartExcluding}`);
      }

      if (match.versionEndIncluding) {
        segments.push(`<= ${match.versionEndIncluding}`);
      } else if (match.versionEndExcluding) {
        segments.push(`< ${match.versionEndExcluding}`);
      }

      if (segments.length > 0) {
        return segments.join(' ');
      }
    }

    if (versionFromCriteria && versionFromCriteria !== '*' && versionFromCriteria !== '-') {
      return versionFromCriteria;
    }

    return '';
  }

  /**
   * Title case string
   * @param {string} value - String to title case
   * @returns {string} Title cased string
   */
  titleCase(value) {
    return value
      .split(' ')
      .filter(Boolean)
      .map(word => {
        const upperOverrides = ['OS', 'SQL', 'VM', 'VPN', 'FTP', 'SSH', 'TLS', 'SSL', 'ICS', 'ERP', 'CRM', 'IPS', 'IDS', 'WAF'];
        if (upperOverrides.includes(word.toUpperCase())) {
          return word.toUpperCase();
        }

        if (word.length <= 3 && /^[A-Za-z]+$/.test(word)) {
          return word.toUpperCase();
        }

        return word.charAt(0).toUpperCase() + word.slice(1);
      })
      .join(' ');
  }

  /**
   * Get severity from CVSS score
   * @param {number} cvss - CVSS score
   * @returns {string} Severity level
   */
  getSeverity(cvss) {
    if (!cvss) return 'none';
    if (cvss >= 9.0) return 'critical';
    if (cvss >= 7.0) return 'high';
    if (cvss >= 4.0) return 'medium';
    if (cvss >= 0.1) return 'low';
    return 'none';
  }

  /**
   * Filter results by keyword
   * @param {Array} results - Results to filter
   * @param {string} keyword - Keyword to filter by
   * @param {boolean} loose - Use loose matching
   * @returns {Array} Filtered results
   */
  filterResultsByKeyword(results, keyword, loose = false) {
    if (!keyword) return results;

    const normalized = keyword.toLowerCase();
    return results.filter(item => {
      const haystacks = [
        item.id,
        item.summary,
        ...(item.vulnerable_products || [])
      ]
        .filter(Boolean)
        .map(value => value.toLowerCase());

      if (haystacks.some(value => value.includes(normalized))) {
        return true;
      }

      if (!loose) return false;

      return normalized.split(/\s+/).every(term => haystacks.some(value => value.includes(term)));
    });
  }

  /**
   * Merge unique results by CVE ID
   * @param {Array} results - Results to merge
   * @param {number} limit - Maximum results
   * @returns {Array} Unique results
   */
  mergeUniqueResults(results, limit) {
    const uniqueMap = new Map();
    results.forEach(result => {
      if (result && result.id && !uniqueMap.has(result.id)) {
        uniqueMap.set(result.id, result);
      }
    });

    return Array.from(uniqueMap.values()).slice(0, limit);
  }
}

module.exports = CVEFeedFormatterService;
