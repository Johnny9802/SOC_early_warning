/**
 * Device Matcher Service
 *
 * Matches CVEs to configured devices based on:
 * - Vendor matching (e.g., "cisco", "paloaltonetworks")
 * - Product matching (e.g., "firepower", "pan-os")
 * - CPE pattern matching (CPE 2.3 URI)
 * - Keyword matching in vulnerable_products array
 */

const { pool } = require('../database/postgres');
const logger = require('../utils/logger');


class DeviceMatcherService {
  constructor() {
    this.deviceCache = null;
    this.cacheExpiry = null;
    this.cacheTTL = 5 * 60 * 1000; // 5 minutes
  }

  /**
   * Get all active configured devices (cached)
   */
  async getActiveDevices() {
    const now = Date.now();

    // Return cached devices if still valid
    if (this.deviceCache && this.cacheExpiry && now < this.cacheExpiry) {
      return this.deviceCache;
    }

    try {
      const result = await pool.query(`
        SELECT
          id, vendor, product, display_name, category,
          priority, tags, cpe_pattern, version_pattern
        FROM device_configurations
        WHERE active = true
        ORDER BY priority DESC, display_name
      `);

      this.deviceCache = result.rows;
      this.cacheExpiry = now + this.cacheTTL;

      logger.info(`[DeviceMatcher] Loaded ${this.deviceCache.length} active devices`);
      return this.deviceCache;
    } catch (error) {
      logger.error('[DeviceMatcher] Error loading devices:', error);
      return [];
    }
  }

  /**
   * Match a CVE to configured devices
   *
   * @param {Object} cve - CVE object with vulnerable_products, vendor, product fields
   * @returns {Array} Matched device objects
   */
  async matchCVE(cve) {
    const devices = await this.getActiveDevices();
    const matched = [];

    const vulnerableProducts = cve.vulnerable_products || [];
    const cveVendor = (cve.vendor || '').toLowerCase();
    const cveProduct = (cve.product || '').toLowerCase();

    for (const device of devices) {
      if (this.isDeviceMatch(device, cve, vulnerableProducts, cveVendor, cveProduct)) {
        matched.push(device);
      }
    }

    return matched;
  }

  /**
   * Check if a device matches a CVE
   */
  isDeviceMatch(device, cve, vulnerableProducts, cveVendor, cveProduct) {
    const deviceVendor = device.vendor.toLowerCase();
    const deviceProduct = device.product.toLowerCase();

    // Match 1: Direct vendor + product match
    if (cveVendor && cveProduct && cveVendor === deviceVendor && cveProduct === deviceProduct) {
      return true;
    }

    // Match 2: Vendor match + product in vulnerable_products
    if (cveVendor === deviceVendor && vulnerableProducts.length > 0) {
      for (const vulnProduct of vulnerableProducts) {
        const normalized = vulnProduct.toLowerCase();
        if (normalized.includes(deviceProduct) || deviceProduct.includes(normalized)) {
          return true;
        }
      }
    }

    // Match 3: CPE pattern matching (vulnerable_products contains CPE URIs)
    if (device.cpe_pattern && vulnerableProducts.length > 0) {
      for (const cpeUri of vulnerableProducts) {
        // Check if this is a CPE URI (starts with 'cpe:')
        if (cpeUri.toLowerCase().startsWith('cpe:') && this.matchCPE(device.cpe_pattern, cpeUri)) {
          return true;
        }
      }
    }

    // Match 4: Keyword matching in vulnerable_products (non-CPE strings)
    const keywords = this.getDeviceKeywords(device);
    for (const vulnProduct of vulnerableProducts) {
      const normalized = vulnProduct.toLowerCase();
      for (const keyword of keywords) {
        if (normalized.includes(keyword)) {
          return true;
        }
      }
    }

    // Match 5: TEXT SEARCH in CVE summary and description
    // This is important because many CVEs don't have vulnerable_products filled
    const summary = (cve.summary || '').toLowerCase();
    const description = (cve.description || '').toLowerCase();
    const combinedText = summary + ' ' + description;

    // Check if any device keyword appears in the CVE text
    for (const keyword of keywords) {
      if (combinedText.includes(keyword)) {
        return true;
      }
    }

    return false;
  }

  /**
   * Match CPE patterns (simplified)
   * Example: cpe:2.3:a:cisco:firepower:* matches cpe:2.3:a:cisco:firepower:6.7.0
   */
  matchCPE(pattern, cpeUri) {
    if (!pattern || !cpeUri) return false;

    // Convert CPE pattern to regex
    // cpe:2.3:a:cisco:firepower:* → ^cpe:2\.3:a:cisco:firepower:.*
    const regexPattern = pattern
      .replace(/\./g, '\\.')
      .replace(/\*/g, '.*')
      .replace(/\?/g, '.');

    const regex = new RegExp(`^${regexPattern}`, 'i');
    return regex.test(cpeUri);
  }

  /**
   * Get search keywords for a device
   */
  getDeviceKeywords(device) {
    const keywords = [
      device.vendor.toLowerCase(),
      device.product.toLowerCase(),
      device.display_name.toLowerCase()
    ];

    // Add common variations
    const productKeywords = {
      'pan-os': ['palo alto', 'pan os', 'panos'],
      'firepower_threat_defense': ['ftd', 'firepower threat defense'],
      'email_security_appliance': ['esa', 'email security'],
      'cortex_xsoar': ['xsoar', 'demisto'],
      'exchange_server': ['exchange', 'exchange server']
    };

    const variations = productKeywords[device.product.toLowerCase()];
    if (variations) {
      keywords.push(...variations);
    }

    return keywords;
  }

  /**
   * Filter CVEs by device IDs
   *
   * @param {Array} cves - Array of CVE objects
   * @param {Array} deviceIds - Array of device IDs to filter by
   * @returns {Array} Filtered CVEs that match any of the devices
   */
  async filterByDevices(cves, deviceIds) {
    if (!deviceIds || deviceIds.length === 0) {
      return cves;
    }

    const devices = await this.getActiveDevices();
    const selectedDevices = devices.filter(d => deviceIds.includes(d.id));

    const filtered = [];
    for (const cve of cves) {
      const matched = await this.matchCVE(cve);
      const hasMatch = matched.some(m => deviceIds.includes(m.id));

      if (hasMatch) {
        // Add matched devices to CVE object
        cve.matched_devices = matched.filter(m => deviceIds.includes(m.id));
        filtered.push(cve);
      }
    }

    return filtered;
  }

  /**
   * Get CVE statistics by device
   *
   * @param {Object} filters - { severity, days, deviceIds }
   * @returns {Object} Device-grouped CVE counts
   */
  async getDeviceStats(filters = {}) {
    const { severity = ['critical', 'high'], days = 30, deviceIds } = filters;

    const devices = await this.getActiveDevices();
    const targetDevices = deviceIds
      ? devices.filter(d => deviceIds.includes(d.id))
      : devices;

    const stats = {};

    for (const device of targetDevices) {
      const deviceKey = `${device.vendor}/${device.product}`;

      // Query CVEs matching this device
      const result = await pool.query(`
        SELECT COUNT(*)::int as count
        FROM vulnerabilities
        WHERE
          (vendor ILIKE $1 OR $1 = ANY(vulnerable_products))
          AND severity = ANY($2)
          AND published_at >= NOW() - INTERVAL '${days} days'
      `, [device.product, severity]);

      stats[deviceKey] = {
        device: device.display_name,
        category: device.category,
        priority: device.priority,
        count: result.rows[0]?.count || 0
      };
    }

    return stats;
  }

  /**
   * Clear device cache (call after updating device_configurations)
   */
  clearCache() {
    this.deviceCache = null;
    this.cacheExpiry = null;
    logger.info('[DeviceMatcher] Cache cleared');
  }

  /**
   * Add a new device configuration
   */
  async addDevice(deviceConfig) {
    const {
      vendor,
      product,
      display_name,
      category,
      priority = 50,
      tags = [],
      cpe_pattern,
      version_pattern,
      notes
    } = deviceConfig;

    try {
      const result = await pool.query(`
        INSERT INTO device_configurations
          (vendor, product, display_name, category, priority, tags, cpe_pattern, version_pattern, notes)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        RETURNING *
      `, [vendor, product, display_name, category, priority, tags, cpe_pattern, version_pattern, notes]);

      this.clearCache();
      return { success: true, device: result.rows[0] };
    } catch (error) {
      logger.error('[DeviceMatcher] Error adding device:', error);
      return { success: false, error: error.message };
    }
  }

  /**
   * Remove a device configuration
   */
  async removeDevice(deviceId) {
    try {
      await pool.query('DELETE FROM device_configurations WHERE id = $1', [deviceId]);
      this.clearCache();
      return { success: true };
    } catch (error) {
      logger.error('[DeviceMatcher] Error removing device:', error);
      return { success: false, error: error.message };
    }
  }

  /**
   * Update device configuration
   */
  async updateDevice(deviceId, updates) {
    const allowedFields = ['display_name', 'category', 'priority', 'active', 'tags', 'notes', 'cpe_pattern', 'version_pattern'];
    const setClauses = [];
    const values = [];
    let paramCount = 1;

    for (const [key, value] of Object.entries(updates)) {
      if (allowedFields.includes(key)) {
        setClauses.push(`${key} = $${paramCount}`);
        values.push(value);
        paramCount++;
      }
    }

    if (setClauses.length === 0) {
      return { success: false, error: 'No valid fields to update' };
    }

    values.push(deviceId);

    try {
      const result = await pool.query(`
        UPDATE device_configurations
        SET ${setClauses.join(', ')}
        WHERE id = $${paramCount}
        RETURNING *
      `, values);

      this.clearCache();
      return { success: true, device: result.rows[0] };
    } catch (error) {
      logger.error('[DeviceMatcher] Error updating device:', error);
      return { success: false, error: error.message };
    }
  }
}

// Export singleton instance
module.exports = new DeviceMatcherService();
