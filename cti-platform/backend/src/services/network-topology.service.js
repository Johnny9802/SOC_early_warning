const { Pool } = require('pg');
const logger = require('../utils/logger');
const cvemapService = require('./cvemap.service');
const defectdojoService = require('./defectdojo.service');
const { getDatabaseCVEs, searchDatabaseCVEs } = require('./cve.store');

class NetworkTopologyService {
  constructor() {
    this.pool = new Pool({
      host: process.env.POSTGRES_HOST || 'localhost',
      port: process.env.POSTGRES_PORT || 5432,
      user: process.env.POSTGRES_USER || 'postgres',
      password: process.env.POSTGRES_PASSWORD || 'postgres',
      database: process.env.POSTGRES_DB || 'cti_platform'
    });
  }

  /**
   * Get all network devices
   */
  async getAllDevices(filters = {}) {
    try {
      let query = `
        SELECT d.*,
               t.parent_device_id, t.connection_type,
               t.position_x, t.position_y, t.layer,
               COUNT(DISTINCT dcm.cve_id) as total_cves,
               COUNT(DISTINCT CASE WHEN dcm.severity = 'critical' THEN dcm.cve_id END) as critical_cves,
               COUNT(DISTINCT CASE WHEN dcm.is_kev = true THEN dcm.cve_id END) as kev_cves
        FROM network_devices d
        LEFT JOIN network_topology t ON d.id = t.device_id
        LEFT JOIN device_cve_mapping dcm ON d.id = dcm.device_id AND dcm.remediation_status != 'mitigated'
        WHERE d.is_active = true
      `;

      const params = [];
      let paramIndex = 1;

      if (filters.deviceType) {
        query += ` AND d.device_type = $${paramIndex}`;
        params.push(filters.deviceType);
        paramIndex++;
      }

      if (filters.vendor) {
        query += ` AND d.vendor ILIKE $${paramIndex}`;
        params.push(`%${filters.vendor}%`);
        paramIndex++;
      }

      if (filters.exposureLevel) {
        query += ` AND d.exposure_level = $${paramIndex}`;
        params.push(filters.exposureLevel);
        paramIndex++;
      }

      query += ` GROUP BY d.id, t.device_id, t.parent_device_id, t.connection_type, t.position_x, t.position_y, t.layer`;
      query += ` ORDER BY d.criticality_score DESC, d.name ASC`;

      const result = await this.pool.query(query, params);
      return { success: true, data: result.rows, count: result.rows.length };
    } catch (error) {
      logger.error('Failed to get all devices:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Get device by ID
   */
  async getDeviceById(deviceId) {
    try {
      const query = `
        SELECT d.*,
               t.parent_device_id, t.connection_type,
               t.position_x, t.position_y, t.layer
        FROM network_devices d
        LEFT JOIN network_topology t ON d.id = t.device_id
        WHERE d.id = $1
      `;

      const result = await this.pool.query(query, [deviceId]);

      if (result.rows.length === 0) {
        return { success: false, error: 'Device not found' };
      }

      return { success: true, data: result.rows[0] };
    } catch (error) {
      logger.error('Failed to get device:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Create new network device
   */
  async createDevice(deviceData) {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');

      const deviceQuery = `
        INSERT INTO network_devices
          (name, device_type, vendor, product, version, os_name, os_version,
           ip_address, mac_address, exposure_level, criticality_score, location, notes)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        RETURNING *
      `;

      const deviceValues = [
        deviceData.name,
        deviceData.deviceType,
        deviceData.vendor || null,
        deviceData.product || null,
        deviceData.version || null,
        deviceData.osName || null,
        deviceData.osVersion || null,
        deviceData.ipAddress || null,
        deviceData.macAddress || null,
        deviceData.exposureLevel || 'internal',
        deviceData.criticalityScore || 50,
        deviceData.location || null,
        deviceData.notes || null
      ];

      const deviceResult = await client.query(deviceQuery, deviceValues);
      const device = deviceResult.rows[0];

      // Create topology entry
      const topologyQuery = `
        INSERT INTO network_topology
          (device_id, parent_device_id, connection_type, position_x, position_y, layer)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING *
      `;

      const topologyValues = [
        device.id,
        deviceData.parentDeviceId || null,
        deviceData.connectionType || null,
        deviceData.positionX || 0,
        deviceData.positionY || 0,
        deviceData.layer || 1
      ];

      await client.query(topologyQuery, topologyValues);

      await client.query('COMMIT');
      logger.info(`Created network device: ${device.name}`);

      return { success: true, data: device };
    } catch (error) {
      await client.query('ROLLBACK');
      logger.error('Failed to create device:', error.message);
      return { success: false, error: error.message };
    } finally {
      client.release();
    }
  }

  /**
   * Update network device
   */
  async updateDevice(deviceId, updateData) {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');

      // Build dynamic update query
      const updates = [];
      const values = [];
      let paramIndex = 1;

      const allowedFields = [
        'name', 'device_type', 'vendor', 'product', 'version',
        'os_name', 'os_version', 'ip_address', 'mac_address',
        'exposure_level', 'criticality_score', 'location', 'notes', 'is_active'
      ];

      for (const field of allowedFields) {
        const camelField = field.replace(/_([a-z])/g, (g) => g[1].toUpperCase());
        if (updateData[camelField] !== undefined) {
          updates.push(`${field} = $${paramIndex}`);
          values.push(updateData[camelField]);
          paramIndex++;
        }
      }

      if (updates.length === 0) {
        await client.query('ROLLBACK');
        return { success: false, error: 'No fields to update' };
      }

      values.push(deviceId);
      const deviceQuery = `
        UPDATE network_devices
        SET ${updates.join(', ')}, updated_at = CURRENT_TIMESTAMP
        WHERE id = $${paramIndex}
        RETURNING *
      `;

      const deviceResult = await client.query(deviceQuery, values);

      if (deviceResult.rows.length === 0) {
        await client.query('ROLLBACK');
        return { success: false, error: 'Device not found' };
      }

      // Update topology if needed
      if (updateData.parentDeviceId !== undefined ||
          updateData.connectionType !== undefined ||
          updateData.positionX !== undefined ||
          updateData.positionY !== undefined ||
          updateData.layer !== undefined) {

        const topologyUpdates = [];
        const topologyValues = [];
        let topologyIndex = 1;

        if (updateData.parentDeviceId !== undefined) {
          topologyUpdates.push(`parent_device_id = $${topologyIndex}`);
          topologyValues.push(updateData.parentDeviceId);
          topologyIndex++;
        }

        if (updateData.connectionType !== undefined) {
          topologyUpdates.push(`connection_type = $${topologyIndex}`);
          topologyValues.push(updateData.connectionType);
          topologyIndex++;
        }

        if (updateData.positionX !== undefined) {
          topologyUpdates.push(`position_x = $${topologyIndex}`);
          topologyValues.push(updateData.positionX);
          topologyIndex++;
        }

        if (updateData.positionY !== undefined) {
          topologyUpdates.push(`position_y = $${topologyIndex}`);
          topologyValues.push(updateData.positionY);
          topologyIndex++;
        }

        if (updateData.layer !== undefined) {
          topologyUpdates.push(`layer = $${topologyIndex}`);
          topologyValues.push(updateData.layer);
          topologyIndex++;
        }

        if (topologyUpdates.length > 0) {
          topologyValues.push(deviceId);
          const topologyQuery = `
            UPDATE network_topology
            SET ${topologyUpdates.join(', ')}, updated_at = CURRENT_TIMESTAMP
            WHERE device_id = $${topologyIndex}
          `;
          await client.query(topologyQuery, topologyValues);
        }
      }

      await client.query('COMMIT');
      logger.info(`Updated network device: ${deviceId}`);

      return { success: true, data: deviceResult.rows[0] };
    } catch (error) {
      await client.query('ROLLBACK');
      logger.error('Failed to update device:', error.message);
      return { success: false, error: error.message };
    } finally {
      client.release();
    }
  }

  /**
   * Delete network device
   */
  async deleteDevice(deviceId) {
    try {
      const query = 'DELETE FROM network_devices WHERE id = $1 RETURNING *';
      const result = await this.pool.query(query, [deviceId]);

      if (result.rows.length === 0) {
        return { success: false, error: 'Device not found' };
      }

      logger.info(`Deleted network device: ${deviceId}`);
      return { success: true, data: result.rows[0] };
    } catch (error) {
      logger.error('Failed to delete device:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Get network topology (graph structure)
   */
  async getTopology() {
    try {
      const query = `
        SELECT
          d.id, d.name, d.device_type, d.vendor, d.product, d.version,
          d.exposure_level, d.criticality_score,
          t.parent_device_id, t.connection_type, t.position_x, t.position_y, t.layer,
          COUNT(DISTINCT dcm.cve_id) as total_cves,
          COUNT(DISTINCT CASE WHEN dcm.severity = 'critical' THEN dcm.cve_id END) as critical_cves,
          COUNT(DISTINCT CASE WHEN dcm.is_kev = true THEN dcm.cve_id END) as kev_cves,
          MAX(dcm.risk_score) as max_risk_score
        FROM network_devices d
        LEFT JOIN network_topology t ON d.id = t.device_id
        LEFT JOIN device_cve_mapping dcm ON d.id = dcm.device_id
          AND dcm.remediation_status NOT IN ('mitigated', 'false_positive')
        WHERE d.is_active = true
        GROUP BY d.id, t.device_id, t.parent_device_id, t.connection_type,
                 t.position_x, t.position_y, t.layer
        ORDER BY t.layer ASC, d.criticality_score DESC
      `;

      const result = await this.pool.query(query);

      // Build nodes and edges for graph visualization
      const nodes = result.rows.map(row => ({
        id: row.id,
        label: row.name,
        type: row.device_type,
        vendor: row.vendor,
        product: row.product,
        version: row.version,
        exposureLevel: row.exposure_level,
        criticalityScore: row.criticality_score,
        position: { x: row.position_x || 0, y: row.position_y || 0 },
        layer: row.layer || 1,
        vulnerabilities: {
          total: parseInt(row.total_cves) || 0,
          critical: parseInt(row.critical_cves) || 0,
          kev: parseInt(row.kev_cves) || 0
        },
        riskScore: parseFloat(row.max_risk_score) || 0
      }));

      const edges = result.rows
        .filter(row => row.parent_device_id)
        .map(row => ({
          from: row.parent_device_id,
          to: row.id,
          label: row.connection_type || 'connected'
        }));

      return {
        success: true,
        data: {
          nodes,
          edges,
          stats: {
            totalDevices: nodes.length,
            totalConnections: edges.length,
            devicesByType: this.groupByField(nodes, 'type'),
            devicesByExposure: this.groupByField(nodes, 'exposureLevel')
          }
        }
      };
    } catch (error) {
      logger.error('Failed to get topology:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Helper to group nodes by field
   */
  groupByField(nodes, field) {
    return nodes.reduce((acc, node) => {
      const value = node[field] || 'unknown';
      acc[value] = (acc[value] || 0) + 1;
      return acc;
    }, {});
  }

  /**
   * Get CVEs for a specific device
   */
  async getDeviceCVEs(deviceId, options = {}) {
    try {
      // Get device info
      const deviceResult = await this.getDeviceById(deviceId);
      if (!deviceResult.success) {
        return deviceResult;
      }

      const device = deviceResult.data;

      // Get CVEs from device_cve_mapping table
      let query = `
        SELECT dcm.*,
               d.name as device_name,
               d.device_type
        FROM device_cve_mapping dcm
        JOIN network_devices d ON dcm.device_id = d.id
        WHERE dcm.device_id = $1
      `;

      const params = [deviceId];
      let paramIndex = 2;

      if (options.severity) {
        query += ` AND dcm.severity = $${paramIndex}`;
        params.push(options.severity);
        paramIndex++;
      }

      if (options.remediationStatus) {
        query += ` AND dcm.remediation_status = $${paramIndex}`;
        params.push(options.remediationStatus);
        paramIndex++;
      }

      if (options.kevOnly) {
        query += ` AND dcm.is_kev = true`;
      }

      query += ` ORDER BY dcm.risk_score DESC, dcm.detection_date DESC`;

      const result = await this.pool.query(query, params);

      return {
        success: true,
        device: {
          id: device.id,
          name: device.name,
          type: device.device_type,
          vendor: device.vendor,
          product: device.product,
          version: device.version
        },
        cves: result.rows,
        count: result.rows.length
      };
    } catch (error) {
      logger.error('Failed to get device CVEs:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Scan device for CVEs using multiple sources
   */
  async scanDeviceForCVEs(deviceId, sources = ['database', 'cvemap', 'defectdojo']) {
    try {
      const deviceResult = await this.getDeviceById(deviceId);
      if (!deviceResult.success) {
        return deviceResult;
      }

      const device = deviceResult.data;
      const allCVEs = new Map();
      const scanResults = {};

      // Scan from local database
      if (sources.includes('database')) {
        const dbResult = await this.scanFromDatabase(device);
        scanResults.database = dbResult;
        if (dbResult.success && dbResult.cves) {
          dbResult.cves.forEach(cve => allCVEs.set(cve.cveId, { ...cve, source: 'database' }));
        }
      }

      // Scan from CVEMap
      if (sources.includes('cvemap')) {
        const cvemapResult = await this.scanFromCVEMap(device);
        scanResults.cvemap = cvemapResult;
        if (cvemapResult.success && cvemapResult.cves) {
          cvemapResult.cves.forEach(cve => {
            if (!allCVEs.has(cve.cveId)) {
              allCVEs.set(cve.cveId, { ...cve, source: 'cvemap' });
            }
          });
        }
      }

      // Scan from DefectDojo
      if (sources.includes('defectdojo')) {
        const ddResult = await this.scanFromDefectDojo(device);
        scanResults.defectdojo = ddResult;
        if (ddResult.success && ddResult.cves) {
          ddResult.cves.forEach(cve => {
            if (!allCVEs.has(cve.cveId)) {
              allCVEs.set(cve.cveId, { ...cve, source: 'defectdojo' });
            }
          });
        }
      }

      const cveList = Array.from(allCVEs.values());

      return {
        success: true,
        device: {
          id: device.id,
          name: device.name,
          vendor: device.vendor,
          product: device.product,
          version: device.version
        },
        cves: cveList,
        count: cveList.length,
        sources: scanResults
      };
    } catch (error) {
      logger.error('Failed to scan device for CVEs:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Scan from local database
   */
  async scanFromDatabase(device) {
    try {
      const searchTerms = [
        device.vendor,
        device.product,
        device.osName
      ].filter(Boolean).join(' ');

      if (!searchTerms) {
        return { success: true, cves: [], count: 0 };
      }

      const result = await searchDatabaseCVEs(searchTerms, 100);

      if (result.success) {
        const cves = result.data.map(cve => ({
          cveId: cve.cve_id,
          title: cve.summary,
          description: cve.description || cve.summary,
          severity: cve.severity,
          cvssScore: parseFloat(cve.cvss_score) || 0,
          published: cve.published_at,
          isKev: cve.cisa_kev || false
        }));

        return { success: true, cves, count: cves.length };
      }

      return { success: false, error: 'Database search failed' };
    } catch (error) {
      logger.error('Database scan failed:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Scan from CVEMap
   */
  async scanFromCVEMap(device) {
    try {
      const result = await cvemapService.getDeviceCVEs(device, {
        limit: 100,
        kev: false
      });

      if (result.success) {
        const cves = result.data.map(cve => cvemapService.normalizeCVE(cve));
        return { success: true, cves, count: cves.length };
      }

      return { success: false, error: result.error };
    } catch (error) {
      logger.error('CVEMap scan failed:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Scan from DefectDojo
   */
  async scanFromDefectDojo(device) {
    try {
      if (!defectdojoService.isEnabled()) {
        return { success: false, error: 'DefectDojo not enabled' };
      }

      // This would require product mapping - simplified for now
      return { success: true, cves: [], count: 0 };
    } catch (error) {
      logger.error('DefectDojo scan failed:', error.message);
      return { success: false, error: error.message };
    }
  }

  /**
   * Save CVE mappings for a device
   */
  async saveCVEMappings(deviceId, cves) {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');

      let inserted = 0;
      let updated = 0;

      for (const cve of cves) {
        const query = `
          INSERT INTO device_cve_mapping
            (device_id, cve_id, cvss_score, severity, is_kev, remediation_status)
          VALUES ($1, $2, $3, $4, $5, 'identified')
          ON CONFLICT (device_id, cve_id)
          DO UPDATE SET
            cvss_score = EXCLUDED.cvss_score,
            severity = EXCLUDED.severity,
            is_kev = EXCLUDED.is_kev,
            updated_at = CURRENT_TIMESTAMP
          RETURNING (xmax = 0) AS inserted
        `;

        const values = [
          deviceId,
          cve.cveId,
          cve.cvssScore || 0,
          cve.severity || 'medium',
          cve.isKev || false
        ];

        const result = await client.query(query, values);
        if (result.rows[0].inserted) {
          inserted++;
        } else {
          updated++;
        }
      }

      await client.query('COMMIT');
      logger.info(`Saved CVE mappings for device ${deviceId}: ${inserted} inserted, ${updated} updated`);

      return {
        success: true,
        inserted,
        updated,
        total: inserted + updated
      };
    } catch (error) {
      await client.query('ROLLBACK');
      logger.error('Failed to save CVE mappings:', error.message);
      return { success: false, error: error.message };
    } finally {
      client.release();
    }
  }

  /**
   * Close database connection
   */
  async close() {
    await this.pool.end();
  }
}

module.exports = new NetworkTopologyService();
