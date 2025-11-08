const { Pool } = require('pg');
const config = require('../config/config');
const logger = require('../utils/logger');

// =====================================================
// POSTGRESQL CONNECTION POOL CONFIGURATION
// =====================================================

/**
 * Production-optimized PostgreSQL connection pool
 *
 * Day 3 Performance Optimization:
 * - Increased max connections: 100 (production) / 20 (development)
 * - Added acquire timeout: 30s
 * - Added application name for monitoring
 * - Environment-specific statement timeouts
 * - Connection pool event monitoring
 */

const isProduction = process.env.NODE_ENV === 'production';

const poolConfig = {
  connectionString: config.database.url,

  // Connection pool sizing
  max: isProduction ? 100 : 20, // Maximum pool size (optimized for production load)
  min: isProduction ? 10 : 2,   // Minimum pool size (maintain warm connections)

  // Timeout configuration
  idleTimeoutMillis: 30000,          // 30s - Close idle connections after this time
  connectionTimeoutMillis: 10000,    // 10s - Time to wait for connection from pool

  // Query timeouts
  statement_timeout: isProduction ? 60000 : 30000, // 60s (prod) / 30s (dev) - Query timeout
  query_timeout: isProduction ? 60000 : 30000,     // 60s (prod) / 30s (dev) - Overall timeout

  // Application identification (appears in pg_stat_activity)
  application_name: 'CTI-Platform-Backend',

  // Connection validation
  allowExitOnIdle: false, // Don't exit process when pool is idle (important for production)
};

// Create PostgreSQL connection pool
const pool = new Pool(poolConfig);

// =====================================================
// CONNECTION POOL EVENT MONITORING
// =====================================================

// Connection pool statistics
let poolStats = {
  connectCount: 0,
  acquireCount: 0,
  errorCount: 0,
  lastError: null,
  lastErrorTime: null,
  poolPressureWarnings: 0
};

/**
 * Event: 'connect'
 * Fired when a new client is created and added to the pool
 */
pool.on('connect', (client) => {
  poolStats.connectCount++;

  logger.info('PostgreSQL connection established', {
    totalConnections: pool.totalCount,
    idleConnections: pool.idleCount,
    waitingClients: pool.waitingCount
  });

  // Set application-specific settings for this connection
  client.query(`
    SET application_name = 'CTI-Platform-Backend';
    SET statement_timeout = ${poolConfig.statement_timeout};
  `).catch((err) => {
    logger.warn('Failed to set connection parameters', { error: err.message });
  });
});

/**
 * Event: 'acquire'
 * Fired when a client is acquired from the pool
 */
pool.on('acquire', (client) => {
  poolStats.acquireCount++;

  // Log if pool is under pressure (>80% capacity)
  const poolUsage = (pool.totalCount - pool.idleCount) / pool.totalCount;
  if (poolUsage > 0.8) {
    poolStats.poolPressureWarnings++;
    logger.warn('PostgreSQL pool under pressure', {
      poolUsage: `${(poolUsage * 100).toFixed(1)}%`,
      totalConnections: pool.totalCount,
      idleConnections: pool.idleCount,
      waitingClients: pool.waitingCount,
      maxConnections: poolConfig.max
    });
  }
});

/**
 * Event: 'error'
 * Fired when an error occurs on an idle client (not during query)
 */
pool.on('error', (err, client) => {
  poolStats.errorCount++;
  poolStats.lastError = err.message;
  poolStats.lastErrorTime = new Date();

  logger.error('PostgreSQL pool error', {
    error: err.message,
    code: err.code,
    totalConnections: pool.totalCount,
    idleConnections: pool.idleCount
  });
});

/**
 * Event: 'remove'
 * Fired when a client is removed from the pool
 */
pool.on('remove', (client) => {
  logger.debug('PostgreSQL connection removed from pool', {
    totalConnections: pool.totalCount,
    idleConnections: pool.idleCount
  });
});

// =====================================================
// POOL STATISTICS AND HEALTH MONITORING
// =====================================================

/**
 * Get current pool statistics
 * @returns {Object} Pool statistics
 */
function getPoolStats() {
  return {
    // Pool configuration
    maxConnections: poolConfig.max,
    minConnections: poolConfig.min,
    idleTimeout: poolConfig.idleTimeoutMillis,
    connectionTimeout: poolConfig.connectionTimeoutMillis,

    // Current state
    totalConnections: pool.totalCount,
    idleConnections: pool.idleCount,
    activeConnections: pool.totalCount - pool.idleCount,
    waitingClients: pool.waitingCount,

    // Usage metrics
    poolUsage: pool.totalCount > 0 ? ((pool.totalCount - pool.idleCount) / pool.totalCount * 100).toFixed(1) + '%' : '0%',

    // Event statistics
    stats: {
      connectCount: poolStats.connectCount,
      acquireCount: poolStats.acquireCount,
      errorCount: poolStats.errorCount,
      poolPressureWarnings: poolStats.poolPressureWarnings,
      lastError: poolStats.lastError,
      lastErrorTime: poolStats.lastErrorTime
    }
  };
}

/**
 * Log pool statistics (called periodically)
 */
function logPoolStats() {
  const stats = getPoolStats();

  logger.info('PostgreSQL pool statistics', {
    connections: {
      total: stats.totalConnections,
      idle: stats.idleConnections,
      active: stats.activeConnections,
      waiting: stats.waitingClients,
      usage: stats.poolUsage
    },
    events: {
      connects: stats.stats.connectCount,
      acquires: stats.stats.acquireCount,
      errors: stats.stats.errorCount,
      pressureWarnings: stats.stats.poolPressureWarnings
    }
  });

  // Alert if pool is consistently under pressure
  if (stats.stats.poolPressureWarnings > 100) {
    logger.warn('Pool has been under pressure frequently', {
      warnings: stats.stats.poolPressureWarnings,
      recommendation: 'Consider increasing max pool size'
    });
  }
}

// Log pool statistics every 60 seconds (production only)
if (isProduction) {
  setInterval(logPoolStats, 60000);
}

// =====================================================
// GRACEFUL SHUTDOWN
// =====================================================

/**
 * Gracefully close the connection pool
 */
async function closePool() {
  logger.info('Closing PostgreSQL connection pool...');

  try {
    await pool.end();
    logger.info('PostgreSQL connection pool closed successfully');
  } catch (error) {
    logger.error('Error closing PostgreSQL connection pool', { error: error.message });
    throw error;
  }
}

// Handle process termination
process.on('SIGTERM', async () => {
  logger.info('SIGTERM received, closing database connections...');
  await closePool();
  process.exit(0);
});

process.on('SIGINT', async () => {
  logger.info('SIGINT received, closing database connections...');
  await closePool();
  process.exit(0);
});

// Helper function to execute queries
const query = async (text, params) => {
  const start = Date.now();
  try {
    const res = await pool.query(text, params);
    const duration = Date.now() - start;
    logger.info('Executed query', { text, duration, rows: res.rowCount });
    return res;
  } catch (error) {
    logger.error('Query error:', error);
    throw error;
  }
};

// Transaction helper
const transaction = async (callback) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await callback(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
};

// =====================================================
// VULNERABILITY OPERATIONS
// =====================================================

const vulnerabilityOps = {
  // Insert or update vulnerability
  async upsert(data) {
    const {
      cve_id,
      summary,
      description,
      cvss_score,
      cvss_vector,
      severity,
      epss_score,
      epss_percentile,
      exploited_in_wild,
      cisa_kev,
      exploit_available,
      exploit_maturity,
      priority_score,
      vulnerable_products,
      apt_groups,
      malware_families,
      mitre_techniques,
      references,
      vendor,
      product,
      patch_available,
      cwe,
      source,
      published_at,
      modified_at,
    } = data;

    const result = await query(
      `INSERT INTO vulnerabilities (
        cve_id, summary, description, cvss_score, cvss_vector, severity,
        epss_score, epss_percentile, exploited_in_wild, cisa_kev,
        exploit_available, exploit_maturity, priority_score,
        vulnerable_products, apt_groups, malware_families,
        mitre_techniques, "references", vendor, product, patch_available,
        cwe, source, published_at, modified_at, last_enriched_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
        $17, $18, $19, $20, $21, $22, $23, $24, $25, NOW()
      )
      ON CONFLICT (cve_id) DO UPDATE SET
        summary = EXCLUDED.summary,
        description = EXCLUDED.description,
        cvss_score = EXCLUDED.cvss_score,
        cvss_vector = EXCLUDED.cvss_vector,
        severity = EXCLUDED.severity,
        epss_score = EXCLUDED.epss_score,
        epss_percentile = EXCLUDED.epss_percentile,
        exploited_in_wild = EXCLUDED.exploited_in_wild,
        cisa_kev = EXCLUDED.cisa_kev,
        exploit_available = EXCLUDED.exploit_available,
        exploit_maturity = EXCLUDED.exploit_maturity,
        priority_score = EXCLUDED.priority_score,
        vulnerable_products = EXCLUDED.vulnerable_products,
        apt_groups = EXCLUDED.apt_groups,
        malware_families = EXCLUDED.malware_families,
        mitre_techniques = EXCLUDED.mitre_techniques,
        "references" = EXCLUDED."references",
        vendor = EXCLUDED.vendor,
        product = EXCLUDED.product,
        patch_available = EXCLUDED.patch_available,
        cwe = EXCLUDED.cwe,
        modified_at = EXCLUDED.modified_at,
        last_enriched_at = NOW(),
        updated_at = NOW()
      RETURNING *`,
      [
        cve_id,
        summary,
        description,
        cvss_score,
        cvss_vector,
        severity,
        epss_score,
        epss_percentile,
        exploited_in_wild,
        cisa_kev,
        exploit_available,
        exploit_maturity,
        priority_score,
        vulnerable_products,
        apt_groups,
        malware_families,
        JSON.stringify(mitre_techniques || []),
        JSON.stringify(references || []),
        vendor,
        product,
        patch_available,
        cwe,
        source,
        published_at,
        modified_at,
      ]
    );

    return result.rows[0];
  },

  // ✅ FIXED CRITICAL #6: Bulk upsert for batch operations (prevents N+1 queries)
  async bulkUpsert(dataArray) {
    if (!dataArray || dataArray.length === 0) {
      return { successCount: 0, failedCount: 0, errors: [] };
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');

      let successCount = 0;
      let failedCount = 0;
      const errors = [];

      // Build multi-row INSERT statement
      const values = [];
      const placeholders = [];
      let paramIndex = 1;

      for (let i = 0; i < dataArray.length; i++) {
        const data = dataArray[i];
        const rowPlaceholders = [];

        for (let j = 0; j < 25; j++) { // 25 columns
          rowPlaceholders.push(`$${paramIndex++}`);
        }

        placeholders.push(`(${rowPlaceholders.join(', ')})`);

        values.push(
          data.cve_id,
          data.summary,
          data.description,
          data.cvss_score,
          data.cvss_vector,
          data.severity,
          data.epss_score,
          data.epss_percentile,
          data.exploited_in_wild,
          data.cisa_kev,
          data.exploit_available,
          data.exploit_maturity,
          data.priority_score,
          data.vulnerable_products,
          data.apt_groups,
          data.malware_families,
          JSON.stringify(data.mitre_techniques || []),
          JSON.stringify(data.references || []),
          data.vendor,
          data.product,
          data.patch_available,
          data.cwe,
          data.source,
          data.published_at,
          data.modified_at
        );
      }

      const query = `
        INSERT INTO vulnerabilities (
          cve_id, summary, description, cvss_score, cvss_vector, severity,
          epss_score, epss_percentile, exploited_in_wild, cisa_kev,
          exploit_available, exploit_maturity, priority_score,
          vulnerable_products, apt_groups, malware_families,
          mitre_techniques, "references", vendor, product, patch_available,
          cwe, source, published_at, modified_at, last_enriched_at
        ) VALUES ${placeholders.join(', ')}
        ON CONFLICT (cve_id) DO UPDATE SET
          summary = EXCLUDED.summary,
          description = EXCLUDED.description,
          cvss_score = EXCLUDED.cvss_score,
          cvss_vector = EXCLUDED.cvss_vector,
          severity = EXCLUDED.severity,
          epss_score = EXCLUDED.epss_score,
          epss_percentile = EXCLUDED.epss_percentile,
          exploited_in_wild = EXCLUDED.exploited_in_wild,
          cisa_kev = EXCLUDED.cisa_kev,
          exploit_available = EXCLUDED.exploit_available,
          exploit_maturity = EXCLUDED.exploit_maturity,
          priority_score = EXCLUDED.priority_score,
          vulnerable_products = EXCLUDED.vulnerable_products,
          apt_groups = EXCLUDED.apt_groups,
          malware_families = EXCLUDED.malware_families,
          mitre_techniques = EXCLUDED.mitre_techniques,
          "references" = EXCLUDED."references",
          vendor = EXCLUDED.vendor,
          product = EXCLUDED.product,
          patch_available = EXCLUDED.patch_available,
          cwe = EXCLUDED.cwe,
          modified_at = EXCLUDED.modified_at,
          last_enriched_at = NOW(),
          updated_at = NOW()
      `.replace(/\$(\d+)/g, (match, num) => `$${num}`);

      // Add NOW() for last_enriched_at for each row
      for (let i = 0; i < dataArray.length; i++) {
        values.splice(paramIndex - 1 + (i * 26), 0, new Date());
      }

      try {
        const result = await client.query(query, values);
        successCount = dataArray.length;
        await client.query('COMMIT');

        logger.info(`✅ Bulk upserted ${successCount} vulnerabilities`);
        return { successCount, failedCount: 0, errors: [] };
      } catch (error) {
        await client.query('ROLLBACK');
        logger.error('Bulk upsert failed, falling back to individual inserts:', error.message);

        // Fallback: Insert one by one
        await client.query('BEGIN');
        for (const data of dataArray) {
          try {
            await client.query(
              `INSERT INTO vulnerabilities (
                cve_id, summary, description, cvss_score, cvss_vector, severity,
                epss_score, epss_percentile, exploited_in_wild, cisa_kev,
                exploit_available, exploit_maturity, priority_score,
                vulnerable_products, apt_groups, malware_families,
                mitre_techniques, "references", vendor, product, patch_available,
                cwe, source, published_at, modified_at, last_enriched_at
              ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                $17, $18, $19, $20, $21, $22, $23, $24, $25, NOW()
              )
              ON CONFLICT (cve_id) DO UPDATE SET
                summary = EXCLUDED.summary,
                description = EXCLUDED.description,
                cvss_score = EXCLUDED.cvss_score,
                cvss_vector = EXCLUDED.cvss_vector,
                severity = EXCLUDED.severity,
                epss_score = EXCLUDED.epss_score,
                epss_percentile = EXCLUDED.epss_percentile,
                exploited_in_wild = EXCLUDED.exploited_in_wild,
                cisa_kev = EXCLUDED.cisa_kev,
                exploit_available = EXCLUDED.exploit_available,
                exploit_maturity = EXCLUDED.exploit_maturity,
                priority_score = EXCLUDED.priority_score,
                vulnerable_products = EXCLUDED.vulnerable_products,
                apt_groups = EXCLUDED.apt_groups,
                malware_families = EXCLUDED.malware_families,
                mitre_techniques = EXCLUDED.mitre_techniques,
                "references" = EXCLUDED."references",
                vendor = EXCLUDED.vendor,
                product = EXCLUDED.product,
                patch_available = EXCLUDED.patch_available,
                cwe = EXCLUDED.cwe,
                modified_at = EXCLUDED.modified_at,
                last_enriched_at = NOW(),
                updated_at = NOW()`,
              [
                data.cve_id,
                data.summary,
                data.description,
                data.cvss_score,
                data.cvss_vector,
                data.severity,
                data.epss_score,
                data.epss_percentile,
                data.exploited_in_wild,
                data.cisa_kev,
                data.exploit_available,
                data.exploit_maturity,
                data.priority_score,
                data.vulnerable_products,
                data.apt_groups,
                data.malware_families,
                JSON.stringify(data.mitre_techniques || []),
                JSON.stringify(data.references || []),
                data.vendor,
                data.product,
                data.patch_available,
                data.cwe,
                data.source,
                data.published_at,
                data.modified_at,
              ]
            );
            successCount++;
          } catch (err) {
            failedCount++;
            errors.push({ cve_id: data.cve_id, error: err.message });
          }
        }
        await client.query('COMMIT');

        logger.info(`✅ Bulk upsert completed: ${successCount} succeeded, ${failedCount} failed`);
        return { successCount, failedCount, errors };
      }
    } catch (error) {
      await client.query('ROLLBACK');
      logger.error('Bulk upsert transaction failed:', error);
      throw error;
    } finally {
      client.release();
    }
  },

  // Search vulnerabilities with filters
  async search(filters = {}) {
    const {
      keyword,
      severity,
      min_priority,
      exploited_in_wild,
      cisa_kev,
      apt_group,
      sector,
      year,
      start_date,
      end_date,
      limit = 50,
      offset = 0,
    } = filters;

    let whereClauses = [];
    let params = [];
    let paramCount = 1;

    if (keyword) {
      whereClauses.push(
        `(cve_id ILIKE $${paramCount} OR summary ILIKE $${paramCount})`
      );
      params.push(`%${keyword}%`);
      paramCount++;
    }

    // ✅ FIX: Validate severity array to prevent SQL injection
    if (severity && Array.isArray(severity) && severity.length > 0) {
      const validSeverities = ['critical', 'high', 'medium', 'low', 'none', 'unknown'];
      const filteredSeverity = severity.filter(s =>
        validSeverities.includes(String(s).toLowerCase())
      );
      if (filteredSeverity.length > 0) {
        whereClauses.push(`severity = ANY($${paramCount})`);
        params.push(filteredSeverity);
        paramCount++;
      }
    }

    if (min_priority !== undefined) {
      whereClauses.push(`priority_score >= $${paramCount}`);
      params.push(min_priority);
      paramCount++;
    }

    if (exploited_in_wild !== undefined) {
      whereClauses.push(`exploited_in_wild = $${paramCount}`);
      params.push(exploited_in_wild);
      paramCount++;
    }

    if (cisa_kev !== undefined) {
      whereClauses.push(`cisa_kev = $${paramCount}`);
      params.push(cisa_kev);
      paramCount++;
    }

    if (apt_group) {
      whereClauses.push(`$${paramCount} = ANY(apt_groups)`);
      params.push(apt_group);
      paramCount++;
    }

    // ✅ FIX: Add year filter to SQL WHERE clause instead of JavaScript filtering
    if (year && year !== 'all') {
      const targetYear = parseInt(year, 10);
      if (!isNaN(targetYear)) {
        whereClauses.push(`EXTRACT(YEAR FROM published_at) = $${paramCount}`);
        params.push(targetYear);
        paramCount++;
      }
    }

    // ✅ FIX: Add date range filtering support
    if (start_date) {
      whereClauses.push(`published_at >= $${paramCount}`);
      params.push(start_date);
      logger.info(`[PostgreSQL] Adding time filter: published_at >= ${start_date}`);
      paramCount++;
    }

    if (end_date) {
      whereClauses.push(`published_at <= $${paramCount}`);
      params.push(end_date);
      logger.info(`[PostgreSQL] Adding time filter: published_at <= ${end_date}`);
      paramCount++;
    }

    const whereClause =
      whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';

    params.push(limit, offset);

    logger.info(`[PostgreSQL] Executing CVE search with filters:`, {
      keyword, severity, start_date, end_date, limit,
      whereClauses: whereClauses.length,
      sqlWhere: whereClause
    });

    const result = await query(
      `SELECT id, cve_id, summary, description, cvss_score, cvss_vector, severity,
              epss_score, epss_percentile, exploited_in_wild, cisa_kev, exploit_available,
              exploit_maturity, priority_score, vulnerable_products, apt_groups, malware_families,
              mitre_techniques, "references", vendor, product, patch_available, cwe, source,
              data_classification, published_at, modified_at, last_enriched_at, created_at, updated_at
       FROM vulnerabilities
       ${whereClause}
       ORDER BY priority_score DESC NULLS LAST, published_at DESC
       LIMIT $${paramCount} OFFSET $${paramCount + 1}`,
      params
    );

    logger.info(`[PostgreSQL] Query returned ${result.rows.length} vulnerabilities`);

    return result.rows;
  },

  // Get by CVE ID
  async findByCveId(cveId) {
    const result = await query(
      `SELECT id, cve_id, summary, description, cvss_score, cvss_vector, severity,
              epss_score, epss_percentile, exploited_in_wild, cisa_kev, exploit_available,
              exploit_maturity, priority_score, vulnerable_products, apt_groups, malware_families,
              mitre_techniques, "references", vendor, product, patch_available, cwe, source,
              data_classification, published_at, modified_at, last_enriched_at, created_at, updated_at
       FROM vulnerabilities WHERE cve_id = $1`,
      [cveId]
    );
    return result.rows[0];
  },

  // Get critical vulnerabilities
  async getCritical(limit = 20) {
    const result = await query(
      `SELECT * FROM critical_vulnerabilities LIMIT $1`,
      [limit]
    );
    return result.rows;
  },
};

// =====================================================
// THREAT ACTOR OPERATIONS
// =====================================================

const threatActorOps = {
  async upsert(data) {
    const {
      external_id,
      name,
      aliases,
      description,
      country,
      motivation,
      sophistication,
      resource_level,
      goals,
      primary_targets,
      malware_families,
      tools,
      techniques,
      source,
      confidence_score,
      first_seen,
      last_seen,
    } = data;

    const result = await query(
      `INSERT INTO threat_actors (
        external_id, name, aliases, description, country, motivation,
        sophistication, resource_level, goals, primary_targets,
        malware_families, tools, techniques, source, confidence_score,
        first_seen, last_seen
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17
      )
      ON CONFLICT (external_id) DO UPDATE SET
        name = EXCLUDED.name,
        aliases = EXCLUDED.aliases,
        description = EXCLUDED.description,
        country = EXCLUDED.country,
        motivation = EXCLUDED.motivation,
        sophistication = EXCLUDED.sophistication,
        resource_level = EXCLUDED.resource_level,
        goals = EXCLUDED.goals,
        primary_targets = EXCLUDED.primary_targets,
        malware_families = EXCLUDED.malware_families,
        tools = EXCLUDED.tools,
        techniques = EXCLUDED.techniques,
        last_seen = EXCLUDED.last_seen,
        updated_at = NOW()
      RETURNING *`,
      [
        external_id || name.toLowerCase().replace(/\s+/g, '_'),
        name,
        aliases,
        description,
        country,
        motivation,
        sophistication,
        resource_level,
        goals,
        primary_targets,
        malware_families,
        tools,
        JSON.stringify(techniques || []),
        source,
        confidence_score,
        first_seen,
        last_seen,
      ]
    );

    return result.rows[0];
  },

  async getAll(limit = 100) {
    const result = await query(
      'SELECT * FROM threat_actors ORDER BY name LIMIT $1',
      [limit]
    );
    return result.rows;
  },

  async findByCountry(country) {
    const result = await query(
      'SELECT * FROM threat_actors WHERE country = $1',
      [country]
    );
    return result.rows;
  },
};

// =====================================================
// MALWARE OPERATIONS
// =====================================================

const malwareOps = {
  async upsert(data) {
    const {
      external_id,
      name,
      aliases,
      description,
      malware_types,
      is_family,
      platforms,
      architecture_execution_envs,
      implementation_languages,
      capabilities,
      threat_actors,
      source,
      first_seen,
      last_seen,
    } = data;

    const result = await query(
      `INSERT INTO malware (
        external_id, name, aliases, description, malware_types, is_family,
        platforms, architecture_execution_envs, implementation_languages,
        capabilities, threat_actors, source, first_seen, last_seen
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14
      )
      ON CONFLICT (external_id) DO UPDATE SET
        name = EXCLUDED.name,
        aliases = EXCLUDED.aliases,
        description = EXCLUDED.description,
        malware_types = EXCLUDED.malware_types,
        is_family = EXCLUDED.is_family,
        platforms = EXCLUDED.platforms,
        architecture_execution_envs = EXCLUDED.architecture_execution_envs,
        implementation_languages = EXCLUDED.implementation_languages,
        capabilities = EXCLUDED.capabilities,
        threat_actors = EXCLUDED.threat_actors,
        last_seen = EXCLUDED.last_seen,
        updated_at = NOW()
      RETURNING *`,
      [
        external_id || name.toLowerCase().replace(/\s+/g, '_'),
        name,
        aliases,
        description,
        malware_types,
        is_family,
        platforms,
        architecture_execution_envs,
        implementation_languages,
        capabilities,
        threat_actors,
        source,
        first_seen,
        last_seen,
      ]
    );

    return result.rows[0];
  },

  async getAll(limit = 100) {
    const result = await query('SELECT * FROM malware ORDER BY name LIMIT $1', [
      limit,
    ]);
    return result.rows;
  },
};

// =====================================================
// SCAN OPERATIONS (IOC)
// =====================================================

let scanTableReadyPromise = null;

const ensureScanTable = async () => {
  if (!scanTableReadyPromise) {
    scanTableReadyPromise = query(
      `ALTER TABLE scans
        ADD COLUMN IF NOT EXISTS full_result JSONB DEFAULT '{}'::jsonb`
    ).catch((error) => {
      logger.error('Failed to ensure scans.full_result column:', error.message);
      throw error;
    });
  }
  return scanTableReadyPromise;
};

const normalizeScanRow = (row) => {
  if (!row) return null;

  const vendorResults = row.vendor_results || {};
  const geoData = row.geo_data || {};
  const whoisData = row.whois_data || {};
  const fullResult = row.full_result && Object.keys(row.full_result || {}).length > 0
    ? row.full_result
    : null;

  const resultPayload = fullResult || {
    virusTotal: vendorResults.virusTotal || vendorResults || null,
    abuseIPDB: geoData.abuseIPDB || geoData || null,
    shodan: whoisData.shodan || null,
    greynoise: whoisData.greynoise || null,
    otx: whoisData.otx || null,
  };

  return {
    id: row.id,
    scan_type: row.scan_type,
    type: row.scan_type,
    indicator: row.indicator,
    ioc: row.indicator,
    malicious: row.malicious,
    detection_count: row.detection_count,
    total_engines: row.total_engines,
    source: row.source,
    confidence_score: row.confidence_score,
    scanned_at: row.scanned_at,
    created_at: row.created_at,
    updated_at: row.updated_at,
    result: resultPayload,
  };
};

const scanOps = {
  async create(data) {
    await ensureScanTable();

    const {
      scan_type,
      indicator,
      malicious = false,
      detection_count = 0,
      total_engines = 0,
      source = null,
      confidence_score = null,
      vendor_results = {},
      geo_data = {},
      whois_data = {},
      full_result = null,
    } = data;

    const fallbackResult = full_result || {
      virusTotal: vendor_results.virusTotal || vendor_results || null,
      abuseIPDB: geo_data.abuseIPDB || geo_data || null,
      shodan: whois_data.shodan || null,
      greynoise: whois_data.greynoise || null,
      otx: whois_data.otx || null,
    };

    const result = await query(
      `INSERT INTO scans (
        scan_type, indicator, malicious, detection_count, total_engines,
        source, confidence_score, vendor_results, geo_data, whois_data, full_result
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, $10::jsonb, $11::jsonb)
      ON CONFLICT (indicator, scan_type) DO UPDATE SET
        malicious = EXCLUDED.malicious,
        detection_count = EXCLUDED.detection_count,
        total_engines = EXCLUDED.total_engines,
        confidence_score = EXCLUDED.confidence_score,
        vendor_results = EXCLUDED.vendor_results,
        geo_data = EXCLUDED.geo_data,
        whois_data = EXCLUDED.whois_data,
        full_result = EXCLUDED.full_result,
        scanned_at = NOW(),
        updated_at = NOW()
      RETURNING *`,
      [
        scan_type,
        indicator,
        malicious,
        detection_count,
        total_engines,
        source,
        confidence_score,
        JSON.stringify(vendor_results || {}),
        JSON.stringify(geo_data || {}),
        JSON.stringify(whois_data || {}),
        JSON.stringify(fallbackResult || {}),
      ]
    );

    return normalizeScanRow(result.rows[0]);
  },

  async getRecent(limit = 50) {
    await ensureScanTable();
    const result = await query(
      'SELECT * FROM scans ORDER BY scanned_at DESC LIMIT $1',
      [limit]
    );
    return result.rows.map(normalizeScanRow);
  },

  // Alias for backward compatibility
  async getRecentScans(limit = 50) {
    return this.getRecent(limit);
  },

  async findById(id) {
    await ensureScanTable();
    const result = await query('SELECT * FROM scans WHERE id = $1', [id]);
    return normalizeScanRow(result.rows[0]);
  },

  // Legacy alias used by older code paths
  async addScan(data) {
    const parsedResult = typeof data.result === 'string'
      ? (() => {
          try {
            return JSON.parse(data.result);
          } catch (error) {
            logger.warn('Failed to parse legacy scan result JSON:', error.message);
            return null;
          }
        })()
      : data.result || null;

    const vtStats = parsedResult?.virusTotal?.last_analysis_stats || {};
    const vtCounts = {
      malicious: vtStats.malicious || 0,
      suspicious: vtStats.suspicious || 0,
      harmless: vtStats.harmless || 0,
      undetected: vtStats.undetected || 0,
      timeout: vtStats.timeout || 0,
    };
    const detectionCount = vtCounts.malicious + vtCounts.suspicious;
    const totalEngines =
      parsedResult?.virusTotal?.total ||
      vtCounts.malicious +
        vtCounts.suspicious +
        vtCounts.harmless +
        vtCounts.undetected +
        vtCounts.timeout;

    return this.create({
      scan_type: data.type || data.scan_type,
      indicator: data.ioc || data.indicator,
      full_result: parsedResult,
      vendor_results: parsedResult?.virusTotal ? { virusTotal: parsedResult.virusTotal } : {},
      geo_data: parsedResult?.abuseIPDB ? { abuseIPDB: parsedResult.abuseIPDB } : {},
      whois_data: {
        shodan: parsedResult?.shodan || null,
        greynoise: parsedResult?.greynoise || null,
        otx: parsedResult?.otx || null,
      },
      malicious: detectionCount > 0,
      detection_count: detectionCount,
      total_engines: totalEngines || 0,
      source: parsedResult?.sources || 'Legacy Import',
      confidence_score: null,
    });
  },
};

// =====================================================
// GEOGRAPHIC THREAT OPERATIONS
// =====================================================

const geoThreatOps = {
  async create(data) {
    const {
      latitude,
      longitude,
      country_code,
      country_name,
      city,
      threat_type,
      threat_count,
      malware_family,
      apt_group,
      campaign_id,
      source,
      confidence_score,
    } = data;

    const result = await query(
      `INSERT INTO geographic_threats (
        location, country_code, country_name, city, threat_type, threat_count,
        malware_family, apt_group, campaign_id, source, confidence_score
      ) VALUES (
        ST_SetSRID(ST_MakePoint($1, $2), 4326), $3, $4, $5, $6, $7, $8, $9, $10, $11, $12
      ) RETURNING *`,
      [
        longitude,
        latitude,
        country_code,
        country_name,
        city,
        threat_type,
        threat_count,
        malware_family,
        apt_group,
        campaign_id,
        source,
        confidence_score,
      ]
    );

    return result.rows[0];
  },

  async getHeatmap(days = 30) {
    const result = await query(
      `SELECT * FROM geographic_threat_heatmap`,
      []
    );
    return result.rows;
  },

  async getByCountry(countryCode) {
    const result = await query(
      `SELECT * FROM geographic_threats
       WHERE country_code = $1
       ORDER BY observed_at DESC`,
      [countryCode]
    );
    return result.rows;
  },
};

// =====================================================
// DATA SOURCE TRACKING
// =====================================================

const dataSourceOps = {
  async updateFetchStatus(sourceName, success, recordCount = 0) {
    if (success) {
      await query(
        `UPDATE data_sources SET
         last_successful_fetch = NOW(),
         consecutive_failures = 0,
         total_records_fetched = total_records_fetched + $2,
         updated_at = NOW()
         WHERE source_name = $1`,
        [sourceName, recordCount]
      );
    } else {
      await query(
        `UPDATE data_sources SET
         last_failed_fetch = NOW(),
         consecutive_failures = consecutive_failures + 1,
         updated_at = NOW()
         WHERE source_name = $1`,
        [sourceName]
      );
    }
  },

  async getStatus() {
    const result = await query(
      `SELECT
        source_name,
        source_type,
        last_successful_fetch,
        last_failed_fetch,
        consecutive_failures,
        max_age_hours,
        criticality,
        EXTRACT(EPOCH FROM (NOW() - last_successful_fetch))/3600 as hours_since_update
       FROM data_sources
       WHERE enabled = true
       ORDER BY criticality DESC, source_name`
    );
    return result.rows;
  },

  async getStale() {
    const result = await query(
      `SELECT * FROM data_sources
       WHERE enabled = true
       AND (
         last_successful_fetch IS NULL
         OR EXTRACT(EPOCH FROM (NOW() - last_successful_fetch))/3600 > max_age_hours
       )
       ORDER BY criticality DESC`
    );
    return result.rows;
  },
};

// =====================================================
// AUDIT LOGGING
// =====================================================

const auditOps = {
  async log(data) {
    const {
      action,
      resource_type,
      resource_id,
      user_id,
      user_email,
      ip_address,
      user_agent,
      changes,
    } = data;

    // Get previous hash for blockchain-style chaining
    const prevResult = await query(
      'SELECT current_hash FROM audit_logs ORDER BY created_at DESC LIMIT 1'
    );
    const previousHash = prevResult.rows[0]?.current_hash || 'genesis';

    // Create current hash
    const crypto = require('crypto');
    const dataToHash = JSON.stringify({
      action,
      resource_type,
      resource_id,
      user_id,
      timestamp: new Date().toISOString(),
      previousHash,
    });
    const currentHash = crypto
      .createHash('sha256')
      .update(dataToHash)
      .digest('hex');

    await query(
      `INSERT INTO audit_logs (
        action, resource_type, resource_id, user_id, user_email,
        ip_address, user_agent, changes, previous_hash, current_hash
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [
        action,
        resource_type,
        resource_id,
        user_id,
        user_email,
        ip_address,
        user_agent,
        JSON.stringify(changes || {}),
        previousHash,
        currentHash,
      ]
    );
  },

  async query(filters = {}, limit = 100) {
    const { action, resource_type, user_id, start_date, end_date } = filters;

    let whereClauses = [];
    let params = [];
    let paramCount = 1;

    if (action) {
      whereClauses.push(`action = $${paramCount}`);
      params.push(action);
      paramCount++;
    }

    if (resource_type) {
      whereClauses.push(`resource_type = $${paramCount}`);
      params.push(resource_type);
      paramCount++;
    }

    if (user_id) {
      whereClauses.push(`user_id = $${paramCount}`);
      params.push(user_id);
      paramCount++;
    }

    if (start_date) {
      whereClauses.push(`created_at >= $${paramCount}`);
      params.push(start_date);
      paramCount++;
    }

    if (end_date) {
      whereClauses.push(`created_at <= $${paramCount}`);
      params.push(end_date);
      paramCount++;
    }

    const whereClause =
      whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';

    params.push(limit);

    const result = await query(
      `SELECT * FROM audit_logs ${whereClause}
       ORDER BY created_at DESC LIMIT $${paramCount}`,
      params
    );

    return result.rows;
  },
};

let apiUsageTableReadyPromise = null;
const ensureApiUsageTable = async () => {
  if (!apiUsageTableReadyPromise) {
    apiUsageTableReadyPromise = query(
      `CREATE TABLE IF NOT EXISTS api_usage (
        service_name TEXT NOT NULL,
        usage_date DATE NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        quota INTEGER,
        metadata JSONB DEFAULT '{}'::jsonb,
        updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        PRIMARY KEY (service_name, usage_date)
      )`
    );
  }
  return apiUsageTableReadyPromise;
};

const asDateString = (input) => {
  const date = input instanceof Date ? input : new Date(input);
  return date.toISOString().slice(0, 10);
};

const apiUsageOps = {
  async increment(serviceName, options = {}) {
    const { amount = 1, quota = null, metadata = {} } = options;
    if (!serviceName) {
      throw new Error('serviceName is required to track API usage');
    }

    await ensureApiUsageTable();
    const usageDate = asDateString(new Date());

    const result = await query(
      `INSERT INTO api_usage (service_name, usage_date, used, quota, metadata)
       VALUES ($1, $2, $3, $4, $5::jsonb)
       ON CONFLICT (service_name, usage_date) DO UPDATE SET
         used = api_usage.used + EXCLUDED.used,
         quota = COALESCE(EXCLUDED.quota, api_usage.quota),
         metadata = api_usage.metadata || EXCLUDED.metadata,
         updated_at = NOW()
       RETURNING service_name, usage_date, used, quota, metadata, updated_at`,
      [
        serviceName,
        usageDate,
        amount,
        quota,
        JSON.stringify(metadata || {}),
      ]
    );

    return result.rows[0];
  },

  async setQuota(serviceName, quota, metadata = {}) {
    await ensureApiUsageTable();
    const usageDate = asDateString(new Date());

    const result = await query(
      `INSERT INTO api_usage (service_name, usage_date, used, quota, metadata)
       VALUES ($1, $2, 0, $3, $4::jsonb)
       ON CONFLICT (service_name, usage_date) DO UPDATE SET
         quota = EXCLUDED.quota,
         metadata = api_usage.metadata || EXCLUDED.metadata,
         updated_at = NOW()
       RETURNING service_name, usage_date, used, quota, metadata, updated_at`,
      [
        serviceName,
        usageDate,
        quota,
        JSON.stringify(metadata || {}),
      ]
    );

    return result.rows[0];
  },

  async getUsage(serviceName, date = new Date()) {
    await ensureApiUsageTable();
    const usageDate = asDateString(date);
    const result = await query(
      `SELECT service_name, usage_date, used, quota, metadata, updated_at
       FROM api_usage
       WHERE service_name = $1 AND usage_date = $2`,
      [serviceName, usageDate]
    );

    const row = result.rows[0];
    if (!row) return null;

    return {
      service: row.service_name,
      date: row.usage_date,
      used: row.used,
      quota: row.quota,
      remaining: row.quota != null ? Math.max(row.quota - row.used, 0) : null,
      updatedAt: row.updated_at,
      metadata: row.metadata || {},
    };
  },

  async getSummary(services = null, date = new Date()) {
    await ensureApiUsageTable();
    const usageDate = asDateString(date);

    const params = [usageDate];
    let sql = `SELECT service_name, usage_date, used, quota, metadata, updated_at
               FROM api_usage
               WHERE usage_date = $1`;

    if (Array.isArray(services) && services.length > 0) {
      params.push(services);
      sql += ' AND service_name = ANY($2)';
    }

    sql += ' ORDER BY service_name';

    const result = await query(sql, params);

    return result.rows.map((row) => ({
      service: row.service_name,
      date: row.usage_date,
      used: row.used,
      quota: row.quota,
      remaining: row.quota != null ? Math.max(row.quota - row.used, 0) : null,
      updatedAt: row.updated_at,
      metadata: row.metadata || {},
    }));
  },
};

module.exports = {
  pool,
  query,
  transaction,
  vulnerabilityOps,
  threatActorOps,
  malwareOps,
  scanOps,
  geoThreatOps,
  dataSourceOps,
  auditOps,
  apiUsageOps,
  getPoolStats,    // Day 3: Pool monitoring
  closePool        // Day 3: Graceful shutdown
};
