const { query, transaction } = require('./postgres');

/**
 * OpenCTI Database Operations
 * Handles persistence of OpenCTI data with intelligent caching
 */

// =====================================================
// THREAT ACTORS OPERATIONS
// =====================================================

const threatActorOps = {
  /**
   * Upsert threat actor from OpenCTI
   * @param {Object} data - Threat actor data from OpenCTI
   * @returns {Promise<Object>} Saved threat actor
   */
  async upsert(data) {
    const {
      opencti_id,
      standard_id,
      name,
      aliases = [],
      description,
      country,
      motivation = [],
      sophistication,
      resource_level,
      goals = [],
      primary_targets = [],
      malware_families = [],
      tools = [],
      techniques = [],
      source = 'OpenCTI',
      confidence_score,
      first_seen,
      last_seen,
      created,
      modified,
    } = data;

    const result = await query(
      `INSERT INTO threat_actors (
        external_id, opencti_id, name, aliases, description, country,
        motivation, sophistication, resource_level, goals, primary_targets,
        malware_families, tools, techniques, source, confidence_score,
        first_seen, last_seen, last_sync_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, NOW()
      )
      ON CONFLICT (external_id) DO UPDATE SET
        opencti_id = EXCLUDED.opencti_id,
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
        confidence_score = EXCLUDED.confidence_score,
        last_seen = EXCLUDED.last_seen,
        last_sync_at = NOW(),
        updated_at = NOW()
      RETURNING *`,
      [
        opencti_id || standard_id,
        opencti_id,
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

  /**
   * Get all threat actors (with optional freshness filter)
   * @param {Object} options - Query options
   * @returns {Promise<Array>} Array of threat actors
   */
  async getAll(options = {}) {
    const { limit = 100, maxAgeHours = null, minConfidence = 0 } = options;

    let whereClause = 'WHERE 1=1';
    const params = [];
    let paramCount = 1;

    if (maxAgeHours) {
      whereClause += ` AND last_sync_at > NOW() - INTERVAL '${maxAgeHours} hours'`;
    }

    if (minConfidence > 0) {
      whereClause += ` AND confidence_score >= $${paramCount}`;
      params.push(minConfidence);
      paramCount++;
    }

    params.push(limit);

    const result = await query(
      `SELECT *,
        EXTRACT(EPOCH FROM (NOW() - last_sync_at))/3600 as hours_since_sync
       FROM threat_actors
       ${whereClause}
       ORDER BY name
       LIMIT $${paramCount}`,
      params
    );

    return result.rows;
  },

  /**
   * Check if data needs refresh
   * @param {number} maxAgeHours - Maximum age in hours
   * @returns {Promise<boolean>} True if refresh needed
   */
  async needsRefresh(maxAgeHours = 24) {
    const result = await query(
      `SELECT COUNT(*) as count
       FROM threat_actors
       WHERE last_sync_at IS NULL
          OR last_sync_at < NOW() - INTERVAL '${maxAgeHours} hours'`
    );

    return result.rows[0].count > 0 || (await this.getCount()) === 0;
  },

  /**
   * Get count of stored threat actors
   * @returns {Promise<number>}
   */
  async getCount() {
    const result = await query('SELECT COUNT(*) as count FROM threat_actors');
    return parseInt(result.rows[0].count);
  },

  /**
   * Find by OpenCTI ID
   * @param {string} openctiId
   * @returns {Promise<Object|null>}
   */
  async findByOpenctiId(openctiId) {
    const result = await query(
      'SELECT * FROM threat_actors WHERE opencti_id = $1',
      [openctiId]
    );
    return result.rows[0] || null;
  },
};

// =====================================================
// MALWARE OPERATIONS
// =====================================================

const malwareOps = {
  /**
   * Upsert malware from OpenCTI
   */
  async upsert(data) {
    const {
      opencti_id,
      standard_id,
      name,
      aliases = [],
      description,
      malware_types = [],
      is_family = false,
      platforms = [],
      architecture_execution_envs = [],
      implementation_languages = [],
      capabilities = [],
      threat_actors = [],
      source = 'OpenCTI',
      first_seen,
      last_seen,
    } = data;

    const result = await query(
      `INSERT INTO malware (
        external_id, opencti_id, name, aliases, description,
        malware_types, is_family, platforms, architecture_execution_envs,
        implementation_languages, capabilities, threat_actors, source,
        first_seen, last_seen, last_sync_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, NOW()
      )
      ON CONFLICT (external_id) DO UPDATE SET
        opencti_id = EXCLUDED.opencti_id,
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
        last_sync_at = NOW(),
        updated_at = NOW()
      RETURNING *`,
      [
        opencti_id || standard_id,
        opencti_id,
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

  async getAll(options = {}) {
    const { limit = 100, maxAgeHours = null, onlyFamilies = false } = options;

    let whereClause = 'WHERE 1=1';
    const params = [];
    let paramCount = 1;

    if (maxAgeHours) {
      whereClause += ` AND last_sync_at > NOW() - INTERVAL '${maxAgeHours} hours'`;
    }

    if (onlyFamilies) {
      whereClause += ' AND is_family = true';
    }

    params.push(limit);

    const result = await query(
      `SELECT *,
        EXTRACT(EPOCH FROM (NOW() - last_sync_at))/3600 as hours_since_sync
       FROM malware
       ${whereClause}
       ORDER BY name
       LIMIT $${paramCount}`,
      params
    );

    return result.rows;
  },

  async needsRefresh(maxAgeHours = 24) {
    const result = await query(
      `SELECT COUNT(*) as count
       FROM malware
       WHERE last_sync_at IS NULL
          OR last_sync_at < NOW() - INTERVAL '${maxAgeHours} hours'`
    );

    return result.rows[0].count > 0 || (await this.getCount()) === 0;
  },

  async getCount() {
    const result = await query('SELECT COUNT(*) as count FROM malware');
    return parseInt(result.rows[0].count);
  },

  async findByOpenctiId(openctiId) {
    const result = await query(
      'SELECT * FROM malware WHERE opencti_id = $1',
      [openctiId]
    );
    return result.rows[0] || null;
  },
};

// =====================================================
// INDICATORS OPERATIONS
// =====================================================

const indicatorOps = {
  /**
   * Upsert indicator from OpenCTI
   */
  async upsert(data) {
    const {
      opencti_id,
      standard_id,
      indicator_type,
      pattern,
      pattern_type,
      name,
      description,
      indicator_types = [],
      valid_from,
      valid_until,
      confidence = 50,
      severity,
      detection_enabled = false,
      detection_rule,
      related_threat_actors = [],
      related_malware = [],
      related_campaigns = [],
      kill_chain_phases = [],
      labels = [],
      source = 'OpenCTI',
      created_by,
      opencti_created_at,
      opencti_modified_at,
    } = data;

    const result = await query(
      `INSERT INTO opencti_indicators (
        opencti_id, standard_id, indicator_type, pattern, pattern_type,
        name, description, indicator_types, valid_from, valid_until,
        confidence, severity, detection_enabled, detection_rule,
        related_threat_actors, related_malware, related_campaigns,
        kill_chain_phases, labels, source, created_by,
        opencti_created_at, opencti_modified_at, last_sync_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
        $15, $16, $17, $18, $19, $20, $21, $22, $23, NOW()
      )
      ON CONFLICT (opencti_id) DO UPDATE SET
        indicator_type = EXCLUDED.indicator_type,
        pattern = EXCLUDED.pattern,
        pattern_type = EXCLUDED.pattern_type,
        name = EXCLUDED.name,
        description = EXCLUDED.description,
        indicator_types = EXCLUDED.indicator_types,
        valid_from = EXCLUDED.valid_from,
        valid_until = EXCLUDED.valid_until,
        confidence = EXCLUDED.confidence,
        severity = EXCLUDED.severity,
        detection_enabled = EXCLUDED.detection_enabled,
        detection_rule = EXCLUDED.detection_rule,
        related_threat_actors = EXCLUDED.related_threat_actors,
        related_malware = EXCLUDED.related_malware,
        related_campaigns = EXCLUDED.related_campaigns,
        kill_chain_phases = EXCLUDED.kill_chain_phases,
        labels = EXCLUDED.labels,
        opencti_modified_at = EXCLUDED.opencti_modified_at,
        last_sync_at = NOW(),
        updated_at = NOW()
      RETURNING *`,
      [
        opencti_id,
        standard_id,
        indicator_type,
        pattern,
        pattern_type,
        name,
        description,
        indicator_types,
        valid_from,
        valid_until,
        confidence,
        severity,
        detection_enabled,
        detection_rule,
        related_threat_actors,
        related_malware,
        related_campaigns,
        JSON.stringify(kill_chain_phases),
        labels,
        source,
        created_by,
        opencti_created_at,
        opencti_modified_at,
      ]
    );

    return result.rows[0];
  },

  /**
   * Get active indicators (valid and high confidence)
   */
  async getActive(options = {}) {
    const { limit = 100, minConfidence = 50, indicatorType = null } = options;

    let whereClause = `WHERE (valid_until IS NULL OR valid_until > NOW())
                       AND confidence >= $1`;
    const params = [minConfidence];
    let paramCount = 2;

    if (indicatorType) {
      whereClause += ` AND indicator_type = $${paramCount}`;
      params.push(indicatorType);
      paramCount++;
    }

    params.push(limit);

    const result = await query(
      `SELECT *,
        CASE
          WHEN valid_until IS NULL OR valid_until > NOW() THEN true
          ELSE false
        END as is_valid,
        EXTRACT(EPOCH FROM (NOW() - last_sync_at))/3600 as hours_since_sync
       FROM opencti_indicators
       ${whereClause}
       ORDER BY confidence DESC, opencti_modified_at DESC
       LIMIT $${paramCount}`,
      params
    );

    return result.rows;
  },

  /**
   * Search indicators by pattern
   */
  async searchByPattern(searchTerm, limit = 50) {
    const result = await query(
      `SELECT *,
        CASE
          WHEN valid_until IS NULL OR valid_until > NOW() THEN true
          ELSE false
        END as is_valid
       FROM opencti_indicators
       WHERE pattern ILIKE $1
       ORDER BY confidence DESC
       LIMIT $2`,
      [`%${searchTerm}%`, limit]
    );

    return result.rows;
  },

  async needsRefresh(maxAgeHours = 12) {
    const result = await query(
      `SELECT COUNT(*) as count
       FROM opencti_indicators
       WHERE last_sync_at IS NULL
          OR last_sync_at < NOW() - INTERVAL '${maxAgeHours} hours'`
    );

    return result.rows[0].count > 0 || (await this.getCount()) === 0;
  },

  async getCount() {
    const result = await query(
      'SELECT COUNT(*) as count FROM opencti_indicators'
    );
    return parseInt(result.rows[0].count);
  },

  /**
   * Clean up expired indicators
   */
  async cleanupExpired(daysOld = 30) {
    const result = await query(
      `DELETE FROM opencti_indicators
       WHERE valid_until IS NOT NULL
         AND valid_until < NOW() - INTERVAL '${daysOld} days'
       RETURNING id`
    );

    return result.rowCount;
  },
};

// =====================================================
// REPORTS OPERATIONS
// =====================================================

const reportOps = {
  /**
   * Upsert report from OpenCTI
   */
  async upsert(data) {
    const {
      opencti_id,
      standard_id,
      name,
      description,
      report_types = [],
      content,
      content_html,
      published,
      confidence = 50,
      reliability,
      threat_actors = [],
      malware_families = [],
      vulnerabilities = [],
      campaigns = [],
      indicators = [],
      attack_patterns = [],
      labels = [],
      external_references = [],
      source = 'OpenCTI',
      created_by,
      opencti_created_at,
      opencti_modified_at,
    } = data;

    const result = await query(
      `INSERT INTO opencti_reports (
        opencti_id, standard_id, name, description, report_types,
        content, content_html, published, confidence, reliability,
        threat_actors, malware_families, vulnerabilities, campaigns,
        indicators, attack_patterns, labels, external_references,
        source, created_by, opencti_created_at, opencti_modified_at,
        last_sync_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
        $15, $16, $17, $18, $19, $20, $21, $22, NOW()
      )
      ON CONFLICT (opencti_id) DO UPDATE SET
        name = EXCLUDED.name,
        description = EXCLUDED.description,
        report_types = EXCLUDED.report_types,
        content = EXCLUDED.content,
        content_html = EXCLUDED.content_html,
        published = EXCLUDED.published,
        confidence = EXCLUDED.confidence,
        reliability = EXCLUDED.reliability,
        threat_actors = EXCLUDED.threat_actors,
        malware_families = EXCLUDED.malware_families,
        vulnerabilities = EXCLUDED.vulnerabilities,
        campaigns = EXCLUDED.campaigns,
        indicators = EXCLUDED.indicators,
        attack_patterns = EXCLUDED.attack_patterns,
        labels = EXCLUDED.labels,
        external_references = EXCLUDED.external_references,
        opencti_modified_at = EXCLUDED.opencti_modified_at,
        last_sync_at = NOW(),
        updated_at = NOW()
      RETURNING *`,
      [
        opencti_id,
        standard_id,
        name,
        description,
        report_types,
        content,
        content_html,
        published,
        confidence,
        reliability,
        threat_actors,
        malware_families,
        vulnerabilities,
        campaigns,
        indicators,
        JSON.stringify(attack_patterns),
        labels,
        JSON.stringify(external_references),
        source,
        created_by,
        opencti_created_at,
        opencti_modified_at,
      ]
    );

    return result.rows[0];
  },

  /**
   * Get recent reports
   */
  async getRecent(options = {}) {
    const { limit = 50, daysBack = 90, minConfidence = 0 } = options;

    const result = await query(
      `SELECT *,
        EXTRACT(EPOCH FROM (NOW() - last_sync_at))/3600 as hours_since_sync,
        array_length(threat_actors, 1) as threat_actor_count,
        array_length(malware_families, 1) as malware_count,
        array_length(vulnerabilities, 1) as vulnerability_count
       FROM opencti_reports
       WHERE published > NOW() - INTERVAL '${daysBack} days'
         AND confidence >= $1
       ORDER BY published DESC
       LIMIT $2`,
      [minConfidence, limit]
    );

    return result.rows;
  },

  async needsRefresh(maxAgeHours = 24) {
    const result = await query(
      `SELECT COUNT(*) as count
       FROM opencti_reports
       WHERE last_sync_at IS NULL
          OR last_sync_at < NOW() - INTERVAL '${maxAgeHours} hours'`
    );

    return result.rows[0].count > 0 || (await this.getCount()) === 0;
  },

  async getCount() {
    const result = await query('SELECT COUNT(*) as count FROM opencti_reports');
    return parseInt(result.rows[0].count);
  },
};

// =====================================================
// RELATIONSHIPS OPERATIONS
// =====================================================

const relationshipOps = {
  /**
   * Upsert relationship from OpenCTI
   */
  async upsert(data) {
    const {
      opencti_id,
      standard_id,
      relationship_type,
      source_id,
      source_type,
      source_name,
      target_id,
      target_type,
      target_name,
      description,
      confidence = 50,
      start_time,
      stop_time,
      source = 'OpenCTI',
      created_by,
      opencti_created_at,
      opencti_modified_at,
    } = data;

    const result = await query(
      `INSERT INTO opencti_relationships (
        opencti_id, standard_id, relationship_type, source_id, source_type,
        source_name, target_id, target_type, target_name, description,
        confidence, start_time, stop_time, source, created_by,
        opencti_created_at, opencti_modified_at, last_sync_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, NOW()
      )
      ON CONFLICT (opencti_id) DO UPDATE SET
        relationship_type = EXCLUDED.relationship_type,
        source_name = EXCLUDED.source_name,
        target_name = EXCLUDED.target_name,
        description = EXCLUDED.description,
        confidence = EXCLUDED.confidence,
        start_time = EXCLUDED.start_time,
        stop_time = EXCLUDED.stop_time,
        opencti_modified_at = EXCLUDED.opencti_modified_at,
        last_sync_at = NOW(),
        updated_at = NOW()
      RETURNING *`,
      [
        opencti_id,
        standard_id,
        relationship_type,
        source_id,
        source_type,
        source_name,
        target_id,
        target_type,
        target_name,
        description,
        confidence,
        start_time,
        stop_time,
        source,
        created_by,
        opencti_created_at,
        opencti_modified_at,
      ]
    );

    return result.rows[0];
  },

  /**
   * Get relationships for an entity
   */
  async getForEntity(entityId, relationshipType = null) {
    let whereClause = 'WHERE (source_id = $1 OR target_id = $1)';
    const params = [entityId];

    if (relationshipType) {
      whereClause += ' AND relationship_type = $2';
      params.push(relationshipType);
    }

    const result = await query(
      `SELECT * FROM opencti_relationships
       ${whereClause}
       ORDER BY confidence DESC, opencti_modified_at DESC`,
      params
    );

    return result.rows;
  },

  async needsRefresh(maxAgeHours = 24) {
    const result = await query(
      `SELECT COUNT(*) as count
       FROM opencti_relationships
       WHERE last_sync_at IS NULL
          OR last_sync_at < NOW() - INTERVAL '${maxAgeHours} hours'`
    );

    return result.rows[0].count > 0;
  },

  async getCount() {
    const result = await query(
      'SELECT COUNT(*) as count FROM opencti_relationships'
    );
    return parseInt(result.rows[0].count);
  },
};

// =====================================================
// SYNC METADATA OPERATIONS
// =====================================================

const syncMetadataOps = {
  /**
   * Update sync status for entity type
   */
  async updateStatus(entityType, success, stats = {}) {
    const {
      duration_ms = null,
      entities_added = 0,
      entities_updated = 0,
      entities_failed = 0,
      error = null,
    } = stats;

    if (success) {
      await query(
        `UPDATE opencti_sync_metadata SET
          last_sync_at = NOW(),
          last_sync_status = 'success',
          last_sync_error = NULL,
          total_entities = total_entities + $2 + $3,
          entities_added = $2,
          entities_updated = $3,
          entities_failed = $4,
          next_sync_at = NOW() + (sync_interval_hours || ' hours')::interval,
          updated_at = NOW()
         WHERE entity_type = $1`,
        [entityType, entities_added, entities_updated, entities_failed]
      );
    } else {
      await query(
        `UPDATE opencti_sync_metadata SET
          last_sync_at = NOW(),
          last_sync_status = 'failed',
          last_sync_error = $2,
          entities_failed = entities_failed + $3,
          next_sync_at = NOW() + INTERVAL '1 hour', -- Retry in 1 hour
          updated_at = NOW()
         WHERE entity_type = $1`,
        [entityType, error, entities_failed]
      );
    }
  },

  /**
   * Get entities that need sync
   */
  async getNeedingSync() {
    const result = await query(
      `SELECT entity_type,
        last_sync_at,
        EXTRACT(EPOCH FROM (NOW() - last_sync_at))/3600 as hours_since_sync,
        sync_interval_hours
       FROM opencti_sync_metadata
       WHERE enabled = true
         AND (
           last_sync_at IS NULL
           OR next_sync_at IS NULL
           OR next_sync_at <= NOW()
         )
       ORDER BY
         CASE last_sync_status
           WHEN 'failed' THEN 1
           ELSE 2
         END,
         last_sync_at ASC NULLS FIRST`
    );

    return result.rows;
  },

  /**
   * Get sync status for all entities
   */
  async getAllStatus() {
    const result = await query(
      `SELECT
        entity_type,
        last_sync_at,
        last_sync_status,
        total_entities,
        entities_added,
        entities_updated,
        entities_failed,
        sync_interval_hours,
        next_sync_at,
        EXTRACT(EPOCH FROM (NOW() - last_sync_at))/3600 as hours_since_sync,
        enabled
       FROM opencti_sync_metadata
       ORDER BY entity_type`
    );

    return result.rows;
  },

  /**
   * Check if entity type needs refresh
   */
  async needsRefresh(entityType) {
    const result = await query(
      `SELECT
        last_sync_at IS NULL OR next_sync_at IS NULL OR next_sync_at <= NOW() as needs_refresh
       FROM opencti_sync_metadata
       WHERE entity_type = $1 AND enabled = true`,
      [entityType]
    );

    return result.rows[0]?.needs_refresh || true;
  },
};

// =====================================================
// BULK OPERATIONS
// =====================================================

const bulkOps = {
  /**
   * Bulk upsert threat actors
   */
  async upsertThreatActors(actors) {
    const results = [];
    for (const actor of actors) {
      try {
        const result = await threatActorOps.upsert(actor);
        results.push({ success: true, data: result });
      } catch (error) {
        results.push({ success: false, error: error.message, data: actor });
      }
    }

    const stats = {
      total: actors.length,
      success: results.filter((r) => r.success).length,
      failed: results.filter((r) => !r.success).length,
    };

    return { results, stats };
  },

  /**
   * Bulk upsert malware
   */
  async upsertMalware(malwareList) {
    const results = [];
    for (const malware of malwareList) {
      try {
        const result = await malwareOps.upsert(malware);
        results.push({ success: true, data: result });
      } catch (error) {
        results.push({ success: false, error: error.message, data: malware });
      }
    }

    const stats = {
      total: malwareList.length,
      success: results.filter((r) => r.success).length,
      failed: results.filter((r) => !r.success).length,
    };

    return { results, stats };
  },

  /**
   * Bulk upsert indicators
   */
  async upsertIndicators(indicators) {
    const results = [];
    for (const indicator of indicators) {
      try {
        const result = await indicatorOps.upsert(indicator);
        results.push({ success: true, data: result });
      } catch (error) {
        results.push({
          success: false,
          error: error.message,
          data: indicator,
        });
      }
    }

    const stats = {
      total: indicators.length,
      success: results.filter((r) => r.success).length,
      failed: results.filter((r) => !r.success).length,
    };

    return { results, stats };
  },
};

module.exports = {
  threatActorOps,
  malwareOps,
  indicatorOps,
  reportOps,
  relationshipOps,
  syncMetadataOps,
  bulkOps,
};
