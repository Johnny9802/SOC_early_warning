const axios = require('axios');
const config = require('../config/config');
const logger = require('../utils/logger');


class OpenCTIService {
  constructor() {
    this.baseUrl = config.apis.openCTI.url;
    this.token = config.apis.openCTI.token;
  }

  isConfigured() {
    return !!(this.baseUrl && this.token && this.token !== 'your_opencti_token_here');
  }

  /**
   * Validate timestamp to filter out corrupted data
   * @param {string} timestamp - ISO 8601 timestamp
   * @returns {boolean} - True if valid and reasonable
   */
  isValidTimestamp(timestamp) {
    if (!timestamp) return false;

    const date = new Date(timestamp);

    // Check if date is valid
    if (isNaN(date.getTime())) return false;

    // Reasonable bounds: between 2000 and 2100
    const year = date.getFullYear();
    if (year < 2000 || year > 2100) {
      logger.warn(`⚠️ OpenCTI: Rejecting corrupted timestamp with year ${year}: ${timestamp}`);
      return false;
    }

    return true;
  }

  /**
   * Sanitize threat actor data from OpenCTI
   * @param {Object} actor - Raw actor data from OpenCTI
   * @returns {Object|null} - Sanitized actor or null if data quality too low
   */
  sanitizeThreatActor(actor) {
    // Clean up corrupted timestamps by setting them to null
    // Don't reject actors just because of bad timestamps - the names and aliases are still valuable
    if (actor.last_seen && !this.isValidTimestamp(actor.last_seen)) {
      logger.warn(`⚠️ OpenCTI: Sanitizing corrupted last_seen for ${actor.name} (year ${new Date(actor.last_seen).getFullYear()})`);
      actor.last_seen = null;
    }

    if (actor.first_seen && !this.isValidTimestamp(actor.first_seen)) {
      logger.warn(`⚠️ OpenCTI: Sanitizing corrupted first_seen for ${actor.name} (year ${new Date(actor.first_seen).getFullYear()})`);
      actor.first_seen = null;
    }

    if (actor.created && !this.isValidTimestamp(actor.created)) {
      actor.created = null;
    }

    if (actor.modified && !this.isValidTimestamp(actor.modified)) {
      actor.modified = null;
    }

    // Actor is usable even with sanitized timestamps
    return actor;
  }

  /**
   * Get threat actors with targeting relationship data
   * @param {number} limit - Maximum number of actors to fetch
   * @returns {Promise<Array>} Threat actors with targeting information
   */
  async getThreatActors(limit = 50) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ OpenCTI not configured - threat actor data unavailable');
      return [];
    }

    try {
      const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 50, 1), 200);

      // FIXED: OpenCTI 6.3.8+ GraphQL query with stixCoreRelationships
      // The 'targets' field was removed, now we use stixCoreRelationships
      const query = `
        query GetIntrusionSetsWithTargeting($limit: Int!) {
          intrusionSets(first: $limit, orderBy: created, orderMode: desc) {
            edges {
              node {
                id
                standard_id
                name
                description
                aliases
                first_seen
                last_seen
                goals
                resource_level
                primary_motivation
                secondary_motivations
                created
                modified
                createdBy {
                  name
                }
                # FIXED: Use stixCoreRelationships instead of targets with unique aliases
                targetRelationships: stixCoreRelationships(
                  relationship_type: "targets"
                  toTypes: ["Location", "Identity", "Country", "Sector"]
                ) {
                  edges {
                    node {
                      to {
                        ... on Location {
                          id
                          entity_type
                          name
                          locationCountries: stixCoreRelationships(
                            relationship_type: "located-at"
                            toTypes: ["Country"]
                          ) {
                            edges {
                              node {
                                to {
                                  ... on Country {
                                    id
                                    name
                                  }
                                }
                              }
                            }
                          }
                        }
                        ... on Identity {
                          id
                          entity_type
                          name
                          identity_class
                          identitySectors: stixCoreRelationships(
                            relationship_type: "has"
                            toTypes: ["Sector"]
                          ) {
                            edges {
                              node {
                                to {
                                  ... on Sector {
                                    id
                                    name
                                  }
                                }
                              }
                            }
                          }
                        }
                        ... on Country {
                          id
                          name
                          x_opencti_aliases
                        }
                        ... on Sector {
                          id
                          name
                        }
                      }
                    }
                  }
                }
                # FIXED: Use stixCoreRelationships for origin location with unique alias
                originLocations: stixCoreRelationships(
                  relationship_type: "located-at"
                  toTypes: ["Location", "Country"]
                ) {
                  edges {
                    node {
                      to {
                        ... on Location {
                          id
                          name
                          originCountries: stixCoreRelationships(
                            relationship_type: "located-at"
                            toTypes: ["Country"]
                          ) {
                            edges {
                              node {
                                to {
                                  ... on Country {
                                    id
                                    name
                                  }
                                }
                              }
                            }
                          }
                        }
                        ... on Country {
                          id
                          name
                          x_opencti_aliases
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      `;

      const response = await axios.post(
        `${this.baseUrl}/graphql`,
        { query, variables: { limit: sanitizedLimit } },
        {
          headers: {
            'Authorization': `Bearer ${this.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      if (response.data.errors) {
        logger.error('OpenCTI GraphQL errors:', response.data.errors);
        return [];
      }

      const rawActors = response.data.data?.intrusionSets?.edges?.map(edge => {
        const node = edge.node;

        // Extract targeted countries from relationships
        const targetedCountries = this.extractTargetedCountries(node);

        // Extract origin country from location relationships
        const originCountry = this.extractOriginCountry(node);

        // Extract targeted sectors/industries
        const targetedSectors = this.extractTargetedSectors(node);

        return {
          id: node.id,
          name: node.name,
          description: node.description || 'No description available',
          aliases: node.aliases || [],
          sophistication: 'unknown', // Not available in IntrusionSet schema
          resource_level: node.resource_level || 'unknown',
          primary_motivation: node.primary_motivation || 'unknown',
          goals: node.goals || [],
          first_seen: node.first_seen,
          last_seen: node.last_seen,
          created: node.created,
          modified: node.modified,
          source: node.createdBy?.name || 'OpenCTI',

          // ENHANCED FIELDS: Targeting information
          country: originCountry,
          origin_country: originCountry,
          targeted_countries: targetedCountries,
          targeted_sectors: targetedSectors,
          has_targeting_data: targetedCountries.length > 0 || targetedSectors.length > 0
        };
      }) || [];

      // Sanitize timestamps but keep all actors
      const actors = rawActors
        .map(actor => this.sanitizeThreatActor(actor))
        .filter(actor => actor !== null);

      const rejectedCount = rawActors.length - actors.length;
      if (rejectedCount > 0) {
        logger.warn(`⚠️ OpenCTI: Rejected ${rejectedCount} threat actors due to data quality issues`);
      }

      const actorsWithTargeting = actors.filter(a => a.has_targeting_data).length;
      logger.info(`✅ OpenCTI: Loaded ${actors.length} valid threat actors (${actorsWithTargeting} with targeting data, ${rejectedCount} rejected)`);

      return actors;
    } catch (error) {
      logger.error('OpenCTI threat actors error:', error.message);
      if (error.response) {
        logger.error('OpenCTI response status:', error.response.status);
        logger.error('OpenCTI response data:', JSON.stringify(error.response.data, null, 2));
      }
      return [];
    }
  }

  /**
   * FIXED: Extract targeted countries from targetRelationships
   * @param {Object} node - Threat actor node from GraphQL
   * @returns {Array<string>} Array of country codes/names
   */
  extractTargetedCountries(node) {
    const countries = new Set();

    // FIXED: Use targetRelationships alias
    if (!node.targetRelationships?.edges) return [];

    node.targetRelationships.edges.forEach(edge => {
      const target = edge.node?.to;

      if (!target) return;

      // Handle Location entities - use nested locationCountries alias
      if (target.entity_type === 'Location') {
        if (target.locationCountries?.edges) {
          target.locationCountries.edges.forEach(locEdge => {
            const country = locEdge.node?.to;
            if (country && country.name) {
              countries.add(country.name);
            }
          });
        } else if (target.name) {
          countries.add(target.name);
        }
      }

      // Handle Country entities directly
      if (target.entity_type === 'Country' && target.name) {
        countries.add(target.name);
        // Add aliases if available
        if (target.x_opencti_aliases && Array.isArray(target.x_opencti_aliases)) {
          target.x_opencti_aliases.forEach(alias => countries.add(alias));
        }
      }

      // Handle Identity entities (organizations in specific countries)
      if (target.entity_type === 'Identity') {
        // Note: Identities don't always have country data
        // This would require additional relationship traversal
      }
    });

    return Array.from(countries).filter(Boolean);
  }

  /**
   * FIXED: Extract origin country from originLocations
   * @param {Object} node - Threat actor node from GraphQL
   * @returns {string|null} Country code/name or null
   */
  extractOriginCountry(node) {
    // FIXED: Use originLocations
    if (!node.originLocations?.edges || node.originLocations.edges.length === 0) {
      return null;
    }

    // Take the first location as origin country
    const firstLocation = node.originLocations.edges[0]?.node?.to;

    if (!firstLocation) return null;

    // For Location entities, check nested country relationships using originCountries alias
    if (firstLocation.entity_type === 'Location' && firstLocation.originCountries?.edges) {
      const countryEdge = firstLocation.originCountries.edges[0];
      if (countryEdge?.node?.to?.name) {
        return countryEdge.node.to.name;
      }
    }

    // For Country entities, use name directly
    if (firstLocation.name) {
      return firstLocation.name;
    }

    return null;
  }

  /**
   * FIXED: Extract targeted sectors from targetRelationships
   * @param {Object} node - Threat actor node from GraphQL
   * @returns {Array<string>} Array of sector names
   */
  extractTargetedSectors(node) {
    const sectors = new Set();

    // FIXED: Use targetRelationships alias
    if (!node.targetRelationships?.edges) return [];

    node.targetRelationships.edges.forEach(edge => {
      const target = edge.node?.to;

      if (!target) return;

      // Handle Sector entities
      if (target.entity_type === 'Sector' && target.name) {
        sectors.add(target.name);
      }

      // Handle Identity entities with sector information via nested relationships using identitySectors alias
      if (target.entity_type === 'Identity' && target.identitySectors?.edges) {
        target.identitySectors.edges.forEach(sectorEdge => {
          const sector = sectorEdge.node?.to;
          if (sector && sector.entity_type === 'Sector' && sector.name) {
            sectors.add(sector.name);
          }
        });
      }
    });

    return Array.from(sectors).filter(Boolean);
  }

  /**
   * Get threat actors targeting a specific country
   * @param {string} targetCountry - Country code or name
   * @param {number} limit - Maximum number of actors
   * @returns {Promise<Array>} Filtered threat actors
   */
  async getThreatActorsTargetingCountry(targetCountry, limit = 50) {
    const allActors = await this.getThreatActors(limit * 2); // Fetch more to account for filtering

    if (!targetCountry) {
      return allActors;
    }

    const normalizedTarget = targetCountry.toLowerCase();

    const filtered = allActors.filter(actor => {
      if (!actor.targeted_countries || actor.targeted_countries.length === 0) {
        return false;
      }

      return actor.targeted_countries.some(country =>
        country.toLowerCase().includes(normalizedTarget) ||
        normalizedTarget.includes(country.toLowerCase())
      );
    });

    logger.info(`✅ Filtered ${filtered.length}/${allActors.length} threat actors targeting ${targetCountry}`);

    return filtered.slice(0, limit);
  }

  async getMalware(limit = 50) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ OpenCTI not configured - malware data unavailable');
      return [];
    }

    try {
      const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 50, 1), 200);

      // OpenCTI 6.1.0 compatible query - x_opencti_aliases rimosso (deprecato)
      const query = `
        query Malware($limit: Int!) {
          malwares(first: $limit) {
            edges {
              node {
                id
                name
                description
                aliases
                malware_types
                is_family
                first_seen
                last_seen
                architecture_execution_envs
                implementation_languages
                capabilities
              }
            }
          }
        }
      `;

      const response = await axios.post(
        `${this.baseUrl}/graphql`,
        { query, variables: { limit: sanitizedLimit } },
        {
          headers: {
            'Authorization': `Bearer ${this.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 10000
        }
      );

      if (response.data.errors) {
        logger.error('OpenCTI GraphQL errors:', response.data.errors);
        return [];
      }

      const malware = response.data.data?.malwares?.edges?.map(edge => ({
        ...edge.node,
        aliases: edge.node.aliases || []
      })) || [];

      logger.info(`✅ OpenCTI: Loaded ${malware.length} malware families`);
      return malware;
    } catch (error) {
      logger.error('OpenCTI malware error:', error.message);
      if (error.response) {
        logger.error('OpenCTI response status:', error.response.status);
        logger.error('OpenCTI response data:', JSON.stringify(error.response.data, null, 2));
      }
      return [];
    }
  }

  /**
   * Get vulnerabilities (CVEs) from OpenCTI
   * OpenCTI 6.3.8 uses CVSS v3 field names with x_opencti_cvss_ prefix
   */
  async getVulnerabilities(limit = 50) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ OpenCTI not configured - vulnerability data unavailable');
      logger.warn(`   OPENCTI_URL: ${this.baseUrl || 'NOT SET'}`);
      logger.warn(`   OPENCTI_TOKEN: ${this.token ? 'SET (hidden)' : 'NOT SET'}`);
      return [];
    }

    try {
      const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 50, 1), 200);

      logger.info(`🔍 [OpenCTI] Querying vulnerabilities (limit: ${sanitizedLimit})...`);
      logger.info(`   URL: ${this.baseUrl}/graphql`);

      // FIXED: Updated for OpenCTI 6.3.8 with APT group relationships
      const query = `
        query GetVulnerabilities($limit: Int!) {
          vulnerabilities(first: $limit, orderBy: created, orderMode: desc) {
            edges {
              node {
                id
                standard_id
                name
                description
                x_opencti_cvss_base_score
                x_opencti_cvss_base_severity
                x_opencti_cvss_attack_vector
                x_opencti_cvss_integrity_impact
                x_opencti_cvss_availability_impact
                created
                modified
                createdBy {
                  name
                }
                # ENHANCED: Get APT groups that exploit this CVE
                exploitedBy: stixCoreRelationships(
                  relationship_type: "exploits"
                  fromTypes: ["Intrusion-Set", "Threat-Actor"]
                ) {
                  edges {
                    node {
                      from {
                        ... on IntrusionSet {
                          id
                          name
                          aliases
                        }
                        ... on ThreatActor {
                          id
                          name
                          aliases
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      `;

      const response = await axios.post(
        `${this.baseUrl}/graphql`,
        { query, variables: { limit: sanitizedLimit } },
        {
          headers: {
            'Authorization': `Bearer ${this.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      // ENHANCED: Detailed error logging
      if (response.data.errors) {
        logger.error('❌ [OpenCTI] GraphQL query returned errors:');
        response.data.errors.forEach((err, idx) => {
          logger.error(`   Error ${idx + 1}: ${err.message}`);
          if (err.extensions) {
            logger.error(`   Extensions:`, JSON.stringify(err.extensions, null, 2));
          }
        });
        return [];
      }

      const vulnerabilities = response.data.data?.vulnerabilities?.edges?.map(edge => {
        const node = edge.node;
        const cvssScore = node.x_opencti_cvss_base_score || 0;
        const severity = this.normalizeSeverity(node.x_opencti_cvss_base_severity, cvssScore);

        // ENHANCED: Extract APT groups that exploit this CVE
        const aptGroups = [];
        if (node.exploitedBy?.edges) {
          node.exploitedBy.edges.forEach(rel => {
            const actor = rel.node?.from;
            if (actor && actor.name) {
              aptGroups.push({
                name: actor.name,
                aliases: actor.aliases || []
              });
            }
          });
        }

        return {
          id: node.name || node.id, // CVE ID like CVE-2024-1234
          cve_id: node.name || node.id,
          opencti_id: node.id,
          standard_id: node.standard_id,
          name: node.name,
          description: node.description || 'No description available',
          cvss_score: cvssScore,
          severity: severity,
          base_severity: node.x_opencti_cvss_base_severity,
          attack_vector: node.x_opencti_cvss_attack_vector,
          integrity_impact: node.x_opencti_cvss_integrity_impact,
          availability_impact: node.x_opencti_cvss_availability_impact,
          status: this.determineStatus(cvssScore, severity),
          impact: this.calculateImpact(node),
          created: node.created,
          modified: node.modified,
          published: node.created,
          source: node.createdBy?.name || 'OpenCTI',
          vulnerable_products: [], // Would need additional query for relationships
          references: [],
          // ENHANCED: APT groups exploiting this CVE
          apt_groups: aptGroups.map(g => g.name),
          apt_details: aptGroups
        };
      }) || [];

      // ENHANCED: Diagnostic logging for empty results
      if (vulnerabilities.length === 0) {
        logger.warn('⚠️ [OpenCTI] Query succeeded but returned 0 vulnerabilities');
        logger.warn('   This indicates the OpenCTI database has no CVE data imported.');
        logger.warn('   DIAGNOSIS:');
        logger.warn('   1. OpenCTI GraphQL API is responding correctly ✅');
        logger.warn('   2. Authentication is working ✅');
        logger.warn('   3. BUT: No vulnerabilities exist in the database ❌');
        logger.warn('');
        logger.warn('   SOLUTIONS:');
        logger.warn('   1. Import CVE data via OpenCTI connectors');
        logger.warn('   2. Configure NVD CVE connector in OpenCTI settings');
        logger.warn('   3. Enable CVE import feeds in OpenCTI Data > Connectors');
        logger.warn('   4. Wait for connector synchronization (may take hours)');
        logger.warn('');
        logger.warn('   WORKAROUND: Use other CVE sources (NVD, CIRCL, Database)');
      } else {
        logger.info(`✅ [OpenCTI] Successfully loaded ${vulnerabilities.length} vulnerabilities`);
      }

      return vulnerabilities;
    } catch (error) {
      logger.error('❌ [OpenCTI] Vulnerability query failed:', error.message);

      // ENHANCED: Detailed error diagnostics
      if (error.response) {
        logger.error(`   HTTP Status: ${error.response.status}`);
        logger.error(`   Response Headers:`, JSON.stringify(error.response.headers, null, 2));

        if (error.response.status === 401) {
          logger.error('   ⚠️  AUTHENTICATION FAILED - Token may be invalid or expired');
          logger.error('   → Regenerate token in OpenCTI: Profile → Settings → API Access');
        } else if (error.response.status === 403) {
          logger.error('   ⚠️  AUTHORIZATION FAILED - Token lacks required permissions');
          logger.error('   → Ensure token has "Access knowledge" permission');
        } else if (error.response.status === 404) {
          logger.error('   ⚠️  GraphQL endpoint not found - Check OPENCTI_URL');
          logger.error(`   → Current URL: ${this.baseUrl}`);
        } else if (error.response.status >= 500) {
          logger.error('   ⚠️  OpenCTI server error - Check OpenCTI logs');
        }

        if (error.response.data) {
          logger.error('   Response Data:', JSON.stringify(error.response.data, null, 2));
        }
      } else if (error.code === 'ECONNREFUSED') {
        logger.error('   ⚠️  CONNECTION REFUSED - OpenCTI is not running');
        logger.error(`   → Check if OpenCTI is accessible at: ${this.baseUrl}`);
        logger.error('   → Start OpenCTI: docker-compose up -d opencti');
      } else if (error.code === 'ETIMEDOUT') {
        logger.error('   ⚠️  REQUEST TIMEOUT - OpenCTI is slow or unresponsive');
        logger.error('   → Increase timeout or check OpenCTI performance');
      }

      return [];
    }
  }

  /**
   * Get a specific CVE by ID from OpenCTI
   */
  async getCVEById(cveId) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ OpenCTI not configured - CVE lookup unavailable');
      return null;
    }

    try {
      // FIXED: Updated field names for OpenCTI 6.3.8
      const query = `
        query GetVulnerabilityByName($name: String!) {
          vulnerabilities(filters: {mode: and, filters: [{key: "name", values: [$name]}], filterGroups: []}) {
            edges {
              node {
                id
                standard_id
                name
                description
                x_opencti_cvss_base_score
                x_opencti_cvss_base_severity
                x_opencti_cvss_attack_vector
                x_opencti_cvss_integrity_impact
                x_opencti_cvss_availability_impact
                created
                modified
                createdBy {
                  name
                }
              }
            }
          }
        }
      `;

      const response = await axios.post(
        `${this.baseUrl}/graphql`,
        { query, variables: { name: cveId } },
        {
          headers: {
            'Authorization': `Bearer ${this.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 10000
        }
      );

      if (response.data.errors) {
        logger.error('OpenCTI GraphQL errors:', response.data.errors);
        return null;
      }

      const edges = response.data.data?.vulnerabilities?.edges;
      if (!edges || edges.length === 0) {
        return null;
      }

      const node = edges[0].node;
      const cvssScore = node.x_opencti_cvss_base_score || 0;
      const severity = this.normalizeSeverity(node.x_opencti_cvss_base_severity, cvssScore);

      return {
        id: node.name || node.id,
        cve_id: node.name || node.id,
        opencti_id: node.id,
        standard_id: node.standard_id,
        name: node.name,
        description: node.description || 'No description available',
        cvss_score: cvssScore,
        severity: severity,
        base_severity: node.x_opencti_cvss_base_severity,
        attack_vector: node.x_opencti_cvss_attack_vector,
        integrity_impact: node.x_opencti_cvss_integrity_impact,
        availability_impact: node.x_opencti_cvss_availability_impact,
        status: this.determineStatus(cvssScore, severity),
        impact: this.calculateImpact(node),
        created: node.created,
        modified: node.modified,
        published: node.created,
        source: node.createdBy?.name || 'OpenCTI'
      };
    } catch (error) {
      logger.error(`OpenCTI CVE ${cveId} error:`, error.message);
      return null;
    }
  }

  /**
   * Normalize severity from OpenCTI format
   */
  normalizeSeverity(severityString, cvssScore) {
    if (severityString) {
      const normalized = severityString.toLowerCase();
      if (['critical', 'high', 'medium', 'low'].includes(normalized)) {
        return normalized;
      }
    }

    // Calculate from CVSS score
    const score = parseFloat(cvssScore);
    if (!isFinite(score)) return 'unknown';
    if (score >= 9.0) return 'critical';
    if (score >= 7.0) return 'high';
    if (score >= 4.0) return 'medium';
    if (score > 0) return 'low';
    return 'none';
  }

  /**
   * Determine CVE status based on score and severity
   */
  determineStatus(cvssScore, severity) {
    const score = parseFloat(cvssScore);
    if (score >= 9.0) return 'Critical - Immediate Action Required';
    if (score >= 7.0) return 'Active - High Priority';
    if (score >= 4.0) return 'Monitoring Required';
    return 'Low Priority';
  }

  /**
   * Calculate impact description
   */
  calculateImpact(node) {
    const impacts = [];
    if (node.x_opencti_cvss_integrity_impact) {
      impacts.push(`Integrity: ${node.x_opencti_cvss_integrity_impact}`);
    }
    if (node.x_opencti_cvss_availability_impact) {
      impacts.push(`Availability: ${node.x_opencti_cvss_availability_impact}`);
    }
    if (node.x_opencti_cvss_attack_vector) {
      impacts.push(`Vector: ${node.x_opencti_cvss_attack_vector}`);
    }
    return impacts.length > 0 ? impacts.join(' | ') : 'Impact data not available';
  }


  /**
   * Get indicators from OpenCTI
   */
  async getIndicators(limit = 50) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ OpenCTI not configured - indicator data unavailable');
      return [];
    }

    try {
      const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 50, 1), 200);

      const query = `
        query GetIndicators($limit: Int!) {
          indicators(first: $limit, orderBy: created, orderMode: desc) {
            edges {
              node {
                id
                standard_id
                name
                description
                pattern
                pattern_type
                indicator_types
                valid_from
                valid_until
                x_opencti_score
                x_opencti_detection
                created
                modified
                createdBy {
                  name
                }
              }
            }
          }
        }
      `;

      const response = await axios.post(
        `${this.baseUrl}/graphql`,
        { query, variables: { limit: sanitizedLimit } },
        {
          headers: {
            'Authorization': `Bearer ${this.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      if (response.data.errors) {
        logger.error('OpenCTI GraphQL errors:', response.data.errors);
        return [];
      }

      const indicators = response.data.data?.indicators?.edges?.map(edge => ({
        opencti_id: edge.node.id,
        standard_id: edge.node.standard_id,
        name: edge.node.name,
        description: edge.node.description,
        pattern: edge.node.pattern,
        pattern_type: edge.node.pattern_type,
        indicator_types: edge.node.indicator_types || [],
        valid_from: edge.node.valid_from,
        valid_until: edge.node.valid_until,
        confidence: edge.node.x_opencti_score || 50,
        detection_enabled: edge.node.x_opencti_detection || false,
        opencti_created_at: edge.node.created,
        opencti_modified_at: edge.node.modified,
        created_by: edge.node.createdBy?.name || 'OpenCTI'
      })) || [];

      logger.info(`✅ OpenCTI: Loaded ${indicators.length} indicators`);
      return indicators;
    } catch (error) {
      logger.error('OpenCTI indicators error:', error.message);
      if (error.response) {
        logger.error('OpenCTI response status:', error.response.status);
      }
      return [];
    }
  }

  /**
   * Get reports from OpenCTI
   */
  async getReports(limit = 50) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ OpenCTI not configured - report data unavailable');
      return [];
    }

    try {
      const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 50, 1), 200);

      const query = `
        query GetReports($limit: Int!) {
          reports(first: $limit, orderBy: published, orderMode: desc) {
            edges {
              node {
                id
                standard_id
                name
                description
                report_types
                published
                confidence
                created
                modified
                createdBy {
                  name
                }
              }
            }
          }
        }
      `;

      const response = await axios.post(
        `${this.baseUrl}/graphql`,
        { query, variables: { limit: sanitizedLimit } },
        {
          headers: {
            'Authorization': `Bearer ${this.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      if (response.data.errors) {
        logger.error('OpenCTI GraphQL errors:', response.data.errors);
        return [];
      }

      const reports = response.data.data?.reports?.edges?.map(edge => ({
        opencti_id: edge.node.id,
        standard_id: edge.node.standard_id,
        name: edge.node.name,
        description: edge.node.description,
        report_types: edge.node.report_types || [],
        published: edge.node.published,
        confidence: edge.node.confidence || 50,
        opencti_created_at: edge.node.created,
        opencti_modified_at: edge.node.modified,
        created_by: edge.node.createdBy?.name || 'OpenCTI'
      })) || [];

      logger.info(`✅ OpenCTI: Loaded ${reports.length} reports`);
      return reports;
    } catch (error) {
      logger.error('OpenCTI reports error:', error.message);
      if (error.response) {
        logger.error('OpenCTI response status:', error.response.status);
      }
      return [];
    }
  }

  /**
   * Get relationships from OpenCTI
   */
  async getRelationships(limit = 50) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ OpenCTI not configured - relationship data unavailable');
      return [];
    }

    try {
      const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 50, 1), 200);

      const query = `
        query GetRelationships($limit: Int!) {
          stixCoreRelationships(first: $limit, orderBy: created, orderMode: desc) {
            edges {
              node {
                id
                standard_id
                relationship_type
                description
                start_time
                stop_time
                confidence
                created
                modified
                from {
                  ... on BasicObject {
                    id
                    entity_type
                  }
                  ... on StixCoreObject {
                    representative {
                      main
                    }
                  }
                }
                to {
                  ... on BasicObject {
                    id
                    entity_type
                  }
                  ... on StixCoreObject {
                    representative {
                      main
                    }
                  }
                }
                createdBy {
                  name
                }
              }
            }
          }
        }
      `;

      const response = await axios.post(
        `${this.baseUrl}/graphql`,
        { query, variables: { limit: sanitizedLimit } },
        {
          headers: {
            'Authorization': `Bearer ${this.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      if (response.data.errors) {
        logger.error('OpenCTI GraphQL errors:', response.data.errors);
        return [];
      }

      const relationships = response.data.data?.stixCoreRelationships?.edges?.map(edge => ({
        opencti_id: edge.node.id,
        standard_id: edge.node.standard_id,
        relationship_type: edge.node.relationship_type,
        description: edge.node.description,
        source_id: edge.node.from?.id,
        source_type: edge.node.from?.entity_type,
        source_name: edge.node.from?.representative?.main || 'Unknown',
        target_id: edge.node.to?.id,
        target_type: edge.node.to?.entity_type,
        target_name: edge.node.to?.representative?.main || 'Unknown',
        confidence: edge.node.confidence || 50,
        start_time: edge.node.start_time,
        stop_time: edge.node.stop_time,
        opencti_created_at: edge.node.created,
        opencti_modified_at: edge.node.modified,
        created_by: edge.node.createdBy?.name || 'OpenCTI'
      })) || [];

      logger.info(`✅ OpenCTI: Loaded ${relationships.length} relationships`);
      return relationships;
    } catch (error) {
      logger.error('OpenCTI relationships error:', error.message);
      if (error.response) {
        logger.error('OpenCTI response status:', error.response.status);
      }
      return [];
    }
  }

  /**
   * Get attack patterns (MITRE ATT&CK) from OpenCTI
   * FIXED: killChainPhases is not an edges structure in OpenCTI 6.3.8
   */
  async getAttackPatterns(limit = 50) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ OpenCTI not configured - attack pattern data unavailable');
      return [];
    }

    try {
      const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 50, 1), 200);

      const query = `
        query GetAttackPatterns($limit: Int!) {
          attackPatterns(first: $limit, orderBy: name, orderMode: asc) {
            edges {
              node {
                id
                standard_id
                name
                description
                x_mitre_id
                x_mitre_platforms
                x_mitre_detection
                created
                modified
                createdBy {
                  name
                }
              }
            }
          }
        }
      `;

      const response = await axios.post(
        `${this.baseUrl}/graphql`,
        { query, variables: { limit: sanitizedLimit } },
        {
          headers: {
            'Authorization': `Bearer ${this.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      if (response.data.errors) {
        logger.error('OpenCTI GraphQL errors:', response.data.errors);
        return [];
      }

      const patterns = response.data.data?.attackPatterns?.edges?.map(edge => ({
        opencti_id: edge.node.id,
        standard_id: edge.node.standard_id,
        name: edge.node.name,
        description: edge.node.description,
        mitre_id: edge.node.x_mitre_id,
        platforms: edge.node.x_mitre_platforms || [],
        detection_methods: edge.node.x_mitre_detection,
        kill_chain_phases: [], // Would need separate query for kill chain phases
        opencti_created_at: edge.node.created,
        opencti_modified_at: edge.node.modified,
        created_by: edge.node.createdBy?.name || 'OpenCTI'
      })) || [];

      logger.info(`✅ OpenCTI: Loaded ${patterns.length} attack patterns`);
      return patterns;
    } catch (error) {
      logger.error('OpenCTI attack patterns error:', error.message);
      if (error.response) {
        logger.error('OpenCTI response status:', error.response.status);
      }
      return [];
    }
  }

  // Alias method for getVulnerabilities
  async getCVEs(limit = 50) {
    return this.getVulnerabilities(limit);
  }

  // Alias method for getMalware
  async getMalwareFamilies(limit = 50) {
    return this.getMalware(limit);
  }

  /**
   * Get campaigns with their associated attack techniques (MITRE ATT&CK)
   * This is the GraphQL query for campaigns + techniques you requested!
   * @param {number} limit - Maximum number of campaigns
   * @returns {Promise<Array>} Campaigns with techniques
   */
  async getCampaignsWithTechniques(limit = 50) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ OpenCTI not configured - campaigns data unavailable');
      return [];
    }

    try {
      const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 50, 1), 200);

      // GraphQL query to get campaigns with their relationships to attack patterns
      const query = `
        query GetCampaignsWithTechniques($limit: Int!) {
          campaigns(first: $limit, orderBy: created, orderMode: desc) {
            edges {
              node {
                id
                standard_id
                name
                description
                aliases
                first_seen
                last_seen
                objective
                created
                modified
                confidence
                createdBy {
                  name
                }
                objectLabel {
                  value
                  color
                }
                attackPatterns {
                  edges {
                    node {
                      id
                      name
                      description
                      x_mitre_id
                      x_mitre_platforms
                      killChainPhases {
                        kill_chain_name
                        phase_name
                      }
                    }
                  }
                }
                intrusionSets {
                  edges {
                    node {
                      id
                      name
                      aliases
                      resource_level
                      primary_motivation
                    }
                  }
                }
                tools {
                  edges {
                    node {
                      id
                      name
                      description
                    }
                  }
                }
                malware {
                  edges {
                    node {
                      id
                      name
                      description
                      malware_types
                    }
                  }
                }
                vulnerabilities {
                  edges {
                    node {
                      id
                      name
                      description
                      x_opencti_cvss_base_score
                      x_opencti_cvss_base_severity
                      created
                      modified
                    }
                  }
                }
              }
            }
          }
        }
      `;

      logger.info('[OpenCTI] Fetching campaigns with techniques via GraphQL...');

      const response = await axios.post(
        `${this.baseUrl}/graphql`,
        { query, variables: { limit: sanitizedLimit } },
        {
          headers: {
            'Authorization': `Bearer ${this.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 30000 // Longer timeout for complex query
        }
      );

      if (response.data.errors) {
        logger.error('OpenCTI GraphQL errors:', response.data.errors);
        return [];
      }

      const campaigns = response.data.data?.campaigns?.edges?.map(edge => {
        const node = edge.node;

        return {
          // Basic campaign info
          id: node.id,
          standard_id: node.standard_id,
          name: node.name,
          description: node.description || 'No description available',
          aliases: node.aliases || [],
          objective: node.objective || 'Unknown objective',

          // Temporal info
          first_seen: node.first_seen,
          last_seen: node.last_seen,
          created: node.created,
          modified: node.modified,

          // Confidence & labels
          confidence: node.confidence || 50,
          labels: node.objectLabel?.map(label => ({
            value: label.value,
            color: label.color
          })) || [],

          // Attribution
          created_by: node.createdBy?.name || 'OpenCTI',

          // ASSOCIATED THREAT ACTORS
          threat_actors: node.intrusionSets?.edges?.map(e => ({
            id: e.node.id,
            name: e.node.name,
            aliases: e.node.aliases || [],
            resource_level: e.node.resource_level,
            motivation: e.node.primary_motivation
          })) || [],

          // ASSOCIATED ATTACK TECHNIQUES (MITRE ATT&CK)
          techniques: node.attackPatterns?.edges?.map(e => ({
            id: e.node.id,
            name: e.node.name,
            description: e.node.description,
            mitre_id: e.node.x_mitre_id,
            platforms: e.node.x_mitre_platforms || [],
            kill_chain_phases: e.node.killChainPhases?.map(kc => ({
              kill_chain: kc.kill_chain_name,
              phase: kc.phase_name
            })) || []
          })) || [],

          // ASSOCIATED TOOLS
          tools: node.tools?.edges?.map(e => ({
            id: e.node.id,
            name: e.node.name,
            description: e.node.description
          })) || [],

          // ASSOCIATED MALWARE
          malware: node.malware?.edges?.map(e => ({
            id: e.node.id,
            name: e.node.name,
            description: e.node.description,
            types: e.node.malware_types || []
          })) || [],

          // ASSOCIATED VULNERABILITIES (CVEs)
          vulnerabilities: node.vulnerabilities?.edges?.map(e => {
            // Extract CVE ID from name field (format: "CVE-2024-12345")
            const cveId = e.node.name?.match(/CVE-\d{4}-\d+/i)?.[0] || e.node.name;
            return {
              id: e.node.id,
              cve_id: cveId,
              name: e.node.name,
              description: e.node.description,
              cvss_score: e.node.x_opencti_cvss_base_score,
              severity: e.node.x_opencti_cvss_base_severity,
              created: e.node.created,
              modified: e.node.modified,
              // Generate CVE links
              nist_url: cveId.match(/CVE-\d{4}-\d+/i) ? `https://nvd.nist.gov/vuln/detail/${cveId}` : null,
              mitre_url: cveId.match(/CVE-\d{4}-\d+/i) ? `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cveId}` : null
            };
          }) || [],

          // Source
          source: 'OpenCTI'
        };
      }) || [];

      logger.info(`✅ OpenCTI: Loaded ${campaigns.length} campaigns with techniques`);
      campaigns.forEach(campaign => {
        logger.info(`   - ${campaign.name}: ${campaign.techniques.length} techniques, ${campaign.threat_actors.length} actors, ${campaign.tools.length} tools`);
      });

      return campaigns;
    } catch (error) {
      logger.error('OpenCTI campaigns with techniques error:', error.message);
      if (error.response) {
        logger.error('OpenCTI response status:', error.response.status);
        logger.error('OpenCTI response data:', JSON.stringify(error.response.data, null, 2));
      }
      return [];
    }
  }

  /**
   * Get simplified campaigns list (alias for compatibility)
   * @param {number} limit - Maximum number of campaigns
   * @returns {Promise<Array>} Campaigns
   */
  async getCampaigns(limit = 50) {
    const campaignsWithTechniques = await this.getCampaignsWithTechniques(limit);

    // Return simplified format
    return campaignsWithTechniques.map(campaign => ({
      id: campaign.id,
      name: campaign.name,
      description: campaign.description,
      aliases: campaign.aliases,
      first_seen: campaign.first_seen,
      last_seen: campaign.last_seen,
      techniques: campaign.techniques.map(t => t.mitre_id).filter(Boolean),
      threat_actors: campaign.threat_actors.map(a => a.name),
      created: campaign.created,
      modified: campaign.modified,
      source: 'OpenCTI'
    }));
  }

  // ===================================================================
  // ON-DEMAND QUERY METHODS
  // ===================================================================

  /**
   * Search for CVEs in OpenCTI by keyword
   * Searches CVE IDs, descriptions, and related information
   * @param {string} query - Search keyword (CVE ID, keyword, etc.)
   * @param {number} limit - Maximum results
   * @returns {Promise<Array>} Matching vulnerabilities
   */
  async searchCVEs(query, limit = 20) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ OpenCTI not configured - CVE search unavailable');
      return [];
    }

    if (!query || query.trim().length === 0) {
      logger.warn('⚠️ Empty search query provided');
      return [];
    }

    try {
      const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 20, 1), 100);
      const searchTerm = query.trim();

      logger.info(`🔍 [OpenCTI] Searching CVEs for: "${searchTerm}"`);

      // If query looks like CVE ID, search by name
      if (searchTerm.match(/CVE-\d{4}-\d+/i)) {
        const cve = await this.getCVEById(searchTerm);
        return cve ? [cve] : [];
      }

      // Otherwise, search by description/content
      const graphqlQuery = `
        query SearchVulnerabilities($search: String!, $limit: Int!) {
          vulnerabilities(
            search: $search
            first: $limit
            orderBy: created
            orderMode: desc
          ) {
            edges {
              node {
                id
                standard_id
                name
                description
                x_opencti_cvss_base_score
                x_opencti_cvss_base_severity
                x_opencti_cvss_attack_vector
                x_opencti_cvss_integrity_impact
                x_opencti_cvss_availability_impact
                created
                modified
                createdBy {
                  name
                }
                exploitedBy: stixCoreRelationships(
                  relationship_type: "exploits"
                  fromTypes: ["Intrusion-Set", "Threat-Actor"]
                ) {
                  edges {
                    node {
                      from {
                        ... on IntrusionSet {
                          id
                          name
                          aliases
                        }
                        ... on ThreatActor {
                          id
                          name
                          aliases
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      `;

      const response = await axios.post(
        `${this.baseUrl}/graphql`,
        { query: graphqlQuery, variables: { search: searchTerm, limit: sanitizedLimit } },
        {
          headers: {
            'Authorization': `Bearer ${this.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 15000
        }
      );

      if (response.data.errors) {
        logger.error('OpenCTI GraphQL errors:', response.data.errors);
        return [];
      }

      const vulnerabilities = response.data.data?.vulnerabilities?.edges?.map(edge => {
        const node = edge.node;
        const cvssScore = node.x_opencti_cvss_base_score || 0;
        const severity = this.normalizeSeverity(node.x_opencti_cvss_base_severity, cvssScore);

        // Extract APT groups
        const aptGroups = [];
        if (node.exploitedBy?.edges) {
          node.exploitedBy.edges.forEach(rel => {
            const actor = rel.node?.from;
            if (actor && actor.name) {
              aptGroups.push({
                name: actor.name,
                aliases: actor.aliases || []
              });
            }
          });
        }

        return {
          id: node.name || node.id,
          cve_id: node.name || node.id,
          opencti_id: node.id,
          standard_id: node.standard_id,
          name: node.name,
          description: node.description || 'No description available',
          cvss_score: cvssScore,
          severity: severity,
          base_severity: node.x_opencti_cvss_base_severity,
          attack_vector: node.x_opencti_cvss_attack_vector,
          integrity_impact: node.x_opencti_cvss_integrity_impact,
          availability_impact: node.x_opencti_cvss_availability_impact,
          status: this.determineStatus(cvssScore, severity),
          impact: this.calculateImpact(node),
          created: node.created,
          modified: node.modified,
          published: node.created,
          source: node.createdBy?.name || 'OpenCTI',
          apt_groups: aptGroups.map(g => g.name),
          apt_details: aptGroups
        };
      }) || [];

      logger.info(`✅ [OpenCTI] Found ${vulnerabilities.length} CVEs matching "${searchTerm}"`);
      return vulnerabilities;
    } catch (error) {
      logger.error(`OpenCTI CVE search error:`, error.message);
      return [];
    }
  }

  /**
   * Search for APT groups/threat actors in OpenCTI
   * @param {string} query - Search keyword (APT name, alias, country, etc.)
   * @param {number} limit - Maximum results
   * @returns {Promise<Array>} Matching threat actors
   */
  async searchAPTGroups(query, limit = 20) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ OpenCTI not configured - APT search unavailable');
      return [];
    }

    if (!query || query.trim().length === 0) {
      logger.warn('⚠️ Empty search query provided');
      return [];
    }

    try {
      const sanitizedLimit = Math.min(Math.max(parseInt(limit, 10) || 20, 1), 100);
      const searchTerm = query.trim();

      logger.info(`🔍 [OpenCTI] Searching APT groups for: "${searchTerm}"`);

      const graphqlQuery = `
        query SearchAPTGroups($search: String!, $limit: Int!) {
          intrusionSets(
            search: $search
            first: $limit
            orderBy: name
            orderMode: asc
          ) {
            edges {
              node {
                id
                standard_id
                name
                description
                aliases
                first_seen
                last_seen
                goals
                resource_level
                primary_motivation
                secondary_motivations
                created
                modified
                createdBy {
                  name
                }
                targetRelationships: stixCoreRelationships(
                  relationship_type: "targets"
                  toTypes: ["Location", "Identity", "Country", "Sector"]
                ) {
                  edges {
                    node {
                      to {
                        ... on Location {
                          id
                          entity_type
                          name
                        }
                        ... on Identity {
                          id
                          entity_type
                          name
                          identity_class
                        }
                        ... on Country {
                          id
                          name
                          x_opencti_aliases
                        }
                        ... on Sector {
                          id
                          name
                        }
                      }
                    }
                  }
                }
                originLocations: stixCoreRelationships(
                  relationship_type: "located-at"
                  toTypes: ["Location", "Country"]
                ) {
                  edges {
                    node {
                      to {
                        ... on Location {
                          id
                          name
                        }
                        ... on Country {
                          id
                          name
                        }
                      }
                    }
                  }
                }
                usedMalware: stixCoreRelationships(
                  relationship_type: "uses"
                  toTypes: ["Malware"]
                ) {
                  edges {
                    node {
                      to {
                        ... on Malware {
                          id
                          name
                          malware_types
                        }
                      }
                    }
                  }
                }
                exploitedVulnerabilities: stixCoreRelationships(
                  relationship_type: "exploits"
                  toTypes: ["Vulnerability"]
                ) {
                  edges {
                    node {
                      to {
                        ... on Vulnerability {
                          id
                          name
                          x_opencti_cvss_base_score
                          x_opencti_cvss_base_severity
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      `;

      const response = await axios.post(
        `${this.baseUrl}/graphql`,
        { query: graphqlQuery, variables: { search: searchTerm, limit: sanitizedLimit } },
        {
          headers: {
            'Authorization': `Bearer ${this.token}`,
            'Content-Type': 'application/json'
          },
          timeout: 20000
        }
      );

      if (response.data.errors) {
        logger.error('OpenCTI GraphQL errors:', response.data.errors);
        return [];
      }

      const aptGroups = response.data.data?.intrusionSets?.edges?.map(edge => {
        const node = edge.node;

        // Extract targeted countries
        const targetedCountries = new Set();
        if (node.targetRelationships?.edges) {
          node.targetRelationships.edges.forEach(rel => {
            const target = rel.node?.to;
            if (target && (target.entity_type === 'Country' || target.entity_type === 'Location')) {
              if (target.name) targetedCountries.add(target.name);
            }
          });
        }

        // Extract targeted sectors
        const targetedSectors = new Set();
        if (node.targetRelationships?.edges) {
          node.targetRelationships.edges.forEach(rel => {
            const target = rel.node?.to;
            if (target && target.entity_type === 'Sector' && target.name) {
              targetedSectors.add(target.name);
            }
          });
        }

        // Extract origin country
        let originCountry = null;
        if (node.originLocations?.edges && node.originLocations.edges.length > 0) {
          const firstLocation = node.originLocations.edges[0]?.node?.to;
          if (firstLocation?.name) {
            originCountry = firstLocation.name;
          }
        }

        // Extract malware
        const malware = [];
        if (node.usedMalware?.edges) {
          node.usedMalware.edges.forEach(rel => {
            const mal = rel.node?.to;
            if (mal && mal.name) {
              malware.push({
                name: mal.name,
                types: mal.malware_types || []
              });
            }
          });
        }

        // Extract exploited CVEs
        const cves = [];
        if (node.exploitedVulnerabilities?.edges) {
          node.exploitedVulnerabilities.edges.forEach(rel => {
            const vuln = rel.node?.to;
            if (vuln && vuln.name) {
              cves.push({
                cve_id: vuln.name,
                cvss_score: vuln.x_opencti_cvss_base_score,
                severity: vuln.x_opencti_cvss_base_severity
              });
            }
          });
        }

        return {
          id: node.id,
          standard_id: node.standard_id,
          name: node.name,
          description: node.description || 'No description available',
          aliases: node.aliases || [],
          first_seen: node.first_seen,
          last_seen: node.last_seen,
          goals: node.goals || [],
          resource_level: node.resource_level || 'unknown',
          primary_motivation: node.primary_motivation || 'unknown',
          secondary_motivations: node.secondary_motivations || [],
          origin_country: originCountry,
          targeted_countries: Array.from(targetedCountries),
          targeted_sectors: Array.from(targetedSectors),
          malware: malware,
          exploited_cves: cves,
          created: node.created,
          modified: node.modified,
          source: node.createdBy?.name || 'OpenCTI'
        };
      }) || [];

      logger.info(`✅ [OpenCTI] Found ${aptGroups.length} APT groups matching "${searchTerm}"`);
      return aptGroups;
    } catch (error) {
      logger.error(`OpenCTI APT search error:`, error.message);
      return [];
    }
  }

  /**
   * Get detailed information about a specific APT group by name
   * @param {string} aptName - APT group name or alias
   * @returns {Promise<Object|null>} APT group details
   */
  async getAPTByName(aptName) {
    if (!this.isConfigured()) {
      logger.warn('⚠️ OpenCTI not configured - APT lookup unavailable');
      return null;
    }

    try {
      const results = await this.searchAPTGroups(aptName, 1);
      if (results && results.length > 0) {
        // Return exact match or first result
        const exactMatch = results.find(apt =>
          apt.name.toLowerCase() === aptName.toLowerCase() ||
          apt.aliases.some(alias => alias.toLowerCase() === aptName.toLowerCase())
        );
        return exactMatch || results[0];
      }
      return null;
    } catch (error) {
      logger.error(`OpenCTI APT lookup error:`, error.message);
      return null;
    }
  }

  /**
   * Get service status information
   * @returns {Object} Status object
   */
  getStatus() {
    return {
      enabled: this.isConfigured(),
      configured: this.isConfigured(),
      note: this.isConfigured() ? 'OpenCTI GraphQL API' : 'API key required'
    };
  }
}


module.exports = OpenCTIService;
