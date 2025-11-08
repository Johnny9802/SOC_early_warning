/**
 * Cache TTL (Time To Live) Configuration
 *
 * Centralized configuration for cache expiration times across the platform.
 * All TTL values are in seconds.
 *
 * Day 3 Performance Optimization:
 * - Resource-specific TTL values
 * - Environment-aware configuration
 * - Helper functions for common cache patterns
 *
 * @module config/cache-ttl
 */

const isProduction = process.env.NODE_ENV === 'production';

/**
 * Cache TTL values (in seconds)
 */
const TTL = {
  // =====================================================
  // AUTHENTICATION & USER DATA
  // =====================================================

  // User profile data (email, role, permissions)
  USER_PROFILE: isProduction ? 900 : 300,        // 15 min (prod) / 5 min (dev)

  // User permissions (RBAC)
  USER_PERMISSIONS: isProduction ? 1800 : 300,   // 30 min (prod) / 5 min (dev)

  // JWT blacklist entries (should match token expiry)
  JWT_BLACKLIST: 900,                            // 15 min (matches access token expiry)

  // Refresh tokens (should match refresh token expiry)
  REFRESH_TOKEN: 7 * 24 * 60 * 60,              // 7 days

  // =====================================================
  // VULNERABILITY DATA (CVEs)
  // =====================================================

  // Individual CVE details (high value, stable data)
  CVE_DETAILS: isProduction ? 7200 : 1800,       // 2 hours (prod) / 30 min (dev)

  // CVE search results (pagination, filtering)
  CVE_SEARCH: isProduction ? 900 : 300,          // 15 min (prod) / 5 min (dev)

  // Critical CVE list (frequently updated)
  CVE_CRITICAL: isProduction ? 300 : 180,        // 5 min (prod) / 3 min (dev)

  // CVE enrichment data (EPSS, CISA KEV)
  CVE_ENRICHMENT: isProduction ? 3600 : 900,     // 1 hour (prod) / 15 min (dev)

  // Vendor-specific CVE data
  CVE_VENDOR: isProduction ? 7200 : 1800,        // 2 hours (prod) / 30 min (dev)

  // =====================================================
  // THREAT INTELLIGENCE
  // =====================================================

  // Threat actor profiles
  THREAT_ACTOR: isProduction ? 7200 : 1800,      // 2 hours (prod) / 30 min (dev)

  // Malware family data
  MALWARE_FAMILY: isProduction ? 7200 : 1800,    // 2 hours (prod) / 30 min (dev)

  // IOC scan results (IP, domain, hash)
  IOC_SCAN: isProduction ? 1800 : 600,           // 30 min (prod) / 10 min (dev)

  // Threat intelligence feeds
  THREAT_FEED: isProduction ? 1800 : 600,        // 30 min (prod) / 10 min (dev)

  // Geographic threat data
  GEO_THREAT: isProduction ? 3600 : 900,         // 1 hour (prod) / 15 min (dev)

  // =====================================================
  // EXTERNAL API RESULTS
  // =====================================================

  // VirusTotal scan results
  VIRUSTOTAL: isProduction ? 3600 : 900,         // 1 hour (prod) / 15 min (dev)

  // AbuseIPDB lookups
  ABUSEIPDB: isProduction ? 3600 : 900,          // 1 hour (prod) / 15 min (dev)

  // NVD API responses
  NVD_API: isProduction ? 7200 : 1800,           // 2 hours (prod) / 30 min (dev)

  // OpenCTI connector data
  OPENCTI: isProduction ? 1800 : 600,            // 30 min (prod) / 10 min (dev)

  // OSV (Open Source Vulnerabilities)
  OSV: isProduction ? 7200 : 1800,               // 2 hours (prod) / 30 min (dev)

  // FleetDM device data
  FLEETDM: isProduction ? 300 : 180,             // 5 min (prod) / 3 min (dev)

  // =====================================================
  // DEVICE MANAGEMENT
  // =====================================================

  // Device inventory list
  DEVICE_LIST: isProduction ? 300 : 180,         // 5 min (prod) / 3 min (dev)

  // Device details
  DEVICE_DETAILS: isProduction ? 600 : 300,      // 10 min (prod) / 5 min (dev)

  // Device configurations
  DEVICE_CONFIG: isProduction ? 1800 : 600,      // 30 min (prod) / 10 min (dev)

  // SBOM data
  SBOM: isProduction ? 3600 : 900,               // 1 hour (prod) / 15 min (dev)

  // =====================================================
  // ANALYTICS & AGGREGATIONS
  // =====================================================

  // Dashboard statistics
  DASHBOARD_STATS: isProduction ? 300 : 120,     // 5 min (prod) / 2 min (dev)

  // Severity distribution charts
  SEVERITY_CHART: isProduction ? 600 : 300,      // 10 min (prod) / 5 min (dev)

  // Trend analysis data
  TREND_DATA: isProduction ? 1800 : 600,         // 30 min (prod) / 10 min (dev)

  // Report generation results
  REPORT: isProduction ? 3600 : 900,             // 1 hour (prod) / 15 min (dev)

  // =====================================================
  // SYSTEM METADATA
  // =====================================================

  // API usage quotas
  API_QUOTA: isProduction ? 300 : 120,           // 5 min (prod) / 2 min (dev)

  // Data source health status
  DATA_SOURCE_STATUS: isProduction ? 180 : 60,   // 3 min (prod) / 1 min (dev)

  // Connector status
  CONNECTOR_STATUS: isProduction ? 300 : 120,    // 5 min (prod) / 2 min (dev)

  // =====================================================
  // SPECIAL VALUES
  // =====================================================

  // Very short-lived cache (rate limiting, temporary locks)
  EPHEMERAL: 60,                                 // 1 minute

  // Short-lived cache (API responses, lists)
  SHORT: isProduction ? 300 : 120,               // 5 min (prod) / 2 min (dev)

  // Medium-lived cache (enriched data, aggregations)
  MEDIUM: isProduction ? 1800 : 600,             // 30 min (prod) / 10 min (dev)

  // Long-lived cache (stable reference data)
  LONG: isProduction ? 7200 : 1800,              // 2 hours (prod) / 30 min (dev)

  // Very long-lived cache (rarely changing data)
  VERY_LONG: isProduction ? 86400 : 3600,        // 24 hours (prod) / 1 hour (dev)
};

/**
 * Cache key builders
 * Standardized key naming conventions
 */
const KEYS = {
  // User keys
  user: (userId) => `user:${userId}`,
  userPermissions: (userId) => `user:${userId}:permissions`,
  userSessions: (userId) => `user:${userId}:sessions`,

  // CVE keys
  cve: (cveId) => `cve:${cveId}`,
  cveSearch: (filters) => `cve:search:${JSON.stringify(filters)}`,
  cveCritical: () => `cve:critical:list`,
  cveEnrichment: (cveId) => `cve:${cveId}:enrichment`,

  // Threat intelligence keys
  threatActor: (actorId) => `threat:actor:${actorId}`,
  malware: (malwareId) => `threat:malware:${malwareId}`,
  ioc: (iocType, iocValue) => `ioc:${iocType}:${iocValue}`,

  // External API keys
  virusTotal: (resource) => `api:virustotal:${resource}`,
  abuseIPDB: (ip) => `api:abuseipdb:${ip}`,
  nvd: (cveId) => `api:nvd:${cveId}`,
  opencti: (entity) => `api:opencti:${entity}`,

  // Device keys
  device: (deviceId) => `device:${deviceId}`,
  deviceList: (filters) => `device:list:${JSON.stringify(filters)}`,
  sbom: (projectId) => `sbom:${projectId}`,

  // Analytics keys
  dashboardStats: () => `analytics:dashboard`,
  severityChart: (timeRange) => `analytics:severity:${timeRange}`,
  trendData: (metric, timeRange) => `analytics:trend:${metric}:${timeRange}`,

  // System keys
  apiQuota: (serviceName, date) => `quota:${serviceName}:${date}`,
  dataSourceStatus: (sourceName) => `status:datasource:${sourceName}`,
  connectorStatus: (connectorId) => `status:connector:${connectorId}`
};

/**
 * Cache invalidation patterns
 * Patterns for bulk invalidation
 */
const PATTERNS = {
  // Invalidate all user data
  allUsers: () => 'user:*',

  // Invalidate specific user data
  userAll: (userId) => `user:${userId}:*`,

  // Invalidate all CVE data
  allCVEs: () => 'cve:*',

  // Invalidate CVE search results
  cveSearches: () => 'cve:search:*',

  // Invalidate all threat intelligence
  allThreats: () => 'threat:*',

  // Invalidate all IOC scans
  allIOCs: () => 'ioc:*',

  // Invalidate specific API cache
  apiCache: (apiName) => `api:${apiName}:*`,

  // Invalidate all analytics
  allAnalytics: () => 'analytics:*'
};

/**
 * Helper function to get TTL by resource type
 * @param {string} resourceType - Resource type (e.g., 'CVE_DETAILS', 'USER_PROFILE')
 * @returns {number} TTL in seconds
 */
function getTTL(resourceType) {
  return TTL[resourceType] || TTL.MEDIUM;
}

/**
 * Helper function to build cache key
 * @param {string} keyType - Key type from KEYS object
 * @param {...any} params - Parameters for key builder
 * @returns {string} Cache key
 */
function buildKey(keyType, ...params) {
  const builder = KEYS[keyType];
  if (!builder) {
    throw new Error(`Unknown key type: ${keyType}`);
  }
  return builder(...params);
}

/**
 * Helper function to get invalidation pattern
 * @param {string} patternType - Pattern type from PATTERNS object
 * @param {...any} params - Parameters for pattern builder
 * @returns {string} Invalidation pattern
 */
function getPattern(patternType, ...params) {
  const builder = PATTERNS[patternType];
  if (!builder) {
    throw new Error(`Unknown pattern type: ${patternType}`);
  }
  return builder(...params);
}

module.exports = {
  TTL,
  KEYS,
  PATTERNS,
  getTTL,
  buildKey,
  getPattern
};
