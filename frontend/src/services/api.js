import api, { apiCall } from './apiWrapper';

/**
 * Build filter query params from filter object
 * @param {Object} filters - Filter object with startDate, endDate, states, countries, etc.
 * @returns {Object} Query params object
 */
function buildFilterParams(filters = {}) {
  const params = {};

  if (filters.startDate) params.startDate = filters.startDate;
  if (filters.endDate) params.endDate = filters.endDate;
  if (filters.states && filters.states.length > 0) params.states = filters.states.join(',');
  if (filters.countries && filters.countries.length > 0) params.countries = filters.countries.join(',');
  if (filters.country) params.country = filters.country;
  if (filters.organization) params.organization = filters.organization;
  if (filters.severity) params.severity = filters.severity;

  return params;
}

// Scan IOC
export const scanIOC = async (ioc, type, platform = 'all', filters = {}, selectedApis = []) => {
  return apiCall(
    () => api.post('/scan/scan', { ioc, type, platform, filters, selectedApis }),
    'Scanning IOC'
  );
};

// API usage summary
export const getApiUsage = async (services) => {
  const params = Array.isArray(services) && services.length > 0
    ? { services: services.join(',') }
    : {};

  return apiCall(
    () => api.get('/scan/usage', { params }),
    'Loading API usage'
  );
};

// Get scan history with filter support
export const getScanHistory = async (limit = 50, filters = {}) => {
  const params = { limit, ...buildFilterParams(filters) };

  return apiCall(
    () => api.get('/scan/history', { params }),
    'Loading scan history'
  );
};

// Get scan by ID
export const getScanById = async (id) => {
  return apiCall(
    () => api.get(`/scan/${id}`),
    'Loading scan details'
  );
};

// ===== NEW UNIFIED CVE ENDPOINTS =====

/**
 * Unified CVE Search - Uses CVE Aggregator with smart fallback
 * This is the RECOMMENDED API for all CVE searches
 *
 * @param {Object} params - Search parameters
 * @param {string} params.keyword - Search keyword (CVE ID, product, vendor)
 * @param {string} params.year - Year filter ('all', '2025', '2024', etc.)
 * @param {string} params.severity - Comma-separated severity levels
 * @param {string} params.source - Data source ('auto', 'database', 'nvd', 'opencti')
 * @param {number} params.limit - Max results
 * @param {boolean} params.forceRealTime - Force API call, skip database
 * @returns {Promise} API response with CVE data
 */
export const searchCVEsUnified = async ({
  keyword = '',
  year = 'all',
  severity = '',
  source = 'auto',
  limit = 50,
  forceRealTime = false
}) => {
  const params = {
    keyword: keyword.trim(),
    year,
    severity,
    source,
    limit,
    forceRealTime: forceRealTime ? 'true' : 'false'
  };

  return apiCall(
    () => api.get('/cve/unified/search', { params }),
    keyword ? `Searching CVEs for "${keyword}"` : 'Loading CVEs'
  );
};

/**
 * Get CVE by ID with smart fallback (database → NVD → OpenCTI)
 * @param {string} cveId - CVE identifier (e.g., CVE-2024-1234)
 * @returns {Promise} API response with CVE details
 */
export const getCVEByIdUnified = async (cveId) => {
  return apiCall(
    () => api.get(`/cve/unified/${cveId}`),
    `Loading ${cveId} details`
  );
};

/**
 * Get database statistics
 * @returns {Promise} Database stats (total CVEs, by severity, by year)
 */
export const getCVEStatsUnified = async () => {
  return apiCall(
    () => api.get('/cve/unified/stats'),
    'Loading CVE statistics'
  );
};

// ===== LEGACY ENDPOINTS (kept for backward compatibility) =====

// Get Windows CVEs with filter support - USES NEW ENDPOINT
export const getWindowsCVEs = async (limit = 10, provider = 'nvd', filters = {}) => {
  const params = { keyword: 'windows', limit, provider, ...buildFilterParams(filters) };

  return apiCall(
    () => api.get('/vulnerabilities/search', { params }),
    'Loading Windows CVEs'
  );
};

// Search CVEs by keyword with filter support - ENHANCED WITH PROVIDER ROUTING
export const searchCVEs = async (keyword, limit = 20, provider = 'nvd', filters = {}) => {
  const trimmed = keyword?.trim();

  // ✅ FIX: For database/opencti/vendor, allow empty keyword
  const allowEmptyKeyword = ['database', 'postgres', 'local', 'opencti', 'vendor'].includes(provider?.toLowerCase());

  if (!trimmed && !allowEmptyKeyword) {
    return { success: true, data: [] };
  }

  // ✅ FIX: Always include provider parameter
  const params = {
    keyword: trimmed || '',
    limit,
    provider: provider || 'nvd', // Ensure provider is always passed
    ...buildFilterParams(filters)
  };

  return apiCall(
    () => api.get('/vulnerabilities/search', { params }),
    trimmed ? `Searching CVEs for "${keyword}" via ${provider}` : `Loading CVEs from ${provider}`
  );
};

// Get CVE details - USES NEW ENDPOINT
export const getCVEDetails = async (cveId, provider = 'nvd') => {
  return apiCall(
    () => api.get(`/vulnerabilities/${cveId}`, { params: { provider } }),
    `Loading ${cveId} details`
  );
};

// Get CVE with real-time enrichment (auto-fetch if not in DB, includes EPSS)
export const getCVERealtime = async (cveId) => {
  return apiCall(
    () => api.get(`/realtime-cve/${cveId}`),
    `Loading ${cveId} with real-time data`
  );
};

// Force real-time CVE enrichment (bypass cache)
export const enrichCVERealtime = async (cveId) => {
  return apiCall(
    () => api.post(`/realtime-cve/${cveId}/enrich`),
    `Enriching ${cveId} with latest data`
  );
};

// Get prioritized CVEs (high priority, affects configured devices)
export const getPrioritizedCVEs = async (limit = 20, minScore = 70, days = 30) => {
  return apiCall(
    () => api.get('/vulnerabilities/prioritized', {
      params: { limit, minScore, days }
    }),
    'Loading prioritized CVEs'
  );
};

// Selective CVE import
export const importCVEs = async (filters) => {
  // Use async import endpoint that returns jobId for polling
  return apiCall(
    () => api.post('/cve/import', {
      platform: filters.product || 'windows',
      timeRange: '30d',
      year: filters.year === 'all' ? null : filters.year,
      severity: filters.severity || 'all',
      limit: filters.limit || 100,
      provider: filters.provider || 'nvd'
    }),
    `Starting import of ${filters.product || 'windows'} CVEs`
  );
};

// Get threat actors (REAL DATA from AlienVault OTX) with filter support
export const getThreatActors = async (limit = 50, filters = {}) => {
  const params = { limit, ...buildFilterParams(filters) };

  return apiCall(
    () => api.get('/threat-actors', { params }),
    'Loading threat actors from OTX'
  );
};

// Get malware families with filter support
export const getMalware = async (filters = {}) => {
  const params = buildFilterParams(filters);

  return apiCall(
    () => api.get('/threat/malware', { params }),
    'Loading malware families'
  );
};

// Get OpenCTI threat actors with filter support
export const getOpenCTIThreatActors = async (limit = 50, filters = {}) => {
  const params = { limit, ...buildFilterParams(filters) };

  return apiCall(
    () => api.get('/opencti/threat-actors', { params }),
    'Loading threat actors from OpenCTI'
  );
};

// Get OpenCTI malware with filter support
export const getOpenCTIMalware = async (limit = 50, filters = {}) => {
  const params = { limit, ...buildFilterParams(filters) };

  return apiCall(
    () => api.get('/opencti/malware', { params }),
    'Loading malware from OpenCTI'
  );
};

// Get OpenCTI CVEs/Vulnerabilities with filter support
export const getOpenCTICVEs = async (limit = 50, filters = {}) => {
  const params = { limit, ...buildFilterParams(filters) };

  return apiCall(
    () => api.get('/opencti/cves', { params }),
    'Loading CVEs from OpenCTI'
  );
};

// Get OpenCTI vulnerabilities (alias for getOpenCTICVEs)
export const getOpenCTIVulnerabilities = async (limit = 50, filters = {}) => {
  const params = { limit, ...buildFilterParams(filters) };

  return apiCall(
    () => api.get('/opencti/vulnerabilities', { params }),
    'Loading vulnerabilities from OpenCTI'
  );
};

// Get specific CVE from OpenCTI
export const getOpenCTICVE = async (cveId) => {
  return apiCall(
    () => api.get(`/opencti/vulnerabilities/${cveId}`),
    `Loading ${cveId} from OpenCTI`
  );
};

// Get OpenCTI status
export const getOpenCTIStatus = async () => {
  return apiCall(
    () => api.get('/opencti/status'),
    'Checking OpenCTI status'
  );
};

// ===== New Enhanced Geographic API =====

// Get enhanced geographic threat data with filter support
export const getEnhancedGeographicThreats = async (filters = {}) => {
  const params = buildFilterParams(filters);

  return apiCall(
    () => api.get('/geographic/threats', { params }),
    'Loading enhanced geographic threat data'
  );
};

// Get country-specific threat data with filter support
export const getCountryThreats = async (countryCode, filters = {}) => {
  const params = buildFilterParams(filters);

  return apiCall(
    () => api.get(`/geographic/country/${countryCode}`, { params }),
    `Loading threat data for ${countryCode}`
  );
};

// Lookup specific IP
export const lookupIP = async (ip) => {
  return apiCall(
    () => api.get(`/geographic/ip/${ip}`),
    `Looking up IP ${ip}`
  );
};

// Get geographic services status
export const getGeographicStatus = async () => {
  return apiCall(
    () => api.get('/geographic/status'),
    'Checking geographic services status'
  );
};

// ===== CVE Database Storage API =====

// Get CVEs from database with optional year filter
export const getDatabaseCVEs = async (limit = 50, country = null, year = null) => {
  const params = { limit };
  if (country) params.country = country;
  if (year && year !== 'all') params.year = year;

  // ✅ FIX: Use /recent endpoint but with year parameter
  // Backend will handle routing internally based on year presence
  const endpoint = '/cve/recent';

  return apiCall(
    () => api.get(endpoint, { params }),
    `Loading CVEs from database${year ? ` (year: ${year})` : ''}`
  );
};

// Get all CVEs from database with pagination
export const getAllDatabaseCVEs = async (limit = 50, offset = 0, country = null) => {
  const params = { limit, offset };
  if (country) params.country = country;

  return apiCall(
    () => api.get('/cve/all', { params }),
    'Loading all CVEs from database'
  );
};

// Search specific CVE by ID in database
export const searchDatabaseCVE = async (cveId, country = null) => {
  const params = {};
  if (country) params.country = country;

  return apiCall(
    () => api.get(`/cve/${cveId}`, { params }), // FIXED: removed /search
    `Searching database for ${cveId}`
  );
};

// ✅ NEW: Search database CVEs with keyword
export const searchDatabaseCVEs = async (keyword, limit = 100, year = null) => {
  const params = { keyword, limit };
  if (year && year !== 'all') params.year = year;

  return apiCall(
    () => api.get('/cve/database/search', { params }),
    `Searching database for "${keyword}"`
  );
};

// Get recent CVEs from store with filter support (LEGACY - keeping for compatibility)
export const getRecentCVEs = async (country, limit = 50, filters = {}) => {
  const params = { limit, ...buildFilterParams(filters) };
  if (country) params.country = country;

  return apiCall(
    () => api.get('/cve/recent', { params }),
    'Loading recent CVEs from store'
  );
};

// Get CVE statistics
export const getCVEStats = async () => {
  return apiCall(
    () => api.get('/cve/stats'),
    'Loading CVE statistics'
  );
};

// Get CVE count
export const getCVECount = async (country = null) => {
  const params = {};
  if (country) params.country = country;

  return apiCall(
    () => api.get('/cve/count', { params }),
    'Getting CVE count'
  );
};

// ===== Detection Queue API =====

// Submit detection job with filter support
export const submitDetectionJob = async (jobData, filters = {}) => {
  const payload = { ...jobData, filters };

  return apiCall(
    () => api.post('/detection/run', payload),
    'Submitting detection job'
  );
};

// Get detection job status
export const getDetectionJobStatus = async (jobId) => {
  return apiCall(
    () => api.get(`/detection/status/${jobId}`),
    'Checking detection job status'
  );
};

// Get detection queue metrics with filter support
export const getDetectionMetrics = async (filters = {}) => {
  const params = buildFilterParams(filters);

  return apiCall(
    () => api.get('/detection/metrics', { params }),
    'Loading detection queue metrics'
  );
};

// ===== Health Check API =====

// Get overall health status
export const getHealthStatus = async () => {
  return apiCall(
    () => api.get('/health'),
    'Checking system health'
  );
};

// Get detailed health information
export const getDetailedHealth = async () => {
  return apiCall(
    () => api.get('/health/detailed'),
    'Loading detailed health information'
  );
};

// Get threat analytics with filter support
export const getThreatAnalytics = async (filters = {}) => {
  const params = buildFilterParams(filters);

  return apiCall(
    () => api.get('/threat/analytics', { params }),
    'Loading threat analytics'
  );
};

// Get threat intelligence graph with filter support
export const getThreatGraph = async (filters = {}) => {
  const params = buildFilterParams(filters);

  return apiCall(
    () => api.get('/threat/graph', { params }),
    'Loading threat graph'
  );
};

// Get geographic threats (REAL DATA from GreyNoise + IPInfo) with filter support
export const getGeographicThreats = async (filters = {}) => {
  const params = buildFilterParams(filters);

  return apiCall(
    () => api.get('/geographic/threats', { params }),
    'Loading geographic threat data'
  );
};

// Get API services status
export const getServicesStatus = async () => {
  return apiCall(
    () => api.get('/geographic/status'),
    'Checking API services status'
  );
};

// Export detection rules
export const exportRule = async (format, ioc, type, details = {}) => {
  return apiCall(
    () => api.post('/threat/export', { format, ioc, type, details }),
    'Generating detection rule'
  );
};

// Chat with AI
export const sendChatMessage = async (message, conversationId = null, provider = null) => {
  return apiCall(
    () => api.post('/chat/message', { message, conversationId, provider }),
    'Sending message'
  );
};

// Get available AI providers
export const getAIProviders = async () => {
  return apiCall(
    () => api.get('/chat/providers'),
    'Loading AI providers'
  );
};

// Get conversation history
export const getConversationHistory = async (conversationId) => {
  return apiCall(
    () => api.get(`/chat/history/${conversationId}`),
    'Loading conversation history'
  );
};

// Get all conversations
export const getConversations = async () => {
  return apiCall(
    () => api.get('/chat/conversations'),
    'Loading conversations'
  );
};

// ===== Vendor CVE API =====

// Get vendor status
export const getVendorStatus = async () => {
  return apiCall(
    () => api.get('/vendor/status'),
    'Loading vendor status'
  );
};

// Get list of available vendors
export const getVendorList = async () => {
  return apiCall(
    () => api.get('/vendor/list'),
    'Loading vendor list'
  );
};

// Get CVEs from specific vendor
export const getVendorCVEs = async (vendorName, options = {}) => {
  const { limit = 50, severity = 'CRITICAL,HIGH,MEDIUM,LOW', product } = options;
  const params = { limit, severity };
  if (product) params.product = product;

  return apiCall(
    () => api.get(`/vendor/${vendorName}/cves`, { params }),
    `Loading CVEs from ${vendorName}`
  );
};

// Search CVEs across vendors by product
export const searchVendorCVEs = async (product, options = {}) => {
  const { vendors, limit = 50, severity = 'CRITICAL,HIGH' } = options;
  const params = { product, limit, severity };
  if (vendors && vendors.length > 0) params.vendors = vendors.join(',');

  return apiCall(
    () => api.get('/vendor/search', { params }),
    `Searching ${product} CVEs across vendors`
  );
};

// Get all CVEs from all vendors
export const getAllVendorCVEs = async (options = {}) => {
  const { vendors, limit = 100, severity = 'CRITICAL,HIGH' } = options;
  const params = { limit, severity };
  if (vendors && vendors.length > 0) params.vendors = vendors.join(',');

  return apiCall(
    () => api.get('/vendor/all', { params }),
    'Loading CVEs from all vendors'
  );
};

// Get CVE with vendor enrichments
export const getEnrichedCVE = async (cveId, options = {}) => {
  const { vendors, timeout = 15000 } = options;
  const params = { timeout };
  if (vendors && vendors.length > 0) params.vendors = vendors.join(',');

  return apiCall(
    () => api.get(`/vendor/cve/${cveId}`, { params }),
    `Enriching ${cveId} with vendor data`
  );
};

// ===== Device Configuration API =====

// Get all active configured devices
export const getConfiguredDevices = async () => {
  return apiCall(
    () => api.get('/devices'),
    'Loading configured devices'
  );
};

// Get device CVE statistics
export const getDeviceStats = async (options = {}) => {
  const { severity = 'critical,high', days = 30, deviceIds } = options;
  const params = { severity, days };
  if (deviceIds && deviceIds.length > 0) params.deviceIds = deviceIds.join(',');

  return apiCall(
    () => api.get('/devices/stats', { params }),
    'Loading device CVE statistics'
  );
};

// Get CVEs for specific device
export const getDeviceCVEs = async (deviceId, options = {}) => {
  const { severity = 'critical,high', days = 30, limit = 100 } = options;
  const params = { severity, days, limit };

  return apiCall(
    () => api.get(`/devices/${deviceId}/cves`, { params }),
    `Loading CVEs for device ${deviceId}`
  );
};

// Get CVE overview for all devices
export const getDeviceCVEOverview = async (options = {}) => {
  const { severity = 'critical,high', days = 30, deviceIds, limit = 5, alertsOnly = false } = options;
  const params = { severity, days, limit };
  if (deviceIds && deviceIds.length > 0) params.deviceIds = deviceIds.join(',');
  if (alertsOnly) params.alertsOnly = 'true';

  return apiCall(
    () => api.get('/devices/cves/overview', { params }),
    alertsOnly ? 'Loading CVEs with alerts' : 'Loading device CVE overview'
  );
};

// Add new device configuration
export const addDevice = async (deviceConfig) => {
  return apiCall(
    () => api.post('/devices', deviceConfig),
    'Adding device configuration'
  );
};

// Update device configuration
export const updateDevice = async (deviceId, updates) => {
  return apiCall(
    () => api.patch(`/devices/${deviceId}`, updates),
    'Updating device configuration'
  );
};

// Remove device configuration
export const removeDevice = async (deviceId) => {
  return apiCall(
    () => api.delete(`/devices/${deviceId}`),
    'Removing device configuration'
  );
};

// Get CVEFeed.io user alerts
export const getCVEAlerts = async (options = {}) => {
  const { unread, timestamp_after, timestamp_before, order_by, page } = options;
  const params = {};
  if (typeof unread !== 'undefined') params.unread = unread;
  if (timestamp_after) params.timestamp_after = timestamp_after;
  if (timestamp_before) params.timestamp_before = timestamp_before;
  if (order_by && order_by.length > 0) params.order_by = order_by.join(',');
  if (page) params.page = page;

  return apiCall(
    () => api.get('/devices/alerts', { params }),
    'Loading CVE alerts'
  );
};

// Get CVE IDs from alerts
export const getCVEsFromAlerts = async (options = {}) => {
  const { unread, timestamp_after, timestamp_before } = options;
  const params = {};
  if (typeof unread !== 'undefined') params.unread = unread;
  if (timestamp_after) params.timestamp_after = timestamp_after;
  if (timestamp_before) params.timestamp_before = timestamp_before;

  return apiCall(
    () => api.get('/devices/cves/from-alerts', { params }),
    'Loading CVE IDs from alerts'
  );
};

// ===== CISA KEV (Known Exploited Vulnerabilities) API =====

/**
 * Get KEV catalog with pagination and filters
 * @param {Object} params - Query parameters
 * @param {number} params.limit - Max results
 * @param {number} params.offset - Offset for pagination
 * @param {string} params.sortBy - Sort field ('date_added', 'due_date', 'cve_id')
 * @param {string} params.order - Sort order ('asc', 'desc')
 * @param {string} params.keyword - Search keyword
 * @param {string} params.vendor - Vendor filter
 * @param {string} params.product - Product filter
 * @param {boolean} params.ransomware - Ransomware filter
 * @returns {Promise} API response with KEV catalog
 */
export const getKEVCatalog = async ({
  limit = 50,
  offset = 0,
  sortBy = 'date_added',
  order = 'desc',
  keyword = '',
  vendor = '',
  product = '',
  ransomware = null
} = {}) => {
  const params = { limit, offset, sortBy, order };

  if (keyword) params.keyword = keyword;
  if (vendor) params.vendor = vendor;
  if (product) params.product = product;
  if (ransomware !== null) params.ransomware = ransomware;

  return apiCall(
    () => api.get('/kev/catalog', { params }),
    'Loading CISA KEV catalog'
  );
};

/**
 * Search KEV catalog
 * @param {string} keyword - Search term
 * @param {Object} filters - Additional filters
 * @returns {Promise} Search results
 */
export const searchKEV = async (keyword, filters = {}) => {
  const params = { keyword, ...filters };

  return apiCall(
    () => api.get('/kev/search', { params }),
    `Searching KEV for "${keyword}"`
  );
};

/**
 * Get KEV entry by CVE ID
 * @param {string} cveId - CVE identifier
 * @returns {Promise} KEV entry details
 */
export const getKEVByCVE = async (cveId) => {
  return apiCall(
    () => api.get(`/kev/cve/${cveId}`),
    `Loading KEV details for ${cveId}`
  );
};

/**
 * Get critical KEVs (overdue or due soon)
 * @param {number} limit - Max results
 * @param {number} daysUntilDue - Days until due date threshold
 * @returns {Promise} Critical KEVs
 */
export const getCriticalKEVs = async (limit = 20, daysUntilDue = 30) => {
  return apiCall(
    () => api.get('/kev/critical', { params: { limit, daysUntilDue } }),
    'Loading critical KEVs'
  );
};

/**
 * Get KEV statistics
 * @returns {Promise} KEV stats (total, by vendor, ransomware count, etc.)
 */
export const getKEVStats = async () => {
  return apiCall(
    () => api.get('/kev/stats'),
    'Loading KEV statistics'
  );
};

/**
 * Trigger manual KEV catalog sync from CISA
 * @param {boolean} force - Force sync even if cached
 * @returns {Promise} Sync results
 */
export const syncKEVCatalog = async (force = false) => {
  return apiCall(
    () => api.post('/kev/sync', { force }),
    'Syncing KEV catalog with CISA'
  );
};

/**
 * Cross-reference KEV with user's CVE database
 * @param {string} cveId - CVE identifier
 * @returns {Promise} Cross-reference results
 */
export const crossReferenceKEV = async (cveId) => {
  return apiCall(
    () => api.get(`/kev/cross-reference/${cveId}`),
    `Cross-referencing ${cveId} with database`
  );
};

/**
 * Get list of vendors in KEV catalog
 * @returns {Promise} Array of vendor names
 */
export const getKEVVendors = async () => {
  return apiCall(
    () => api.get('/kev/vendors'),
    'Loading KEV vendors'
  );
};

/**
 * Get list of products for a vendor
 * @param {string} vendor - Vendor name
 * @returns {Promise} Array of product names
 */
export const getKEVProducts = async (vendor) => {
  return apiCall(
    () => api.get('/kev/products', { params: { vendor } }),
    `Loading products for ${vendor}`
  );
};

// ============================================
// CVE Maps API Functions
// ============================================

/**
 * Get network topology with devices and connections
 */
export const getNetworkTopology = async () => {
  return apiCall(
    () => api.get('/cvemaps/topology'),
    'Loading network topology'
  );
};

/**
 * Get all network devices with optional filters
 */
export const getNetworkDevices = async (filters = {}) => {
  return apiCall(
    () => api.get('/cvemaps/devices', { params: filters }),
    'Loading network devices'
  );
};

/**
 * Get device by ID
 */
export const getNetworkDevice = async (deviceId) => {
  return apiCall(
    () => api.get(`/cvemaps/devices/${deviceId}`),
    `Loading device ${deviceId}`
  );
};

/**
 * Create new network device
 */
export const createNetworkDevice = async (deviceData) => {
  return apiCall(
    () => api.post('/cvemaps/devices', deviceData),
    'Creating network device'
  );
};

/**
 * Update network device
 */
export const updateNetworkDevice = async (deviceId, updateData) => {
  return apiCall(
    () => api.put(`/cvemaps/devices/${deviceId}`, updateData),
    `Updating device ${deviceId}`
  );
};

/**
 * Delete network device
 */
export const deleteNetworkDevice = async (deviceId) => {
  return apiCall(
    () => api.delete(`/cvemaps/devices/${deviceId}`),
    `Deleting device ${deviceId}`
  );
};

/**
 * Get vulnerabilities for a specific device
 */
export const getDeviceVulnerabilities = async (deviceId, options = {}) => {
  return apiCall(
    () => api.get(`/cvemaps/devices/${deviceId}/vulnerabilities`, { params: options }),
    `Loading vulnerabilities for device ${deviceId}`
  );
};

/**
 * Scan device for CVEs from multiple sources
 */
export const scanDeviceForCVEs = async (deviceId, sources = ['database', 'cvemap']) => {
  return apiCall(
    () => api.post(`/cvemaps/devices/${deviceId}/scan`, { sources }),
    `Scanning device ${deviceId}`
  );
};

/**
 * Get critical CVEs that need immediate attention
 */
export const getCriticalPriorities = async () => {
  return apiCall(
    () => api.get('/cvemaps/critical-priorities'),
    'Loading critical priorities'
  );
};

/**
 * Get risk summary across all devices
 */
export const getRiskSummary = async () => {
  return apiCall(
    () => api.get('/cvemaps/risk-summary'),
    'Loading risk summary'
  );
};

/**
 * Get KEV status for network devices
 */
export const getKEVStatus = async () => {
  return apiCall(
    () => api.get('/cvemaps/kev-status'),
    'Loading KEV status'
  );
};

/**
 * Sync with DefectDojo
 */
export const syncDefectDojo = async () => {
  return apiCall(
    () => api.post('/cvemaps/sync-defectdojo'),
    'Syncing with DefectDojo'
  );
};

/**
 * Get CVE Maps configuration
 */
export const getCVEMapsConfig = async () => {
  return apiCall(
    () => api.get('/cvemaps/config'),
    'Loading CVE Maps configuration'
  );
};

/**
 * Bulk import devices from CSV/JSON
 */
export const bulkImportDevices = async (devices) => {
  return apiCall(
    () => api.post('/cvemaps/devices/bulk-import', { devices }),
    'Importing devices'
  );
};

export default api;
