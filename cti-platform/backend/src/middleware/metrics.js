/**
 * Prometheus Metrics Middleware
 *
 * Collects HTTP request metrics for the CTI Platform API
 * - Request duration histogram
 * - Request counter by status, method, and route
 * - Active connections gauge
 * - Response time by endpoint
 * - Custom business metrics (CVE queries, scans, detections)
 */

const client = require('prom-client');

// Create a Registry
const register = new client.Registry();

// Add default metrics (CPU, memory, event loop lag, etc.)
client.collectDefaultMetrics({
  register,
  prefix: 'cti_platform_',
  gcDurationBuckets: [0.001, 0.01, 0.1, 1, 2, 5]
});

// ===================================
// HTTP Metrics
// ===================================

/**
 * HTTP Request Duration Histogram
 * Tracks response time distribution across all endpoints
 */
const httpRequestDuration = new client.Histogram({
  name: 'cti_http_request_duration_seconds',
  help: 'Duration of HTTP requests in seconds',
  labelNames: ['method', 'route', 'status_code'],
  buckets: [0.1, 0.5, 1, 2, 5, 10, 30] // seconds
});
register.registerMetric(httpRequestDuration);

/**
 * HTTP Request Counter
 * Counts total requests by method, route, and status code
 */
const httpRequestCounter = new client.Counter({
  name: 'cti_http_requests_total',
  help: 'Total number of HTTP requests',
  labelNames: ['method', 'route', 'status_code']
});
register.registerMetric(httpRequestCounter);

/**
 * Active HTTP Connections Gauge
 * Tracks concurrent requests being processed
 */
const activeConnections = new client.Gauge({
  name: 'cti_http_active_connections',
  help: 'Number of active HTTP connections'
});
register.registerMetric(activeConnections);

/**
 * HTTP Request Size Histogram
 * Tracks incoming request payload sizes
 */
const httpRequestSize = new client.Histogram({
  name: 'cti_http_request_size_bytes',
  help: 'Size of HTTP request payloads in bytes',
  labelNames: ['method', 'route'],
  buckets: [100, 1000, 10000, 100000, 1000000] // bytes
});
register.registerMetric(httpRequestSize);

/**
 * HTTP Response Size Histogram
 * Tracks outgoing response payload sizes
 */
const httpResponseSize = new client.Histogram({
  name: 'cti_http_response_size_bytes',
  help: 'Size of HTTP response payloads in bytes',
  labelNames: ['method', 'route', 'status_code'],
  buckets: [100, 1000, 10000, 100000, 1000000, 10000000] // bytes
});
register.registerMetric(httpResponseSize);

// ===================================
// Business Metrics
// ===================================

/**
 * CVE Query Counter
 * Tracks CVE lookups across all sources
 */
const cveQueryCounter = new client.Counter({
  name: 'cti_cve_queries_total',
  help: 'Total number of CVE queries',
  labelNames: ['source', 'status'] // source: nvd, circl, vendor; status: success, error
});
register.registerMetric(cveQueryCounter);

/**
 * Threat Scan Counter
 * Tracks IP/domain/hash scans
 */
const threatScanCounter = new client.Counter({
  name: 'cti_threat_scans_total',
  help: 'Total number of threat scans',
  labelNames: ['scan_type', 'source', 'status'] // scan_type: ip, domain, hash; source: virustotal, abuseipdb
});
register.registerMetric(threatScanCounter);

/**
 * Detection Job Counter
 * Tracks detection analysis jobs
 */
const detectionJobCounter = new client.Counter({
  name: 'cti_detection_jobs_total',
  help: 'Total number of detection jobs processed',
  labelNames: ['status'] // status: completed, failed
});
register.registerMetric(detectionJobCounter);

/**
 * Detection Job Duration Histogram
 * Tracks how long detection jobs take to process
 */
const detectionJobDuration = new client.Histogram({
  name: 'cti_detection_job_duration_seconds',
  help: 'Duration of detection job processing in seconds',
  labelNames: ['status'],
  buckets: [1, 5, 10, 30, 60, 120, 300] // seconds
});
register.registerMetric(detectionJobDuration);

/**
 * KEV (Known Exploited Vulnerabilities) Counter
 * Tracks KEV catalog queries and matches
 */
const kevCounter = new client.Counter({
  name: 'cti_kev_queries_total',
  help: 'Total number of KEV catalog queries',
  labelNames: ['type', 'status'] // type: lookup, sync; status: success, error
});
register.registerMetric(kevCounter);

/**
 * Vendor CVE Counter
 * Tracks vendor-specific CVE queries
 */
const vendorCVECounter = new client.Counter({
  name: 'cti_vendor_cve_queries_total',
  help: 'Total number of vendor CVE queries',
  labelNames: ['vendor', 'status'] // vendor: cisco, palo-alto, microsoft
});
register.registerMetric(vendorCVECounter);

/**
 * FleetDM Query Counter
 * Tracks FleetDM/NVD/OSV vulnerability queries
 */
const fleetDMQueryCounter = new client.Counter({
  name: 'cti_fleetdm_queries_total',
  help: 'Total number of FleetDM vulnerability queries',
  labelNames: ['query_type', 'status'] // query_type: cpe, cve, osv, sbom
});
register.registerMetric(fleetDMQueryCounter);

/**
 * AI Chat Counter
 * Tracks AI-powered threat analysis queries
 */
const aiChatCounter = new client.Counter({
  name: 'cti_ai_chat_queries_total',
  help: 'Total number of AI chat queries',
  labelNames: ['provider', 'model', 'status'] // provider: openai, groq, gemini
});
register.registerMetric(aiChatCounter);

/**
 * AI Chat Duration Histogram
 * Tracks AI response times
 */
const aiChatDuration = new client.Histogram({
  name: 'cti_ai_chat_duration_seconds',
  help: 'Duration of AI chat queries in seconds',
  labelNames: ['provider', 'model'],
  buckets: [0.5, 1, 2, 5, 10, 20, 30] // seconds
});
register.registerMetric(aiChatDuration);

/**
 * OpenCTI Stream Counter
 * Tracks OpenCTI threat intelligence stream events
 */
const openctiStreamCounter = new client.Counter({
  name: 'cti_opencti_stream_events_total',
  help: 'Total number of OpenCTI stream events processed',
  labelNames: ['event_type', 'status']
});
register.registerMetric(openctiStreamCounter);

// ===================================
// Middleware Function
// ===================================

/**
 * Express middleware to track HTTP metrics
 */
const metricsMiddleware = (req, res, next) => {
  // Skip metrics endpoint itself
  if (req.path === '/metrics') {
    return next();
  }

  const startTime = Date.now();
  activeConnections.inc();

  // Track request size
  const requestSize = parseInt(req.get('content-length') || '0', 10);
  if (requestSize > 0) {
    httpRequestSize.observe(
      { method: req.method, route: req.route?.path || req.path },
      requestSize
    );
  }

  // Override res.send to capture response size
  const originalSend = res.send;
  res.send = function (data) {
    // Convert data to string if it's an object
    const dataStr = typeof data === 'object' ? JSON.stringify(data) : (data || '');
    const responseSize = Buffer.byteLength(dataStr, 'utf8');
    httpResponseSize.observe(
      {
        method: req.method,
        route: req.route?.path || req.path,
        status_code: res.statusCode
      },
      responseSize
    );
    originalSend.apply(res, arguments);
  };

  // Track metrics on response finish
  res.on('finish', () => {
    const duration = (Date.now() - startTime) / 1000; // convert to seconds
    const route = req.route?.path || req.path;
    const labels = {
      method: req.method,
      route: normalizeRoute(route),
      status_code: res.statusCode
    };

    httpRequestDuration.observe(labels, duration);
    httpRequestCounter.inc(labels);
    activeConnections.dec();
  });

  next();
};

/**
 * Normalize route paths for consistent labeling
 * Replaces dynamic segments with placeholders
 */
function normalizeRoute(route) {
  if (!route) return 'unknown';

  // Replace common ID patterns with placeholders
  return route
    .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '/:id') // UUID
    .replace(/\/[0-9]+/g, '/:id') // numeric IDs
    .replace(/\/CVE-\d{4}-\d+/gi, '/:cve_id') // CVE IDs
    .replace(/\/\d+\.\d+\.\d+\.\d+/g, '/:ip') // IP addresses
    .replace(/\/[a-f0-9]{32,}/gi, '/:hash'); // hashes
}

// ===================================
// Export Metrics
// ===================================

module.exports = {
  register,
  metricsMiddleware,

  // Metrics objects for external use
  metrics: {
    httpRequestDuration,
    httpRequestCounter,
    activeConnections,
    httpRequestSize,
    httpResponseSize,
    cveQueryCounter,
    threatScanCounter,
    detectionJobCounter,
    detectionJobDuration,
    kevCounter,
    vendorCVECounter,
    fleetDMQueryCounter,
    aiChatCounter,
    aiChatDuration,
    openctiStreamCounter
  }
};
