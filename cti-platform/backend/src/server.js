require('dotenv').config();

// ===================================================
// SECURITY: Environment Variable Validation
// ===================================================
// Validate all required environment variables before starting the server
// This prevents runtime errors and ensures all secrets are properly configured
const { validateEnv } = require('./utils/validateEnv');

// Note: logger can only be imported AFTER validateEnv() succeeds
// because logger depends on validated env vars
try {
  validateEnv();
} catch (error) {
  // Cannot use logger here since env validation failed
  logger.error('❌ CRITICAL: Environment validation failed!');
  logger.error(error.message);
  process.exit(1); // Exit immediately - don't start server with invalid config
}
// ===================================================

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const compression = require('compression');
const cookieParser = require('cookie-parser');
const swaggerUi = require('swagger-ui-express');
const swaggerSpec = require('./config/swagger');
const config = require('./config/config');
const { healthLimiter, analyticsLimiter, generalLimiter, strictLimiter } = require('./middleware/rateLimit');
const { register, metricsMiddleware } = require('./middleware/metrics');
const { csrfTokenMiddleware, conditionalCsrfProtection, csrfExempt } = require('./middleware/csrf');
const MetricsCollectorService = require('./services/metrics-collector.service');
// NOTE: SQLite database initialization removed - using PostgreSQL now
// const { initDatabase } = require('./database/db');

// Import routes
const scanRoutes = require('./routes/scan.routes');
const threatRoutes = require('./routes/threat.routes');
const chatRoutes = require('./routes/chat.routes');
const vulnerabilityRoutes = require('./routes/vulnerability.routes');
const threatActorsRoutes = require('./routes/threatactors.routes');
const geographicRoutes = require('./routes/geographic.routes');
const openctiRoutes = require('./routes/opencti.routes');
const cveRoutes = require('./routes/cve.routes');
const cveIntelligenceRoutes = require('./routes/cve.intelligence.routes');
const detectionRoutes = require('./routes/detection.routes');
const healthRoutes = require('./routes/health.routes');
const nationalSecurityRoutes = require('./routes/nationalsecurity.routes');
const ncsccRoutes = require('./routes/ncscc.routes');
const enhancedNcsccRoutes = require('./routes/enhanced.ncscc.routes');
const vendorRoutes = require('./routes/vendor.routes');
const deviceRoutes = require('./routes/device.routes');
const kevRoutes = require('./routes/kev.routes');
const fleetdmRoutes = require('./routes/fleetdm.routes');
const threatIntelRoutes = require('./routes/threat-intel.routes'); // NEW: OpenCTI Stream integration
// TEMPORARILY DISABLED: ES Module issue with p-retry dependency
// const cveMapsRoutes = require('./routes/cvemaps.routes'); // NEW: CVE Maps - Network topology and device vulnerability mapping
const connectorsRoutes = require('./routes/connectors.routes'); // NEW: Connector status monitoring
const epssPredictionRoutes = require('./routes/epssPrediction.routes'); // NEW: EPSS-Plus CVE Prediction with Actor Intelligence
const dataIngestionRoutes = require('./routes/dataIngestion.routes'); // NEW: Data ingestion for EPSS-Plus
const metricsRoutes = require('./routes/metrics.routes'); // ✅ Day 4: Enhanced Prometheus metrics (Pool + Cache)
const { router: activitiesRoutes } = require('./routes/activities.routes'); // NEW: Recent Activity Management
const iocRoutes = require('./routes/ioc.routes'); // NEW: IOC Intelligence for APT targeting specific countries
const realtimeCveRoutes = require('./routes/realtime-cve.routes'); // NEW: Real-time CVE enrichment with EPSS
const logger = require('./utils/logger');


const app = express();

// Initialize Metrics Collector
const metricsCollector = new MetricsCollectorService(register);

// Initialize database - PostgreSQL is initialized via Docker migrations
// initDatabase();

// Initialize vendor CVE services
const VendorCVEAggregatorService = require('./services/vendor-cve-aggregator.service');
const CiscoESAService = require('./services/vendors/cisco-esa.service');
const CiscoFirepowerService = require('./services/vendors/cisco-firepower.service');
const PaloAltoService = require('./services/vendors/palo-alto.service');

const vendorAggregator = new VendorCVEAggregatorService();

// Register vendor services
vendorAggregator.registerVendor('cisco-esa', new CiscoESAService());
vendorAggregator.registerVendor('cisco-firepower', new CiscoFirepowerService());
vendorAggregator.registerVendor('palo-alto', new PaloAltoService());

logger.info(`Registered ${vendorAggregator.vendors.size} vendor CVE sources`);

// Make available to routes
app.locals.vendorAggregator = vendorAggregator;
app.locals.metricsCollector = metricsCollector;

// Initialize Detection Worker (async job processing)
const { DetectionWorker } = require('./services/detection.queue');
let detectionWorker;

// Start worker after a short delay to ensure dependencies are ready
setTimeout(() => {
  detectionWorker = new DetectionWorker(5); // 5 concurrent jobs
}, 2000);

// Initialize Device CVE Import Service (automatic CVE refresh)
const deviceCVEImport = require('./services/device-cve-import.service');

// Start scheduled CVE import (every 1 hour)
setTimeout(() => {
  logger.info('🔄 Starting automatic CVE import for configured devices...');
  deviceCVEImport.startScheduledImport();
}, 5000); // Start after 5 seconds

// Initialize FleetDM/NVD/OSV Vulnerability Scheduler
const vulnerabilityScheduler = require('./scheduler/vulnerability-jobs');

// Initialize CVE Import Scheduler (Daily Batch + Real-time Fetch)
const cveImportScheduler = require('./scheduler/cve-import-jobs');

// Start vulnerability jobs after delay
setTimeout(() => {
  logger.info('🔄 Starting FleetDM/NVD/OSV vulnerability scheduler...');
  vulnerabilityScheduler.start();
}, 10000); // Start after 10 seconds

// Start CVE import scheduler after delay
setTimeout(() => {
  logger.info('🔄 Starting CVE import scheduler (Daily Batch + Real-time Fetch)...');
  cveImportScheduler.start();
}, 12000); // Start after 12 seconds

// Start metrics collection (after infrastructure is ready)
setTimeout(() => {
  logger.info('📊 Starting metrics collection...');
  // Note: Pass database, redis, and queue instances when available
  // metricsCollector.startPeriodicCollection({ db, redis, queues: [detectionQueue] });
}, 15000); // Start after 15 seconds

// Graceful shutdown
process.on('SIGTERM', async () => {
  logger.info('🛑 SIGTERM received, shutting down gracefully...');
  if (detectionWorker) await detectionWorker.close();
  vulnerabilityScheduler.stop();
  cveImportScheduler.stop();
  metricsCollector.stopPeriodicCollection();
  process.exit(0);
});

process.on('SIGINT', async () => {
  logger.info('🛑 SIGINT received, shutting down gracefully...');
  if (detectionWorker) await detectionWorker.close();
  vulnerabilityScheduler.stop();
  cveImportScheduler.stop();
  metricsCollector.stopPeriodicCollection();
  process.exit(0);
});

// Middleware
app.use(helmet());
app.use(compression());
app.use(cors({
  ...config.cors,
  credentials: true // Required for CSRF cookies
}));
app.use(cookieParser()); // ✅ FIXED HIGH #9: Cookie parser for CSRF tokens
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(metricsMiddleware); // Prometheus metrics collection
app.use(csrfTokenMiddleware); // ✅ FIXED HIGH #9: Set CSRF token on GET requests
app.use(conditionalCsrfProtection); // ✅ FIXED HIGH #9: Validate CSRF on POST/PUT/PATCH/DELETE
// NOTE: Rate limiters now applied per-route instead of globally

// Metrics endpoint for Prometheus
app.get('/metrics', async (req, res) => {
  try {
    res.set('Content-Type', register.contentType);
    const metrics = await register.metrics();
    res.end(metrics);
  } catch (error) {
    logger.error('Error generating metrics:', error);
    res.status(500).end();
  }
});

// Health check
app.get('/health', (req, res) => {
  res.json({
    success: true,
    message: 'CTI Platform API is running',
    timestamp: new Date().toISOString()
  });
});

// Swagger API Documentation
app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(swaggerSpec, {
  customCss: '.swagger-ui .topbar { display: none }',
  customSiteTitle: 'CTI Platform API Documentation',
}));

// OpenAPI JSON spec
app.get('/api-docs.json', (req, res) => {
  res.setHeader('Content-Type', 'application/json');
  res.send(swaggerSpec);
});

// Routes with appropriate rate limiting
app.use('/api/health', healthLimiter, healthRoutes); // Health checks - light limit
app.use('/api/opencti', csrfExempt, healthLimiter, openctiRoutes); // OpenCTI status - CSRF exempt (uses Bearer auth)
app.use('/api/activities', generalLimiter, activitiesRoutes); // Recent Activity Management - general limit
app.use('/api/ioc', generalLimiter, iocRoutes); // IOC Intelligence - APT indicators for specific countries
app.use('/api/ncscc', analyticsLimiter, ncsccRoutes); // NCSCC Active Attacks - moderate limit
app.use('/api/threat', analyticsLimiter, threatRoutes); // Analytics - moderate limit
app.use('/api/geographic', analyticsLimiter, geographicRoutes); // Geographic - moderate limit
app.use('/api/national-security', analyticsLimiter, nationalSecurityRoutes); // FIXED: National Security - with dash to match frontend
app.use('/api/scan', strictLimiter, scanRoutes); // Scanning - strict limit
app.use('/api/chat', strictLimiter, chatRoutes); // AI Chat - strict limit
app.use('/api/detection', strictLimiter, detectionRoutes); // Detection jobs - strict limit
app.use('/api/vulnerabilities', generalLimiter, vulnerabilityRoutes); // Vulnerabilities - general limit
app.use('/api/threat-actors', generalLimiter, threatActorsRoutes); // Threat actors - general limit
app.use('/api/cve-intelligence', generalLimiter, cveIntelligenceRoutes); // CVE Intelligence - general limit
app.use('/api/cve', generalLimiter, cveRoutes); // FIXED: CVE Storage routes - database operations
app.use('/api/vendor', generalLimiter, vendorRoutes); // Vendor-specific CVE sources (Palo Alto, Microsoft, Splunk, Cisco)
app.use('/api/devices', generalLimiter, deviceRoutes); // Device configuration and CVE filtering
app.use('/api/kev', generalLimiter, kevRoutes); // CISA KEV (Known Exploited Vulnerabilities) catalog
app.use('/api/ncscc', analyticsLimiter, enhancedNcsccRoutes); // Enhanced NCSCC with multi-source aggregation
app.use('/api/fleetdm', generalLimiter, fleetdmRoutes); // FleetDM/NVD/OSV vulnerability management
app.use('/api/threat-intel', generalLimiter, threatIntelRoutes); // NEW: OpenCTI Stream - real-time threat intelligence
// TEMPORARILY DISABLED: ES Module issue with p-retry dependency
// app.use('/api/cvemaps', generalLimiter, cveMapsRoutes); // NEW: CVE Maps - Network topology visualization and risk prioritization
app.use('/api/connectors', healthLimiter, connectorsRoutes); // NEW: Connector status monitoring - light limit for health checks
app.use('/api/epss-plus', generalLimiter, epssPredictionRoutes); // NEW: EPSS-Plus CVE Prediction - Bayesian scoring with Actor Intelligence
app.use('/api/data-ingestion', generalLimiter, dataIngestionRoutes); // NEW: Data ingestion for EPSS-Plus (EPSS, KEV, Metasploit, Threat Actors)
app.use('/api/realtime-cve', generalLimiter, realtimeCveRoutes); // NEW: Real-time CVE enrichment with auto-fetch and EPSS
app.use('/api/metrics', healthLimiter, metricsRoutes.router); // ✅ Day 4: Enhanced metrics endpoint (PostgreSQL pool + Redis cache)

// Error handler
app.use((err, req, res, next) => {
  logger.error('Error:', err);
  res.status(err.status || 500).json({
    success: false,
    error: err.message || 'Internal server error'
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    error: 'Route not found'
  });
});

// Start server
const PORT = config.port;
app.listen(PORT, () => {
  logger.info(`🚀 Soc Early Warnings Deck API running on port ${PORT}`);
  logger.info(`📊 Environment: ${config.nodeEnv}`);
  logger.info(`🔒 CORS enabled for: ${config.cors.origin}`);
  logger.info(`📈 Prometheus Metrics: /metrics`);
  logger.info(`📚 API Documentation: http://localhost:${PORT}/api-docs`);
  logger.info(`📄 OpenAPI Spec: http://localhost:${PORT}/api-docs.json`);
  logger.info(`🛡️  National Security Dashboard: /api/national-security/*`);
  logger.info(`🚨 NCSCC Active Attacks: /api/ncscc/active-attacks`);
  logger.info(`💾 CVE Database Storage: /api/cve/*`);
  logger.info(`⚡ CISA KEV Real-Time Threats: /api/kev/*`);
  logger.info(`🏢 Vendor CVE Sources: Cisco ESA, Cisco Firepower, Palo Alto Networks`);
  logger.info(`🌊 FleetDM/NVD/OSV Integration: /api/fleetdm/*`);
  logger.info(`   - CPE Match Queries: /api/fleetdm/v1/cve`);
  logger.info(`   - SBOM Analysis: /api/fleetdm/v1/sbom/ingest`);
  logger.info(`   - OSV Package Queries: /api/fleetdm/v1/osv`);
  logger.info(`   - Sync Status: /api/fleetdm/v1/sync/status`);
  logger.info(`🗺️  CVE Maps - Network Topology & Risk Management: /api/cvemaps/*`);
  logger.info(`   - DefectDojo Integration: Automated vulnerability management`);
  logger.info(`   - CVEMap/vulnx: Real-time CVE intelligence`);
  logger.info(`   - Risk Prioritization: KEV-aware scoring engine`);
  logger.info(`🎯 EPSS-Plus CVE Prediction: /api/epss-plus/*`);
  logger.info(`   - Bayesian Scoring Engine: Combines EPSS + KEV + CVSS + Trends`);
  logger.info(`   - Actor Intelligence: APT-based risk adjustment`);
  logger.info(`   - Priority Buckets: P1 (Critical) → P4 (Low) with remediation timelines`);
});

module.exports = app;
