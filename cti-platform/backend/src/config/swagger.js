/**
 * Swagger/OpenAPI Configuration
 * Provides comprehensive API documentation for the CTI Platform
 */

const swaggerJsdoc = require('swagger-jsdoc');

const options = {
  definition: {
    openapi: '3.0.0',
    info: {
      title: 'CTI Platform API',
      version: '1.0.0',
      description: `
# Cyber Threat Intelligence Platform API

A comprehensive threat intelligence platform integrating multiple security data sources:

## Key Features
- 🔍 **Real-time Threat Scanning**: IP, domain, hash, CVE analysis
- 🌐 **OpenCTI Integration**: STIX 2.1 threat intelligence
- 🛡️ **Vulnerability Management**: NVD, OSV, FleetDM, CISA KEV
- 📊 **Analytics**: Geographic threat distribution, national security insights
- 🚨 **Active Attack Monitoring**: NCSCC real-time alerts
- 🏢 **Vendor CVE Feeds**: Cisco, Palo Alto, Microsoft
- 🤖 **AI-Powered Chat**: Threat intelligence assistant
- 📈 **Prometheus Metrics**: Performance and health monitoring

## Data Sources
- AlienVault OTX
- VirusTotal
- AbuseIPDB
- GreyNoise
- Shodan
- NVD (National Vulnerability Database)
- CISA KEV Catalog
- OpenCTI (STIX 2.1)
- FleetDM
- DefectDojo

## Rate Limiting
- Health checks: 100 requests per 15 minutes
- Analytics: 50 requests per 15 minutes
- Scanning: 10 requests per 15 minutes
- General: 30 requests per 15 minutes
      `,
      contact: {
        name: 'CTI Platform Support',
        email: 'admin@cti-platform.local',
      },
      license: {
        name: 'MIT',
        url: 'https://opensource.org/licenses/MIT',
      },
    },
    servers: [
      {
        url: 'http://localhost:3001',
        description: 'Development server',
      },
      {
        url: 'http://localhost:3001',
        description: 'Production server (update in deployment)',
      },
    ],
    tags: [
      {
        name: 'Health',
        description: 'Health check and status endpoints',
      },
      {
        name: 'Scan',
        description: 'IOC scanning (IP, domain, hash, CVE)',
      },
      {
        name: 'Threat Intelligence',
        description: 'OpenCTI STIX 2.1 threat data',
      },
      {
        name: 'Vulnerabilities',
        description: 'CVE and vulnerability management',
      },
      {
        name: 'Analytics',
        description: 'Threat analytics and statistics',
      },
      {
        name: 'Geographic',
        description: 'Geographic threat distribution',
      },
      {
        name: 'National Security',
        description: 'National security insights',
      },
      {
        name: 'NCSCC',
        description: 'NCSCC active attack monitoring',
      },
      {
        name: 'Threat Actors',
        description: 'Threat actor profiles',
      },
      {
        name: 'Detection',
        description: 'Async detection job processing',
      },
      {
        name: 'Vendor',
        description: 'Vendor-specific CVE feeds',
      },
      {
        name: 'Devices',
        description: 'Device management and CVE filtering',
      },
      {
        name: 'KEV',
        description: 'CISA Known Exploited Vulnerabilities',
      },
      {
        name: 'FleetDM',
        description: 'FleetDM/NVD/OSV vulnerability management',
      },
      {
        name: 'Chat',
        description: 'AI-powered threat intelligence chat',
      },
      {
        name: 'Connectors',
        description: 'Connector status monitoring',
      },
      {
        name: 'Metrics',
        description: 'Prometheus metrics',
      },
    ],
    components: {
      schemas: {
        Error: {
          type: 'object',
          properties: {
            success: {
              type: 'boolean',
              example: false,
            },
            error: {
              type: 'string',
              example: 'Error message',
            },
          },
        },
        HealthResponse: {
          type: 'object',
          properties: {
            success: {
              type: 'boolean',
              example: true,
            },
            message: {
              type: 'string',
              example: 'CTI Platform API is running',
            },
            timestamp: {
              type: 'string',
              format: 'date-time',
              example: '2025-10-26T10:00:00.000Z',
            },
          },
        },
        ScanRequest: {
          type: 'object',
          required: ['ioc', 'type'],
          properties: {
            ioc: {
              type: 'string',
              description: 'Indicator of Compromise to scan',
              example: '1.1.1.1',
            },
            type: {
              type: 'string',
              enum: ['ip', 'domain', 'hash', 'cve'],
              description: 'Type of IOC',
              example: 'ip',
            },
          },
        },
        IPScanResult: {
          type: 'object',
          properties: {
            success: {
              type: 'boolean',
              example: true,
            },
            ioc: {
              type: 'string',
              example: '1.1.1.1',
            },
            type: {
              type: 'string',
              example: 'ip',
            },
            timestamp: {
              type: 'string',
              format: 'date-time',
            },
            sources: {
              type: 'object',
              properties: {
                greynoise: { type: 'object' },
                abuseipdb: { type: 'object' },
                shodan: { type: 'object' },
                alienvault: { type: 'object' },
              },
            },
            summary: {
              type: 'object',
              properties: {
                malicious_count: { type: 'integer' },
                clean_count: { type: 'integer' },
                unknown_count: { type: 'integer' },
                total_sources: { type: 'integer' },
                threat_level: {
                  type: 'string',
                  enum: ['high', 'medium', 'low', 'clean'],
                },
              },
            },
          },
        },
        CVE: {
          type: 'object',
          properties: {
            id: { type: 'string', example: 'CVE-2024-1234' },
            description: { type: 'string' },
            severity: {
              type: 'string',
              enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'],
            },
            cvss_score: { type: 'number', example: 9.8 },
            published_date: { type: 'string', format: 'date-time' },
            modified_date: { type: 'string', format: 'date-time' },
            cpe: { type: 'array', items: { type: 'string' } },
          },
        },
        ThreatActor: {
          type: 'object',
          properties: {
            id: { type: 'string' },
            name: { type: 'string' },
            description: { type: 'string' },
            aliases: { type: 'array', items: { type: 'string' } },
            first_seen: { type: 'string', format: 'date-time' },
            last_seen: { type: 'string', format: 'date-time' },
            country: { type: 'string' },
            motivation: { type: 'string' },
            sophistication: { type: 'string' },
          },
        },
      },
      securitySchemes: {
        ApiKeyAuth: {
          type: 'apiKey',
          in: 'header',
          name: 'X-API-Key',
          description: 'API key for authenticated endpoints (future use)',
        },
      },
    },
  },
  // Paths to files containing OpenAPI definitions
  apis: [
    './src/routes/*.routes.js',
    './src/routes/*.js',
  ],
};

const swaggerSpec = swaggerJsdoc(options);

module.exports = swaggerSpec;
