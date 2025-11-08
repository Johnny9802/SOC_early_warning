const logger = require('../utils/logger');

require('dotenv').config();

// ✅ SECURITY: Validate critical environment variables for production
if (process.env.NODE_ENV === 'production') {
  const requiredEnvVars = [
    'DATABASE_URL',
    'REDIS_URL',
    'OPENCTI_URL',
    'OPENCTI_TOKEN'
  ];

  const missing = requiredEnvVars.filter(varName => !process.env[varName]);

  if (missing.length > 0) {
    logger.error('❌ CRITICAL: Missing required environment variables for production:');
    missing.forEach(varName => logger.error(`   - ${varName}`));
    logger.error('\n⚠️  Please configure these in your .env file before deploying to production.');
    process.exit(1);
  }

  // Validate DATABASE_URL doesn't contain default passwords
  const dbUrl = process.env.DATABASE_URL || '';
  const dangerousPasswords = ['password', 'cti_password_dev', 'CHANGE_ME', 'postgres', '123456'];

  if (dangerousPasswords.some(pwd => dbUrl.includes(pwd))) {
    logger.error('❌ CRITICAL: DATABASE_URL contains a default or weak password!');
    logger.error('⚠️  Please set a strong password in production.');
    process.exit(1);
  }

  logger.info('✅ Environment validation passed for production');
}

module.exports = {
  port: process.env.PORT || 3001,
  nodeEnv: process.env.NODE_ENV || 'development',

  parseNumber(value, fallback) {
    const parsed = parseInt(value, 10);
    return Number.isFinite(parsed) ? parsed : fallback;
  },

  // Database
  database: {
    // PostgreSQL (primary)
    url: process.env.DATABASE_URL || 'postgresql://cti_user:cti_password_dev@localhost:5432/cti_platform'
  },

  // Redis Cache
  redis: {
    url: process.env.REDIS_URL || 'redis://:cti_redis_dev@localhost:6379',
    ttl: {
      short: 5 * 60, // 5 minutes
      medium: 60 * 60, // 1 hour
      long: 24 * 60 * 60 // 24 hours
    }
  },

  // Elasticsearch
  elasticsearch: {
    url: process.env.ELASTICSEARCH_URL || 'http://localhost:9200',
    indexPrefix: 'cti_'
  },

  // API Keys - Simple direct access
  otxKey: process.env.OTX_KEY,
  greynoiseKey: process.env.GREYNOISE_KEY,
  shodanKey: process.env.SHODAN_KEY,
  abusechKey: process.env.ABUSECH_KEY,
  vulnersKey: process.env.VULNERS_KEY,
  ipinfoKey: process.env.IPINFO_KEY,
  whoisxmlapiKey: process.env.WHOISXMLAPI_KEY,
  l8gtKey: process.env.L8GT_KEY,
  abuseipdbKey: process.env.ABUSEIPDB_API_KEY,
  virusTotalKey: process.env.VT_API_KEY,

  // API Keys and URLs
  apis: {
    virusTotal: {
      apiKey: process.env.VT_API_KEY,
      baseUrl: 'https://www.virustotal.com/api/v3',
      dailyQuota: parseInt(process.env.VT_DAILY_QUOTA || '500', 10),
      rateWindowSeconds: parseInt(process.env.VT_RATE_WINDOW_SECONDS || '60', 10),
      rateMaxRequests: parseInt(process.env.VT_RATE_MAX_REQUESTS || '4', 10)
    },
    abuseIPDB: {
      apiKey: process.env.ABUSEIPDB_API_KEY,
      baseUrl: 'https://api.abuseipdb.com/api/v2',
      dailyQuota: parseInt(process.env.ABUSEIPDB_DAILY_QUOTA || '1000', 10)
    },
    cveFeed: {
      apiKey: process.env.CVEFEED_API_KEY,
      baseUrl: 'https://cve.circl.lu/api',
      maxRequestsPerHour: parseInt(process.env.CVE_MAX_REQUESTS_PER_HOUR) || 30
    },
    // Threat intel sources
    greyNoise: {
      apiKey: process.env.GREYNOISE_KEY,
      baseUrl: 'https://api.greynoise.io/v3',
      dailyQuota: parseInt(process.env.GREYNOISE_DAILY_QUOTA || '500', 10)
    },
    shodan: {
      apiKey: process.env.SHODAN_KEY,
      baseUrl: 'https://api.shodan.io',
      dailyQuota: parseInt(process.env.SHODAN_DAILY_QUOTA || '100', 10)
    },
    otx: {
      apiKey: process.env.OTX_KEY,
      baseUrl: 'https://otx.alienvault.com/api/v1',
      dailyQuota: parseInt(process.env.OTX_DAILY_QUOTA || '1000', 10)
    },
    ipinfo: {
      apiKey: process.env.IPINFO_KEY,
      baseUrl: 'https://ipinfo.io',
      dailyQuota: parseInt(process.env.IPINFO_DAILY_QUOTA || '1000', 10)
    },
    maxmind: {
      apiKey: process.env.MAXMIND_API_KEY,
      accountId: process.env.MAXMIND_ACCOUNT_ID,
      baseUrl: 'https://geoip.maxmind.com/geoip/v2.1',
      dailyQuota: parseInt(process.env.MAXMIND_DAILY_QUOTA || '1000', 10)
    },
    vulners: {
      apiKey: process.env.VULNERS_KEY,
      baseUrl: 'https://vulners.com/api/v3'
    },
    whoisxml: {
      apiKey: process.env.WHOISXMLAPI_KEY,
      baseUrl: 'https://www.whoisxmlapi.com/whoisserver/WhoisService'
    },
    epss: {
      baseUrl: 'https://api.first.org/data/v1/epss'
    },
    cisaKev: {
      baseUrl: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
    },
    threatFox: {
      baseUrl: 'https://threatfox-api.abuse.ch/api/v1'
    },
    urlHaus: {
      baseUrl: 'https://urlhaus-api.abuse.ch/v1'
    },
    openCTI: {
      url: process.env.OPENCTI_URL || 'http://localhost:8080',
      token: process.env.OPENCTI_TOKEN
    },
    ai: {
      provider: process.env.AI_PROVIDER || 'groq',
      openai: {
        apiKey: process.env.OPENAI_API_KEY,
        model: process.env.OPENAI_MODEL || 'gpt-4'
      },
      groq: {
        apiKey: process.env.GROQ_API_KEY,
        model: process.env.GROQ_MODEL || 'llama-3.1-70b-versatile',
        fallbackModels: (process.env.GROQ_FALLBACK_MODELS || 'llama-3.1-8b-instant').split(',').map(m => m.trim()).filter(Boolean)
      },
      gemini: {
        apiKey: process.env.GEMINI_API_KEY,
        model: process.env.GEMINI_MODEL || 'gemini-1.5-flash',
        apiVersion: process.env.GEMINI_API_VERSION || 'v1beta'
      }
    }
  },

  // Rate Limiting
  rateLimit: {
    general: {
      windowMs: parseInt(process.env.GENERAL_RATE_WINDOW_MS) || 15 * 60 * 1000, // 15 minutes
      max: parseInt(process.env.GENERAL_RATE_LIMIT) || 10000 // INCREASED for development
    },
    cve: {
      windowMs: 60 * 60 * 1000, // 1 hour
      max: parseInt(process.env.CVE_MAX_REQUESTS_PER_HOUR) || 1000 // INCREASED for development
    }
  },

  // Security
  cors: {
    origin: process.env.CORS_ORIGIN || 'http://localhost:3000',
    credentials: true
  },

  // Cache settings
  cache: {
    cveTTL: 60 * 60 * 1000 // 1 hour in milliseconds
  },

  // Vendors for detection breakdown
  vendors: [
    'Kaspersky',
    'McAfee',
    'Sophos',
    'ESET',
    'Bitdefender',
    'Avast',
    'AVG',
    'Norton',
    'Trend Micro',
    'Fortinet'
  ]
};
