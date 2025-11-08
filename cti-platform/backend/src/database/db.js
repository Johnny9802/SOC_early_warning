// DEPRECATED: SQLite database - replaced by PostgreSQL
// This file re-exports PostgreSQL operations for backward compatibility
// All database operations now use /src/database/postgres.js

const logger = require('../utils/logger');

logger.warn('[DEPRECATION] database/db.js (SQLite) is deprecated. Use database/postgres.js instead.');

// Re-export all PostgreSQL operations
const {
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
} = require('./postgres');

// Mock database object for any direct db.prepare() calls
const mockDb = {
  prepare: () => ({
    run: () => ({}),
    get: () => null,
    all: () => []
  }),
  exec: () => {},
  pragma: () => {},
  close: () => {}
};

// In-memory rate limiting (temporary solution until PostgreSQL rate limiting is implemented)
const rateLimitStore = {
  requests: [],
  cleanOldRequests: function() {
    const oneHourAgo = Date.now() - (60 * 60 * 1000);
    this.requests = this.requests.filter(timestamp => timestamp > oneHourAgo);
  },
  getRequestCount: function() {
    this.cleanOldRequests();
    return this.requests.length;
  },
  addRequest: function() {
    this.requests.push(Date.now());
  }
};

module.exports = {
  // PostgreSQL operations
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
  // Mock SQLite db for backward compatibility
  db: mockDb,
  // Legacy exports for old code
  chatOps: {
    createConversation: async () => ({ id: 1 }),
    addMessage: async () => ({ id: 1 }),
    getConversationHistory: async () => [],
    getRecentMessages: (limit = 10) => []
  },
  cveOps: vulnerabilityOps, // Alias
  cveRateLimitOps: rateLimitStore, // In-memory rate limiting
};
