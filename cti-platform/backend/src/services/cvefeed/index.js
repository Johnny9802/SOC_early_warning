const config = require('../../config/config');
const CVEFeedCoreService = require('./cvefeed-core.service');
const logger = require('../../utils/logger');

/**
 * CVEFeed Service Module
 *
 * This module exports a configured instance of the CVEFeedCoreService
 * It maintains backward compatibility with the original monolithic service
 *
 * Directory structure:
 * - cvefeed-cache.service.js: Handles all caching operations (in-memory, Redis rate limiting, provider cooldowns)
 * - cvefeed-api.service.js: Handles all external API calls (NVD, CVE.org, CIRCL)
 * - cvefeed-formatter.service.js: Handles data formatting from different providers
 * - cvefeed-core.service.js: Main orchestrator that coordinates all services
 * - index.js: Exports configured service instance
 *
 * Usage:
 *   const cveFeedService = require('./services/cvefeed');
 *   const results = await cveFeedService.searchCVEsByKeyword('windows', 20, 'nvd');
 */

let cveFeedServiceInstance = null;

/**
 * Get or create singleton instance of CVEFeedCoreService
 * @returns {CVEFeedCoreService} Configured service instance
 */
function getCVEFeedService() {
  if (!cveFeedServiceInstance) {
    logger.info('Initializing CVEFeed Service (refactored modular version)...');

    cveFeedServiceInstance = new CVEFeedCoreService(config);

    logger.info('CVEFeed Service initialized successfully');
  }

  return cveFeedServiceInstance;
}

// Export singleton instance
module.exports = getCVEFeedService();

// Also export the class for testing purposes
module.exports.CVEFeedCoreService = CVEFeedCoreService;
module.exports.getCVEFeedService = getCVEFeedService;
