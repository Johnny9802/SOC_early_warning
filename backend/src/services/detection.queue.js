/**
 * Detection Job Queue Service
 * Uses BullMQ for asynchronous detection job processing
 */

const { Queue, Worker, QueueEvents } = require('bullmq');
const config = require('../config/config');
const CVEStore = require('./cve.store');
const virusTotalService = require('./virustotal.service');
const logger = require('../utils/logger');


// Redis connection for BullMQ
const connection = {
  host: process.env.REDIS_HOST || 'redis',
  port: parseInt(process.env.REDIS_PORT || '6379', 10),
  password: process.env.REDIS_PASSWORD || 'cti_redis_dev'
};

/**
 * Detection Queue Manager
 */
class DetectionQueue {
  constructor() {
    // Create queue for detection jobs
    this.queue = new Queue('detection-jobs', {
      connection,
      defaultJobOptions: {
        attempts: 3,
        backoff: {
          type: 'exponential',
          delay: 2000
        },
        removeOnComplete: 100, // Keep last 100 completed jobs
        removeOnFail: 200 // Keep last 200 failed jobs
      }
    });

    // Queue events for monitoring
    this.queueEvents = new QueueEvents('detection-jobs', { connection });

    // Setup event listeners
    this.setupEventListeners();

    logger.info('🔄 Detection Queue initialized');
  }

  static instance = null;

  static getInstance() {
    if (!DetectionQueue.instance) {
      DetectionQueue.instance = new DetectionQueue();
    }
    return DetectionQueue.instance;
  }

  /**
   * Setup event listeners for queue monitoring
   */
  setupEventListeners() {
    this.queueEvents.on('completed', ({ jobId, returnvalue }) => {
      logger.info(`✅ Detection job ${jobId} completed`);
    });

    this.queueEvents.on('failed', ({ jobId, failedReason }) => {
      logger.error(`❌ Detection job ${jobId} failed: ${failedReason}`);
    });

    this.queueEvents.on('progress', ({ jobId, data }) => {
      logger.info(`⏳ Detection job ${jobId} progress: ${data}%`);
    });
  }

  /**
   * Add a detection job to the queue
   * @param {Object} jobData - { country, indicators, type, metadata }
   * @returns {Promise<Job>}
   */
  async addDetectionJob(jobData) {
    const { country, indicators, type = 'ioc', metadata = {} } = jobData;

    if (!indicators || !Array.isArray(indicators) || indicators.length === 0) {
      throw new Error('Indicators array is required and must not be empty');
    }

    const job = await this.queue.add('detect', {
      country: country?.toUpperCase(),
      indicators,
      type,
      metadata,
      timestamp: new Date().toISOString()
    }, {
      jobId: `detection-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      priority: metadata.priority || 5
    });

    logger.info(`📋 Detection job queued: ${job.id}`);
    return job;
  }

  /**
   * Get job status
   * @param {string} jobId
   */
  async getJobStatus(jobId) {
    const job = await this.queue.getJob(jobId);

    if (!job) {
      return { exists: false, jobId };
    }

    const state = await job.getState();
    const progress = job.progress;
    const result = job.returnvalue;
    const failedReason = job.failedReason;

    return {
      exists: true,
      jobId: job.id,
      state,
      progress,
      result,
      failedReason,
      data: job.data,
      attemptsMade: job.attemptsMade,
      timestamp: job.timestamp
    };
  }

  /**
   * Get all jobs with a specific state
   * @param {string} state - active, waiting, completed, failed, delayed
   */
  async getJobsByState(state = 'active', start = 0, end = 10) {
    const jobs = await this.queue.getJobs([state], start, end);

    return Promise.all(
      jobs.map(async (job) => ({
        id: job.id,
        state: await job.getState(),
        progress: job.progress,
        data: job.data,
        timestamp: job.timestamp,
        attemptsMade: job.attemptsMade
      }))
    );
  }

  /**
   * Get queue metrics
   */
  async getMetrics() {
    const [waiting, active, completed, failed, delayed] = await Promise.all([
      this.queue.getWaitingCount(),
      this.queue.getActiveCount(),
      this.queue.getCompletedCount(),
      this.queue.getFailedCount(),
      this.queue.getDelayedCount()
    ]);

    return {
      waiting,
      active,
      completed,
      failed,
      delayed,
      total: waiting + active + completed + failed + delayed
    };
  }

  /**
   * Clean old jobs
   */
  async cleanQueue(grace = 3600000) { // 1 hour default
    await this.queue.clean(grace, 100, 'completed');
    await this.queue.clean(grace, 100, 'failed');
    logger.info('🗑️  Queue cleaned');
  }

  /**
   * Pause queue
   */
  async pause() {
    await this.queue.pause();
    logger.info('⏸️  Queue paused');
  }

  /**
   * Resume queue
   */
  async resume() {
    await this.queue.resume();
    logger.info('▶️  Queue resumed');
  }

  /**
   * Close queue connection
   */
  async close() {
    await this.queue.close();
    await this.queueEvents.close();
    logger.info('🔌 Queue connection closed');
  }
}

/**
 * Detection Worker
 * Processes detection jobs from the queue
 */
class DetectionWorker {
  constructor(concurrency = 5) {
    this.worker = new Worker('detection-jobs', this.processJob.bind(this), {
      connection,
      concurrency,
      limiter: {
        max: 10, // Max 10 jobs
        duration: 1000 // per second
      }
    });

    this.cveStore = CVEStore.getInstance();

    // Setup worker event listeners
    this.setupEventListeners();

    logger.info(`👷 Detection Worker started (concurrency: ${concurrency})`);
  }

  /**
   * Setup worker event listeners
   */
  setupEventListeners() {
    this.worker.on('completed', (job, result) => {
      logger.info(`✅ Worker completed job ${job.id}: ${result.matched} matches`);
    });

    this.worker.on('failed', (job, err) => {
      logger.error(`❌ Worker failed job ${job.id}:`, err.message);
    });

    this.worker.on('error', (err) => {
      logger.error('❌ Worker error:', err);
    });
  }

  /**
   * Process a detection job
   * @param {Job} job - BullMQ job
   */
  async processJob(job) {
    const { country, indicators, type, metadata } = job.data;

    logger.info(`🔍 Processing detection job ${job.id} - ${indicators.length} indicators (type: ${type})`);

    try {
      const results = [];
      let matched = 0;
      const typeBreakdown = {};

      // Handle 'all' type with categorized indicators
      if (type === 'all' && indicators.length > 0 && indicators[0].type) {
        logger.info(`🔍 Processing mixed indicator types (auto-detected)`);

        // Process categorized indicators
        for (let i = 0; i < indicators.length; i++) {
          const { value, type: detectedType } = indicators[i];

          // Update progress
          const progress = Math.round(((i + 1) / indicators.length) * 100);
          await job.updateProgress(progress);

          // Track type breakdown
          typeBreakdown[detectedType] = (typeBreakdown[detectedType] || 0) + 1;

          // Simulate detection
          const isMatch = await this.detectIndicator(value, detectedType);

          if (isMatch) {
            matched++;
            results.push({
              indicator: value,
              type: detectedType,
              matched: true,
              timestamp: new Date().toISOString(),
              metadata: {
                severity: this.calculateSeverity(value),
                confidence: Math.random() * 100
              }
            });
          }

          // Small delay to prevent rate limiting
          await this.delay(100);
        }

        logger.info(`🔍 Type breakdown:`, typeBreakdown);
      } else {
        // Standard processing for single-type indicators
        for (let i = 0; i < indicators.length; i++) {
          const indicator = indicators[i];

          // Update progress
          const progress = Math.round(((i + 1) / indicators.length) * 100);
          await job.updateProgress(progress);

          // Simulate detection (replace with actual API calls)
          const isMatch = await this.detectIndicator(indicator, type);

          if (isMatch) {
            matched++;
            results.push({
              indicator,
              type,
              matched: true,
              timestamp: new Date().toISOString(),
              metadata: {
                severity: this.calculateSeverity(indicator),
                confidence: Math.random() * 100
              }
            });
          }

          // Small delay to prevent rate limiting
          await this.delay(100);
        }
      }

      // Store results in CVE store
      if (results.length > 0) {
        await this.cveStore.push(country, {
          job_id: job.id,
          type: 'detection-result',
          timestamp: new Date().toISOString(),
          total_indicators: indicators.length,
          matched,
          type_breakdown: type === 'all' ? typeBreakdown : undefined,
          results: results.slice(0, 10), // Store top 10
          metadata
        });
      }

      return {
        success: true,
        job_id: job.id,
        total: indicators.length,
        matched,
        type_breakdown: type === 'all' ? typeBreakdown : undefined,
        timestamp: new Date().toISOString()
      };
    } catch (error) {
      logger.error(`Detection job ${job.id} error:`, error);
      throw error;
    }
  }

  /**
   * Detect a single indicator (stub - implement real detection)
   * @param {string} indicator
   * @param {string} type
   */
  async detectIndicator(indicator, type) {
    // ✅ REAL VIRUSTOTAL INTEGRATION
    try {
      logger.info(`🔬 [Detection] Scanning ${type}: ${indicator}`);
      const vtResult = await virusTotalService.scan(indicator, type);

      if (vtResult.success) {
        logger.info(`✅ [Detection] Result: ${vtResult.malicious ? 'MALICIOUS' : 'CLEAN'} (${vtResult.detection_count || 0}/${vtResult.total_engines || 0})`);
        return vtResult.malicious;
      }

      logger.warn(`⚠️ [Detection] VirusTotal scan inconclusive for ${indicator}`);
      return false;
    } catch (error) {
      logger.error(`❌ [Detection] VirusTotal scan failed for ${indicator}:`, error.message);
      // Fallback: Return false instead of random
      return false;
    }
  }

  /**
   * Calculate severity based on indicator
   */
  calculateSeverity(indicator) {
    // Stub - implement real severity calculation
    const random = Math.random();
    if (random > 0.8) return 'critical';
    if (random > 0.6) return 'high';
    if (random > 0.4) return 'medium';
    return 'low';
  }

  /**
   * Delay utility
   */
  delay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  /**
   * Close worker
   */
  async close() {
    await this.worker.close();
    logger.info('👷 Worker closed');
  }
}

module.exports = {
  DetectionQueue,
  DetectionWorker
};
