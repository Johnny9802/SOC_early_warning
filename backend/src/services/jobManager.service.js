/**
 * Redis-based Job Manager
 * Provides persistent storage for async jobs to prevent data loss on restart
 * Fixes CRITICAL ISSUE #1: In-memory job storage
 */

const Redis = require('ioredis');
const config = require('../config/config');
const logger = require('../utils/logger');

/**
 * Parse Redis connection details from environment
 */
function getRedisConfig() {
  const redisUrl = process.env.REDIS_URL;

  if (redisUrl) {
    try {
      const url = new URL(redisUrl);
      return {
        host: url.hostname || 'redis',
        port: parseInt(url.port || '6379', 10),
        password: url.password || undefined,
        retryStrategy: (times) => {
          const delay = Math.min(times * 50, 2000);
          return delay;
        },
        maxRetriesPerRequest: 3
      };
    } catch (error) {
      logger.error('Failed to parse REDIS_URL:', error.message);
    }
  }

  return {
    host: process.env.REDIS_HOST || 'redis',
    port: parseInt(process.env.REDIS_PORT || '6379', 10),
    password: process.env.REDIS_PASSWORD || undefined,
    retryStrategy: (times) => {
      const delay = Math.min(times * 50, 2000);
      return delay;
    },
    maxRetriesPerRequest: 3
  };
}

class JobManager {
  constructor() {
    this.redis = new Redis(getRedisConfig());
    this.JOB_PREFIX = 'job:';
    this.JOB_INDEX = 'job:index'; // Sorted set for job listing
    this.JOB_TTL = 24 * 60 * 60; // 24 hours in seconds

    this.redis.on('error', (err) => {
      logger.error('JobManager Redis Error:', err);
    });

    this.redis.on('connect', () => {
      logger.info('✅ JobManager connected to Redis');
    });
  }

  /**
   * Create a new job
   */
  async createJob(jobId, jobData) {
    try {
      const job = {
        id: jobId,
        status: 'running',
        progress: {
          current: 0,
          total: 0,
          percentage: 0
        },
        stats: {
          imported: 0,
          failed: 0,
          batches: 0
        },
        startTime: new Date().toISOString(),
        endTime: null,
        error: null,
        ...jobData
      };

      const key = `${this.JOB_PREFIX}${jobId}`;

      // Store job data as JSON with TTL
      await this.redis.setex(key, this.JOB_TTL, JSON.stringify(job));

      // Add to sorted set index (score = timestamp for ordering)
      await this.redis.zadd(this.JOB_INDEX, Date.now(), jobId);

      logger.info(`📝 [JobManager] Created job ${jobId}`);
      return job;
    } catch (error) {
      logger.error(`❌ [JobManager] Failed to create job ${jobId}:`, error);
      throw error;
    }
  }

  /**
   * Get a job by ID
   */
  async getJob(jobId) {
    try {
      const key = `${this.JOB_PREFIX}${jobId}`;
      const data = await this.redis.get(key);

      if (!data) {
        return null;
      }

      return JSON.parse(data);
    } catch (error) {
      logger.error(`❌ [JobManager] Failed to get job ${jobId}:`, error);
      return null;
    }
  }

  /**
   * Update a job
   */
  async updateJob(jobId, updates) {
    try {
      const job = await this.getJob(jobId);

      if (!job) {
        logger.warn(`⚠️ [JobManager] Job ${jobId} not found for update`);
        return false;
      }

      // Merge updates
      const updatedJob = { ...job, ...updates };

      // Update timestamps
      updatedJob.lastUpdated = new Date().toISOString();

      const key = `${this.JOB_PREFIX}${jobId}`;
      await this.redis.setex(key, this.JOB_TTL, JSON.stringify(updatedJob));

      return true;
    } catch (error) {
      logger.error(`❌ [JobManager] Failed to update job ${jobId}:`, error);
      return false;
    }
  }

  /**
   * Mark job as completed
   */
  async completeJob(jobId, result) {
    try {
      await this.updateJob(jobId, {
        status: 'completed',
        endTime: new Date().toISOString(),
        result
      });
      logger.info(`✅ [JobManager] Job ${jobId} completed`);
      return true;
    } catch (error) {
      logger.error(`❌ [JobManager] Failed to complete job ${jobId}:`, error);
      return false;
    }
  }

  /**
   * Mark job as failed
   */
  async failJob(jobId, errorMessage) {
    try {
      await this.updateJob(jobId, {
        status: 'failed',
        endTime: new Date().toISOString(),
        error: errorMessage
      });
      logger.error(`❌ [JobManager] Job ${jobId} failed: ${errorMessage}`);
      return true;
    } catch (error) {
      logger.error(`❌ [JobManager] Failed to mark job ${jobId} as failed:`, error);
      return false;
    }
  }

  /**
   * Get all jobs (optionally filtered by status)
   */
  async getAllJobs(status = null, limit = 100) {
    try {
      // Get job IDs from sorted set (most recent first)
      const jobIds = await this.redis.zrevrange(this.JOB_INDEX, 0, limit - 1);

      if (!jobIds || jobIds.length === 0) {
        return [];
      }

      // Get all job data
      const jobs = [];
      for (const jobId of jobIds) {
        const job = await this.getJob(jobId);
        if (job && (!status || job.status === status)) {
          jobs.push(job);
        }
      }

      return jobs;
    } catch (error) {
      logger.error('❌ [JobManager] Failed to get all jobs:', error);
      return [];
    }
  }

  /**
   * Clean up old completed jobs (older than TTL)
   * This is automatically handled by Redis TTL, but this method allows manual cleanup
   */
  async cleanupOldJobs() {
    try {
      const cutoffTime = Date.now() - (this.JOB_TTL * 1000);

      // Remove from index
      const removed = await this.redis.zremrangebyscore(this.JOB_INDEX, 0, cutoffTime);

      if (removed > 0) {
        logger.info(`🧹 [JobManager] Cleaned up ${removed} old job references`);
      }

      return removed;
    } catch (error) {
      logger.error('❌ [JobManager] Failed to cleanup old jobs:', error);
      return 0;
    }
  }

  /**
   * Delete a specific job
   */
  async deleteJob(jobId) {
    try {
      const key = `${this.JOB_PREFIX}${jobId}`;
      await this.redis.del(key);
      await this.redis.zrem(this.JOB_INDEX, jobId);
      logger.info(`🗑️ [JobManager] Deleted job ${jobId}`);
      return true;
    } catch (error) {
      logger.error(`❌ [JobManager] Failed to delete job ${jobId}:`, error);
      return false;
    }
  }

  /**
   * Health check
   */
  async healthCheck() {
    try {
      await this.redis.ping();
      return { status: 'healthy', message: 'Redis connection active' };
    } catch (error) {
      return { status: 'unhealthy', message: error.message };
    }
  }

  /**
   * Close Redis connection
   */
  async close() {
    try {
      await this.redis.quit();
      logger.info('👋 [JobManager] Redis connection closed');
    } catch (error) {
      logger.error('❌ [JobManager] Error closing Redis connection:', error);
    }
  }
}

// Singleton instance
let instance = null;

module.exports = {
  getInstance: () => {
    if (!instance) {
      instance = new JobManager();
    }
    return instance;
  },
  JobManager
};
