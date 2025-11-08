/**
 * Activities Routes - Recent Activity Management
 * Gestisce le attività recenti dell'applicazione con stato letto/non letto
 */

const express = require('express');
const router = express.Router();
const { generalLimiter } = require('../middleware/rateLimit');
const logger = require('../utils/logger');

// In-memory storage (TODO: migrare su PostgreSQL per produzione)
let activities = [];
let activityIdCounter = 1;

/**
 * POST /api/activities - Create new activity
 */
router.post('/', generalLimiter, async (req, res) => {
  try {
    const { type, label, detail, status, userId } = req.body;

    // Validation
    if (!type || !label || !status) {
      return res.status(400).json({
        success: false,
        error: 'Missing required fields: type, label, status'
      });
    }

    const validStatuses = ['success', 'warning', 'info', 'error'];
    if (!validStatuses.includes(status)) {
      return res.status(400).json({
        success: false,
        error: `Invalid status. Must be one of: ${validStatuses.join(', ')}`
      });
    }

    const activity = {
      id: activityIdCounter++,
      type,
      label,
      detail: detail || '',
      status,
      userId: userId || 'system',
      read: false,
      timestamp: new Date().toISOString(),
      createdAt: Date.now()
    };

    activities.unshift(activity); // Add to beginning

    // Keep only last 100 activities
    if (activities.length > 100) {
      activities = activities.slice(0, 100);
    }

    logger.info(`✅ Activity created: ${label} (${type})`);

    res.json({
      success: true,
      activity,
      message: 'Activity created successfully'
    });

  } catch (error) {
    logger.error('❌ Error creating activity:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/activities/recent - Get recent activities
 * Query params:
 * - limit: number (default: 20)
 * - since: timestamp
 * - userId: string
 * - unreadOnly: boolean
 */
router.get('/recent', generalLimiter, async (req, res) => {
  try {
    const { limit = 20, since, userId, unreadOnly } = req.query;

    let filtered = [...activities];

    // Filter by timestamp
    if (since) {
      const sinceTimestamp = parseInt(since, 10);
      filtered = filtered.filter(a => a.createdAt > sinceTimestamp);
    }

    // Filter by user
    if (userId) {
      filtered = filtered.filter(a => a.userId === userId || a.userId === 'system');
    }

    // Filter unread only
    if (unreadOnly === 'true') {
      filtered = filtered.filter(a => !a.read);
    }

    // Limit results
    const results = filtered.slice(0, parseInt(limit, 10));
    const unreadCount = activities.filter(a => !a.read).length;

    res.json({
      success: true,
      activities: results,
      total: filtered.length,
      unreadCount,
      timestamp: Date.now()
    });

  } catch (error) {
    logger.error('❌ Error fetching activities:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * PATCH /api/activities/mark-read - Mark activities as read
 * Body:
 * - activityIds: 'all' | number[]
 * - userId: string (optional)
 */
router.patch('/mark-read', generalLimiter, async (req, res) => {
  try {
    const { activityIds, userId } = req.body;

    if (!activityIds) {
      return res.status(400).json({
        success: false,
        error: 'activityIds is required'
      });
    }

    let markedCount = 0;

    if (activityIds === 'all') {
      // Mark all activities as read
      activities = activities.map(a => {
        if (!a.read) markedCount++;
        return { ...a, read: true };
      });
    } else if (Array.isArray(activityIds)) {
      // Mark specific activities as read
      activities = activities.map(a => {
        if (activityIds.includes(a.id) && !a.read) {
          markedCount++;
          return { ...a, read: true };
        }
        return a;
      });
    } else {
      return res.status(400).json({
        success: false,
        error: 'activityIds must be "all" or an array of IDs'
      });
    }

    const unreadCount = activities.filter(a => !a.read).length;

    logger.info(`✅ Marked ${markedCount} activities as read`);

    res.json({
      success: true,
      markedCount,
      unreadCount,
      message: `${markedCount} activities marked as read`
    });

  } catch (error) {
    logger.error('❌ Error marking activities:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * DELETE /api/activities/:id - Delete activity
 */
router.delete('/:id', generalLimiter, async (req, res) => {
  try {
    const activityId = parseInt(req.params.id, 10);

    if (isNaN(activityId)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid activity ID'
      });
    }

    const index = activities.findIndex(a => a.id === activityId);

    if (index === -1) {
      return res.status(404).json({
        success: false,
        error: 'Activity not found'
      });
    }

    const deleted = activities.splice(index, 1)[0];

    logger.info(`✅ Activity ${activityId} deleted: ${deleted.label}`);

    res.json({
      success: true,
      deleted,
      message: 'Activity deleted successfully'
    });

  } catch (error) {
    logger.error('❌ Error deleting activity:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * DELETE /api/activities/clear-all - Clear all activities
 */
router.delete('/clear-all', generalLimiter, async (req, res) => {
  try {
    const count = activities.length;
    activities = [];
    activityIdCounter = 1;

    logger.info(`✅ Cleared ${count} activities`);

    res.json({
      success: true,
      cleared: count,
      message: `${count} activities cleared`
    });

  } catch (error) {
    logger.error('❌ Error clearing activities:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/activities/stats - Get activity statistics
 */
router.get('/stats', generalLimiter, async (req, res) => {
  try {
    const stats = {
      total: activities.length,
      unread: activities.filter(a => !a.read).length,
      read: activities.filter(a => a.read).length,
      by_status: {
        success: activities.filter(a => a.status === 'success').length,
        warning: activities.filter(a => a.status === 'warning').length,
        info: activities.filter(a => a.status === 'info').length,
        error: activities.filter(a => a.status === 'error').length
      },
      by_type: {}
    };

    // Count by type
    activities.forEach(a => {
      stats.by_type[a.type] = (stats.by_type[a.type] || 0) + 1;
    });

    res.json({
      success: true,
      stats,
      timestamp: Date.now()
    });

  } catch (error) {
    logger.error('❌ Error getting stats:', error);
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * Helper: Create activity from event
 * Usato da altri moduli per creare attività automaticamente
 */
function createActivityFromEvent(eventType, data) {
  const activityMappings = {
    'cve.imported': {
      type: 'cve',
      label: 'CVE imported',
      detail: `${data.cveId} - ${data.severity} severity`,
      status: data.severity === 'critical' ? 'warning' : 'info'
    },
    'cve.updated': {
      type: 'cve',
      label: 'CVE updated',
      detail: `${data.cveId} severity changed to ${data.severity}`,
      status: 'info'
    },
    'scan.completed': {
      type: 'scan',
      label: 'IOC Scan completed',
      detail: `Scanned ${data.ioc} - ${data.result}`,
      status: data.result === 'malicious' ? 'warning' : 'success'
    },
    'scan.failed': {
      type: 'scan',
      label: 'IOC Scan failed',
      detail: `Failed to scan ${data.ioc}: ${data.error}`,
      status: 'error'
    },
    'kev.alert': {
      type: 'alert',
      label: 'New KEV alert',
      detail: `${data.cveId} added to CISA KEV catalog`,
      status: 'warning'
    },
    'actor.detected': {
      type: 'actor',
      label: 'Threat actor detected',
      detail: `${data.actor} activity in ${data.country}`,
      status: 'warning'
    },
    'campaign.detected': {
      type: 'actor',
      label: 'Campaign detected',
      detail: `${data.campaign} targeting ${data.sector}`,
      status: 'warning'
    },
    'ai.analysis': {
      type: 'chat',
      label: 'AI analysis completed',
      detail: data.summary || 'Analysis complete',
      status: 'success'
    }
  };

  const template = activityMappings[eventType];
  if (!template) {
    logger.warn(`Unknown event type: ${eventType}`);
    return null;
  }

  const activity = {
    id: activityIdCounter++,
    ...template,
    userId: data.userId || 'system',
    read: false,
    timestamp: new Date().toISOString(),
    createdAt: Date.now()
  };

  activities.unshift(activity);

  // Mantieni solo ultime 100
  if (activities.length > 100) {
    activities = activities.slice(0, 100);
  }

  logger.info(`📢 Activity created from event: ${eventType} - ${template.label}`);

  return activity;
}

/**
 * Helper: Get unread count (for external use)
 */
function getUnreadCount() {
  return activities.filter(a => !a.read).length;
}

module.exports = {
  router,
  createActivityFromEvent,
  getUnreadCount
};
