/**
 * Real-Time Alerting System
 *
 * Monitors threat intelligence feeds and generates actionable alerts
 * for critical security events requiring immediate attention.
 *
 * Alert Levels:
 * - CRITICAL: Immediate action required (active exploit, critical infrastructure targeted)
 * - HIGH: Urgent attention needed (APT campaign, high CVSS vuln)
 * - MEDIUM: Monitor and investigate
 * - LOW: Informational
 *
 * Delivery Methods:
 * - In-app notifications (WebSocket)
 * - Email (SMTP)
 * - Webhook (Slack, Teams, PagerDuty)
 * - Database logging
 */

const EventEmitter = require('events');
const logger = require('../utils/logger');


class AlertService extends EventEmitter {
  constructor() {
    super();

    this.alerts = [];
    this.alertRules = [];
    this.notificationChannels = [];

    // Alert thresholds
    this.thresholds = {
      critical: {
        cvssScore: 9.0,
        confidence: 90,
        targetedAttacks: 5,
        volumeIncrease: 200 // % increase
      },
      high: {
        cvssScore: 7.0,
        confidence: 75,
        targetedAttacks: 3,
        volumeIncrease: 100
      }
    };

    // In-memory alert storage (last 1000 alerts)
    this.maxAlerts = 1000;

    // Initialize default alert rules
    this.initializeDefaultRules();

    logger.info('[AlertService] Initialized with default rules');
  }

  /**
   * Initialize default alert rules
   */
  initializeDefaultRules() {
    // Rule 1: Critical CVE exploitation detected
    this.addRule({
      id: 'critical-cve-exploit',
      name: 'Critical CVE Exploitation Detected',
      description: 'Alert when a critical vulnerability (CVSS >= 9.0) is being actively exploited',
      severity: 'critical',
      condition: (data) => {
        return data.type === 'vulnerability' &&
               data.cvssScore >= this.thresholds.critical.cvssScore &&
               data.exploitedInWild === true;
      },
      action: 'notify-all',
      enabled: true
    });

    // Rule 2: APT group targeting national infrastructure
    this.addRule({
      id: 'apt-government-target',
      name: 'APT Targeting Government Infrastructure',
      description: 'Alert when a known APT group targets government/defense entities',
      severity: 'critical',
      condition: (data) => {
        return data.type === 'apt_campaign' &&
               data.targetSector &&
               ['government', 'defense', 'critical-infrastructure'].some(s =>
                 data.targetSector.toLowerCase().includes(s)
               );
      },
      action: 'notify-all',
      enabled: true
    });

    // Rule 3: Ransomware campaign detected
    this.addRule({
      id: 'ransomware-campaign',
      name: 'Ransomware Campaign Detected',
      description: 'Alert on new ransomware campaigns',
      severity: 'high',
      condition: (data) => {
        return data.attackType === 'ransomware' &&
               data.confidence >= this.thresholds.high.confidence;
      },
      action: 'notify-high-priority',
      enabled: true
    });

    // Rule 4: Mass scanning activity
    this.addRule({
      id: 'mass-scanning',
      name: 'Mass Network Scanning Detected',
      description: 'Alert on large-scale reconnaissance activity',
      severity: 'medium',
      condition: (data) => {
        return data.attackType === 'reconnaissance' &&
               data.targetCount && data.targetCount > 100;
      },
      action: 'notify-monitor',
      enabled: true
    });

    // Rule 5: Zero-day vulnerability
    this.addRule({
      id: 'zero-day-vuln',
      name: 'Zero-Day Vulnerability Detected',
      description: 'Alert on zero-day vulnerabilities',
      severity: 'critical',
      condition: (data) => {
        return data.type === 'vulnerability' &&
               data.isZeroDay === true;
      },
      action: 'notify-all',
      enabled: true
    });

    // Rule 6: Threat volume spike
    this.addRule({
      id: 'threat-volume-spike',
      name: 'Abnormal Threat Volume Increase',
      description: 'Alert when threat volume increases significantly',
      severity: 'high',
      condition: (data) => {
        return data.type === 'volume-analysis' &&
               data.percentIncrease >= this.thresholds.high.volumeIncrease;
      },
      action: 'notify-high-priority',
      enabled: false // Requires baseline analysis
    });

    logger.info(`[AlertService] Loaded ${this.alertRules.length} default alert rules`);
  }

  /**
   * Add a new alert rule
   */
  addRule(rule) {
    if (!rule.id || !rule.condition) {
      throw new Error('Alert rule must have id and condition function');
    }

    this.alertRules.push({
      ...rule,
      createdAt: new Date().toISOString(),
      triggeredCount: 0,
      lastTriggered: null
    });

    logger.info(`[AlertService] Added rule: ${rule.id}`);
  }

  /**
   * Remove an alert rule
   */
  removeRule(ruleId) {
    const index = this.alertRules.findIndex(r => r.id === ruleId);
    if (index !== -1) {
      this.alertRules.splice(index, 1);
      logger.info(`[AlertService] Removed rule: ${ruleId}`);
      return true;
    }
    return false;
  }

  /**
   * Process incoming threat data and check against rules
   */
  async processData(data) {
    const triggeredAlerts = [];

    for (const rule of this.alertRules) {
      if (!rule.enabled) continue;

      try {
        const matches = rule.condition(data);
        if (matches) {
          const alert = this.createAlert(rule, data);
          triggeredAlerts.push(alert);

          // Update rule stats
          rule.triggeredCount++;
          rule.lastTriggered = new Date().toISOString();

          // Execute action
          await this.executeAction(rule.action, alert);

          // Emit event for real-time subscribers
          this.emit('alert', alert);
        }
      } catch (error) {
        logger.error(`[AlertService] Error evaluating rule ${rule.id}:`, error.message);
      }
    }

    return triggeredAlerts;
  }

  /**
   * Create an alert object
   */
  createAlert(rule, data) {
    const alert = {
      id: `alert-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      ruleId: rule.id,
      ruleName: rule.name,
      severity: rule.severity,
      title: rule.name,
      description: rule.description,
      data: data,
      timestamp: new Date().toISOString(),
      status: 'new',
      acknowledged: false,
      acknowledgedBy: null,
      acknowledgedAt: null
    };

    // Add to alert storage
    this.alerts.unshift(alert);

    // Keep only last N alerts
    if (this.alerts.length > this.maxAlerts) {
      this.alerts = this.alerts.slice(0, this.maxAlerts);
    }

    logger.info(`[AlertService] 🚨 ALERT: ${alert.severity.toUpperCase()} - ${alert.title}`);

    return alert;
  }

  /**
   * Execute alert action
   */
  async executeAction(action, alert) {
    switch (action) {
      case 'notify-all':
        // Critical: Notify all channels
        await this.notifyAllChannels(alert);
        break;

      case 'notify-high-priority':
        // High priority: Email + Webhook
        await this.sendEmail(alert);
        await this.sendWebhook(alert);
        break;

      case 'notify-monitor':
        // Medium: Webhook only
        await this.sendWebhook(alert);
        break;

      case 'log-only':
        // Low: Just log
        logger.info(`[AlertService] INFO: ${alert.title}`);
        break;

      default:
        logger.warn(`[AlertService] Unknown action: ${action}`);
    }
  }

  /**
   * Notify all configured channels
   */
  async notifyAllChannels(alert) {
    await Promise.all([
      this.sendEmail(alert).catch(err => logger.error('[AlertService] Email failed:', err.message)),
      this.sendWebhook(alert).catch(err => logger.error('[AlertService] Webhook failed:', err.message)),
      this.logToDatabase(alert).catch(err => logger.error('[AlertService] DB log failed:', err.message))
    ]);
  }

  /**
   * Send email notification
   * Note: SMTP integration requires nodemailer and environment configuration
   * Configure SMTP_HOSTNAME, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD in .env
   */
  async sendEmail(alert) {
    // Log-based implementation for MVP
    // See TODO.md for SMTP integration implementation details
    logger.info(`[AlertService] 📧 Email notification (logged): ${alert.title}`);
    return true;
  }

  /**
   * Send webhook notification (Slack, Teams, PagerDuty, etc.)
   * Note: Webhook integration requires axios and SLACK_WEBHOOK_URL or similar in .env
   */
  async sendWebhook(alert) {
    // Log-based implementation for MVP
    // See TODO.md for Slack/Teams webhook implementation details
    logger.info(`[AlertService] 🔔 Webhook notification (logged): ${alert.title}`);
    return true;
  }

  /**
   * Log alert to database for audit trail
   * Note: Database persistence requires PostgreSQL connection and alerts table schema
   */
  async logToDatabase(alert) {
    // In-memory storage used for MVP (alerts array)
    // See TODO.md for database persistence implementation
    logger.info(`[AlertService] 💾 Database log (in-memory): ${alert.id}`);
    return true;
  }

  /**
   * Get all alerts (with optional filters)
   */
  getAlerts(options = {}) {
    let filtered = [...this.alerts];

    // Filter by severity
    if (options.severity) {
      const severities = options.severity.split(',').map(s => s.trim().toLowerCase());
      filtered = filtered.filter(a => severities.includes(a.severity.toLowerCase()));
    }

    // Filter by status
    if (options.status) {
      filtered = filtered.filter(a => a.status === options.status);
    }

    // Filter by acknowledged
    if (options.acknowledged !== undefined) {
      const ack = options.acknowledged === 'true' || options.acknowledged === true;
      filtered = filtered.filter(a => a.acknowledged === ack);
    }

    // Filter by time range
    if (options.since) {
      const sinceDate = new Date(options.since);
      filtered = filtered.filter(a => new Date(a.timestamp) >= sinceDate);
    }

    // Limit
    const limit = parseInt(options.limit) || 100;
    return filtered.slice(0, limit);
  }

  /**
   * Get alert statistics
   */
  getStatistics(timeRange = '24h') {
    const cutoffDate = this.getTimeRangeCutoff(timeRange);
    const recentAlerts = this.alerts.filter(a => new Date(a.timestamp) >= cutoffDate);

    const stats = {
      total: recentAlerts.length,
      bySeverity: {
        critical: recentAlerts.filter(a => a.severity === 'critical').length,
        high: recentAlerts.filter(a => a.severity === 'high').length,
        medium: recentAlerts.filter(a => a.severity === 'medium').length,
        low: recentAlerts.filter(a => a.severity === 'low').length
      },
      acknowledged: recentAlerts.filter(a => a.acknowledged).length,
      unacknowledged: recentAlerts.filter(a => !a.acknowledged).length,
      topRules: this.getTopTriggeredRules(recentAlerts),
      timeRange
    };

    return stats;
  }

  /**
   * Get top triggered rules
   */
  getTopTriggeredRules(alerts) {
    const ruleCounts = {};
    alerts.forEach(alert => {
      if (!ruleCounts[alert.ruleId]) {
        ruleCounts[alert.ruleId] = {
          ruleId: alert.ruleId,
          ruleName: alert.ruleName,
          count: 0
        };
      }
      ruleCounts[alert.ruleId].count++;
    });

    return Object.values(ruleCounts)
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);
  }

  /**
   * Acknowledge an alert
   */
  acknowledgeAlert(alertId, userId) {
    const alert = this.alerts.find(a => a.id === alertId);
    if (alert) {
      alert.acknowledged = true;
      alert.acknowledgedBy = userId;
      alert.acknowledgedAt = new Date().toISOString();
      alert.status = 'acknowledged';

      logger.info(`[AlertService] Alert ${alertId} acknowledged by ${userId}`);
      return true;
    }
    return false;
  }

  /**
   * Dismiss an alert
   */
  dismissAlert(alertId, userId, reason) {
    const alert = this.alerts.find(a => a.id === alertId);
    if (alert) {
      alert.status = 'dismissed';
      alert.dismissedBy = userId;
      alert.dismissedAt = new Date().toISOString();
      alert.dismissReason = reason;

      logger.info(`[AlertService] Alert ${alertId} dismissed by ${userId}: ${reason}`);
      return true;
    }
    return false;
  }

  /**
   * Get all alert rules
   */
  getRules() {
    return this.alertRules.map(rule => ({
      id: rule.id,
      name: rule.name,
      description: rule.description,
      severity: rule.severity,
      enabled: rule.enabled,
      triggeredCount: rule.triggeredCount,
      lastTriggered: rule.lastTriggered,
      createdAt: rule.createdAt
    }));
  }

  /**
   * Enable/disable a rule
   */
  toggleRule(ruleId, enabled) {
    const rule = this.alertRules.find(r => r.id === ruleId);
    if (rule) {
      rule.enabled = enabled;
      logger.info(`[AlertService] Rule ${ruleId} ${enabled ? 'enabled' : 'disabled'}`);
      return true;
    }
    return false;
  }

  /**
   * Helper: Get time range cutoff
   */
  getTimeRangeCutoff(timeRange) {
    const now = Date.now();
    switch (timeRange) {
      case '1h': return new Date(now - 1 * 60 * 60 * 1000);
      case '24h': return new Date(now - 24 * 60 * 60 * 1000);
      case '7d': return new Date(now - 7 * 24 * 60 * 60 * 1000);
      case '30d': return new Date(now - 30 * 24 * 60 * 60 * 1000);
      default: return new Date(now - 24 * 60 * 60 * 1000);
    }
  }
}

// Export singleton instance
module.exports = new AlertService();
