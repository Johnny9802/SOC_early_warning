'use client';

import { useState, useEffect } from 'react';
import { Bell, AlertTriangle, CheckCircle, XCircle, Clock, Filter, Download } from 'lucide-react';

/**
 * AlertPanel - Real-Time Security Alerts
 *
 * Displays alerts from the backend alert service with:
 * - Real-time updates (polling)
 * - Severity filtering (critical, high, medium, low)
 * - Acknowledge/Dismiss actions
 * - Alert statistics
 * - Export capabilities
 */
export default function AlertPanel() {
  const [alerts, setAlerts] = useState([]);
  const [statistics, setStatistics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedSeverity, setSelectedSeverity] = useState('all');
  const [showAcknowledged, setShowAcknowledged] = useState(false);

  // Fetch alerts
  const fetchAlerts = async () => {
    try {
      const params = new URLSearchParams({
        limit: 50,
        ...(selectedSeverity !== 'all' && { severity: selectedSeverity }),
        ...(showAcknowledged !== null && { acknowledged: showAcknowledged })
      });

      const response = await fetch(`${process.env.NEXT_PUBLIC_API_URL}/api/ncscc/alerts?${params}`);
      const data = await response.json();

      if (data.success) {
        setAlerts(data.data.alerts);
      } else {
        setError(data.error);
      }
    } catch (err) {
      console.error('Error fetching alerts:', err);
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  // Fetch statistics
  const fetchStatistics = async () => {
    try {
      const response = await fetch(`${process.env.NEXT_PUBLIC_API_URL}/api/ncscc/alerts/statistics?timeRange=24h`);
      const data = await response.json();

      if (data.success) {
        setStatistics(data.data);
      }
    } catch (err) {
      console.error('Error fetching alert statistics:', err);
    }
  };

  // Acknowledge alert
  const acknowledgeAlert = async (alertId) => {
    try {
      const response = await fetch(`${process.env.NEXT_PUBLIC_API_URL}/api/ncscc/alerts/${alertId}/acknowledge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: 'user-dashboard' })
      });

      const data = await response.json();
      if (data.success) {
        // Update local state
        setAlerts(alerts.map(a =>
          a.id === alertId ? { ...a, acknowledged: true, status: 'acknowledged' } : a
        ));
      }
    } catch (err) {
      console.error('Error acknowledging alert:', err);
    }
  };

  // Dismiss alert
  const dismissAlert = async (alertId) => {
    try {
      const response = await fetch(`${process.env.NEXT_PUBLIC_API_URL}/api/ncscc/alerts/${alertId}/dismiss`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          userId: 'user-dashboard',
          reason: 'Dismissed from dashboard'
        })
      });

      const data = await response.json();
      if (data.success) {
        // Remove from view
        setAlerts(alerts.filter(a => a.id !== alertId));
      }
    } catch (err) {
      console.error('Error dismissing alert:', err);
    }
  };

  // Export alerts
  const exportAlerts = async (format = 'json') => {
    try {
      const response = await fetch(
        `${process.env.NEXT_PUBLIC_API_URL}/api/ncscc/export/alerts?format=${format}&timeRange=24h`
      );

      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `alerts-${new Date().toISOString()}.${format}`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (err) {
      console.error('Error exporting alerts:', err);
    }
  };

  // Poll for updates every 30 seconds
  useEffect(() => {
    fetchAlerts();
    fetchStatistics();

    const interval = setInterval(() => {
      fetchAlerts();
      fetchStatistics();
    }, 30000);

    return () => clearInterval(interval);
  }, [selectedSeverity, showAcknowledged]);

  // Severity colors
  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'critical': return 'text-red-400 bg-red-500/10 border-red-500/30';
      case 'high': return 'text-orange-400 bg-orange-500/10 border-orange-500/30';
      case 'medium': return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30';
      case 'low': return 'text-blue-400 bg-blue-500/10 border-blue-500/30';
      default: return 'text-gray-400 bg-gray-500/10 border-gray-500/30';
    }
  };

  // Severity icon
  const getSeverityIcon = (severity) => {
    switch (severity) {
      case 'critical':
      case 'high':
        return <AlertTriangle className="w-5 h-5" />;
      case 'medium':
        return <Bell className="w-5 h-5" />;
      case 'low':
        return <Clock className="w-5 h-5" />;
      default:
        return <Bell className="w-5 h-5" />;
    }
  };

  if (loading) {
    return (
      <div className="bg-cyber-card border border-cyber-border rounded-lg p-6">
        <div className="flex items-center justify-center h-48">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyber-primary"></div>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="bg-cyber-card border border-red-500/30 rounded-lg p-6">
        <div className="flex items-center gap-3 text-red-400">
          <XCircle className="w-6 h-6" />
          <div>
            <h3 className="font-semibold">Failed to load alerts</h3>
            <p className="text-sm text-gray-400">{error}</p>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Statistics Cards */}
      {statistics && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-xs text-gray-400 uppercase">Total Alerts</p>
                <p className="text-2xl font-bold text-cyber-text">{statistics.total}</p>
              </div>
              <Bell className="w-8 h-8 text-cyber-primary opacity-50" />
            </div>
          </div>

          <div className="bg-cyber-card border border-red-500/30 rounded-lg p-4">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-xs text-gray-400 uppercase">Critical</p>
                <p className="text-2xl font-bold text-red-400">{statistics.bySeverity.critical}</p>
              </div>
              <AlertTriangle className="w-8 h-8 text-red-400 opacity-50" />
            </div>
          </div>

          <div className="bg-cyber-card border border-orange-500/30 rounded-lg p-4">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-xs text-gray-400 uppercase">High</p>
                <p className="text-2xl font-bold text-orange-400">{statistics.bySeverity.high}</p>
              </div>
              <AlertTriangle className="w-8 h-8 text-orange-400 opacity-50" />
            </div>
          </div>

          <div className="bg-cyber-card border border-green-500/30 rounded-lg p-4">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-xs text-gray-400 uppercase">Acknowledged</p>
                <p className="text-2xl font-bold text-green-400">{statistics.acknowledged}</p>
              </div>
              <CheckCircle className="w-8 h-8 text-green-400 opacity-50" />
            </div>
          </div>
        </div>
      )}

      {/* Filters and Actions */}
      <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div className="flex items-center gap-2">
            <Filter className="w-4 h-4 text-gray-400" />
            <select
              value={selectedSeverity}
              onChange={(e) => setSelectedSeverity(e.target.value)}
              className="px-3 py-1.5 bg-cyber-bg border border-cyber-border rounded text-sm text-cyber-text focus:outline-none focus:border-cyber-primary"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            <label className="flex items-center gap-2 text-sm text-gray-400 cursor-pointer">
              <input
                type="checkbox"
                checked={showAcknowledged}
                onChange={(e) => setShowAcknowledged(e.target.checked)}
                className="rounded border-cyber-border bg-cyber-bg text-cyber-primary focus:ring-cyber-primary"
              />
              Show Acknowledged
            </label>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => exportAlerts('json')}
              className="px-3 py-1.5 bg-cyber-bg border border-cyber-border rounded text-sm text-cyber-text hover:bg-cyber-border transition-colors flex items-center gap-2"
            >
              <Download className="w-4 h-4" />
              Export JSON
            </button>
            <button
              onClick={() => exportAlerts('csv')}
              className="px-3 py-1.5 bg-cyber-bg border border-cyber-border rounded text-sm text-cyber-text hover:bg-cyber-border transition-colors flex items-center gap-2"
            >
              <Download className="w-4 h-4" />
              Export CSV
            </button>
          </div>
        </div>
      </div>

      {/* Alerts List */}
      <div className="bg-cyber-card border border-cyber-border rounded-lg overflow-hidden">
        <div className="p-4 border-b border-cyber-border">
          <h3 className="text-lg font-semibold text-cyber-text flex items-center gap-2">
            <Bell className="w-5 h-5 text-cyber-primary" />
            Security Alerts
            <span className="text-sm text-gray-400">({alerts.length})</span>
          </h3>
        </div>

        <div className="divide-y divide-cyber-border max-h-[600px] overflow-y-auto">
          {alerts.length === 0 ? (
            <div className="p-8 text-center text-gray-400">
              <CheckCircle className="w-12 h-12 mx-auto mb-3 opacity-50" />
              <p className="text-lg font-semibold">No alerts</p>
              <p className="text-sm mt-1">All systems operating normally</p>
            </div>
          ) : (
            alerts.map((alert) => (
              <div
                key={alert.id}
                className={`p-4 hover:bg-cyber-bg/50 transition-colors ${
                  alert.acknowledged ? 'opacity-60' : ''
                }`}
              >
                <div className="flex items-start gap-4">
                  {/* Severity Indicator */}
                  <div className={`p-2 rounded-lg border ${getSeverityColor(alert.severity)}`}>
                    {getSeverityIcon(alert.severity)}
                  </div>

                  {/* Alert Content */}
                  <div className="flex-1 min-w-0">
                    <div className="flex items-start justify-between gap-4">
                      <div className="flex-1">
                        <h4 className="font-semibold text-cyber-text">{alert.title}</h4>
                        <p className="text-sm text-gray-400 mt-1">{alert.description}</p>

                        <div className="flex items-center gap-4 mt-2 text-xs text-gray-400">
                          <span className="flex items-center gap-1">
                            <Clock className="w-3 h-3" />
                            {new Date(alert.timestamp).toLocaleString()}
                          </span>
                          <span className={`px-2 py-0.5 rounded uppercase font-semibold ${getSeverityColor(alert.severity)}`}>
                            {alert.severity}
                          </span>
                          {alert.acknowledged && (
                            <span className="flex items-center gap-1 text-green-400">
                              <CheckCircle className="w-3 h-3" />
                              Acknowledged
                            </span>
                          )}
                        </div>
                      </div>

                      {/* Actions */}
                      {!alert.acknowledged && (
                        <div className="flex items-center gap-2 flex-shrink-0">
                          <button
                            onClick={() => acknowledgeAlert(alert.id)}
                            className="px-3 py-1 bg-green-500/20 border border-green-500/30 text-green-400 rounded text-xs hover:bg-green-500/30 transition-colors"
                          >
                            Acknowledge
                          </button>
                          <button
                            onClick={() => dismissAlert(alert.id)}
                            className="px-3 py-1 bg-red-500/20 border border-red-500/30 text-red-400 rounded text-xs hover:bg-red-500/30 transition-colors"
                          >
                            Dismiss
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
