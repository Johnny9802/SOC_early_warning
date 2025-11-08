'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import {
  Activity,
  CheckCircle2,
  XCircle,
  Clock,
  RefreshCw,
  Database,
  CloudOff,
  Zap,
  Info,
  ChevronDown,
  ChevronUp
} from 'lucide-react';
import { useToast } from './Toast';

/**
 * ConnectorStatusIndicator - Shows OpenCTI/FleetDM connector status
 * Similar to DataSourceIndicator but for backend connectors
 */
export default function ConnectorStatusIndicator({ apiUrl = '/api/fleetdm/v1/sync/status', autoRefresh = true }) {
  const [status, setStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [expanded, setExpanded] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const toast = useToast();

  const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3001';

  const fetchStatus = async (showToast = false) => {
    try {
      setRefreshing(true);
      const fullUrl = apiUrl.startsWith('http') ? apiUrl : `${API_BASE_URL}${apiUrl}`;
      const response = await fetch(fullUrl);
      const data = await response.json();

      if (data.success) {
        setStatus(data);
        setError(null);

        if (showToast) {
          toast.success('Status updated', {
            details: 'Connector status refreshed successfully'
          });
        }
      } else {
        setError(data.error || 'Failed to fetch status');
      }
    } catch (err) {
      console.error('[ConnectorStatus] Fetch error:', err);
      setError(err.message);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchStatus();

    if (autoRefresh) {
      const interval = setInterval(() => {
        fetchStatus();
      }, 30000); // Refresh every 30 seconds

      return () => clearInterval(interval);
    }
  }, [apiUrl, autoRefresh]);

  if (loading) {
    return (
      <div className="glass px-4 py-2 rounded-lg border border-cyber-border animate-pulse">
        <div className="flex items-center gap-2">
          <div className="w-3 h-3 bg-gray-600 rounded-full"></div>
          <span className="text-sm text-gray-400">Loading connectors...</span>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="glass px-4 py-2 rounded-lg border border-red-500/30 bg-red-500/5">
        <div className="flex items-center gap-2">
          <CloudOff size={14} className="text-red-500" />
          <span className="text-sm text-red-400">Connectors Offline</span>
        </div>
      </div>
    );
  }

  const fleetdmHourly = status?.fleetdm?.hourly;
  const fleetdmDaily = status?.fleetdm?.daily;
  const cpeMatch = status?.cpeMatch;
  const osv = status?.osv;

  // Determine overall status
  const isHourlyActive = fleetdmHourly?.lastSync &&
    (Date.now() - new Date(fleetdmHourly.lastSync).getTime()) < 3600000; // Less than 1 hour ago
  const isDailyActive = fleetdmDaily?.lastSync &&
    (Date.now() - new Date(fleetdmDaily.lastSync).getTime()) < 86400000; // Less than 24 hours ago

  const overallStatus = isHourlyActive || isDailyActive ? 'active' : 'idle';

  return (
    <div className="glass rounded-lg border border-cyber-border">
      {/* Compact View */}
      <button
        onClick={() => setExpanded(!expanded)}
        className="w-full px-4 py-2 flex items-center justify-between hover:bg-cyber-border/30 transition-colors rounded-lg"
      >
        <div className="flex items-center gap-3">
          <div className="relative">
            {overallStatus === 'active' ? (
              <>
                <Activity size={16} className="text-green-500 animate-pulse" />
                <span className="absolute -top-1 -right-1 w-2 h-2 bg-green-500 rounded-full animate-ping"></span>
              </>
            ) : (
              <Database size={16} className="text-gray-400" />
            )}
          </div>

          <div className="text-left">
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold text-cyber-text">
                {overallStatus === 'active' ? 'Connectors Active' : 'Connectors Idle'}
              </span>
              {overallStatus === 'active' && (
                <span className="px-2 py-0.5 bg-green-500/20 text-green-400 text-[10px] font-bold rounded-full border border-green-500/40">
                  LIVE
                </span>
              )}
            </div>
            <span className="text-xs text-gray-400">
              FleetDM/NVD/OSV Integration
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={(e) => {
              e.stopPropagation();
              fetchStatus(true);
            }}
            disabled={refreshing}
            className="p-1 hover:bg-cyber-card rounded transition-colors"
            title="Refresh status"
          >
            <RefreshCw size={14} className={`text-gray-400 ${refreshing ? 'animate-spin' : ''}`} />
          </button>
          {expanded ? <ChevronUp size={16} className="text-gray-400" /> : <ChevronDown size={16} className="text-gray-400" />}
        </div>
      </button>

      {/* Expanded View */}
      {expanded && (
        <div className="px-4 pb-4 space-y-3 border-t border-cyber-border pt-3 mt-2">
          {/* FleetDM Hourly Sync */}
          <ConnectorItem
            icon={Zap}
            title="Hourly CVE Sync"
            status={isHourlyActive ? 'active' : 'idle'}
            lastSync={fleetdmHourly?.lastSync}
            stats={{
              'Last Fetched': fleetdmHourly?.lastFetched || 0,
              'New': fleetdmHourly?.lastInserted || 0,
              'Updated': fleetdmHourly?.lastUpdated || 0,
              'Duration': fleetdmHourly?.lastDuration ? `${fleetdmHourly.lastDuration}ms` : 'N/A'
            }}
          />

          {/* FleetDM Daily Sync */}
          <ConnectorItem
            icon={Database}
            title="Daily NVD Sync"
            status={isDailyActive ? 'active' : 'idle'}
            lastSync={fleetdmDaily?.lastSync}
            stats={{
              'Last Fetched': fleetdmDaily?.lastFetched || 0,
              'New': fleetdmDaily?.lastInserted || 0,
              'Updated': fleetdmDaily?.lastUpdated || 0,
              'Duration': fleetdmDaily?.lastDuration ? `${Math.floor(fleetdmDaily.lastDuration / 1000)}s` : 'N/A'
            }}
          />

          {/* CPE Match Service */}
          {cpeMatch && (
            <ConnectorItem
              icon={CheckCircle2}
              title="CPE Match Service"
              status="active"
              stats={{
                'Total Matches': cpeMatch.totalMatches || 0,
                'Vendors': cpeMatch.totalVendors || 0,
                'Products': cpeMatch.totalProducts || 0
              }}
            />
          )}

          {/* OSV Enricher */}
          {osv && (
            <ConnectorItem
              icon={Activity}
              title="OSV.dev Enricher"
              status="active"
              stats={{
                'Total Queries': osv.totalQueries || 0,
                'Vulnerabilities Found': osv.totalVulnerabilities || 0,
                'Last Query': osv.lastQuery ? new Date(osv.lastQuery).toLocaleString() : 'Never'
              }}
            />
          )}

          {/* OpenCTI Connector Info */}
          <div className="mt-3 pt-3 border-t border-cyber-border">
            <div className="flex items-start gap-2 text-xs text-gray-400">
              <Info size={12} className="mt-0.5 flex-shrink-0" />
              <p>
                <strong className="text-cyber-text">OpenCTI Connectors:</strong> FleetDM-NVD External Importer and CVE-OSV Internal Enricher are available.
                Deploy them using Docker Compose in <code className="bg-cyber-card px-1 rounded">/opencti-connectors/</code> directory.
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/**
 * Individual Connector Item
 */
function ConnectorItem({ icon: Icon, title, status, lastSync, stats }) {
  const statusConfig = {
    active: {
      icon: CheckCircle2,
      color: 'text-green-500',
      bg: 'bg-green-500/10',
      border: 'border-green-500/30',
      label: 'Active'
    },
    idle: {
      icon: Clock,
      color: 'text-yellow-500',
      bg: 'bg-yellow-500/10',
      border: 'border-yellow-500/30',
      label: 'Idle'
    },
    error: {
      icon: XCircle,
      color: 'text-red-500',
      bg: 'bg-red-500/10',
      border: 'border-red-500/30',
      label: 'Error'
    }
  };

  const config = statusConfig[status] || statusConfig.idle;
  const StatusIcon = config.icon;

  return (
    <div className={`p-3 rounded-lg border ${config.border} ${config.bg}`}>
      <div className="flex items-center justify-between mb-2">
        <div className="flex items-center gap-2">
          <Icon size={14} className={config.color} />
          <span className="text-sm font-semibold text-cyber-text">{title}</span>
        </div>
        <div className="flex items-center gap-1">
          <StatusIcon size={12} className={config.color} />
          <span className={`text-xs font-semibold ${config.color}`}>{config.label}</span>
        </div>
      </div>

      {lastSync && (
        <div className="text-xs text-gray-400 mb-2">
          Last sync: {getTimeSince(lastSync)}
        </div>
      )}

      {stats && (
        <div className="grid grid-cols-2 gap-2 text-xs">
          {Object.entries(stats).map(([key, value]) => (
            <div key={key}>
              <span className="text-gray-400">{key}:</span>
              <span className="ml-1 text-cyber-text font-mono">{value}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/**
 * Get human-readable time since last sync
 */
function getTimeSince(timestamp) {
  if (!timestamp) return 'Never';

  const now = Date.now();
  const then = new Date(timestamp).getTime();
  const diff = now - then;

  if (diff < 60000) return 'Just now';
  if (diff < 3600000) return `${Math.floor(diff / 60000)} minutes ago`;
  if (diff < 86400000) return `${Math.floor(diff / 3600000)} hours ago`;
  return `${Math.floor(diff / 86400000)} days ago`;
}

ConnectorStatusIndicator.propTypes = {
  apiUrl: PropTypes.string,
  autoRefresh: PropTypes.bool
};
