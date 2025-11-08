'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import { Globe, Wifi, WifiOff, AlertCircle, RefreshCw, Database } from 'lucide-react';

/**
 * Data Source Status Indicator
 * Shows whether data is:
 * - ONLINE (Live Data): Connected to real APIs
 * - OFFLINE (Connection Error): APIs unavailable
 * - MOCKUP DATA (Sample Mode): Using sample/demo data
 */

const STATUS_TYPES = {
  ONLINE: {
    id: 'online',
    label: 'ONLINE - Live Data',
    color: 'bg-green-500/10 text-green-400 border-green-500/40',
    icon: Wifi,
    iconColor: 'text-green-400',
    description: 'Connected to real-time threat intelligence sources'
  },
  OFFLINE: {
    id: 'offline',
    label: 'OFFLINE - Connection Error',
    color: 'bg-red-500/10 text-red-400 border-red-500/40',
    icon: WifiOff,
    iconColor: 'text-red-400',
    description: 'Unable to connect to data sources'
  },
  MOCKUP: {
    id: 'mockup',
    label: 'SAMPLE MODE - Demo Data',
    color: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/40',
    icon: Database,
    iconColor: 'text-yellow-400',
    description: 'Displaying sample data for demonstration purposes'
  }
};

export default function DataSourceStatus({ sources = [], compact = false, className = '' }) {
  const [overallStatus, setOverallStatus] = useState('online');
  const [expanded, setExpanded] = useState(false);

  useEffect(() => {
    if (!sources || sources.length === 0) {
      setOverallStatus('offline');
      return;
    }

    // Determine overall status based on source statuses
    const hasOffline = sources.some(s => s.status === 'offline');
    const hasMockup = sources.some(s => s.status === 'mockup');
    const allOnline = sources.every(s => s.status === 'online');

    if (hasOffline) {
      setOverallStatus('offline');
    } else if (hasMockup) {
      setOverallStatus('mockup');
    } else if (allOnline) {
      setOverallStatus('online');
    } else {
      setOverallStatus('offline');
    }
  }, [sources]);

  const statusConfig = STATUS_TYPES[overallStatus.toUpperCase()] || STATUS_TYPES.OFFLINE;
  const StatusIcon = statusConfig.icon;

  if (compact) {
    return (
      <button
        onClick={() => setExpanded(!expanded)}
        className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-full border text-xs font-semibold transition-all hover:shadow-lg ${statusConfig.color} ${className}`}
        title={statusConfig.description}
      >
        <StatusIcon size={16} className={statusConfig.iconColor} />
        <span>{statusConfig.label}</span>
      </button>
    );
  }

  return (
    <div className={`glass p-4 rounded-lg border border-cyber-border ${className}`}>
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className={`w-10 h-10 rounded-full ${statusConfig.color} flex items-center justify-center border`}>
            <StatusIcon size={20} className={statusConfig.iconColor} />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-2">
              Data Source Status
              <span className={`px-2 py-0.5 rounded text-xs font-semibold ${statusConfig.color} border`}>
                {statusConfig.label}
              </span>
            </h3>
            <p className="text-xs text-gray-400 mt-0.5">{statusConfig.description}</p>
          </div>
        </div>

        <button
          onClick={() => setExpanded(!expanded)}
          className="p-2 hover:bg-cyber-card rounded-lg transition-all text-gray-400 hover:text-cyber-text"
        >
          <RefreshCw size={16} className={expanded ? 'rotate-180' : ''} />
        </button>
      </div>

      {expanded && sources && sources.length > 0 && (
        <div className="mt-4 space-y-2 border-t border-cyber-border pt-4">
          <h4 className="text-xs font-semibold text-gray-400 uppercase tracking-wide">Source Details</h4>
          {sources.map((source, idx) => {
            const sourceStatusConfig = STATUS_TYPES[source.status?.toUpperCase()] || STATUS_TYPES.OFFLINE;
            const SourceIcon = sourceStatusConfig.icon;

            return (
              <div key={idx} className="flex items-center justify-between p-2 bg-cyber-card rounded-lg">
                <div className="flex items-center gap-2">
                  <SourceIcon size={16} className={sourceStatusConfig.iconColor} />
                  <span className="text-sm text-cyber-text font-medium">{source.name}</span>
                </div>
                <div className="flex items-center gap-2">
                  {source.lastFetch && (
                    <span className="text-xs text-gray-400">
                      Updated: {new Date(source.lastFetch).toLocaleTimeString()}
                    </span>
                  )}
                  <span className={`px-2 py-0.5 rounded text-xs font-semibold ${sourceStatusConfig.color}`}>
                    {sourceStatusConfig.id.toUpperCase()}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

DataSourceStatus.propTypes = {
  sources: PropTypes.arrayOf(
    PropTypes.shape({
      name: PropTypes.string,
      status: PropTypes.string,
      lastFetch: PropTypes.string
    })
  ),
  compact: PropTypes.bool,
  className: PropTypes.string
};

/**
 * Hook to check data source status from backend
 */
export function useDataSourceStatus(apiEndpoint = '/api/vulnerabilities/sources/status') {
  const [sources, setSources] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const checkStatus = async () => {
      try {
        const API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3001';
        const response = await fetch(`${API_URL}${apiEndpoint}`);

        if (response.ok) {
          const data = await response.json();
          if (data.success && Array.isArray(data.data)) {
            setSources(data.data.map(s => ({
              name: s.source_name,
              status: s.is_healthy ? (s.source_name.toLowerCase().includes('mock') ? 'mockup' : 'online') : 'offline',
              lastFetch: s.last_fetch_at
            })));
          }
        } else {
          setSources([{ name: 'Backend API', status: 'offline' }]);
        }
      } catch (error) {
        console.error('Failed to check data source status:', error);
        setSources([{ name: 'Backend API', status: 'offline' }]);
      } finally {
        setLoading(false);
      }
    };

    checkStatus();
    const interval = setInterval(checkStatus, 60000); // Check every minute

    return () => clearInterval(interval);
  }, [apiEndpoint]);

  return { sources, loading };
}
