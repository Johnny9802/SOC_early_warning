'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import { Database, CheckCircle, XCircle, AlertCircle, RefreshCw } from 'lucide-react';

/**
 * MultiSourceIndicator - Shows status of all threat intelligence sources
 *
 * Real-time indicator showing which data sources are active:
 * - OpenCTI
 * - AlienVault OTX
 * - VirusTotal
 * - GreyNoise
 * - Shodan
 * - IPInfo
 */
export default function MultiSourceIndicator({ compact = false }) {
  const [status, setStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [lastUpdate, setLastUpdate] = useState(null);

  const fetchStatus = async () => {
    try {
      const response = await fetch(`${process.env.NEXT_PUBLIC_API_URL}/api/ncscc/enhanced/status`);
      const data = await response.json();

      if (data.success) {
        setStatus(data.data);
        setLastUpdate(new Date());
      }
    } catch (err) {
      console.error('Error fetching multi-source status:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStatus();

    // Poll every 60 seconds
    const interval = setInterval(fetchStatus, 60000);
    return () => clearInterval(interval);
  }, []);

  if (loading) {
    return (
      <div className="bg-cyber-card border border-cyber-border rounded-lg p-4 animate-pulse">
        <div className="h-6 bg-cyber-border rounded w-32"></div>
      </div>
    );
  }

  if (!status) {
    return null;
  }

  // Compact view for header/sidebar
  if (compact) {
    return (
      <div className="flex items-center gap-2 px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg">
        <Database className="w-4 h-4 text-cyber-primary" />
        <span className="text-sm font-semibold text-cyber-text">
          {status.enabled.length}/{status.total}
        </span>
        <span className="text-xs text-gray-400">sources</span>
        <div className={`w-2 h-2 rounded-full ${status.status === 'operational' ? 'bg-green-400' : 'bg-yellow-400'} animate-pulse`}></div>
      </div>
    );
  }

  // Full view for dashboard
  const sourceDetails = {
    opencti: {
      name: 'OpenCTI',
      description: 'Threat Intelligence Platform',
      icon: '🔮'
    },
    otx: {
      name: 'AlienVault OTX',
      description: 'Threat Pulse Feed',
      icon: '👽'
    },
    virustotal: {
      name: 'VirusTotal',
      description: 'Malware Analysis',
      icon: '🦠'
    },
    greynoise: {
      name: 'GreyNoise',
      description: 'IP Reputation',
      icon: '🌐'
    },
    shodan: {
      name: 'Shodan',
      description: 'Internet Scanner',
      icon: '🔍'
    },
    ipinfo: {
      name: 'IPInfo',
      description: 'Geolocation Data',
      icon: '📍'
    }
  };

  const allSources = [...status.enabled, ...status.disabled];

  return (
    <div className="bg-cyber-card border border-cyber-border rounded-lg overflow-hidden">
      {/* Header */}
      <div className="p-4 border-b border-cyber-border bg-cyber-bg/50">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className={`p-2 rounded-lg ${status.status === 'operational' ? 'bg-green-500/20 border border-green-500/30' : 'bg-yellow-500/20 border border-yellow-500/30'}`}>
              <Database className={`w-5 h-5 ${status.status === 'operational' ? 'text-green-400' : 'text-yellow-400'}`} />
            </div>
            <div>
              <h3 className="font-semibold text-cyber-text">Threat Intelligence Sources</h3>
              <p className="text-xs text-gray-400 mt-0.5">
                {status.enabled.length} of {status.total} sources active
              </p>
            </div>
          </div>

          <button
            onClick={fetchStatus}
            className="p-2 hover:bg-cyber-border rounded-lg transition-colors text-gray-400 hover:text-cyber-primary"
            title="Refresh status"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>

        {/* Overall Status Badge */}
        <div className="mt-3 flex items-center gap-2">
          <div className={`px-3 py-1.5 rounded-full flex items-center gap-2 text-sm font-semibold ${
            status.status === 'operational'
              ? 'bg-green-500/20 border border-green-500/30 text-green-400'
              : 'bg-yellow-500/20 border border-yellow-500/30 text-yellow-400'
          }`}>
            {status.status === 'operational' ? (
              <>
                <CheckCircle className="w-4 h-4" />
                Operational
              </>
            ) : (
              <>
                <AlertCircle className="w-4 h-4" />
                Degraded
              </>
            )}
          </div>
          {lastUpdate && (
            <span className="text-xs text-gray-400">
              Updated {Math.floor((Date.now() - lastUpdate) / 1000)}s ago
            </span>
          )}
        </div>
      </div>

      {/* Sources Grid */}
      <div className="p-4">
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {allSources.map((sourceId) => {
            const source = sourceDetails[sourceId];
            const isEnabled = status.enabled.includes(sourceId);

            if (!source) return null;

            return (
              <div
                key={sourceId}
                className={`p-3 rounded-lg border transition-all ${
                  isEnabled
                    ? 'bg-cyber-bg border-green-500/30 hover:border-green-500/50'
                    : 'bg-cyber-bg/50 border-red-500/30 hover:border-red-500/50 opacity-60'
                }`}
              >
                <div className="flex items-center gap-3">
                  {/* Icon */}
                  <div className={`text-2xl ${!isEnabled && 'grayscale opacity-50'}`}>
                    {source.icon}
                  </div>

                  {/* Info */}
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-sm text-cyber-text truncate">
                        {source.name}
                      </span>
                      {isEnabled ? (
                        <CheckCircle className="w-4 h-4 text-green-400 flex-shrink-0" />
                      ) : (
                        <XCircle className="w-4 h-4 text-red-400 flex-shrink-0" />
                      )}
                    </div>
                    <p className="text-xs text-gray-400 truncate">{source.description}</p>
                  </div>
                </div>

                {/* Status */}
                <div className="mt-2 text-xs font-semibold">
                  {isEnabled ? (
                    <span className="text-green-400">● Active</span>
                  ) : (
                    <span className="text-red-400">● Inactive</span>
                  )}
                </div>
              </div>
            );
          })}
        </div>

        {/* Performance Metric */}
        <div className="mt-4 pt-4 border-t border-cyber-border">
          <div className="flex items-center justify-between text-sm">
            <span className="text-gray-400">Data Quality Score</span>
            <div className="flex items-center gap-2">
              <div className="w-32 h-2 bg-cyber-border rounded-full overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-green-500 to-cyan-500 transition-all duration-500"
                  style={{ width: `${(status.enabled.length / status.total) * 100}%` }}
                ></div>
              </div>
              <span className="font-semibold text-cyber-primary">
                {Math.round((status.enabled.length / status.total) * 100)}%
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

MultiSourceIndicator.propTypes = {
  compact: PropTypes.bool
};
