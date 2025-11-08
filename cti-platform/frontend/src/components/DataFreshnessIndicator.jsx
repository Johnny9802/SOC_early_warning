'use client';

import PropTypes from 'prop-types';
import { Activity, Database, Clock, RefreshCcw } from 'lucide-react';

/**
 * DataFreshnessIndicator Component
 *
 * Shows users whether CVE data is:
 * - Real-time (fetched from API just now)
 * - Cached (from recent API call, still fresh)
 * - Database (from local PostgreSQL, imported earlier)
 *
 * This transparency helps users understand data freshness and API usage
 */
export default function DataFreshnessIndicator({
  provider,
  lastFetch,
  cacheAge,
  source,
  totalResults = 0,
  showRefresh = false,
  onRefresh = null
}) {
  // Determine data freshness type
  const getFreshnessType = () => {
    // Database provider = always local data
    if (provider === 'database' || source === 'database') {
      return {
        type: 'database',
        label: 'Local Database',
        description: 'Imported CVEs stored locally',
        icon: Database,
        color: 'text-blue-400',
        bgColor: 'bg-blue-500/10',
        borderColor: 'border-blue-500/40',
        isPulse: false
      };
    }

    // Check if data is real-time (fetched in last 30 seconds)
    if (lastFetch && Date.now() - lastFetch < 30000) {
      return {
        type: 'realtime',
        label: 'Real-time',
        description: 'Just fetched from API',
        icon: Activity,
        color: 'text-green-400',
        bgColor: 'bg-green-500/10',
        borderColor: 'border-green-500/40',
        isPulse: true
      };
    }

    // Check if data is cached (fetched in last 5 minutes)
    if (cacheAge && cacheAge < 300000) {
      const ageMinutes = Math.floor(cacheAge / 60000);
      return {
        type: 'cached',
        label: 'Cached',
        description: `${ageMinutes}m old`,
        icon: Clock,
        color: 'text-yellow-400',
        bgColor: 'bg-yellow-500/10',
        borderColor: 'border-yellow-500/40',
        isPulse: false
      };
    }

    // Default: unknown/stale
    return {
      type: 'unknown',
      label: 'Cached',
      description: 'Data may be stale',
      icon: Clock,
      color: 'text-gray-400',
      bgColor: 'bg-gray-500/10',
      borderColor: 'border-gray-500/40',
      isPulse: false
    };
  };

  const freshness = getFreshnessType();
  const Icon = freshness.icon;

  return (
    <div className={`flex items-center gap-3 px-4 py-3 rounded-lg border ${freshness.bgColor} ${freshness.borderColor}`}>
      {/* Icon with optional pulse animation */}
      <div className="relative">
        <Icon
          size={20}
          className={`${freshness.color} ${freshness.isPulse ? 'animate-pulse' : ''}`}
        />
        {freshness.isPulse && (
          <span className="absolute inset-0 rounded-full bg-green-400 opacity-75 animate-ping" />
        )}
      </div>

      {/* Status Text */}
      <div className="flex-1">
        <div className="flex items-center gap-2">
          <span className={`text-sm font-semibold ${freshness.color}`}>
            {freshness.label}
          </span>
          {totalResults > 0 && (
            <span className="text-xs text-gray-400">
              • {totalResults} result{totalResults !== 1 ? 's' : ''}
            </span>
          )}
        </div>
        <p className="text-xs text-gray-400 mt-0.5">
          {freshness.description}
        </p>
      </div>

      {/* Refresh Button (optional) */}
      {showRefresh && onRefresh && (
        <button
          onClick={onRefresh}
          className="p-2 hover:bg-cyber-border/40 rounded-lg transition-colors"
          title="Refresh data from API"
        >
          <RefreshCcw size={16} className="text-gray-400 hover:text-cyber-primary" />
        </button>
      )}
    </div>
  );
}

/**
 * Compact version for inline display
 */
export function DataFreshnessBadge({ provider, source, lastFetch }) {
  const isDatabase = provider === 'database' || source === 'database';
  const isRealTime = lastFetch && Date.now() - lastFetch < 30000;

  if (isDatabase) {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-1 rounded text-xs bg-blue-500/10 text-blue-400 border border-blue-500/40">
        <Database size={12} />
        Local
      </span>
    );
  }

  if (isRealTime) {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-1 rounded text-xs bg-green-500/10 text-green-400 border border-green-500/40">
        <Activity size={12} className="animate-pulse" />
        Live
      </span>
    );
  }

  return (
    <span className="inline-flex items-center gap-1 px-2 py-1 rounded text-xs bg-yellow-500/10 text-yellow-400 border border-yellow-500/40">
      <Clock size={12} />
      Cached
    </span>
  );
}

DataFreshnessIndicator.propTypes = {
  provider: PropTypes.string,
  lastFetch: PropTypes.oneOfType([PropTypes.instanceOf(Date), PropTypes.number]),
  cacheAge: PropTypes.number,
  source: PropTypes.string,
  totalResults: PropTypes.number,
  showRefresh: PropTypes.bool,
  onRefresh: PropTypes.func
};

DataFreshnessBadge.propTypes = {
  provider: PropTypes.string,
  source: PropTypes.string,
  lastFetch: PropTypes.oneOfType([PropTypes.instanceOf(Date), PropTypes.number])
};
