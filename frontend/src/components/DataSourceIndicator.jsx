'use client';

import PropTypes from 'prop-types';
import { Wifi, WifiOff, Database, Loader2 } from 'lucide-react';

/**
 * Indicator showing if data is LIVE, OFFLINE, or MOCKUP
 * Supports both legacy (isLive boolean) and new (status string) APIs
 */
export default function DataSourceIndicator({ isLive, source, status }) {
  // Handle new status-based API (used by MalwareTab, ThreatActorsTab, etc.)
  if (status) {
    if (status === 'loading') {
      return (
        <div className="inline-flex items-center gap-2 px-3 py-1 bg-blue-500/20 border border-blue-500/50 rounded-full">
          <Loader2 size={16} className="text-blue-400 animate-spin" />
          <span className="text-xs font-medium text-blue-400">
            LOADING...
          </span>
        </div>
      );
    }

    if (status === 'online') {
      return (
        <div className="inline-flex items-center gap-2 px-3 py-1 bg-green-500/20 border border-green-500/50 rounded-full">
          <Wifi size={16} className="text-green-400 animate-pulse" />
          <span className="text-xs font-medium text-green-400">
            REAL DATA
          </span>
          {source && (
            <span className="text-xs text-gray-400">
              ({source})
            </span>
          )}
        </div>
      );
    }

    if (status === 'offline') {
      return (
        <div className="inline-flex items-center gap-2 px-3 py-1 bg-orange-500/20 border border-orange-500/50 rounded-full">
          <WifiOff size={16} className="text-orange-400" />
          <span className="text-xs font-medium text-orange-400">
            CACHED DATA
          </span>
        </div>
      );
    }
  }

  // Handle legacy isLive boolean API (backward compatibility)
  if (isLive) {
    return (
      <div className="inline-flex items-center gap-2 px-3 py-1 bg-green-500/20 border border-green-500/50 rounded-full">
        <Wifi size={16} className="text-green-400 animate-pulse" />
        <span className="text-xs font-medium text-green-400">
          LIVE DATA
        </span>
        {source && (
          <span className="text-xs text-gray-400">
            ({source})
          </span>
        )}
      </div>
    );
  }

  // Default: offline/mockup
  return (
    <div className="inline-flex items-center gap-2 px-3 py-1 bg-orange-500/20 border border-orange-500/50 rounded-full">
      <Database size={16} className="text-orange-400" />
      <span className="text-xs font-medium text-orange-400">
        MOCKUP DATA
      </span>
    </div>
  );
}

DataSourceIndicator.propTypes = {
  isLive: PropTypes.bool,
  source: PropTypes.string,
  status: PropTypes.oneOf(['loading', 'online', 'offline'])
};

/**
 * Large banner version for page headers
 * Supports both legacy (isLive) and new (status) patterns
 */
export function DataSourceBanner({ isLive, source, message, status }) {
  // Determine actual live status from either prop pattern
  const actualIsLive = status === 'online' || isLive;
  const actualSource = source;

  if (actualIsLive) {
    return (
      <div className="mb-6 p-4 bg-green-900/20 border border-green-500/30 rounded-lg">
        <div className="flex items-center gap-3">
          <Wifi size={20} className="text-green-400 animate-pulse" />
          <div className="flex-1">
            <div className="font-semibold text-green-400">
              Real-Time Data
            </div>
            {actualSource && (
              <div className="text-sm text-gray-400 mt-1">
                Source: {actualSource}
              </div>
            )}
            {message && (
              <div className="text-xs text-gray-400 mt-1">
                {message}
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="mb-6 p-4 bg-orange-900/20 border border-orange-500/30 rounded-lg">
      <div className="flex items-center gap-3">
        <WifiOff size={20} className="text-orange-400" />
        <div className="flex-1">
          <div className="font-semibold text-orange-400">
            Sample Data (Mockup)
          </div>
          <div className="text-sm text-gray-400 mt-1">
            {message || 'Configure API keys to view real data'}
          </div>
        </div>
      </div>
    </div>
  );
}

DataSourceBanner.propTypes = {
  isLive: PropTypes.bool,
  source: PropTypes.string,
  message: PropTypes.string,
  status: PropTypes.oneOf(['loading', 'online', 'offline'])
};
