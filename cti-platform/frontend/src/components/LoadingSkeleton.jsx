'use client';

import PropTypes from 'prop-types';
import { Loader2 } from 'lucide-react';

export default function LoadingSkeleton({ type = 'default' }) {
  if (type === 'minimal') {
    return (
      <div className="flex items-center justify-center min-h-[200px]">
        <Loader2 className="w-8 h-8 text-cyber-primary animate-spin" />
      </div>
    );
  }

  if (type === 'dashboard') {
    return (
      <div className="space-y-6 animate-pulse">
        {/* Header skeleton */}
        <div className="flex items-center justify-between">
          <div className="h-8 bg-cyber-border rounded w-1/3"></div>
          <div className="h-10 bg-cyber-border rounded w-32"></div>
        </div>

        {/* Stats cards skeleton */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {[...Array(4)].map((_, i) => (
            <div key={i} className="bg-cyber-card border border-cyber-border rounded-lg p-6">
              <div className="h-4 bg-cyber-border rounded w-2/3 mb-4"></div>
              <div className="h-8 bg-cyber-border rounded w-1/2"></div>
            </div>
          ))}
        </div>

        {/* Large chart skeleton */}
        <div className="bg-cyber-card border border-cyber-border rounded-lg p-6">
          <div className="h-6 bg-cyber-border rounded w-1/4 mb-4"></div>
          <div className="h-64 bg-cyber-border rounded"></div>
        </div>

        {/* Table skeleton */}
        <div className="bg-cyber-card border border-cyber-border rounded-lg p-6">
          <div className="h-6 bg-cyber-border rounded w-1/4 mb-4"></div>
          <div className="space-y-3">
            {[...Array(5)].map((_, i) => (
              <div key={i} className="h-12 bg-cyber-border rounded"></div>
            ))}
          </div>
        </div>
      </div>
    );
  }

  // Default full-page skeleton
  return (
    <div className="flex flex-col items-center justify-center min-h-[400px] space-y-4">
      <div className="relative">
        <Loader2 className="w-12 h-12 text-cyber-primary animate-spin" />
        <div className="absolute inset-0 w-12 h-12 border-2 border-cyber-primary/20 rounded-full animate-ping"></div>
      </div>
      <div className="text-center">
        <p className="text-cyber-primary font-semibold">Loading Module...</p>
        <p className="text-xs text-gray-400 mt-1">Initializing threat intelligence data</p>
      </div>

      {/* Subtle progress bars */}
      <div className="w-64 space-y-2 mt-6">
        <div className="h-1 bg-cyber-border rounded-full overflow-hidden">
          <div className="h-full bg-cyber-primary rounded-full animate-loading-bar"></div>
        </div>
      </div>
    </div>
  );
}

LoadingSkeleton.propTypes = {
  type: PropTypes.oneOf(['default', 'minimal', 'dashboard'])
};

// Specific loading skeletons for different components
export function TableSkeleton({ rows = 5 }) {
  return (
    <div className="space-y-3 animate-pulse">
      {[...Array(rows)].map((_, i) => (
        <div key={i} className="flex items-center gap-4 p-4 bg-cyber-card border border-cyber-border rounded-lg">
          <div className="h-10 w-10 bg-cyber-border rounded-full"></div>
          <div className="flex-1 space-y-2">
            <div className="h-4 bg-cyber-border rounded w-3/4"></div>
            <div className="h-3 bg-cyber-border rounded w-1/2"></div>
          </div>
        </div>
      ))}
    </div>
  );
}

TableSkeleton.propTypes = {
  rows: PropTypes.number
};

export function ChartSkeleton() {
  return (
    <div className="bg-cyber-card border border-cyber-border rounded-lg p-6 animate-pulse">
      <div className="h-6 bg-cyber-border rounded w-1/3 mb-6"></div>
      <div className="space-y-4">
        {[...Array(6)].map((_, i) => (
          <div key={i} className="flex items-center gap-4">
            <div className="h-8 bg-cyber-border rounded flex-1" style={{ width: `${Math.random() * 40 + 60}%` }}></div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function CardSkeleton() {
  return (
    <div className="bg-cyber-card border border-cyber-border rounded-lg p-6 animate-pulse">
      <div className="h-4 bg-cyber-border rounded w-2/3 mb-4"></div>
      <div className="h-8 bg-cyber-border rounded w-1/2 mb-2"></div>
      <div className="h-3 bg-cyber-border rounded w-1/3"></div>
    </div>
  );
}

export function MapSkeleton() {
  return (
    <div className="bg-cyber-card border border-cyber-border rounded-lg p-6 animate-pulse">
      <div className="h-6 bg-cyber-border rounded w-1/4 mb-4"></div>
      <div className="h-96 bg-cyber-border rounded flex items-center justify-center">
        <div className="text-center">
          <Loader2 className="w-12 h-12 text-cyber-primary animate-spin mx-auto mb-2" />
          <p className="text-sm text-gray-400">Loading map data...</p>
        </div>
      </div>
    </div>
  );
}

// No props needed for ChartSkeleton, CardSkeleton, and MapSkeleton
