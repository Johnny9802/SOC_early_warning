'use client';

import React, { memo } from 'react';
import { BarChart3, Flame, Shield, AlertTriangle } from 'lucide-react';

const CVEStats = memo(({ severityStats, totalCves, dbCveCount, provider }) => {
  return (
    <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
      {/* Total CVEs */}
      <div className="glass p-4 rounded-lg border border-cyber-border">
        <div className="flex items-center gap-2 mb-2">
          <BarChart3 className="text-cyber-primary" size={20} />
          <p className="text-xs text-gray-400">Total CVEs</p>
        </div>
        <p className="text-2xl font-bold text-cyber-text">
          {provider === 'database' ? dbCveCount : totalCves}
        </p>
      </div>

      {/* GRAVISSIMO - Only show if count > 0 */}
      {severityStats.gravissimo > 0 && (
        <div className="glass p-4 rounded-lg border-2 border-red-600 bg-gradient-to-br from-red-900/20 to-red-600/10 animate-pulse">
          <div className="flex items-center gap-2 mb-2">
            <Flame className="text-red-500 animate-pulse" size={20} />
            <p className="text-xs text-red-300 font-bold">GRAVISSIMO</p>
          </div>
          <p className="text-2xl font-bold text-red-500">{severityStats.gravissimo}</p>
        </div>
      )}

      {/* Critical */}
      <div className="glass p-4 rounded-lg border border-red-500/40">
        <div className="flex items-center gap-2 mb-2">
          <Flame className="text-red-400" size={20} />
          <p className="text-xs text-gray-400">Critical</p>
        </div>
        <p className="text-2xl font-bold text-red-400">{severityStats.critical}</p>
      </div>

      {/* High */}
      <div className="glass p-4 rounded-lg border border-orange-500/40">
        <div className="flex items-center gap-2 mb-2">
          <Shield className="text-orange-300" size={20} />
          <p className="text-xs text-gray-400">High</p>
        </div>
        <p className="text-2xl font-bold text-orange-300">{severityStats.high}</p>
      </div>

      {/* Medium */}
      <div className="glass p-4 rounded-lg border border-yellow-500/40">
        <div className="flex items-center gap-2 mb-2">
          <AlertTriangle className="text-yellow-300" size={20} />
          <p className="text-xs text-gray-400">Medium</p>
        </div>
        <p className="text-2xl font-bold text-yellow-300">{severityStats.medium}</p>
      </div>
    </div>
  );
});

CVEStats.displayName = 'CVEStats';

export default CVEStats;
