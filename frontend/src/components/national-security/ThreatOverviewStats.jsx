'use client';

import React, { memo } from 'react';
import PropTypes from 'prop-types';
import {
  Shield, Activity, TrendingUp, TrendingDown, AlertTriangle,
  AlertCircle, FileWarning, Zap, CheckCircle
} from 'lucide-react';
import { THREAT_LEVEL_COLORS } from './constants';

/**
 * Data Source Indicator Component
 */
const DataSourceIndicator = memo(({ sources, realData }) => {
  if (!sources || sources.length === 0) {
    return (
      <div className="flex items-center gap-2 text-xs text-gray-400">
        <AlertCircle size={14} />
        <span>No data sources configured</span>
      </div>
    );
  }

  return (
    <div className="flex items-center gap-2 flex-wrap text-xs">
      <div className="flex items-center gap-1 text-green-400">
        <CheckCircle size={14} />
        <span className="font-semibold text-[11px]">Live Data:</span>
      </div>
      {sources.map((source, idx) => (
        <span key={idx} className="flex items-center gap-1 text-gray-400 text-[11px]">
          {/* ITALIAN FLAG LED INDICATOR */}
          {source.status === 'active' && (
            <div className="flex items-center gap-0.5">
              <div className="w-1.5 h-3 bg-green-500 rounded-sm animate-pulse" title="Verde - Attivo" />
              <div className="w-1.5 h-3 bg-white rounded-sm animate-pulse" style={{ animationDelay: '0.15s' }} title="Bianco - Connesso" />
              <div className="w-1.5 h-3 bg-red-500 rounded-sm animate-pulse" style={{ animationDelay: '0.3s' }} title="Rosso - Monitoraggio" />
            </div>
          )}
          {source.name}
        </span>
      ))}
    </div>
  );
});

DataSourceIndicator.displayName = 'DataSourceIndicator';

DataSourceIndicator.propTypes = {
  sources: PropTypes.array,
  realData: PropTypes.bool
};

/**
 * Threat Level Indicator Component
 */
const ThreatLevelIndicator = memo(({ threatLevel }) => {
  const { level, score, trend } = threatLevel;
  const colorClass = THREAT_LEVEL_COLORS[level] || THREAT_LEVEL_COLORS.elevated;
  const TrendIcon = trend === 'increasing' ? TrendingUp : trend === 'decreasing' ? TrendingDown : Activity;

  // Determine glow color based on threat level
  const glowColor = level === 'severe' || level === 'critical' ? 'shadow-[0_0_20px_rgba(239,68,68,0.4)]' :
                    level === 'high' ? 'shadow-[0_0_20px_rgba(245,158,11,0.3)]' :
                    level === 'elevated' ? 'shadow-[0_0_20px_rgba(234,179,8,0.3)]' :
                    'shadow-[0_0_15px_rgba(59,130,246,0.2)]';

  // ITALIAN FLAG LED color based on level
  const getItalianLED = () => {
    if (level === 'severe' || level === 'critical') {
      return { green: false, white: false, red: true }; // Rosso
    } else if (level === 'high') {
      return { green: false, white: true, red: false }; // Bianco
    } else if (level === 'elevated') {
      return { green: false, white: true, red: true }; // Bianco + Rosso
    } else if (level === 'guarded') {
      return { green: true, white: true, red: false }; // Verde + Bianco
    } else {
      return { green: true, white: false, red: false }; // Verde
    }
  };

  const ledStatus = getItalianLED();

  return (
    <div className={`border-2 rounded-lg p-4 ${colorClass} relative overflow-hidden ${glowColor} backdrop-blur-sm`}>
      {/* Animated scan line effect */}
      <div className="absolute inset-0 overflow-hidden">
        <div className="absolute inset-0 bg-gradient-to-b from-transparent via-current/5 to-transparent animate-scan-line" />
      </div>

      {/* Military-style corner brackets */}
      <div className="absolute top-0 left-0 w-4 h-4 border-t border-l border-current opacity-40" />
      <div className="absolute top-0 right-0 w-4 h-4 border-t border-r border-current opacity-40" />
      <div className="absolute bottom-0 left-0 w-4 h-4 border-b border-l border-current opacity-40" />
      <div className="absolute bottom-0 right-0 w-4 h-4 border-b border-r border-current opacity-40" />

      {/* Radial gradient background */}
      <div className="absolute inset-0 bg-gradient-radial from-current/10 via-transparent to-transparent" />

      <div className="relative z-10">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            <Shield size={24} className={`${level === 'severe' || level === 'critical' ? 'animate-pulse' : ''}`} />
            <div>
              <span className="text-xs font-bold uppercase tracking-wider opacity-80 block">
                National Threat Level
              </span>
              <span className="text-[10px] opacity-60">Government Networks</span>
            </div>
          </div>
          <div className="flex flex-col items-end gap-1">
            {/* ITALIAN FLAG LED INDICATOR */}
            <div className="flex items-center gap-0.5 mb-1">
              <div className={`w-2 h-4 rounded-sm ${ledStatus.green ? 'bg-green-500 shadow-[0_0_8px_rgba(34,197,94,0.8)]' : 'bg-gray-700'} ${ledStatus.green ? 'animate-pulse' : ''}`} title="Verde" />
              <div className={`w-2 h-4 rounded-sm ${ledStatus.white ? 'bg-white shadow-[0_0_8px_rgba(255,255,255,0.8)]' : 'bg-gray-700'} ${ledStatus.white ? 'animate-pulse' : ''}`} style={{ animationDelay: '0.15s' }} title="Bianco" />
              <div className={`w-2 h-4 rounded-sm ${ledStatus.red ? 'bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.8)]' : 'bg-gray-700'} ${ledStatus.red ? 'animate-pulse' : ''}`} style={{ animationDelay: '0.3s' }} title="Rosso" />
            </div>
            <div className="flex items-center gap-1 text-xs">
              <TrendIcon size={16} className={trend === 'increasing' ? 'animate-pulse' : ''} />
              <span className="capitalize font-semibold text-[11px]">{trend}</span>
            </div>
            <span className="text-[10px] opacity-60">Score: {score}%</span>
          </div>
        </div>

        {/* Threat level display */}
        <div className="mb-3 text-center">
          <h2 className="text-4xl font-black uppercase tracking-tight mb-1 drop-shadow-[0_0_15px_currentColor]">
            {level}
          </h2>
        </div>

        {/* Enhanced progress bar with glow */}
        <div className="relative mb-3">
          <div className="w-full bg-cyber-bg/50 rounded-full h-2 overflow-hidden border border-current/30">
            <div
              className={`h-full rounded-full transition-all duration-1000 relative ${
                level === 'severe' || level === 'critical' ? 'bg-red-500 shadow-[0_0_15px_rgba(239,68,68,0.8)] animate-pulse-subtle' :
                level === 'high' ? 'bg-white shadow-[0_0_12px_rgba(255,255,255,0.7)]' :
                level === 'elevated' ? 'bg-yellow-500 shadow-[0_0_12px_rgba(234,179,8,0.6)]' :
                level === 'guarded' ? 'bg-white shadow-[0_0_10px_rgba(255,255,255,0.5)]' : 'bg-green-500'
              }`}
              style={{ width: `${score}%` }}
            >
              <div className="absolute inset-0 bg-gradient-to-r from-transparent via-white/20 to-transparent animate-shimmer" />
            </div>
          </div>
        </div>

        {/* Level indicators with Italian colors */}
        <div className="flex justify-between text-[10px] opacity-70 mb-2 px-1">
          <span className="flex flex-col items-center gap-0.5">
            <span className="text-green-400">●</span>
            <span>Low</span>
          </span>
          <span className="flex flex-col items-center gap-0.5">
            <span className="text-white">●</span>
            <span>Guarded</span>
          </span>
          <span className="flex flex-col items-center gap-0.5">
            <span className="text-yellow-400">●</span>
            <span>Elevated</span>
          </span>
          <span className="flex flex-col items-center gap-0.5">
            <span className="text-white">●</span>
            <span>High</span>
          </span>
          <span className="flex flex-col items-center gap-0.5">
            <span className="text-red-400">●</span>
            <span>Severe</span>
          </span>
        </div>

        <div className="flex items-center justify-between text-[10px] pt-2 border-t border-current/30">
          <span className="flex items-center gap-1.5">
            {/* ITALIAN FLAG LED - LIVE STATUS */}
            <div className="flex items-center gap-0.5">
              <div className="w-1.5 h-3 bg-green-500 rounded-sm animate-pulse" />
              <div className="w-1.5 h-3 bg-white rounded-sm animate-pulse" style={{ animationDelay: '0.15s' }} />
              <div className="w-1.5 h-3 bg-red-500 rounded-sm animate-pulse" style={{ animationDelay: '0.3s' }} />
            </div>
            LIVE MONITORING
          </span>
          <span className="opacity-60 font-mono">{new Date().toLocaleTimeString()}</span>
        </div>
      </div>
    </div>
  );
});

ThreatLevelIndicator.displayName = 'ThreatLevelIndicator';

ThreatLevelIndicator.propTypes = {
  threatLevel: PropTypes.shape({
    level: PropTypes.string.isRequired,
    score: PropTypes.number.isRequired,
    trend: PropTypes.string.isRequired
  }).isRequired
};

/**
 * Stat Card Component
 */
const StatCard = memo(({ title, value, trend, trendValue, icon: Icon, color = 'text-cyber-primary', severity = null, isSelected = false }) => {
  const TrendIcon = trend === 'up' ? TrendingUp : TrendingDown;
  const trendColor = trend === 'up' ? 'text-red-400' : 'text-green-400';

  // Severity color mapping
  const severityColorMap = {
    critical: 'text-red-400',
    high: 'text-orange-400',
    medium: 'text-yellow-400',
    low: 'text-green-400'
  };

  const displayColor = severity ? severityColorMap[severity] || color : color;

  // Glow effect based on severity or selection
  const glowClass = isSelected
    ? 'shadow-[0_0_20px_rgba(168,85,247,0.6)] ring-2 ring-purple-500'
    : severity === 'critical' ? 'shadow-[0_0_15px_rgba(239,68,68,0.3)]' :
      severity === 'high' ? 'shadow-[0_0_12px_rgba(245,158,11,0.25)]' :
      '';

  // ITALIAN FLAG LED for severity
  const getSeverityLED = () => {
    if (severity === 'critical') return 'bg-red-600';
    if (severity === 'high') return 'bg-white';
    if (severity === 'medium') return 'bg-green-500';
    return 'bg-green-600';
  };

  return (
    <div className={`bg-gradient-to-br from-cyber-card to-cyber-bg border rounded-lg p-3 relative overflow-hidden group hover:border-purple-500/50 transition-all ${glowClass} ${
      isSelected ? 'border-purple-500' : 'border-cyber-border'
    }`}>
      {/* Military corner brackets */}
      <div className="absolute top-0 left-0 w-3 h-3 border-t border-l border-purple-500/20" />
      <div className="absolute top-0 right-0 w-3 h-3 border-t border-r border-purple-500/20" />
      <div className="absolute bottom-0 left-0 w-3 h-3 border-b border-l border-purple-500/20" />
      <div className="absolute bottom-0 right-0 w-3 h-3 border-b border-r border-purple-500/20" />

      {/* Background icon with pulse effect */}
      <div className="absolute top-2 right-2 opacity-5 group-hover:opacity-10 transition-opacity">
        <Icon size={48} />
      </div>

      {/* Animated scan line for critical/high severity */}
      {(severity === 'critical' || severity === 'high') && (
        <div className="absolute inset-0 overflow-hidden">
          <div className="absolute inset-0 bg-gradient-to-b from-transparent via-current/5 to-transparent animate-scan-line" />
        </div>
      )}

      <div className="relative z-10">
        <div className="flex items-center justify-between mb-2">
          <span className="text-[10px] uppercase tracking-wider text-gray-400 font-bold">{title}</span>
          <div className="flex items-center gap-1">
            {/* ITALIAN FLAG LED INDICATOR */}
            {severity && (
              <div className={`w-1.5 h-3 rounded-sm ${getSeverityLED()} ${severity === 'critical' || severity === 'high' ? 'animate-pulse' : ''} shadow-[0_0_6px_currentColor]`} />
            )}
            <Icon size={18} className={`${displayColor} ${severity === 'critical' ? 'animate-pulse' : ''}`} />
          </div>
        </div>

        {/* VALUE */}
        <div className="mb-2">
          <span className={`text-3xl font-black ${displayColor} drop-shadow-[0_0_8px_currentColor]`}>
            {value}
          </span>
        </div>

        {trendValue && (
          <div className={`flex items-center gap-1 text-xs font-semibold ${trendColor}`}>
            <TrendIcon size={14} />
            <span className="text-[10px]">{trendValue}</span>
            <span className="text-gray-400 ml-1 font-normal text-[10px]">vs last period</span>
          </div>
        )}

        {/* Live indicator for critical */}
        {severity === 'critical' && (
          <div className="mt-2 pt-2 border-t border-red-500/20 flex items-center gap-1.5 text-[10px] text-red-400">
            <div className="w-1.5 h-1.5 bg-red-500 rounded-full animate-pulse" />
            <span className="font-semibold">REQUIRES ATTENTION</span>
          </div>
        )}
      </div>
    </div>
  );
});

StatCard.displayName = 'StatCard';

StatCard.propTypes = {
  title: PropTypes.string.isRequired,
  value: PropTypes.oneOfType([PropTypes.string, PropTypes.number]).isRequired,
  trend: PropTypes.string,
  trendValue: PropTypes.string,
  icon: PropTypes.elementType.isRequired,
  color: PropTypes.string,
  severity: PropTypes.string,
  isSelected: PropTypes.bool
};

/**
 * Main Threat Overview Stats Component
 */
const ThreatOverviewStats = memo(({
  overview,
  attackCounts,
  dataSources,
  realData,
  selectedSeverity,
  attackStatus,
  onSeverityClick,
  onStatusClick
}) => {
  return (
    <div className="space-y-4">
      {/* Header with Data Source Indicator */}
      <div className="bg-gradient-to-r from-purple-900/20 via-cyber-card to-red-900/10 border border-purple-500/30 rounded-lg p-4 relative overflow-hidden shadow-[0_0_20px_rgba(168,85,247,0.1)]">
        <div className="flex items-center gap-3 relative z-10">
          <Shield className="text-purple-400" size={40} />
          <div>
            <h1 className="text-xl font-black text-transparent bg-clip-text bg-gradient-to-r from-purple-400 via-pink-400 to-red-400 mb-0.5 drop-shadow-[0_0_15px_rgba(168,85,247,0.4)]">
              National Cyber Security Command Center
            </h1>
            <p className="text-gray-300 font-semibold flex items-center gap-2 text-xs">
              {/* ITALIAN FLAG LED */}
              <div className="flex items-center gap-0.5">
                <div className="w-1.5 h-3 bg-green-500 rounded-sm animate-pulse" />
                <div className="w-1.5 h-3 bg-white rounded-sm animate-pulse" style={{ animationDelay: '0.15s' }} />
                <div className="w-1.5 h-3 bg-red-500 rounded-sm animate-pulse" style={{ animationDelay: '0.3s' }} />
              </div>
              Real-time threat monitoring for government entities
            </p>
          </div>
        </div>
        {dataSources.length > 0 && (
          <div className="mt-2 ml-12">
            <DataSourceIndicator sources={dataSources} realData={realData} />
          </div>
        )}
      </div>

      {/* Threat Level Indicator */}
      {overview?.threatLevel && (
        <ThreatLevelIndicator threatLevel={overview.threatLevel} />
      )}

      {/* Overview Statistics Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
        <button
          onClick={() => onSeverityClick('critical')}
          className="text-left hover:scale-[1.02] transition-transform cursor-pointer"
        >
          <StatCard
            title="Critical Attacks"
            value={attackCounts.critical}
            icon={AlertTriangle}
            severity="critical"
            isSelected={selectedSeverity === 'critical'}
          />
        </button>
        <button
          onClick={() => onSeverityClick('high')}
          className="text-left hover:scale-[1.02] transition-transform cursor-pointer"
        >
          <StatCard
            title="High Severity Attacks"
            value={attackCounts.high}
            icon={AlertCircle}
            severity="high"
            isSelected={selectedSeverity === 'high'}
          />
        </button>
        <button
          onClick={() => onSeverityClick('medium')}
          className="text-left hover:scale-[1.02] transition-transform cursor-pointer"
        >
          <StatCard
            title="Medium Severity Attacks"
            value={attackCounts.medium}
            icon={FileWarning}
            severity="medium"
            isSelected={selectedSeverity === 'medium'}
          />
        </button>
        <button
          onClick={() => onStatusClick('active')}
          className="text-left hover:scale-[1.02] transition-transform cursor-pointer"
        >
          <StatCard
            title="Total Active Attacks"
            value={attackCounts.active}
            icon={Zap}
            color="text-red-400"
            isSelected={attackStatus === 'active'}
          />
        </button>
      </div>
    </div>
  );
});

ThreatOverviewStats.displayName = 'ThreatOverviewStats';

ThreatOverviewStats.propTypes = {
  overview: PropTypes.object,
  attackCounts: PropTypes.object.isRequired,
  dataSources: PropTypes.array,
  realData: PropTypes.bool,
  selectedSeverity: PropTypes.string.isRequired,
  attackStatus: PropTypes.string.isRequired,
  onSeverityClick: PropTypes.func.isRequired,
  onStatusClick: PropTypes.func.isRequired
};

export default ThreatOverviewStats;
