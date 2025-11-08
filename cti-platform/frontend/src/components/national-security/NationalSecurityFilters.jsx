'use client';

import React, { memo, useState } from 'react';
import PropTypes from 'prop-types';
import {
  Calendar, Globe, ChevronDown, Building2, Filter, Radio, Zap,
  Archive, Layers, RefreshCw, Clock
} from 'lucide-react';
import {
  TIME_PERIODS, COUNTRIES, SECTORS, SEVERITY_OPTIONS,
  ATTACK_TYPE_TABS, ATTACK_STATUS_OPTIONS, REFRESH_INTERVALS
} from './constants';

/**
 * Severity Filter Component
 */
const SeverityFilter = memo(({ value, onChange, counts, loading = false }) => {
  return (
    <div>
      <label className="block text-[10px] uppercase tracking-wide text-gray-400 mb-2">
        <Filter size={14} className="inline mr-1" />
        Attack Severity
      </label>

      <div className="grid grid-cols-5 gap-1.5">
        {SEVERITY_OPTIONS.map(option => {
          const Icon = option.icon;
          const isActive = value === option.id;
          const count = counts?.[option.id] ?? 0;

          return (
            <button
              key={option.id}
              onClick={() => onChange(option.id)}
              disabled={loading}
              className={`
                relative px-2 py-1.5 rounded-lg border transition-all duration-200
                flex flex-col items-center justify-center gap-0.5
                ${isActive
                  ? `${option.bgColor} border-current ${option.color}`
                  : 'bg-cyber-border border-cyber-border text-gray-400 hover:border-current/50'
                }
                ${loading ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'}
                group
              `}
              title={option.label}
            >
              <div className="flex items-center gap-1">
                {option.ledColor && option.id !== 'all' && (
                  <div className={`w-1.5 h-3 rounded-sm ${option.ledColor} ${isActive ? 'animate-pulse' : ''} shadow-[0_0_4px_currentColor]`} />
                )}
                {option.emoji && (
                  <span className="text-sm">{option.emoji}</span>
                )}
              </div>

              <div className="flex flex-col items-center gap-0.5">
                <span className="text-[10px] font-medium">{option.label}</span>
                {counts && (
                  <span className={`
                    px-1 py-0.5 rounded text-[9px] font-bold
                    ${isActive
                      ? 'bg-cyber-bg/50 text-current'
                      : 'bg-cyber-bg/30 text-gray-400'
                    }
                  `}>
                    {count}
                  </span>
                )}
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
});

SeverityFilter.displayName = 'SeverityFilter';

SeverityFilter.propTypes = {
  value: PropTypes.string.isRequired,
  onChange: PropTypes.func.isRequired,
  counts: PropTypes.object,
  loading: PropTypes.bool
};

/**
 * Attack Type Tabs Component
 */
const AttackTypeTabs = memo(({ value, onChange, counts, loading = false }) => {
  return (
    <div>
      <label className="block text-[10px] uppercase tracking-wide text-gray-400 mb-2">
        <Layers size={14} className="inline mr-1" />
        Attack Category
      </label>

      <div className="grid grid-cols-3 gap-1.5">
        {ATTACK_TYPE_TABS.map(tab => {
          const Icon = tab.icon;
          const isActive = value === tab.id;
          const count = counts?.[tab.id] ?? 0;

          return (
            <button
              key={tab.id}
              onClick={() => onChange(tab.id)}
              disabled={loading}
              className={`
                relative px-2 py-2 rounded-lg border transition-all duration-200
                flex flex-col items-center justify-center gap-1
                ${isActive
                  ? 'bg-cyber-primary/20 border-cyber-primary text-cyber-primary'
                  : 'bg-cyber-border border-cyber-border text-gray-400 hover:border-cyber-primary/50'
                }
                ${loading ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'}
                group
              `}
              title={tab.description}
            >
              <Icon size={16} className={`${isActive ? '' : 'group-hover:scale-110'} transition-transform`} />

              <div className="flex flex-col items-center gap-0.5">
                <span className="text-[10px] font-medium">{tab.label}</span>
                {counts && (
                  <span className={`
                    px-1.5 py-0.5 rounded text-[9px] font-bold
                    ${isActive
                      ? 'bg-cyber-bg/50 text-current'
                      : 'bg-cyber-bg/30 text-gray-400'
                    }
                  `}>
                    {count}
                  </span>
                )}
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
});

AttackTypeTabs.displayName = 'AttackTypeTabs';

AttackTypeTabs.propTypes = {
  value: PropTypes.string.isRequired,
  onChange: PropTypes.func.isRequired,
  counts: PropTypes.object,
  loading: PropTypes.bool
};

/**
 * Attack Status Filter Component
 */
const AttackStatusFilter = memo(({ value, onChange, counts, loading = false }) => {
  return (
    <div>
      <label className="block text-[10px] uppercase tracking-wide text-gray-400 mb-2">
        <Radio size={14} className="inline mr-1" />
        Attack Status
      </label>

      <div className="grid grid-cols-3 gap-1.5">
        {ATTACK_STATUS_OPTIONS.map(option => {
          const Icon = option.icon;
          const isActive = value === option.id;
          const count = counts?.[option.id] ?? 0;

          return (
            <button
              key={option.id}
              onClick={() => onChange(option.id)}
              disabled={loading}
              className={`
                relative px-2 py-1.5 rounded-lg border transition-all duration-200
                flex flex-col items-center justify-center gap-0.5
                ${isActive ? option.activeClass : option.inactiveClass}
                ${loading ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'}
                group
              `}
              title={option.description}
            >
              {isActive && option.id === 'active' && (
                <div className="absolute -top-1 -right-1 w-2 h-2 bg-red-500 rounded-full animate-pulse">
                  <div className="absolute inset-0 bg-red-500 rounded-full animate-ping opacity-75" />
                </div>
              )}

              <Icon size={14} className={`${isActive ? '' : 'group-hover:scale-110'} transition-transform`} />

              <div className="flex items-center gap-1">
                <span className="text-[10px] font-medium">{option.label}</span>
                {counts && (
                  <span className={`
                    px-1 py-0.5 rounded text-[9px] font-bold
                    ${isActive
                      ? 'bg-cyber-bg/50 text-current'
                      : 'bg-cyber-bg/30 text-gray-400'
                    }
                  `}>
                    {count}
                  </span>
                )}
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
});

AttackStatusFilter.displayName = 'AttackStatusFilter';

AttackStatusFilter.propTypes = {
  value: PropTypes.string.isRequired,
  onChange: PropTypes.func.isRequired,
  counts: PropTypes.object,
  loading: PropTypes.bool
};

/**
 * Main National Security Filters Component
 * Handles all filtering UI for the National Security dashboard
 */
const NationalSecurityFilters = memo(({
  attackStatus,
  setAttackStatus,
  selectedSeverity,
  setSelectedSeverity,
  selectedAttackType,
  setSelectedAttackType,
  selectedPeriod,
  setSelectedPeriod,
  selectedCountry,
  setSelectedCountry,
  selectedSector,
  setSelectedSector,
  refreshInterval,
  setRefreshInterval,
  lastUpdated,
  loading,
  attackCounts,
  onManualRefresh
}) => {
  const [filtersExpanded, setFiltersExpanded] = useState(false);

  return (
    <div>
      {/* Control Panel Header - Refresh Controls */}
      <div className="flex items-center justify-end gap-2 mb-4">
        {lastUpdated && (
          <div className="flex items-center gap-1.5 px-2 py-1.5 bg-cyber-bg/50 border border-purple-500/30 rounded-lg text-[10px] text-gray-300 backdrop-blur-sm">
            <Clock size={12} className="text-purple-400" />
            <span className="font-mono">Last: {lastUpdated.toLocaleTimeString()}</span>
          </div>
        )}

        <div className="flex items-center gap-1.5 bg-cyber-bg/50 border border-purple-500/30 rounded-lg backdrop-blur-sm">
          <label className="px-2 py-1.5 text-[10px] text-purple-300 flex items-center gap-1 font-semibold">
            <RefreshCw size={12} />
            Auto:
          </label>
          <select
            value={refreshInterval}
            onChange={(e) => setRefreshInterval(parseInt(e.target.value))}
            className="px-2 py-1.5 bg-cyber-border border-l border-purple-500/30 text-cyber-text text-[10px] rounded-r-lg focus:border-purple-500 outline-none"
          >
            {REFRESH_INTERVALS.map(interval => (
              <option key={interval.id} value={interval.value}>
                {interval.label}
              </option>
            ))}
          </select>
        </div>

        <button
          onClick={onManualRefresh}
          disabled={loading}
          className={`px-3 py-1.5 bg-gradient-to-r from-purple-600 to-pink-600 text-white rounded-lg text-xs font-bold hover:shadow-[0_0_15px_rgba(168,85,247,0.5)] transition-all flex items-center gap-1.5 ${
            loading ? 'opacity-50 cursor-not-allowed' : ''
          }`}
          title="Refresh data now"
        >
          <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
          {loading ? 'Refreshing...' : 'Refresh'}
        </button>

        <button className="px-3 py-1.5 bg-cyber-card border border-red-500/30 rounded-lg text-xs text-red-400 hover:border-red-500 hover:bg-red-500/10 transition-all font-semibold">
          Export
        </button>
      </div>

      {/* Filter Panel */}
      <div className="bg-gradient-to-br from-purple-900/20 via-cyber-card to-red-900/10 border border-purple-500/30 rounded-lg p-4 relative overflow-hidden shadow-[0_0_20px_rgba(168,85,247,0.12)]">
        {/* Military corner brackets */}
        <div className="absolute top-0 left-0 w-4 h-4 border-t border-l border-purple-500/40" />
        <div className="absolute top-0 right-0 w-4 h-4 border-t border-r border-purple-500/40" />
        <div className="absolute bottom-0 left-0 w-4 h-4 border-b border-l border-purple-500/40" />
        <div className="absolute bottom-0 right-0 w-4 h-4 border-b border-r border-purple-500/40" />

        {/* Scan line animation */}
        <div className="absolute inset-0 overflow-hidden pointer-events-none">
          <div className="absolute inset-0 bg-gradient-to-b from-transparent via-purple-500/5 to-transparent animate-scan-line" />
        </div>

        <div className="relative z-10">
          {/* Primary Filters - Always Visible */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-3">
            <AttackStatusFilter
              value={attackStatus}
              onChange={setAttackStatus}
              counts={attackCounts}
              loading={loading}
            />

            <SeverityFilter
              value={selectedSeverity}
              onChange={setSelectedSeverity}
              counts={attackCounts}
              loading={loading}
            />

            <AttackTypeTabs
              value={selectedAttackType}
              onChange={setSelectedAttackType}
              counts={attackCounts}
              loading={loading}
            />
          </div>

          {/* Advanced Filters Toggle */}
          <button
            onClick={() => setFiltersExpanded(!filtersExpanded)}
            className="w-full flex items-center justify-center gap-2 px-3 py-1.5 bg-purple-500/10 border border-purple-500/30 rounded-lg text-purple-400 hover:bg-purple-500/20 transition-all group"
          >
            <Filter size={12} />
            <span className="text-[10px] font-semibold">Advanced Filters</span>
            <ChevronDown
              size={12}
              className={`transition-transform duration-300 ${filtersExpanded ? 'rotate-180' : ''}`}
            />
            <span className="text-[9px] text-gray-400 ml-1">
              ({filtersExpanded ? 'Hide' : 'Show'} time period, location, sector)
            </span>
          </button>

          {/* Collapsible Advanced Filters */}
          <div
            className={`overflow-hidden transition-all duration-300 ${
              filtersExpanded ? 'max-h-96 opacity-100 mt-4' : 'max-h-0 opacity-0'
            }`}
          >
            <div className="pt-4 border-t border-purple-500/20">
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {/* Time Period Selector */}
                <div>
                  <label className="block text-[10px] uppercase tracking-wider text-purple-300 mb-2 font-bold">
                    <Calendar size={12} className="inline mr-1" />
                    Time Period
                  </label>
                  <div className="grid grid-cols-4 gap-1.5">
                    {TIME_PERIODS.map(period => (
                      <button
                        key={period.id}
                        onClick={() => setSelectedPeriod(period.value)}
                        className={`px-2 py-1.5 rounded-lg text-[10px] font-medium transition-all ${
                          selectedPeriod === period.value
                            ? 'bg-purple-500 text-white shadow-[0_0_8px_rgba(168,85,247,0.4)]'
                            : 'bg-cyber-border text-gray-400 hover:border-purple-500/50 border border-transparent'
                        }`}
                      >
                        {period.label.replace('Last ', '')}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Country Selector */}
                <div>
                  <label className="block text-[10px] uppercase tracking-wider text-purple-300 mb-2 font-bold">
                    <Globe size={12} className="inline mr-1" />
                    Focus Country
                  </label>
                  <select
                    value={selectedCountry}
                    onChange={(e) => setSelectedCountry(e.target.value)}
                    className="w-full px-3 py-1.5 bg-cyber-border border border-purple-500/30 rounded-lg text-cyber-text text-xs focus:border-purple-500 outline-none transition-all"
                  >
                    {COUNTRIES.map(country => (
                      <option key={country.code} value={country.code}>
                        {country.flag} {country.name}
                      </option>
                    ))}
                  </select>
                </div>

                {/* Sector Selector */}
                <div>
                  <label className="block text-[10px] uppercase tracking-wider text-purple-300 mb-2 font-bold">
                    <Building2 size={12} className="inline mr-1" />
                    Entity Type
                  </label>
                  <select
                    value={selectedSector}
                    onChange={(e) => setSelectedSector(e.target.value)}
                    className="w-full px-3 py-1.5 bg-cyber-border border border-purple-500/30 rounded-lg text-cyber-text text-xs focus:border-purple-500 outline-none transition-all"
                  >
                    <option value="all">All Sectors</option>
                    {SECTORS.map(sector => (
                      <option key={sector.id} value={sector.id}>
                        {sector.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
});

NationalSecurityFilters.displayName = 'NationalSecurityFilters';

NationalSecurityFilters.propTypes = {
  attackStatus: PropTypes.string.isRequired,
  setAttackStatus: PropTypes.func.isRequired,
  selectedSeverity: PropTypes.string.isRequired,
  setSelectedSeverity: PropTypes.func.isRequired,
  selectedAttackType: PropTypes.string.isRequired,
  setSelectedAttackType: PropTypes.func.isRequired,
  selectedPeriod: PropTypes.string.isRequired,
  setSelectedPeriod: PropTypes.func.isRequired,
  selectedCountry: PropTypes.string.isRequired,
  setSelectedCountry: PropTypes.func.isRequired,
  selectedSector: PropTypes.string.isRequired,
  setSelectedSector: PropTypes.func.isRequired,
  refreshInterval: PropTypes.number.isRequired,
  setRefreshInterval: PropTypes.func.isRequired,
  lastUpdated: PropTypes.instanceOf(Date),
  loading: PropTypes.bool.isRequired,
  attackCounts: PropTypes.object.isRequired,
  onManualRefresh: PropTypes.func.isRequired
};

export default NationalSecurityFilters;
