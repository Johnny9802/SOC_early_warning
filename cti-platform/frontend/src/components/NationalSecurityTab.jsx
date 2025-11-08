'use client';

import { useState } from 'react';
import {
  Shield, AlertTriangle, Wifi, Clock, RefreshCw, AlertCircle,
  FileWarning, Zap, BarChart3, PieChart, TrendingUpIcon,
  Bug, Target, Users, Calendar, Globe, Building2, ChevronDown,
  Filter, Map, List, Database
} from 'lucide-react';
import ThreatMap from './ThreatMap';

// Import custom hooks
import { useNationalSecurityData } from './national-security/hooks/useNationalSecurityData';
import { useAttackFilters } from './national-security/hooks/useAttackFilters';

// Import constants
import { TIME_PERIODS, REFRESH_INTERVALS, COUNTRIES, SECTORS } from './national-security/constants';

// Import UI components
import ThreatLevelIndicator from './national-security/ui/ThreatLevelIndicator';
import StatCard from './national-security/ui/StatCard';
import DataSourceIndicator from './national-security/ui/DataSourceIndicator';

// Import filter components
import SeverityFilter from './national-security/filters/SeverityFilter';
import AttackTypeTabs from './national-security/filters/AttackTypeTabs';
import AttackStatusFilter from './national-security/filters/AttackStatusFilter';

// Import chart components
import {
  SeverityDistributionChart,
  AttackTimelineChart,
  AttackTypeBreakdownChart,
  AttackTechniquesChart,
  ThreatActorActivityChart
} from './national-security/charts';

// Import card components
import AttackCard from './national-security/cards/AttackCard';
import ThreatActorCard from './national-security/cards/ThreatActorCard';

/**
 * Main National Security Tab Component
 * Displays comprehensive threat intelligence dashboard for government entities
 */
export default function NationalSecurityTab() {
  // Basic state
  const [selectedPeriod, setSelectedPeriod] = useState('30d');
  const [selectedCountry, setSelectedCountry] = useState('IT');
  const [selectedSector, setSelectedSector] = useState('all');
  const [refreshInterval, setRefreshInterval] = useState(300000); // 5 minutes default
  const [viewMode, setViewMode] = useState('list'); // 'list' or 'map'
  const [filtersExpanded, setFiltersExpanded] = useState(false);

  // Fetch data using custom hook
  const {
    loading,
    overview,
    allAttacks,
    threatActors,
    lastUpdated,
    error,
    dataSources,
    realData,
    techniqueTimelineData,
    actorActivityData,
    severityDistributionData,
    attackTimelineData,
    attackTypeBreakdownData,
    fetchDashboardData,
    setSeverityDistributionData,
    setAttackTypeBreakdownData
  } = useNationalSecurityData(selectedPeriod, selectedCountry, selectedSector, refreshInterval);

  // Filter attacks using custom hook
  const {
    attackStatus,
    setAttackStatus,
    selectedSeverity,
    setSelectedSeverity,
    selectedAttackType,
    setSelectedAttackType,
    displayedAttacks,
    attackCounts
  } = useAttackFilters(allAttacks);

  // Update chart data when attack counts change
  useState(() => {
    if (attackCounts.all > 0) {
      const severityData = [
        { severity: 'Critical', count: attackCounts.critical },
        { severity: 'High', count: attackCounts.high },
        { severity: 'Medium', count: attackCounts.medium },
        { severity: 'Low', count: attackCounts.low }
      ].filter(item => item.count > 0);
      setSeverityDistributionData(severityData);

      const typeMap = {};
      allAttacks.forEach(attack => {
        const type = attack.attackType || 'unknown';
        typeMap[type] = (typeMap[type] || 0) + 1;
      });

      const typeData = Object.entries(typeMap)
        .map(([type, count]) => ({ type, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 8);

      setAttackTypeBreakdownData(typeData);
    }
  }, [attackCounts]);

  // Handle attack click
  const handleAttackClick = (attack) => {
    console.log('Attack clicked:', attack);

    if (!attack.sources || attack.sources.length === 0) {
      console.warn('No sources available for this attack');
      return;
    }

    // PRIORITY 1: OpenCTI URL
    const openCTISource = attack.sources.find(s =>
      s.name?.toLowerCase().includes('opencti') ||
      s.url?.includes('/dashboard/')
    );

    if (openCTISource?.url) {
      console.log('Opening OpenCTI source:', openCTISource.url);
      window.open(openCTISource.url, '_blank');
      return;
    }

    // PRIORITY 2: OTX Pulse
    const otxSource = attack.sources.find(s =>
      s.name?.toLowerCase().includes('otx') ||
      s.url?.includes('otx.alienvault.com')
    );

    if (otxSource?.url) {
      console.log('Opening OTX source:', otxSource.url);
      window.open(otxSource.url, '_blank');
      return;
    }

    // PRIORITY 3: MITRE ATT&CK
    const mitreSource = attack.sources.find(s =>
      s.name?.toLowerCase().includes('mitre') ||
      s.url?.includes('attack.mitre.org')
    );

    if (mitreSource?.url) {
      console.log('Opening MITRE ATT&CK source:', mitreSource.url);
      window.open(mitreSource.url, '_blank');
      return;
    }

    // FALLBACK: First available source
    if (attack.sources[0]?.url) {
      console.log('Opening fallback source:', attack.sources[0].url);
      window.open(attack.sources[0].url, '_blank');
    }
  };

  // Loading state
  if (loading && !overview) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="text-center">
          <Wifi className="animate-spin text-cyber-primary mx-auto mb-4" size={40} />
          <p className="text-gray-400 text-sm">Loading National Security Dashboard...</p>
          <p className="text-xs text-gray-400 mt-2">Connecting to threat intelligence sources</p>
        </div>
      </div>
    );
  }

  // Error state
  if (error) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="text-center max-w-md">
          <AlertTriangle className="text-red-500 mx-auto mb-4" size={40} />
          <p className="text-red-400 mb-4 text-sm">{error}</p>
          <button
            onClick={fetchDashboardData}
            className="px-4 py-2 bg-cyber-primary text-cyber-bg rounded-lg hover:bg-cyber-primary/80 transition-colors text-sm"
          >
            Retry
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4 p-4">
      {/* Header */}
      <div className="flex items-center justify-between bg-gradient-to-r from-purple-900/30 via-cyber-card/50 to-red-900/20 border border-purple-500/30 rounded-lg p-4 shadow-[0_0_20px_rgba(168,85,247,0.12)] relative overflow-hidden">
        <div className="absolute inset-0 overflow-hidden pointer-events-none">
          <div className="absolute inset-0 bg-gradient-to-b from-transparent via-purple-500/5 to-transparent animate-scan-line" />
        </div>

        <div className="relative z-10">
          <div className="flex items-center gap-3 mb-1">
            <div className="p-2 bg-purple-500/20 rounded-lg border border-purple-500/50">
              <Shield size={24} className="text-purple-400 animate-pulse-slow" />
            </div>
            <div>
              <h1 className="text-xl font-black text-transparent bg-clip-text bg-gradient-to-r from-purple-400 via-pink-400 to-red-400 mb-0.5 drop-shadow-[0_0_15px_rgba(168,85,247,0.4)]">
                National Cyber Security Command Center
              </h1>
              <p className="text-gray-300 font-semibold flex items-center gap-2 text-xs">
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

        <div className="flex items-center gap-2 relative z-10">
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
            onClick={fetchDashboardData}
            disabled={loading}
            className={`px-3 py-1.5 bg-gradient-to-r from-purple-600 to-pink-600 text-white rounded-lg text-xs font-bold hover:shadow-[0_0_15px_rgba(168,85,247,0.5)] transition-all flex items-center gap-1.5 ${
              loading ? 'opacity-50 cursor-not-allowed' : ''
            }`}
          >
            <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
            {loading ? 'Refreshing...' : 'Refresh'}
          </button>

          <button className="px-3 py-1.5 bg-cyber-card border border-red-500/30 rounded-lg text-xs text-red-400 hover:border-red-500 hover:bg-red-500/10 transition-all font-semibold">
            Export
          </button>
        </div>
      </div>

      {/* Threat Level Indicator */}
      {overview?.threatLevel && (
        <ThreatLevelIndicator threatLevel={overview.threatLevel} />
      )}

      {/* Overview Statistics Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
        <button
          onClick={() => setSelectedSeverity('critical')}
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
          onClick={() => setSelectedSeverity('high')}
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
          onClick={() => setSelectedSeverity('medium')}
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
          onClick={() => setAttackStatus('active')}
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

      {/* Control Panel */}
      <div className="bg-gradient-to-br from-purple-900/20 via-cyber-card to-red-900/10 border border-purple-500/30 rounded-lg p-4 relative overflow-hidden shadow-[0_0_20px_rgba(168,85,247,0.12)]">
        <div className="absolute top-0 left-0 w-4 h-4 border-t border-l border-purple-500/40" />
        <div className="absolute top-0 right-0 w-4 h-4 border-t border-r border-purple-500/40" />
        <div className="absolute bottom-0 left-0 w-4 h-4 border-b border-l border-purple-500/40" />
        <div className="absolute bottom-0 right-0 w-4 h-4 border-b border-r border-purple-500/40" />

        <div className="absolute inset-0 overflow-hidden pointer-events-none">
          <div className="absolute inset-0 bg-gradient-to-b from-transparent via-purple-500/5 to-transparent animate-scan-line" />
        </div>

        <div className="relative z-10">
          {/* Primary Filters */}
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

      {/* Analytics Section */}
      <div className="space-y-4">
        <div className="flex items-center gap-2 mb-3">
          <BarChart3 className="text-cyber-primary" size={20} />
          <h2 className="text-lg font-bold text-cyber-primary">Threat Intelligence Analytics</h2>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-1.5">
                <PieChart size={16} className="text-cyber-primary" />
                Attack Severity Distribution
              </h3>
              <span className="text-[10px] text-gray-400">Breakdown by threat level</span>
            </div>
            <SeverityDistributionChart data={severityDistributionData} loading={loading} />
          </div>

          <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-1.5">
                <TrendingUpIcon size={16} className="text-cyber-primary" />
                Attack Timeline by Severity
              </h3>
              <span className="text-[10px] text-gray-400">Attacks over time</span>
            </div>
            <AttackTimelineChart data={attackTimelineData} loading={loading} />
          </div>

          <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-1.5">
                <Bug size={16} className="text-cyber-primary" />
                Attack Type Breakdown
              </h3>
              <span className="text-[10px] text-gray-400">By attack category</span>
            </div>
            <AttackTypeBreakdownChart data={attackTypeBreakdownData} loading={loading} />
          </div>

          <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-1.5">
                <Target size={16} className="text-cyber-primary" />
                MITRE ATT&CK Techniques
              </h3>
              <span className="text-[10px] text-gray-400">Top techniques over time</span>
            </div>
            <AttackTechniquesChart data={techniqueTimelineData} loading={loading} />
          </div>

          <div className="bg-cyber-card border border-cyber-border rounded-lg p-4 lg:col-span-2">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-1.5">
                <Users size={16} className="text-cyber-primary" />
                Threat Actor Activity
              </h3>
              <span className="text-[10px] text-gray-400">Campaigns by actor</span>
            </div>
            <ThreatActorActivityChart data={actorActivityData} loading={loading} />
          </div>
        </div>
      </div>

      {/* Main Content Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Attack Timeline / Map View */}
        <div className="lg:col-span-2 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-lg font-bold text-cyber-text">
              {selectedAttackType === 'apt' ? 'APT Campaigns' :
               selectedAttackType === 'general' ? 'General Cyber Attacks' :
               'All Cyber Attacks'}
            </h2>

            <div className="flex items-center gap-2">
              <span className="text-xs text-gray-400">
                {displayedAttacks.length} {displayedAttacks.length === 1 ? 'attack' : 'attacks'}
              </span>

              <div className="flex items-center gap-0.5 bg-cyber-card border border-cyber-border rounded-lg p-0.5">
                <button
                  onClick={() => setViewMode('list')}
                  className={`px-2 py-1 rounded flex items-center gap-1.5 text-xs transition-all ${
                    viewMode === 'list'
                      ? 'bg-cyber-primary text-cyber-bg font-semibold'
                      : 'text-gray-400 hover:text-cyber-text'
                  }`}
                >
                  <List size={12} />
                  <span className="hidden sm:inline text-[10px]">List</span>
                </button>
                <button
                  onClick={() => setViewMode('map')}
                  className={`px-2 py-1 rounded flex items-center gap-1.5 text-xs transition-all ${
                    viewMode === 'map'
                      ? 'bg-purple-500 text-white font-semibold'
                      : 'text-gray-400 hover:text-cyber-text'
                  }`}
                >
                  <Map size={12} />
                  <span className="hidden sm:inline text-[10px]">Map</span>
                </button>
              </div>
            </div>
          </div>

          {/* List View */}
          {viewMode === 'list' && (
            <div className="space-y-2 max-h-[600px] overflow-y-auto scrollbar-thin scrollbar-thumb-cyber-border scrollbar-track-transparent">
              {displayedAttacks.length > 0 ? (
                displayedAttacks.map(attack => (
                  <AttackCard
                    key={attack.id}
                    attack={attack}
                    onClick={handleAttackClick}
                    isAPT={attack.threatActor && attack.techniques}
                  />
                ))
              ) : (
                <div className="bg-cyber-card border border-cyber-border rounded-lg p-8 text-center">
                  <Shield className="mx-auto mb-3 text-gray-300" size={40} />
                  <p className="text-gray-400 text-sm">
                    No attacks found matching your filters
                  </p>
                  <p className="text-xs text-gray-400 mt-1.5">
                    Try adjusting the severity, attack type, or status filters
                  </p>
                </div>
              )}
            </div>
          )}

          {/* Map View */}
          {viewMode === 'map' && (
            <div>
              <ThreatMap
                threats={displayedAttacks}
                showVectors={true}
              />

              <div className="mt-3 p-2 bg-purple-500/10 border border-purple-500/30 rounded-lg">
                <div className="flex items-start gap-2">
                  <Map className="text-purple-400 flex-shrink-0 mt-0.5" size={14} />
                  <div className="text-xs text-gray-400">
                    <p className="font-semibold text-purple-400 mb-0.5 text-[11px]">Interactive Threat Map</p>
                    <ul className="space-y-0.5 text-[10px]">
                      <li>• Click on threat markers to view detailed information</li>
                      <li>• Dashed lines show attack vectors from source to target</li>
                      <li>• Colors indicate severity: Red (Critical), Orange (High), Yellow (Medium), Green (Low)</li>
                      <li>• Pulsing markers indicate critical threats requiring immediate attention</li>
                    </ul>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Threat Actors Panel */}
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-lg font-bold text-cyber-text">Active Threat Actors</h2>
          </div>

          <div className="space-y-2 max-h-[600px] overflow-y-auto scrollbar-thin scrollbar-thumb-cyber-border scrollbar-track-transparent">
            {threatActors.length > 0 ? (
              threatActors.map(actor => (
                <ThreatActorCard key={actor.id || actor.name} actor={actor} />
              ))
            ) : (
              <div className="bg-cyber-card border border-cyber-border rounded-lg p-6 text-center">
                <Users className="mx-auto mb-2 text-gray-300" size={32} />
                <p className="text-xs text-gray-400">No threat actors detected</p>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Footer */}
      <div className="text-center text-[10px] text-gray-400 pt-3 border-t border-cyber-border">
        <p className="flex items-center justify-center gap-2">
          <Database className="inline" size={12} /> Real-time Threat Intelligence •
          Last updated: {new Date().toLocaleString()} •
          {dataSources.length > 0 && (
            <span> Data sources: {dataSources.map(s => s.name).join(', ')}</span>
          )}
        </p>
        {!realData && (
          <p className="text-yellow-500 mt-1.5 text-[10px]">
            Warning: Unable to fetch real threat intelligence data. Please configure OpenCTI and OTX.
          </p>
        )}
      </div>
    </div>
  );
}
