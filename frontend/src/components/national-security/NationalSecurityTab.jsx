'use client';

import { useState } from 'react';
import { Database } from 'lucide-react';
import { useNationalSecurityData } from './useNationalSecurityData';
import ThreatOverviewStats from './ThreatOverviewStats';
import NationalSecurityFilters from './NationalSecurityFilters';
import ThreatAnalyticsCharts from './ThreatAnalyticsCharts';
import ThreatList from './ThreatList';
import ThreatActorPanel from './ThreatActorPanel';

/**
 * Main National Security Tab Component (Orchestrator)
 * Coordinates all sub-components and manages state
 */
export default function NationalSecurityTab() {
  // Filter states
  const [selectedPeriod, setSelectedPeriod] = useState('30d');
  const [selectedCountry, setSelectedCountry] = useState('IT');
  const [selectedSector, setSelectedSector] = useState('all');
  const [attackStatus, setAttackStatus] = useState('all');
  const [selectedSeverity, setSelectedSeverity] = useState('all');
  const [selectedAttackType, setSelectedAttackType] = useState('all');
  const [refreshInterval, setRefreshInterval] = useState(300000); // 5 minutes default
  const [viewMode, setViewMode] = useState('list'); // 'list' or 'map'

  // Fetch data using custom hook
  const {
    loading,
    error,
    lastUpdated,
    overview,
    displayedAttacks,
    threatActors,
    dataSources,
    realData,
    techniqueTimelineData,
    actorActivityData,
    severityDistributionData,
    attackTimelineData,
    attackTypeBreakdownData,
    attackCounts,
    fetchDashboardData,
    filterAttacks
  } = useNationalSecurityData(selectedPeriod, selectedCountry, selectedSector, refreshInterval);

  // Apply filters whenever filter states change
  useState(() => {
    filterAttacks(attackStatus, selectedSeverity, selectedAttackType);
  }, [attackStatus, selectedSeverity, selectedAttackType]);

  // Handle manual refresh
  const handleManualRefresh = () => {
    fetchDashboardData();
  };

  // Handle attack click
  const handleAttackClick = (attack) => {
    // Could open a modal or navigate to detail page
  };

  // Error state
  if (error) {
    return (
      <div className="p-8 bg-cyber-card border border-red-500/30 rounded-lg text-center">
        <p className="text-red-400 mb-2">Error loading National Security data</p>
        <p className="text-xs text-gray-400">{error}</p>
        <button
          onClick={handleManualRefresh}
          className="mt-4 px-4 py-2 bg-red-500/20 hover:bg-red-500/30 text-red-400 rounded-lg text-sm"
        >
          Retry
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6">
      {/* Overview Stats Section */}
      <ThreatOverviewStats
        overview={overview}
        attackCounts={attackCounts}
        dataSources={dataSources}
        realData={realData}
        selectedSeverity={selectedSeverity}
        attackStatus={attackStatus}
        onSeverityClick={setSelectedSeverity}
        onStatusClick={setAttackStatus}
      />

      {/* Filters Section */}
      <NationalSecurityFilters
        attackStatus={attackStatus}
        setAttackStatus={setAttackStatus}
        selectedSeverity={selectedSeverity}
        setSelectedSeverity={setSelectedSeverity}
        selectedAttackType={selectedAttackType}
        setSelectedAttackType={setSelectedAttackType}
        selectedPeriod={selectedPeriod}
        setSelectedPeriod={setSelectedPeriod}
        selectedCountry={selectedCountry}
        setSelectedCountry={setSelectedCountry}
        selectedSector={selectedSector}
        setSelectedSector={setSelectedSector}
        refreshInterval={refreshInterval}
        setRefreshInterval={setRefreshInterval}
        lastUpdated={lastUpdated}
        loading={loading}
        attackCounts={attackCounts}
        onManualRefresh={handleManualRefresh}
      />

      {/* Analytics Charts Section */}
      <ThreatAnalyticsCharts
        severityDistributionData={severityDistributionData}
        attackTimelineData={attackTimelineData}
        attackTypeBreakdownData={attackTypeBreakdownData}
        techniqueTimelineData={techniqueTimelineData}
        actorActivityData={actorActivityData}
        loading={loading}
      />

      {/* Main Content Grid - Threats and Actors */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <ThreatList
          displayedAttacks={displayedAttacks}
          selectedAttackType={selectedAttackType}
          viewMode={viewMode}
          setViewMode={setViewMode}
          onAttackClick={handleAttackClick}
        />

        <ThreatActorPanel threatActors={threatActors} />
      </div>

      {/* Footer info */}
      <div className="text-center text-[10px] text-gray-400 pt-3 border-t border-cyber-border">
        <p className="flex items-center justify-center gap-2">
          <Database className="inline" size={12} /> Real-time Threat Intelligence •
          Last updated: {lastUpdated ? lastUpdated.toLocaleString() : 'Never'} •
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
