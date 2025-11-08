'use client';

import { useState, useEffect, useMemo, useCallback } from 'react';
import { AlertTriangle } from 'lucide-react';
import CVEImportControl from '../CVEImportControl';
import DataFreshnessIndicator from '../DataFreshnessIndicator';
import CVEProviderSelector from './CVEProviderSelector';
import CVEStats from './CVEStats';
import CVEFilters from './CVEFilters';
import CVETimeline from './CVETimeline';
import CVEDataGrid from './CVEDataGrid';
import CVEDetailPanel from './CVEDetailPanel';
import CVEDetailModal from './CVEDetailModal';
import { useCVEData } from './useCVEData';
import {
  getSortComparator,
  matchesSearchTerm,
  getProviderLabel
} from '../../utils/cveUtils';
import { formatDate } from '../../utils/cveUtils';

// Export utilities
const exportToCSV = (cves, filename = 'cve_export.csv') => {
  if (!cves || cves.length === 0) {
    alert('No CVE data to export');
    return;
  }

  const headers = ['CVE ID', 'Severity', 'CVSS Score', 'Published Date', 'Modified Date', 'Summary', 'Source', 'Vulnerable Products'];
  const rows = cves.map(cve => [
    cve.id || cve.cve_id || '',
    (cve.severity || 'unknown').toUpperCase(),
    cve.cvss || cve.cvss_score || '0',
    formatDate(cve.published),
    formatDate(cve.modified),
    (cve.summary || cve.description || '').replace(/"/g, '""'),
    cve.source || '',
    (cve.vulnerable_products || []).join('; ')
  ]);

  const csvContent = [
    headers.join(','),
    ...rows.map(row => row.map(cell => `"${cell}"`).join(','))
  ].join('\n');

  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
};

const exportToJSON = (cves, filename = 'cve_export.json') => {
  if (!cves || cves.length === 0) {
    alert('No CVE data to export');
    return;
  }

  const exportData = {
    exportDate: new Date().toISOString(),
    totalCVEs: cves.length,
    cves: cves.map(cve => ({
      cveId: cve.id || cve.cve_id,
      severity: cve.severity,
      cvssScore: cve.cvss || cve.cvss_score,
      publishedDate: cve.published,
      modifiedDate: cve.modified,
      summary: cve.summary || cve.description,
      source: cve.source,
      vulnerableProducts: cve.vulnerable_products || [],
      references: cve.references || [],
      aptGroups: cve.apt_groups || [],
      cisaKev: cve.cisa_kev || false,
      exploitedInWild: cve.exploited_in_wild || false
    }))
  };

  const jsonContent = JSON.stringify(exportData, null, 2);
  const blob = new Blob([jsonContent], { type: 'application/json' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
};

const buildSeverityStats = (cves) => {
  const stats = { gravissimo: 0, critical: 0, high: 0, medium: 0, low: 0 };
  cves.forEach((cve) => {
    if (stats[cve.severity] !== undefined) {
      stats[cve.severity] += 1;
    }
  });
  return stats;
};

export default function CVETab() {
  // Provider and search state
  const [provider, setProvider] = useState('auto');
  const [category, setCategory] = useState('');
  const [activeKeyword, setActiveKeyword] = useState('');
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedYear, setSelectedYear] = useState(() => new Date().getFullYear().toString());

  // Filter states
  const [severityFilters, setSeverityFilters] = useState([]);
  const [cvssRange, setCvssRange] = useState([0, 10]);
  const [productFilter, setProductFilter] = useState('');
  const [showFiltersPanel, setShowFiltersPanel] = useState(false);

  // Vendor and sort states
  const [selectedVendors, setSelectedVendors] = useState(() => {
    try {
      const saved = localStorage.getItem('cve_selected_vendors');
      return saved ? JSON.parse(saved) : [];
    } catch (error) {
      return [];
    }
  });
  const [sortBy, setSortBy] = useState('date');
  const [sortDirection, setSortDirection] = useState('desc');

  // CVE selection and detail states
  const [selectedCVE, setSelectedCVE] = useState(null);
  const [cveDetails, setCveDetails] = useState(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [showDetailModal, setShowDetailModal] = useState(false);

  // Use custom hook for data fetching
  const {
    cves,
    loading,
    initialized,
    error,
    lastUpdate,
    dbCveCount,
    hasMore,
    loadingMore,
    loadCVEs,
    loadMoreCVEs,
    searchDatabaseCVE: searchDbCVE,
    fetchCVEDetails,
    reloadDbCount,
    resetPagination,
    setError
  } = useCVEData();

  // Persist vendor selection
  useEffect(() => {
    try {
      localStorage.setItem('cve_selected_vendors', JSON.stringify(selectedVendors));
    } catch (error) {
      // Silently fail - localStorage may be disabled
    }
  }, [selectedVendors]);

  // Initial load
  useEffect(() => {
    if (!initialized) {
      if (provider === 'database') {
        loadCVEs({
          keyword: '',
          provider: 'database',
          updateSearchInput: false
        });
      } else if (category && category !== 'custom') {
        loadCVEs({
          keyword: category,
          provider,
          useWindowsEndpoint: category.toLowerCase() === 'windows' && provider !== 'opencti'
        });
      } else {
        loadCVEs({
          keyword: 'Windows',
          provider,
          useWindowsEndpoint: provider !== 'opencti' && provider !== 'database',
          updateSearchInput: false
        });
      }
      return;
    }

    if (category === 'custom') return;

    const keyword = provider === 'database' ? '' : (category || activeKeyword || '');
    loadCVEs({
      keyword,
      provider,
      useWindowsEndpoint: keyword.toLowerCase() === 'windows' && provider !== 'opencti' && provider !== 'database',
      updateSearchInput: false
    });
  }, [category, provider, initialized, loadCVEs, activeKeyword]);

  // Reload on vendor change
  useEffect(() => {
    if (provider === 'vendor' && initialized) {
      const keyword = activeKeyword || category || 'Windows';
      loadCVEs({
        keyword,
        provider: 'vendor',
        updateSearchInput: false,
        selectedVendors
      });
    }
  }, [selectedVendors, provider, initialized, activeKeyword, category, loadCVEs]);

  // Computed values
  const severityStats = useMemo(() => buildSeverityStats(cves), [cves]);

  const displayedCves = useMemo(() => {
    const trimmedTerm = searchTerm.trim().toLowerCase();
    const activeTerm = (activeKeyword || '').toLowerCase();
    const shouldFilterByText = trimmedTerm && trimmedTerm !== activeTerm;
    const productFilterLower = productFilter.trim().toLowerCase();

    const filtered = cves.filter(cve => {
      if (severityFilters.length > 0 && !severityFilters.includes(cve.severity)) {
        return false;
      }

      const cveScore = parseFloat(cve.cvss || cve.cvss_score || 0);
      if (cveScore < cvssRange[0] || cveScore > cvssRange[1]) {
        return false;
      }

      if (productFilterLower) {
        const hasMatchingProduct = cve.vulnerable_products?.some(product =>
          product?.toLowerCase().includes(productFilterLower)
        );
        const summaryMatch = cve.summary?.toLowerCase().includes(productFilterLower);
        const descriptionMatch = cve.description?.toLowerCase().includes(productFilterLower);

        if (!hasMatchingProduct && !summaryMatch && !descriptionMatch) {
          return false;
        }
      }

      if (shouldFilterByText && !matchesSearchTerm(cve, trimmedTerm)) {
        return false;
      }

      return true;
    });

    filtered.sort(getSortComparator(sortBy, sortDirection));
    return filtered;
  }, [cves, severityFilters, searchTerm, activeKeyword, sortBy, sortDirection, cvssRange, productFilter]);

  // Event handlers
  const handleSearchSubmit = useCallback(async (event) => {
    event.preventDefault();
    if (!searchTerm.trim()) return;

    const normalized = searchTerm.trim();
    setCategory('custom');
    setSearchTerm(normalized);

    if (provider === 'database') {
      const result = await searchDbCVE(normalized, provider, 1000, selectedYear);
      if (result.success && result.data.length > 0) {
        handleSelectCVE(result.data[0]);
      } else {
        setSelectedCVE(null);
        setCveDetails(null);
      }
    } else {
      const result = await loadCVEs({
        keyword: normalized,
        provider,
        useWindowsEndpoint: normalized.toLowerCase() === 'windows' && provider !== 'opencti' && provider !== 'database',
        updateSearchInput: true
      });
      if (result.success && result.data.length > 0) {
        handleSelectCVE(result.data[0]);
      }
    }
  }, [searchTerm, provider, selectedYear, searchDbCVE, loadCVEs]);

  const handleRefresh = useCallback(() => {
    const keyword = activeKeyword || 'Windows';
    resetPagination();
    loadCVEs({
      keyword,
      provider,
      useWindowsEndpoint: keyword.toLowerCase() === 'windows' && provider !== 'opencti' && provider !== 'database',
      updateSearchInput: false
    });
  }, [activeKeyword, provider, resetPagination, loadCVEs]);

  const handleSelectProvider = useCallback((providerId) => {
    setProvider(providerId);
    resetPagination();
  }, [resetPagination]);

  const handleYearChange = useCallback((year) => {
    setSelectedYear(year);
    resetPagination();
    loadCVEs({ keyword: activeKeyword, provider: 'database', year });
  }, [activeKeyword, resetPagination, loadCVEs]);

  const handleSelectCVE = useCallback(async (cve) => {
    setSelectedCVE(cve);
    setCveDetails(null);
    if (!cve) return;

    setDetailsLoading(true);
    const result = await fetchCVEDetails(cve.id, provider);
    if (result.success) {
      setCveDetails(result.data);
    }
    setDetailsLoading(false);
  }, [provider, fetchCVEDetails]);

  const handleOpenDetailModal = useCallback(async (cve) => {
    await handleSelectCVE(cve);
    setShowDetailModal(true);
  }, [handleSelectCVE]);

  const handleImportComplete = useCallback(async () => {
    setProvider('database');
    await reloadDbCount();
    resetPagination();
    setTimeout(() => {
      handleRefresh();
    }, 500);
  }, [reloadDbCount, resetPagination, handleRefresh]);

  const handleLoadMore = useCallback(() => {
    loadMoreCVEs(provider, selectedYear);
  }, [loadMoreCVEs, provider, selectedYear]);

  if (loading && !initialized) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyber-primary"></div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-2">
        <h2 className="text-3xl font-bold text-cyber-text">CVE Vulnerability Intelligence</h2>
        <p className="text-gray-400">
          Real-time CVE data from multiple threat intelligence sources
        </p>
      </div>

      {/* CVE Import Control */}
      <CVEImportControl onImportComplete={handleImportComplete} />

      {/* Data Freshness Indicator */}
      <DataFreshnessIndicator
        provider={provider}
        lastFetch={lastUpdate}
        cacheAge={lastUpdate ? Date.now() - lastUpdate : null}
        source={cves.length > 0 ? cves[0].source : provider}
        totalResults={provider === 'database' ? dbCveCount : cves.length}
        showRefresh={true}
        onRefresh={handleRefresh}
      />

      {/* Provider Selector */}
      <CVEProviderSelector
        provider={provider}
        onProviderChange={handleSelectProvider}
        dbCveCount={dbCveCount}
        selectedYear={selectedYear}
        setSelectedYear={setSelectedYear}
        onYearChange={handleYearChange}
      />

      {/* Stats */}
      <CVEStats
        severityStats={severityStats}
        totalCves={cves.length}
        dbCveCount={dbCveCount}
        provider={provider}
      />

      {/* Filters */}
      <CVEFilters
        searchTerm={searchTerm}
        setSearchTerm={setSearchTerm}
        category={category}
        setCategory={setCategory}
        provider={provider}
        loading={loading}
        severityFilters={severityFilters}
        setSeverityFilters={setSeverityFilters}
        severityStats={severityStats}
        cvssRange={cvssRange}
        setCvssRange={setCvssRange}
        productFilter={productFilter}
        setProductFilter={setProductFilter}
        showFiltersPanel={showFiltersPanel}
        setShowFiltersPanel={setShowFiltersPanel}
        selectedVendors={selectedVendors}
        setSelectedVendors={setSelectedVendors}
        sortBy={sortBy}
        setSortBy={setSortBy}
        sortDirection={sortDirection}
        setSortDirection={setSortDirection}
        displayedCves={displayedCves}
        onSearchSubmit={handleSearchSubmit}
        onRefresh={handleRefresh}
        onExportCSV={exportToCSV}
        onExportJSON={exportToJSON}
      />

      {/* Error */}
      {error && (
        <div className="glass p-4 rounded-lg border border-red-500/40 bg-red-500/5">
          <div className="flex items-center gap-3 text-red-400 text-sm">
            <AlertTriangle size={20} />
            <span>{error}</span>
          </div>
        </div>
      )}

      {/* Timeline Chart */}
      <CVETimeline cves={cves} />

      {/* Results and Detail Panel */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2">
          <CVEDataGrid
            cves={displayedCves}
            loading={loading}
            provider={provider}
            selectedCVE={selectedCVE}
            onSelectCVE={handleSelectCVE}
            onOpenDetailModal={handleOpenDetailModal}
            dbCveCount={dbCveCount}
            hasMore={hasMore}
            loadingMore={loadingMore}
            onLoadMore={handleLoadMore}
            activeKeyword={activeKeyword}
          />
        </div>

        <CVEDetailPanel
          cve={selectedCVE}
          details={cveDetails}
          loading={detailsLoading}
          providerLabel={getProviderLabel(provider)}
        />
      </div>

      {/* Detail Modal */}
      <CVEDetailModal
        show={showDetailModal}
        cve={selectedCVE}
        details={cveDetails}
        loading={detailsLoading}
        provider={provider}
        onClose={() => setShowDetailModal(false)}
      />
    </div>
  );
}
