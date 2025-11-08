'use client';

import { useState } from 'react';
import PropTypes from 'prop-types';
import {
  Search,
  Filter,
  RefreshCcw,
  SlidersHorizontal,
  Download,
  FileJson,
  FileSpreadsheet,
  Loader2
} from 'lucide-react';
import VendorFilter from '../VendorFilter';
import SortControls from '../SortControls';

const PRESET_CATEGORIES = [
  'Windows',
  'Linux',
  'Cisco',
  'Palo Alto',
  'F5 BIG-IP',
  'VMware',
  'Apache',
  'Docker',
  'Kubernetes'
];

const SEVERITY_LEVELS = [
  { id: 'gravissimo', label: 'GRAVISSIMO', color: 'bg-gradient-to-r from-red-600 to-red-900 text-white border-2 border-red-500 animate-pulse font-bold' },
  { id: 'critical', label: 'Critical', color: 'bg-red-500/10 text-red-400 border border-red-500/40' },
  { id: 'high', label: 'High', color: 'bg-orange-500/10 text-orange-300 border border-orange-500/40' },
  { id: 'medium', label: 'Medium', color: 'bg-yellow-500/10 text-yellow-300 border border-yellow-500/40' },
  { id: 'low', label: 'Low', color: 'bg-green-500/10 text-green-300 border border-green-500/40' }
];

export default function CVEFilters({
  searchTerm,
  setSearchTerm,
  category,
  setCategory,
  provider,
  loading,
  severityFilters,
  setSeverityFilters,
  severityStats,
  cvssRange,
  setCvssRange,
  productFilter,
  setProductFilter,
  showFiltersPanel,
  setShowFiltersPanel,
  selectedVendors,
  setSelectedVendors,
  sortBy,
  setSortBy,
  sortDirection,
  setSortDirection,
  displayedCves,
  onSearchSubmit,
  onRefresh,
  onExportCSV,
  onExportJSON
}) {
  const toggleSeverity = (severityId) => {
    setSeverityFilters((prev) => {
      if (prev.includes(severityId)) {
        return prev.filter((item) => item !== severityId);
      }
      return [...prev, severityId];
    });
  };

  const resetAdvancedFilters = () => {
    setCvssRange([0, 10]);
    setProductFilter('');
    setSeverityFilters([]);
  };

  return (
    <div className="glass p-4 rounded-lg border border-cyber-border space-y-4">
      {/* Search Form */}
      <form className="flex flex-col lg:flex-row gap-3" onSubmit={onSearchSubmit}>
        <div className="flex-1 flex items-center gap-3 bg-cyber-card border border-cyber-border rounded-lg px-3">
          <Search className="text-gray-400" size={20} />
          <input
            type="text"
            value={searchTerm}
            onChange={(event) => setSearchTerm(event.target.value)}
            placeholder={
              provider === 'opencti'
                ? "Browse OpenCTI vulnerabilities..."
                : provider === 'database'
                ? "Search imported CVEs by ID, product, or description..."
                : "Search CVE ID, product, vendor..."
            }
            className="flex-1 bg-transparent py-2 text-sm text-cyber-text focus:outline-none"
          />
        </div>

        <div className="flex items-center gap-2">
          {provider !== 'opencti' && provider !== 'database' && (
            <select
              value={category}
              onChange={(event) => setCategory(event.target.value)}
              className="px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
            >
              {PRESET_CATEGORIES.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
              <option value="custom">Custom Search</option>
            </select>
          )}

          <button
            type="submit"
            disabled={loading}
            className="px-4 py-2 bg-cyber-primary text-cyber-bg rounded-lg font-semibold flex items-center gap-2 hover:bg-cyber-primary/90 transition-all disabled:opacity-60"
          >
            {loading ? <Loader2 size={16} className="animate-spin" /> : <Filter size={16} />}
            Search
          </button>

          <button
            type="button"
            onClick={onRefresh}
            className="px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-gray-400 hover:text-cyber-text flex items-center gap-2"
          >
            <RefreshCcw size={16} />
          </button>

          <button
            type="button"
            onClick={() => setShowFiltersPanel(!showFiltersPanel)}
            className={`px-3 py-2 rounded-lg text-sm flex items-center gap-2 transition-all ${
              showFiltersPanel
                ? 'bg-cyber-primary text-cyber-bg'
                : 'bg-cyber-card border border-cyber-border text-gray-400 hover:text-cyber-text'
            }`}
          >
            <SlidersHorizontal size={16} />
            Filters
          </button>

          {/* Export Dropdown */}
          <div className="relative group">
            <button
              type="button"
              className="px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-gray-400 hover:text-cyber-text flex items-center gap-2"
            >
              <Download size={16} />
              Export
            </button>
            <div className="absolute right-0 top-full mt-2 w-48 bg-cyber-card border border-cyber-border rounded-lg shadow-xl opacity-0 invisible group-hover:opacity-100 group-hover:visible transition-all z-50">
              <button
                onClick={() => onExportCSV(displayedCves, `cve_export_${new Date().toISOString().split('T')[0]}.csv`)}
                className="w-full px-4 py-2 text-left text-sm text-gray-300 hover:bg-cyber-border hover:text-cyber-text flex items-center gap-2"
              >
                <FileSpreadsheet size={14} />
                Export as CSV
              </button>
              <button
                onClick={() => onExportJSON(displayedCves, `cve_export_${new Date().toISOString().split('T')[0]}.json`)}
                className="w-full px-4 py-2 text-left text-sm text-gray-300 hover:bg-cyber-border hover:text-cyber-text flex items-center gap-2"
              >
                <FileJson size={14} />
                Export as JSON
              </button>
            </div>
          </div>
        </div>
      </form>

      {/* Vendor Filter (only for vendor provider) */}
      {provider === 'vendor' && (
        <VendorFilter
          selected={selectedVendors}
          onChange={setSelectedVendors}
          disabled={loading}
        />
      )}

      {/* Sort Controls */}
      <SortControls
        sortBy={sortBy}
        sortDirection={sortDirection}
        onSortChange={(newSortBy, newDirection) => {
          setSortBy(newSortBy);
          setSortDirection(newDirection);
        }}
        disabled={loading}
      />

      {/* Advanced Filters Panel */}
      {showFiltersPanel && (
        <div className="p-4 bg-cyber-card/50 border border-cyber-border/50 rounded-lg space-y-4">
          <div className="flex items-center justify-between mb-3">
            <h4 className="text-sm font-semibold text-cyber-text flex items-center gap-2">
              <SlidersHorizontal size={16} className="text-cyber-primary" />
              Advanced Filters
            </h4>
            <button
              onClick={resetAdvancedFilters}
              className="text-xs text-gray-400 hover:text-cyber-text"
            >
              Reset All
            </button>
          </div>

          {/* CVSS Score Range */}
          <div className="space-y-2">
            <label className="text-xs text-gray-400 font-semibold">
              CVSS Score Range: {cvssRange[0].toFixed(1)} - {cvssRange[1].toFixed(1)}
            </label>
            <div className="flex items-center gap-3">
              <span className="text-xs text-gray-500">0.0</span>
              <input
                type="range"
                min="0"
                max="10"
                step="0.1"
                value={cvssRange[0]}
                onChange={(e) => setCvssRange([parseFloat(e.target.value), cvssRange[1]])}
                className="flex-1 h-2 bg-cyber-border rounded-lg appearance-none cursor-pointer"
                style={{
                  background: `linear-gradient(to right, #00d9ff 0%, #00d9ff ${(cvssRange[0] / 10) * 100}%, #1e2847 ${(cvssRange[0] / 10) * 100}%, #1e2847 100%)`
                }}
              />
              <span className="text-xs text-gray-500">10.0</span>
            </div>
            <div className="flex items-center gap-3">
              <span className="text-xs text-gray-500">Min</span>
              <input
                type="range"
                min="0"
                max="10"
                step="0.1"
                value={cvssRange[1]}
                onChange={(e) => setCvssRange([cvssRange[0], parseFloat(e.target.value)])}
                className="flex-1 h-2 bg-cyber-border rounded-lg appearance-none cursor-pointer"
                style={{
                  background: `linear-gradient(to right, #1e2847 0%, #1e2847 ${(cvssRange[1] / 10) * 100}%, #00d9ff ${(cvssRange[1] / 10) * 100}%, #00d9ff 100%)`
                }}
              />
              <span className="text-xs text-gray-500">Max</span>
            </div>
          </div>

          {/* Product/Vendor Filter */}
          <div className="space-y-2">
            <label className="text-xs text-gray-400 font-semibold">Filter by Product/Vendor</label>
            <input
              type="text"
              value={productFilter}
              onChange={(e) => setProductFilter(e.target.value)}
              placeholder="e.g., Microsoft, Apache, Cisco..."
              className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
            />
          </div>

          {/* Active Filters Summary */}
          <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-cyber-border/50">
            <span className="text-xs text-gray-400">Active filters:</span>
            {severityFilters.length > 0 && (
              <span className="px-2 py-1 bg-cyber-primary/10 text-cyber-primary text-xs rounded border border-cyber-primary/40">
                {severityFilters.length} severity level{severityFilters.length > 1 ? 's' : ''}
              </span>
            )}
            {(cvssRange[0] > 0 || cvssRange[1] < 10) && (
              <span className="px-2 py-1 bg-cyber-primary/10 text-cyber-primary text-xs rounded border border-cyber-primary/40">
                CVSS: {cvssRange[0].toFixed(1)}-{cvssRange[1].toFixed(1)}
              </span>
            )}
            {productFilter && (
              <span className="px-2 py-1 bg-cyber-primary/10 text-cyber-primary text-xs rounded border border-cyber-primary/40">
                Product: {productFilter}
              </span>
            )}
            {severityFilters.length === 0 && cvssRange[0] === 0 && cvssRange[1] === 10 && !productFilter && (
              <span className="text-xs text-gray-500">None</span>
            )}
          </div>
        </div>
      )}

      {/* Severity Filter Buttons */}
      <div className="flex flex-wrap gap-2">
        {SEVERITY_LEVELS.map((item) => {
          const isActive = severityFilters.includes(item.id);
          const count = severityStats[item.id] || 0;
          return (
            <button
              key={item.id}
              onClick={() => toggleSeverity(item.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all flex items-center gap-1 ${
                isActive ? item.color : 'bg-cyber-card border border-cyber-border text-gray-400 hover:text-cyber-text'
              }`}
            >
              {item.label}
              <span className="ml-1 text-xs opacity-70">({count})</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

CVEFilters.propTypes = {
  searchTerm: PropTypes.string.isRequired,
  setSearchTerm: PropTypes.func.isRequired,
  category: PropTypes.string.isRequired,
  setCategory: PropTypes.func.isRequired,
  provider: PropTypes.string.isRequired,
  loading: PropTypes.bool.isRequired,
  severityFilters: PropTypes.arrayOf(PropTypes.string).isRequired,
  setSeverityFilters: PropTypes.func.isRequired,
  severityStats: PropTypes.object.isRequired,
  cvssRange: PropTypes.arrayOf(PropTypes.number).isRequired,
  setCvssRange: PropTypes.func.isRequired,
  productFilter: PropTypes.string.isRequired,
  setProductFilter: PropTypes.func.isRequired,
  showFiltersPanel: PropTypes.bool.isRequired,
  setShowFiltersPanel: PropTypes.func.isRequired,
  selectedVendors: PropTypes.arrayOf(PropTypes.string).isRequired,
  setSelectedVendors: PropTypes.func.isRequired,
  sortBy: PropTypes.string.isRequired,
  setSortBy: PropTypes.func.isRequired,
  sortDirection: PropTypes.string.isRequired,
  setSortDirection: PropTypes.func.isRequired,
  displayedCves: PropTypes.array.isRequired,
  onSearchSubmit: PropTypes.func.isRequired,
  onRefresh: PropTypes.func.isRequired,
  onExportCSV: PropTypes.func.isRequired,
  onExportJSON: PropTypes.func.isRequired
};
