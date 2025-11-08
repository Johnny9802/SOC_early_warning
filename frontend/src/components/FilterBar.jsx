'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import { Filter, X, RotateCcw } from 'lucide-react';
import DateRangeFilter, { DateRangePresets } from './DateRangeFilter';
import StateFilter from './StateFilter';
import CountryFilter from './CountryFilter';

/**
 * FilterBar Component
 *
 * Unified filter bar combining date range, state, and country filters
 *
 * @param {Object} props
 * @param {Function} props.onFilterChange - Callback when any filter changes
 * @param {Object} props.filters - Current filter values
 * @param {Array} props.countries - Available countries
 * @param {Array} props.stateOptions - Available state options
 * @param {boolean} props.showDateFilter - Show date range filter
 * @param {boolean} props.showStateFilter - Show state filter
 * @param {boolean} props.showCountryFilter - Show country filter
 * @param {boolean} props.loading - Show loading state
 * @param {Object} props.filterStats - Stats about filtered results
 * @param {string} props.className - Additional CSS classes
 */
export default function FilterBar({
  onFilterChange,
  filters = {},
  countries = [],
  stateOptions = [],
  showDateFilter = true,
  showStateFilter = true,
  showCountryFilter = true,
  loading = false,
  filterStats = null,
  className = ''
}) {
  const [isExpanded, setIsExpanded] = useState(false);
  const [localFilters, setLocalFilters] = useState({
    startDate: filters.startDate || '',
    endDate: filters.endDate || '',
    states: filters.states || [],
    countries: filters.countries || []
  });

  useEffect(() => {
    setLocalFilters({
      startDate: filters.startDate || '',
      endDate: filters.endDate || '',
      states: filters.states || [],
      countries: filters.countries || []
    });
  }, [filters]);

  const handleDateChange = (startDate, endDate) => {
    const newFilters = { ...localFilters, startDate, endDate };
    setLocalFilters(newFilters);
    onFilterChange?.(newFilters);
  };

  const handleStateChange = (states) => {
    const newFilters = { ...localFilters, states };
    setLocalFilters(newFilters);
    onFilterChange?.(newFilters);
  };

  const handleCountryChange = (countries) => {
    const newFilters = { ...localFilters, countries };
    setLocalFilters(newFilters);
    onFilterChange?.(newFilters);
  };

  const handleClearAll = () => {
    const clearedFilters = {
      startDate: '',
      endDate: '',
      states: [],
      countries: []
    };
    setLocalFilters(clearedFilters);
    onFilterChange?.(clearedFilters);
  };

  const hasActiveFilters =
    localFilters.startDate ||
    localFilters.endDate ||
    localFilters.states.length > 0 ||
    localFilters.countries.length > 0;

  const activeFilterCount = [
    localFilters.startDate || localFilters.endDate ? 1 : 0,
    localFilters.states.length > 0 ? 1 : 0,
    localFilters.countries.length > 0 ? 1 : 0
  ].reduce((a, b) => a + b, 0);

  return (
    <div className={`glass p-5 rounded-lg border border-cyber-border/70 space-y-4 ${className}`}>
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Filter className="w-4 h-4 text-cyber-primary" />
          <h3 className="text-sm font-semibold text-cyber-text">Filters</h3>
          {activeFilterCount > 0 && (
            <span className="px-2 py-0.5 bg-cyber-primary/20 text-cyber-primary rounded-full text-xs font-semibold">
              {activeFilterCount} active
            </span>
          )}
        </div>

        <div className="flex items-center gap-3">
          {loading && (
            <div className="flex items-center gap-2 text-xs text-cyber-primary">
              <span className="inline-block w-3 h-3 border-2 border-cyber-primary border-t-transparent rounded-full animate-spin" />
              Filtering...
            </div>
          )}

          {filterStats && (
            <div className="text-xs text-gray-400">
              Showing{' '}
              <span className="text-cyber-primary font-semibold">
                {filterStats.filtered || 0}
              </span>{' '}
              of{' '}
              <span className="text-cyber-primary font-semibold">
                {filterStats.total || 0}
              </span>{' '}
              {filterStats.label || 'items'}
            </div>
          )}

          {hasActiveFilters && (
            <button
              onClick={handleClearAll}
              className="flex items-center gap-1 px-3 py-1.5 text-xs text-red-400 border border-red-500/30 rounded-lg hover:bg-red-500/10 transition-all"
              type="button"
            >
              <X className="w-3 h-3" />
              Clear All
            </button>
          )}

          <button
            onClick={() => setIsExpanded(!isExpanded)}
            className="flex items-center gap-1 px-3 py-1.5 text-xs text-cyber-primary border border-cyber-primary/30 rounded-lg hover:bg-cyber-primary/10 transition-all"
            type="button"
          >
            {isExpanded ? 'Collapse' : 'Expand'}
            <svg
              className={`w-3 h-3 transition-transform ${isExpanded ? 'rotate-180' : ''}`}
              fill="none"
              stroke="currentColor"
              viewBox="0 0 24 24"
            >
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeWidth={2}
                d="M19 9l-7 7-7-7"
              />
            </svg>
          </button>
        </div>
      </div>

      {/* Filters Grid */}
      {isExpanded && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6 pt-4 border-t border-cyber-border/50">
          {showDateFilter && (
            <DateRangeFilter
              startDate={localFilters.startDate}
              endDate={localFilters.endDate}
              onChange={handleDateChange}
              onClear={() => handleDateChange('', '')}
            />
          )}

          {showStateFilter && stateOptions.length > 0 && (
            <StateFilter
              selectedStates={localFilters.states}
              onChange={handleStateChange}
              onClear={() => handleStateChange([])}
              options={stateOptions}
            />
          )}

          {showCountryFilter && countries.length > 0 && (
            <CountryFilter
              selectedCountries={localFilters.countries}
              onChange={handleCountryChange}
              onClear={() => handleCountryChange([])}
              countries={countries}
            />
          )}
        </div>
      )}

      {/* Quick Date Presets (only when expanded and date filter is shown) */}
      {isExpanded && showDateFilter && (
        <div className="pt-2 border-t border-cyber-border/30">
          <p className="text-xs text-gray-400 mb-2">Quick Date Ranges:</p>
          <DateRangePresets
            onSelect={(start, end) => handleDateChange(start, end)}
          />
        </div>
      )}

      {/* Active Filters Summary (when collapsed) */}
      {!isExpanded && hasActiveFilters && (
        <div className="flex flex-wrap gap-2 pt-2 border-t border-cyber-border/30">
          {(localFilters.startDate || localFilters.endDate) && (
            <span className="px-3 py-1 bg-cyber-primary/10 border border-cyber-primary/30 rounded-lg text-xs text-cyber-text flex items-center gap-2">
              <span className="text-cyber-primary font-semibold">Date:</span>
              {localFilters.startDate && localFilters.endDate
                ? `${localFilters.startDate} to ${localFilters.endDate}`
                : localFilters.startDate
                ? `From ${localFilters.startDate}`
                : `Until ${localFilters.endDate}`}
              <button
                onClick={(e) => {
                  e.stopPropagation();
                  handleDateChange('', '');
                }}
                className="hover:bg-black/20 rounded p-0.5"
                type="button"
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          )}

          {localFilters.states.length > 0 && (
            <span className="px-3 py-1 bg-cyber-primary/10 border border-cyber-primary/30 rounded-lg text-xs text-cyber-text flex items-center gap-2">
              <span className="text-cyber-primary font-semibold">States:</span>
              {localFilters.states.length} selected
              <button
                onClick={(e) => {
                  e.stopPropagation();
                  handleStateChange([]);
                }}
                className="hover:bg-black/20 rounded p-0.5"
                type="button"
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          )}

          {localFilters.countries.length > 0 && (
            <span className="px-3 py-1 bg-cyber-primary/10 border border-cyber-primary/30 rounded-lg text-xs text-cyber-text flex items-center gap-2">
              <span className="text-cyber-primary font-semibold">Countries:</span>
              {localFilters.countries.length} selected
              <button
                onClick={(e) => {
                  e.stopPropagation();
                  handleCountryChange([]);
                }}
                className="hover:bg-black/20 rounded p-0.5"
                type="button"
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          )}
        </div>
      )}
    </div>
  );
}

FilterBar.propTypes = {
  onFilterChange: PropTypes.func.isRequired,
  filters: PropTypes.shape({
    startDate: PropTypes.string,
    endDate: PropTypes.string,
    states: PropTypes.arrayOf(PropTypes.string),
    countries: PropTypes.arrayOf(PropTypes.string)
  }),
  countries: PropTypes.arrayOf(
    PropTypes.shape({
      code: PropTypes.string,
      name: PropTypes.string,
      count: PropTypes.number
    })
  ),
  stateOptions: PropTypes.arrayOf(
    PropTypes.shape({
      value: PropTypes.string,
      label: PropTypes.string
    })
  ),
  showDateFilter: PropTypes.bool,
  showStateFilter: PropTypes.bool,
  showCountryFilter: PropTypes.bool,
  loading: PropTypes.bool,
  filterStats: PropTypes.shape({
    filtered: PropTypes.number,
    total: PropTypes.number,
    label: PropTypes.string
  }),
  className: PropTypes.string
};
