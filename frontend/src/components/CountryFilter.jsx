'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import { Globe, X, Search } from 'lucide-react';

/**
 * CountryFilter Component
 *
 * Multi-select dropdown for country/nation filtering with search
 *
 * @param {Object} props
 * @param {Array<string>} props.selectedCountries - Array of selected country codes
 * @param {Function} props.onChange - Callback when selection changes: (selectedCountries) => void
 * @param {Function} props.onClear - Callback when filter is cleared
 * @param {Array<Object>} props.countries - Array of country options: [{code, name, count}]
 * @param {string} props.className - Additional CSS classes
 * @param {boolean} props.disabled - Disable the filter
 * @param {boolean} props.multiSelect - Allow multiple selection (default: true)
 */
export default function CountryFilter({
  selectedCountries = [],
  onChange,
  onClear,
  countries = [],
  className = '',
  disabled = false,
  multiSelect = true
}) {
  const [isOpen, setIsOpen] = useState(false);
  const [searchTerm, setSearchTerm] = useState('');
  const [localSelectedCountries, setLocalSelectedCountries] = useState(selectedCountries);

  useEffect(() => {
    setLocalSelectedCountries(selectedCountries);
  }, [selectedCountries]);

  const filteredCountries = countries.filter((country) => {
    if (!searchTerm) return true;
    const search = searchTerm.toLowerCase();
    return (
      country.name.toLowerCase().includes(search) ||
      country.code.toLowerCase().includes(search)
    );
  });

  const handleToggleCountry = (countryCode) => {
    let newSelection;

    if (multiSelect) {
      newSelection = localSelectedCountries.includes(countryCode)
        ? localSelectedCountries.filter((c) => c !== countryCode)
        : [...localSelectedCountries, countryCode];
    } else {
      newSelection = localSelectedCountries.includes(countryCode) ? [] : [countryCode];
      setIsOpen(false);
    }

    setLocalSelectedCountries(newSelection);
    onChange?.(newSelection);
  };

  const handleClear = () => {
    setLocalSelectedCountries([]);
    setSearchTerm('');
    onClear?.();
    onChange?.([]);
    setIsOpen(false);
  };

  const handleSelectTop = (count = 5) => {
    const topCountries = countries
      .sort((a, b) => (b.count || 0) - (a.count || 0))
      .slice(0, count)
      .map((c) => c.code);

    setLocalSelectedCountries(topCountries);
    onChange?.(topCountries);
  };

  const selectedCount = localSelectedCountries.length;
  const hasSelection = selectedCount > 0;

  const getCountryName = (code) => {
    const country = countries.find((c) => c.code === code);
    return country?.name || code;
  };

  return (
    <div className={`relative ${className}`}>
      <div className="flex items-center gap-2 mb-2">
        <Globe className="w-4 h-4 text-cyber-primary flex-shrink-0" />
        <label className="text-xs uppercase tracking-wide text-gray-400 font-semibold">
          Country Filter
        </label>
        {hasSelection && !disabled && (
          <button
            onClick={handleClear}
            className="ml-auto text-xs text-cyber-primary hover:text-cyber-primary/80 transition-colors flex items-center gap-1"
            type="button"
          >
            <X className="w-3 h-3" />
            Clear
          </button>
        )}
      </div>

      <button
        type="button"
        onClick={() => setIsOpen(!isOpen)}
        disabled={disabled}
        className={`w-full px-4 py-2.5 bg-cyber-card border rounded-lg text-left flex items-center justify-between transition-all ${
          disabled
            ? 'border-cyber-border/60 cursor-not-allowed opacity-50'
            : isOpen
            ? 'border-cyber-primary ring-2 ring-cyber-primary/20'
            : 'border-cyber-border hover:border-cyber-primary/50'
        }`}
      >
        <span className="text-sm text-cyber-text">
          {hasSelection ? (
            <span>
              <span className="font-semibold text-cyber-primary">{selectedCount}</span>{' '}
              {selectedCount === 1 ? 'country' : 'countries'} selected
            </span>
          ) : (
            <span className="text-gray-400">Select countries...</span>
          )}
        </span>
        <svg
          className={`w-4 h-4 text-gray-400 transition-transform ${isOpen ? 'rotate-180' : ''}`}
          fill="none"
          stroke="currentColor"
          viewBox="0 0 24 24"
        >
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
        </svg>
      </button>

      {isOpen && !disabled && (
        <>
          {/* Backdrop */}
          <div
            className="fixed inset-0 z-10"
            onClick={() => setIsOpen(false)}
          />

          {/* Dropdown */}
          <div className="absolute z-20 mt-2 w-full glass border border-cyber-border rounded-lg shadow-xl">
            {/* Search and Quick Actions */}
            <div className="sticky top-0 bg-cyber-card/95 backdrop-blur border-b border-cyber-border p-2 space-y-2">
              {/* Search */}
              <div className="flex items-center gap-2 px-3 py-2 bg-cyber-bg/50 border border-cyber-border rounded-lg">
                <Search className="w-4 h-4 text-gray-400 flex-shrink-0" />
                <input
                  type="text"
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  placeholder="Search countries..."
                  className="flex-1 bg-transparent text-sm text-cyber-text focus:outline-none"
                  onClick={(e) => e.stopPropagation()}
                />
                {searchTerm && (
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      setSearchTerm('');
                    }}
                    className="text-gray-400 hover:text-cyber-text"
                    type="button"
                  >
                    <X className="w-3 h-3" />
                  </button>
                )}
              </div>

              {/* Quick Actions */}
              {multiSelect && (
                <div className="flex gap-2">
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      handleSelectTop(5);
                    }}
                    className="flex-1 px-2 py-1.5 text-xs bg-cyber-primary/10 border border-cyber-primary/30 rounded text-cyber-primary hover:bg-cyber-primary/20 transition-all"
                    type="button"
                  >
                    Top 5
                  </button>
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      handleSelectTop(10);
                    }}
                    className="flex-1 px-2 py-1.5 text-xs bg-cyber-primary/10 border border-cyber-primary/30 rounded text-cyber-primary hover:bg-cyber-primary/20 transition-all"
                    type="button"
                  >
                    Top 10
                  </button>
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      handleClear();
                    }}
                    className="flex-1 px-2 py-1.5 text-xs bg-cyber-card border border-cyber-border rounded text-gray-400 hover:text-cyber-text hover:border-cyber-primary/50 transition-all"
                    type="button"
                  >
                    Clear
                  </button>
                </div>
              )}
            </div>

            {/* Country List */}
            <div className="p-2 max-h-64 overflow-y-auto">
              {filteredCountries.length === 0 ? (
                <div className="py-8 text-center text-sm text-gray-400">
                  No countries found
                </div>
              ) : (
                <div className="space-y-1">
                  {filteredCountries.map((country) => {
                    const isSelected = localSelectedCountries.includes(country.code);

                    return (
                      <button
                        key={country.code}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleToggleCountry(country.code);
                        }}
                        className={`w-full px-3 py-2 rounded-lg flex items-center justify-between gap-3 transition-all ${
                          isSelected
                            ? 'bg-cyber-primary/10 border border-cyber-primary/40'
                            : 'hover:bg-cyber-border/40 border border-transparent'
                        }`}
                        type="button"
                      >
                        <div className="flex items-center gap-3 flex-1 min-w-0">
                          <span
                            className={`text-lg leading-none ${
                              isSelected ? 'opacity-100 scale-110' : 'opacity-50'
                            } transition-all`}
                          >
                            {getCountryFlag(country.code)}
                          </span>
                          <div className="flex-1 min-w-0 text-left">
                            <div className="text-sm text-cyber-text truncate">{country.name}</div>
                            <div className="text-xs text-gray-400">{country.code}</div>
                          </div>
                        </div>

                        {country.count !== undefined && (
                          <span className="text-xs font-semibold text-cyber-primary">
                            {country.count}
                          </span>
                        )}

                        {isSelected && (
                          <div className="w-5 h-5 rounded-full bg-cyber-primary flex items-center justify-center flex-shrink-0">
                            <svg
                              className="w-3 h-3 text-cyber-bg"
                              fill="none"
                              stroke="currentColor"
                              viewBox="0 0 24 24"
                            >
                              <path
                                strokeLinecap="round"
                                strokeLinejoin="round"
                                strokeWidth={3}
                                d="M5 13l4 4L19 7"
                              />
                            </svg>
                          </div>
                        )}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </>
      )}

      {/* Selected Countries Display */}
      {hasSelection && (
        <div className="mt-2 flex flex-wrap gap-2">
          {localSelectedCountries.map((countryCode) => {
            const country = countries.find((c) => c.code === countryCode);

            return (
              <span
                key={countryCode}
                className="px-2 py-1 bg-cyber-primary/10 border border-cyber-primary/30 rounded-lg text-xs font-semibold flex items-center gap-1.5 text-cyber-text"
              >
                <span className="text-sm leading-none">{getCountryFlag(countryCode)}</span>
                {country?.name || countryCode}
                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    handleToggleCountry(countryCode);
                  }}
                  className="hover:bg-black/20 rounded p-0.5 transition-colors"
                  type="button"
                >
                  <X className="w-3 h-3" />
                </button>
              </span>
            );
          })}
        </div>
      )}
    </div>
  );
}

CountryFilter.propTypes = {
  selectedCountries: PropTypes.arrayOf(PropTypes.string),
  onChange: PropTypes.func.isRequired,
  onClear: PropTypes.func,
  countries: PropTypes.arrayOf(
    PropTypes.shape({
      code: PropTypes.string.isRequired,
      name: PropTypes.string.isRequired,
      count: PropTypes.number
    })
  ),
  className: PropTypes.string,
  disabled: PropTypes.bool,
  multiSelect: PropTypes.bool
};

/**
 * Get country flag emoji from country code
 */
function getCountryFlag(countryCode) {
  if (!countryCode || countryCode.length !== 2) return '🌐';

  const codePoints = countryCode
    .toUpperCase()
    .split('')
    .map((char) => 127397 + char.charCodeAt(0));

  return String.fromCodePoint(...codePoints);
}
