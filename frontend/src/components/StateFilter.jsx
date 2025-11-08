'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import { CheckSquare, Square, X, Filter } from 'lucide-react';

/**
 * StateFilter Component
 *
 * Multi-select dropdown for status/state filtering
 *
 * @param {Object} props
 * @param {Array<string>} props.selectedStates - Array of selected state values
 * @param {Function} props.onChange - Callback when selection changes: (selectedStates) => void
 * @param {Function} props.onClear - Callback when filter is cleared
 * @param {Array<Object>} props.options - Array of state options: [{value, label, color, icon}]
 * @param {string} props.className - Additional CSS classes
 * @param {boolean} props.disabled - Disable the filter
 * @param {string} props.label - Custom label for the filter
 */
export default function StateFilter({
  selectedStates = [],
  onChange,
  onClear,
  options = getDefaultStateOptions(),
  className = '',
  disabled = false,
  label = 'Status Filter'
}) {
  const [isOpen, setIsOpen] = useState(false);
  const [localSelectedStates, setLocalSelectedStates] = useState(selectedStates);

  useEffect(() => {
    setLocalSelectedStates(selectedStates);
  }, [selectedStates]);

  const handleToggleState = (value) => {
    const newStates = localSelectedStates.includes(value)
      ? localSelectedStates.filter((s) => s !== value)
      : [...localSelectedStates, value];

    setLocalSelectedStates(newStates);
    onChange?.(newStates);
  };

  const handleSelectAll = () => {
    const allValues = options.map((opt) => opt.value);
    setLocalSelectedStates(allValues);
    onChange?.(allValues);
  };

  const handleClear = () => {
    setLocalSelectedStates([]);
    onClear?.();
    onChange?.([]);
    setIsOpen(false);
  };

  const selectedCount = localSelectedStates.length;
  const hasSelection = selectedCount > 0;

  return (
    <div className={`relative ${className}`}>
      <div className="flex items-center gap-2 mb-2">
        <Filter className="w-4 h-4 text-cyber-primary flex-shrink-0" />
        <label className="text-xs uppercase tracking-wide text-gray-400 font-semibold">
          {label}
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
              {selectedCount === 1 ? 'status' : 'statuses'} selected
            </span>
          ) : (
            <span className="text-gray-400">Select statuses...</span>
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
          <div className="absolute z-20 mt-2 w-full glass border border-cyber-border rounded-lg shadow-xl max-h-72 overflow-auto">
            {/* Quick Actions */}
            <div className="sticky top-0 bg-cyber-card/95 backdrop-blur border-b border-cyber-border p-2 flex gap-2">
              <button
                onClick={handleSelectAll}
                className="flex-1 px-3 py-1.5 text-xs bg-cyber-primary/10 border border-cyber-primary/30 rounded text-cyber-primary hover:bg-cyber-primary/20 transition-all"
                type="button"
              >
                Select All
              </button>
              <button
                onClick={handleClear}
                className="flex-1 px-3 py-1.5 text-xs bg-cyber-card border border-cyber-border rounded text-gray-400 hover:text-cyber-text hover:border-cyber-primary/50 transition-all"
                type="button"
              >
                Clear
              </button>
            </div>

            {/* Options */}
            <div className="p-2 space-y-1">
              {options.map((option) => {
                const isSelected = localSelectedStates.includes(option.value);
                const Icon = option.icon;

                return (
                  <button
                    key={option.value}
                    onClick={() => handleToggleState(option.value)}
                    className={`w-full px-3 py-2 rounded-lg flex items-center gap-3 transition-all ${
                      isSelected
                        ? 'bg-cyber-primary/10 border border-cyber-primary/40'
                        : 'hover:bg-cyber-border/40 border border-transparent'
                    }`}
                    type="button"
                  >
                    {isSelected ? (
                      <CheckSquare className="w-4 h-4 text-cyber-primary flex-shrink-0" />
                    ) : (
                      <Square className="w-4 h-4 text-gray-400 flex-shrink-0" />
                    )}

                    {Icon && <Icon className={`w-4 h-4 flex-shrink-0 ${option.color || 'text-gray-400'}`} />}

                    <span className="flex-1 text-left text-sm text-cyber-text">{option.label}</span>

                    {option.badge && (
                      <span
                        className={`px-2 py-0.5 rounded-full text-xs font-semibold ${option.badgeClass || 'bg-gray-500/20 text-gray-400'}`}
                      >
                        {option.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        </>
      )}

      {/* Selected States Display */}
      {hasSelection && (
        <div className="mt-2 flex flex-wrap gap-2">
          {localSelectedStates.map((stateValue) => {
            const option = options.find((opt) => opt.value === stateValue);
            if (!option) return null;

            return (
              <span
                key={stateValue}
                className={`px-2 py-1 rounded-lg text-xs font-semibold flex items-center gap-1 ${
                  option.badgeClass || 'bg-cyber-primary/10 text-cyber-primary border border-cyber-primary/30'
                }`}
              >
                {option.label}
                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    handleToggleState(stateValue);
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

StateFilter.propTypes = {
  selectedStates: PropTypes.arrayOf(PropTypes.string),
  onChange: PropTypes.func.isRequired,
  onClear: PropTypes.func,
  options: PropTypes.arrayOf(
    PropTypes.shape({
      value: PropTypes.string.isRequired,
      label: PropTypes.string.isRequired,
      color: PropTypes.string,
      icon: PropTypes.elementType,
      badge: PropTypes.string,
      badgeClass: PropTypes.string
    })
  ),
  className: PropTypes.string,
  disabled: PropTypes.bool,
  label: PropTypes.string
};

/**
 * Default state options for common use cases
 */
export function getDefaultStateOptions() {
  return [
    {
      value: 'active',
      label: 'Active',
      badge: 'ACTIVE',
      badgeClass: 'bg-red-500/20 text-red-400 border border-red-500/40',
      color: 'text-red-400'
    },
    {
      value: 'in_progress',
      label: 'In Progress',
      badge: 'IN PROGRESS',
      badgeClass: 'bg-yellow-500/20 text-yellow-400 border border-yellow-500/40',
      color: 'text-yellow-400'
    },
    {
      value: 'mitigated',
      label: 'Mitigated',
      badge: 'MITIGATED',
      badgeClass: 'bg-blue-500/20 text-blue-400 border border-blue-500/40',
      color: 'text-blue-400'
    },
    {
      value: 'resolved',
      label: 'Resolved',
      badge: 'RESOLVED',
      badgeClass: 'bg-green-500/20 text-green-400 border border-green-500/40',
      color: 'text-green-400'
    },
    {
      value: 'closed',
      label: 'Closed',
      badge: 'CLOSED',
      badgeClass: 'bg-gray-500/20 text-gray-400 border border-gray-500/40',
      color: 'text-gray-400'
    }
  ];
}

/**
 * CVE-specific state options
 */
export function getCVEStateOptions() {
  return [
    {
      value: 'critical',
      label: 'Critical',
      badgeClass: 'bg-red-500/20 text-red-400 border border-red-500/40',
      color: 'text-red-400'
    },
    {
      value: 'high',
      label: 'High',
      badgeClass: 'bg-orange-500/20 text-orange-400 border border-orange-500/40',
      color: 'text-orange-400'
    },
    {
      value: 'medium',
      label: 'Medium',
      badgeClass: 'bg-yellow-500/20 text-yellow-400 border border-yellow-500/40',
      color: 'text-yellow-400'
    },
    {
      value: 'low',
      label: 'Low',
      badgeClass: 'bg-green-500/20 text-green-400 border border-green-500/40',
      color: 'text-green-400'
    }
  ];
}
