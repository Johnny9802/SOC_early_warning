'use client';

import PropTypes from 'prop-types';
import { ArrowUpDown, ArrowUp, ArrowDown } from 'lucide-react';

const SORT_OPTIONS = [
  { value: 'date', label: 'Date Published', icon: '📅' },
  { value: 'severity', label: 'Severity', icon: '⚠️' },
  { value: 'cvss', label: 'CVSS Score', icon: '📊' },
  { value: 'cveId', label: 'CVE ID', icon: '🔢' }
];

export default function SortControls({ sortBy, sortDirection, onSortChange, disabled = false }) {
  const handleSortChange = (value) => {
    if (disabled) return;

    if (sortBy === value) {
      // Toggle direction if clicking same sort
      onSortChange(value, sortDirection === 'asc' ? 'desc' : 'asc');
    } else {
      // Default to desc for new sort (most recent/highest first)
      onSortChange(value, value === 'cveId' ? 'asc' : 'desc');
    }
  };

  const currentSort = SORT_OPTIONS.find(opt => opt.value === sortBy) || SORT_OPTIONS[0];

  return (
    <div className="flex items-center gap-2">
      <span className="text-xs text-gray-400">Sort by:</span>

      <div className="flex items-center gap-1">
        {SORT_OPTIONS.map(option => {
          const isActive = sortBy === option.value;

          return (
            <button
              key={option.value}
              onClick={() => handleSortChange(option.value)}
              disabled={disabled}
              className={`
                flex items-center gap-1.5 px-3 py-1.5 rounded-lg
                text-xs font-medium transition-all
                ${disabled ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'}
                ${isActive
                  ? 'bg-cyber-primary/20 text-cyber-primary border border-cyber-primary/40'
                  : 'bg-cyber-card border border-cyber-border hover:border-cyber-primary/40 text-gray-400 hover:text-cyber-text'
                }
              `}
            >
              <span>{option.icon}</span>
              <span>{option.label}</span>
              {isActive && (
                sortDirection === 'asc'
                  ? <ArrowUp size={12} className="text-cyber-primary" />
                  : <ArrowDown size={12} className="text-cyber-primary" />
              )}
            </button>
          );
        })}
      </div>
    </div>
  );
}

SortControls.propTypes = {
  sortBy: PropTypes.string.isRequired,
  sortDirection: PropTypes.oneOf(['asc', 'desc']).isRequired,
  onSortChange: PropTypes.func.isRequired,
  disabled: PropTypes.bool
};
