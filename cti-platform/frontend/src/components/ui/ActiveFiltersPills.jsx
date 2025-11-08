'use client';

import PropTypes from 'prop-types';
import { X, Filter } from 'lucide-react';

export default function ActiveFiltersPills({
  filters = [],
  onRemove,
  onClearAll,
  resultCount,
  totalCount,
  className = ''
}) {
  if (!filters || filters.length === 0) return null;

  return (
    <div className={`glass p-4 rounded-lg border border-cyber-border ${className}`}>
      <div className="flex flex-wrap items-center gap-3">
        {/* Header */}
        <div className="flex items-center gap-2 text-gray-400">
          <Filter size={16} />
          <span className="text-xs font-semibold uppercase tracking-wide">
            Active Filters:
          </span>
        </div>

        {/* Filter Pills */}
        <div className="flex flex-wrap items-center gap-2">
          {filters.map((filter, idx) => (
            <FilterPill
              key={idx}
              label={filter.label}
              value={filter.value}
              onRemove={() => onRemove(filter)}
              color={filter.color}
            />
          ))}
        </div>

        {/* Clear All Button */}
        {onClearAll && filters.length > 0 && (
          <button
            onClick={onClearAll}
            className="ml-auto px-3 py-1 text-xs font-medium text-gray-400 hover:text-cyber-primary border border-cyber-border hover:border-cyber-primary rounded transition-all"
          >
            Clear All
          </button>
        )}
      </div>

      {/* Results Count */}
      {resultCount !== undefined && totalCount !== undefined && (
        <div className="mt-3 pt-3 border-t border-cyber-border text-xs text-gray-400">
          Showing{' '}
          <span className="font-semibold text-cyber-primary">{resultCount.toLocaleString()}</span>
          {' '}of{' '}
          <span className="font-semibold text-cyber-primary">{totalCount.toLocaleString()}</span>
          {' '}results
        </div>
      )}
    </div>
  );
}

ActiveFiltersPills.propTypes = {
  filters: PropTypes.arrayOf(
    PropTypes.shape({
      label: PropTypes.string.isRequired,
      value: PropTypes.string.isRequired,
      color: PropTypes.string
    })
  ),
  onRemove: PropTypes.func.isRequired,
  onClearAll: PropTypes.func,
  resultCount: PropTypes.number,
  totalCount: PropTypes.number,
  className: PropTypes.string
};

function FilterPill({ label, value, onRemove, color = 'default' }) {
  const colorStyles = {
    default: 'bg-cyber-primary/10 text-cyber-primary border-cyber-primary/40',
    red: 'bg-red-500/10 text-red-400 border-red-500/40',
    yellow: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/40',
    green: 'bg-green-500/10 text-green-400 border-green-500/40',
    blue: 'bg-blue-500/10 text-blue-400 border-blue-500/40',
    purple: 'bg-purple-500/10 text-purple-400 border-purple-500/40'
  };

  return (
    <div
      className={`inline-flex items-center gap-2 px-3 py-1 rounded-full border text-xs font-medium transition-all hover:opacity-80 ${
        colorStyles[color] || colorStyles.default
      }`}
    >
      <span className="font-semibold">{label}:</span>
      <span>{value}</span>
      {onRemove && (
        <button
          onClick={onRemove}
          className="hover:bg-white/10 rounded-full p-0.5 transition-colors"
          aria-label={`Remove ${label} filter`}
        >
          <X size={12} />
        </button>
      )}
    </div>
  );
}

FilterPill.propTypes = {
  label: PropTypes.string.isRequired,
  value: PropTypes.string.isRequired,
  onRemove: PropTypes.func,
  color: PropTypes.string
};

// Helper function to create filter objects
export function createFilter(label, value, key, color = 'default') {
  return { label, value, key, color };
}
