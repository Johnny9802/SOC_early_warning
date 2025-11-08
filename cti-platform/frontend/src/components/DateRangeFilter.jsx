'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import { Calendar, X } from 'lucide-react';

/**
 * DateRangeFilter Component
 *
 * A reusable date range filter with validation and modern UI
 *
 * @param {Object} props
 * @param {string} props.startDate - Initial start date (YYYY-MM-DD)
 * @param {string} props.endDate - Initial end date (YYYY-MM-DD)
 * @param {Function} props.onChange - Callback when dates change: (startDate, endDate) => void
 * @param {Function} props.onClear - Callback when filter is cleared
 * @param {string} props.className - Additional CSS classes
 * @param {boolean} props.disabled - Disable the filter
 */
export default function DateRangeFilter({
  startDate = '',
  endDate = '',
  onChange,
  onClear,
  className = '',
  disabled = false
}) {
  const [localStartDate, setLocalStartDate] = useState(startDate);
  const [localEndDate, setLocalEndDate] = useState(endDate);
  const [error, setError] = useState('');

  useEffect(() => {
    setLocalStartDate(startDate);
    setLocalEndDate(endDate);
  }, [startDate, endDate]);

  // Validate date range
  const validateDates = (start, end) => {
    if (!start && !end) {
      setError('');
      return true;
    }

    if (start && end) {
      const startDateObj = new Date(start);
      const endDateObj = new Date(end);

      if (startDateObj > endDateObj) {
        setError('Start date must be before end date');
        return false;
      }

      // Check if date range is too large (more than 1 year)
      const diffTime = Math.abs(endDateObj - startDateObj);
      const diffDays = Math.ceil(diffTime / (1000 * 60 * 60 * 24));
      if (diffDays > 365) {
        setError('Date range cannot exceed 1 year');
        return false;
      }
    }

    setError('');
    return true;
  };

  const handleStartDateChange = (e) => {
    const newStartDate = e.target.value;
    setLocalStartDate(newStartDate);

    if (validateDates(newStartDate, localEndDate)) {
      onChange?.(newStartDate, localEndDate);
    }
  };

  const handleEndDateChange = (e) => {
    const newEndDate = e.target.value;
    setLocalEndDate(newEndDate);

    if (validateDates(localStartDate, newEndDate)) {
      onChange?.(localStartDate, newEndDate);
    }
  };

  const handleClear = () => {
    setLocalStartDate('');
    setLocalEndDate('');
    setError('');
    onClear?.();
    onChange?.('', '');
  };

  const hasValue = localStartDate || localEndDate;

  return (
    <div className={`space-y-2 ${className}`}>
      <div className="flex items-center gap-2">
        <Calendar className="w-4 h-4 text-cyber-primary flex-shrink-0" />
        <label className="text-xs uppercase tracking-wide text-gray-400 font-semibold">
          Date Range
        </label>
        {hasValue && !disabled && (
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

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div className="flex flex-col gap-1">
          <label className="text-xs text-gray-400">From</label>
          <input
            type="date"
            value={localStartDate}
            onChange={handleStartDateChange}
            disabled={disabled}
            className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text text-sm focus:outline-none focus:ring-2 focus:ring-cyber-primary disabled:opacity-50 disabled:cursor-not-allowed"
            placeholder="Start date"
          />
        </div>

        <div className="flex flex-col gap-1">
          <label className="text-xs text-gray-400">To</label>
          <input
            type="date"
            value={localEndDate}
            onChange={handleEndDateChange}
            disabled={disabled}
            min={localStartDate || undefined}
            className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text text-sm focus:outline-none focus:ring-2 focus:ring-cyber-primary disabled:opacity-50 disabled:cursor-not-allowed"
            placeholder="End date"
          />
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 text-xs text-red-400 bg-red-500/10 border border-red-500/30 rounded px-2 py-1">
          <X className="w-3 h-3 flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {hasValue && !error && (
        <div className="text-xs text-gray-400">
          {localStartDate && localEndDate ? (
            <span>
              Filtering from <span className="text-cyber-primary font-mono">{localStartDate}</span> to{' '}
              <span className="text-cyber-primary font-mono">{localEndDate}</span>
            </span>
          ) : localStartDate ? (
            <span>
              Filtering from <span className="text-cyber-primary font-mono">{localStartDate}</span>
            </span>
          ) : (
            <span>
              Filtering until <span className="text-cyber-primary font-mono">{localEndDate}</span>
            </span>
          )}
        </div>
      )}
    </div>
  );
}

DateRangeFilter.propTypes = {
  startDate: PropTypes.string,
  endDate: PropTypes.string,
  onChange: PropTypes.func.isRequired,
  onClear: PropTypes.func,
  className: PropTypes.string,
  disabled: PropTypes.bool
};

/**
 * Quick Date Presets Component
 * Provides commonly used date ranges
 */
export function DateRangePresets({ onSelect, className = '' }) {
  const presets = [
    {
      label: 'Today',
      getValue: () => {
        const today = new Date().toISOString().split('T')[0];
        return { startDate: today, endDate: today };
      }
    },
    {
      label: 'Last 7 days',
      getValue: () => {
        const end = new Date();
        const start = new Date();
        start.setDate(start.getDate() - 7);
        return {
          startDate: start.toISOString().split('T')[0],
          endDate: end.toISOString().split('T')[0]
        };
      }
    },
    {
      label: 'Last 30 days',
      getValue: () => {
        const end = new Date();
        const start = new Date();
        start.setDate(start.getDate() - 30);
        return {
          startDate: start.toISOString().split('T')[0],
          endDate: end.toISOString().split('T')[0]
        };
      }
    },
    {
      label: 'Last 90 days',
      getValue: () => {
        const end = new Date();
        const start = new Date();
        start.setDate(start.getDate() - 90);
        return {
          startDate: start.toISOString().split('T')[0],
          endDate: end.toISOString().split('T')[0]
        };
      }
    },
    {
      label: 'This month',
      getValue: () => {
        const now = new Date();
        const start = new Date(now.getFullYear(), now.getMonth(), 1);
        const end = new Date(now.getFullYear(), now.getMonth() + 1, 0);
        return {
          startDate: start.toISOString().split('T')[0],
          endDate: end.toISOString().split('T')[0]
        };
      }
    },
    {
      label: 'Last month',
      getValue: () => {
        const now = new Date();
        const start = new Date(now.getFullYear(), now.getMonth() - 1, 1);
        const end = new Date(now.getFullYear(), now.getMonth(), 0);
        return {
          startDate: start.toISOString().split('T')[0],
          endDate: end.toISOString().split('T')[0]
        };
      }
    }
  ];

  return (
    <div className={`flex flex-wrap gap-2 ${className}`}>
      {presets.map((preset) => (
        <button
          key={preset.label}
          onClick={() => {
            const { startDate, endDate } = preset.getValue();
            onSelect?.(startDate, endDate);
          }}
          className="px-3 py-1.5 text-xs bg-cyber-card border border-cyber-border rounded-lg text-gray-400 hover:text-cyber-text hover:border-cyber-primary/50 transition-all"
          type="button"
        >
          {preset.label}
        </button>
      ))}
    </div>
  );
}

DateRangePresets.propTypes = {
  onSelect: PropTypes.func.isRequired,
  className: PropTypes.string
};
