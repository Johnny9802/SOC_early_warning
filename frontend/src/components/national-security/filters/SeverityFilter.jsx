import PropTypes from 'prop-types';
import { Filter } from 'lucide-react';
import { SEVERITY_OPTIONS } from '../constants';

/**
 * Severity Filter Component
 * Allows filtering attacks by severity level
 */
export default function SeverityFilter({ value, onChange, counts, loading = false }) {
  return (
    <div>
      <label className="block text-[10px] uppercase tracking-wide text-gray-400 mb-2">
        <Filter size={14} className="inline mr-1" />
        Attack Severity
      </label>

      <div className="grid grid-cols-5 gap-1.5">
        {SEVERITY_OPTIONS.map(option => {
          const Icon = option.icon;
          const isActive = value === option.id;
          const count = counts?.[option.id] ?? 0;

          return (
            <button
              key={option.id}
              onClick={() => onChange(option.id)}
              disabled={loading}
              className={`
                relative px-2 py-1.5 rounded-lg border transition-all duration-200
                flex flex-col items-center justify-center gap-0.5
                ${isActive
                  ? `${option.bgColor} border-current ${option.color}`
                  : 'bg-cyber-border border-cyber-border text-gray-400 hover:border-current/50'
                }
                ${loading ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'}
                group
              `}
              title={option.label}
            >
              {/* ITALIAN FLAG LED + Emoji indicator */}
              <div className="flex items-center gap-1">
                {option.ledColor && option.id !== 'all' && (
                  <div className={`w-1.5 h-3 rounded-sm ${option.ledColor} ${isActive ? 'animate-pulse' : ''} shadow-[0_0_4px_currentColor]`} />
                )}
                {option.emoji && (
                  <span className="text-sm">{option.emoji}</span>
                )}
              </div>

              {/* Label and Count */}
              <div className="flex flex-col items-center gap-0.5">
                <span className="text-[10px] font-medium">{option.label}</span>
                {counts && (
                  <span className={`
                    px-1 py-0.5 rounded text-[9px] font-bold
                    ${isActive
                      ? 'bg-cyber-bg/50 text-current'
                      : 'bg-cyber-bg/30 text-gray-400'
                    }
                  `}>
                    {count}
                  </span>
                )}
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
}

SeverityFilter.propTypes = {
  value: PropTypes.string.isRequired,
  onChange: PropTypes.func.isRequired,
  counts: PropTypes.object,
  loading: PropTypes.bool
};
