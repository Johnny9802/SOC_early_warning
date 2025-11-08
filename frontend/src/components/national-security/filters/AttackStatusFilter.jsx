import PropTypes from 'prop-types';
import { Radio } from 'lucide-react';
import { ATTACK_STATUS_OPTIONS } from '../constants';

/**
 * Attack Status Filter Component
 * Filter between active and historical attacks
 */
export default function AttackStatusFilter({ value, onChange, counts, loading = false }) {
  return (
    <div>
      <label className="block text-[10px] uppercase tracking-wide text-gray-400 mb-2">
        <Radio size={14} className="inline mr-1" />
        Attack Status
      </label>

      <div className="grid grid-cols-3 gap-1.5">
        {ATTACK_STATUS_OPTIONS.map(option => {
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
                ${isActive ? option.activeClass : option.inactiveClass}
                ${loading ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'}
                group
              `}
              title={option.description}
            >
              {/* Live Indicator for Active */}
              {isActive && option.id === 'active' && (
                <div className="absolute -top-1 -right-1 w-2 h-2 bg-red-500 rounded-full animate-pulse">
                  <div className="absolute inset-0 bg-red-500 rounded-full animate-ping opacity-75" />
                </div>
              )}

              {/* Icon */}
              <Icon size={14} className={`${isActive ? '' : 'group-hover:scale-110'} transition-transform`} />

              {/* Label and Count */}
              <div className="flex items-center gap-1">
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

      {/* Status Message */}
      <div className="mt-1.5 text-[9px] text-gray-400 text-center">
        {value === 'active' && 'Showing ongoing attacks'}
        {value === 'historical' && 'Showing past attacks'}
        {value === 'all' && 'Showing all attack records'}
      </div>
    </div>
  );
}

AttackStatusFilter.propTypes = {
  value: PropTypes.string.isRequired,
  onChange: PropTypes.func.isRequired,
  counts: PropTypes.object,
  loading: PropTypes.bool
};
