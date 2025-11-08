import PropTypes from 'prop-types';
import { Layers } from 'lucide-react';
import { ATTACK_TYPE_TABS } from '../constants';

/**
 * Attack Type Tabs Component
 * Filter between APT campaigns and general attacks
 */
export default function AttackTypeTabs({ value, onChange, counts, loading = false }) {
  return (
    <div>
      <label className="block text-[10px] uppercase tracking-wide text-gray-400 mb-2">
        <Layers size={14} className="inline mr-1" />
        Attack Category
      </label>

      <div className="grid grid-cols-3 gap-1.5">
        {ATTACK_TYPE_TABS.map(tab => {
          const Icon = tab.icon;
          const isActive = value === tab.id;
          const count = counts?.[tab.id] ?? 0;

          return (
            <button
              key={tab.id}
              onClick={() => onChange(tab.id)}
              disabled={loading}
              className={`
                relative px-2 py-2 rounded-lg border transition-all duration-200
                flex flex-col items-center justify-center gap-1
                ${isActive
                  ? 'bg-cyber-primary/20 border-cyber-primary text-cyber-primary'
                  : 'bg-cyber-border border-cyber-border text-gray-400 hover:border-cyber-primary/50'
                }
                ${loading ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'}
                group
              `}
              title={tab.description}
            >
              {/* Icon */}
              <Icon size={16} className={`${isActive ? '' : 'group-hover:scale-110'} transition-transform`} />

              {/* Label and Count */}
              <div className="flex flex-col items-center gap-0.5">
                <span className="text-[10px] font-medium">{tab.label}</span>
                {counts && (
                  <span className={`
                    px-1.5 py-0.5 rounded text-[9px] font-bold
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

AttackTypeTabs.propTypes = {
  value: PropTypes.string.isRequired,
  onChange: PropTypes.func.isRequired,
  counts: PropTypes.object,
  loading: PropTypes.bool
};
