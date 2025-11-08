import PropTypes from 'prop-types';
import { TrendingUp, TrendingDown } from 'lucide-react';
import { SEVERITY_OPTIONS } from '../constants';

/**
 * Stat Card Component
 * Displays statistical information with visual indicators
 */
export default function StatCard({ title, value, trend, trendValue, icon: Icon, color = 'text-cyber-primary', severity = null, isSelected = false }) {
  const TrendIcon = trend === 'up' ? TrendingUp : TrendingDown;
  const trendColor = trend === 'up' ? 'text-red-400' : 'text-green-400';

  // Use severity color if provided
  const displayColor = severity ? SEVERITY_OPTIONS.find(s => s.id === severity)?.color || color : color;

  // Glow effect based on severity or selection
  const glowClass = isSelected
    ? 'shadow-[0_0_20px_rgba(168,85,247,0.6)] ring-2 ring-purple-500'
    : severity === 'critical' ? 'shadow-[0_0_15px_rgba(239,68,68,0.3)]' :
      severity === 'high' ? 'shadow-[0_0_12px_rgba(245,158,11,0.25)]' :
      '';

  // ITALIAN FLAG LED for severity
  const getSeverityLED = () => {
    if (severity === 'critical') return 'bg-red-600';
    if (severity === 'high') return 'bg-white';
    if (severity === 'medium') return 'bg-green-500';
    return 'bg-green-600';
  };

  return (
    <div className={`bg-gradient-to-br from-cyber-card to-cyber-bg border rounded-lg p-3 relative overflow-hidden group hover:border-purple-500/50 transition-all ${glowClass} ${
      isSelected ? 'border-purple-500' : 'border-cyber-border'
    }`}>
      {/* Military corner brackets */}
      <div className="absolute top-0 left-0 w-3 h-3 border-t border-l border-purple-500/20" />
      <div className="absolute top-0 right-0 w-3 h-3 border-t border-r border-purple-500/20" />
      <div className="absolute bottom-0 left-0 w-3 h-3 border-b border-l border-purple-500/20" />
      <div className="absolute bottom-0 right-0 w-3 h-3 border-b border-r border-purple-500/20" />

      {/* Background icon with pulse effect */}
      <div className="absolute top-2 right-2 opacity-5 group-hover:opacity-10 transition-opacity">
        <Icon size={48} />
      </div>

      {/* Animated scan line for critical/high severity */}
      {(severity === 'critical' || severity === 'high') && (
        <div className="absolute inset-0 overflow-hidden">
          <div className="absolute inset-0 bg-gradient-to-b from-transparent via-current/5 to-transparent animate-scan-line" />
        </div>
      )}

      <div className="relative z-10">
        <div className="flex items-center justify-between mb-2">
          <span className="text-[10px] uppercase tracking-wider text-gray-400 font-bold">{title}</span>
          <div className="flex items-center gap-1">
            {/* ITALIAN FLAG LED INDICATOR */}
            {severity && (
              <div className={`w-1.5 h-3 rounded-sm ${getSeverityLED()} ${severity === 'critical' || severity === 'high' ? 'animate-pulse' : ''} shadow-[0_0_6px_currentColor]`} />
            )}
            <Icon size={18} className={`${displayColor} ${severity === 'critical' ? 'animate-pulse' : ''}`} />
          </div>
        </div>

        {/* VALUE */}
        <div className="mb-2">
          <span className={`text-3xl font-black ${displayColor} drop-shadow-[0_0_8px_currentColor]`}>
            {value}
          </span>
        </div>

        {trendValue && (
          <div className={`flex items-center gap-1 text-xs font-semibold ${trendColor}`}>
            <TrendIcon size={14} />
            <span className="text-[10px]">{trendValue}</span>
            <span className="text-gray-400 ml-1 font-normal text-[10px]">vs last period</span>
          </div>
        )}

        {/* Live indicator for critical */}
        {severity === 'critical' && (
          <div className="mt-2 pt-2 border-t border-red-500/20 flex items-center gap-1.5 text-[10px] text-red-400">
            <div className="w-1.5 h-1.5 bg-red-500 rounded-full animate-pulse" />
            <span className="font-semibold">REQUIRES ATTENTION</span>
          </div>
        )}
      </div>
    </div>
  );
}

StatCard.propTypes = {
  title: PropTypes.string.isRequired,
  value: PropTypes.oneOfType([PropTypes.string, PropTypes.number]).isRequired,
  trend: PropTypes.oneOf(['up', 'down']),
  trendValue: PropTypes.string,
  icon: PropTypes.elementType.isRequired,
  color: PropTypes.string,
  severity: PropTypes.string,
  isSelected: PropTypes.bool
};
