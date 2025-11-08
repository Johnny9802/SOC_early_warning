import PropTypes from 'prop-types';
import { Shield, TrendingUp, TrendingDown, Activity } from 'lucide-react';
import { THREAT_LEVEL_COLORS } from '../constants';

/**
 * Threat Level Indicator Component
 * Displays the current national threat level with visual indicators
 */
export default function ThreatLevelIndicator({ threatLevel }) {
  const { level, score, trend } = threatLevel;
  const colorClass = THREAT_LEVEL_COLORS[level] || THREAT_LEVEL_COLORS.elevated;
  const TrendIcon = trend === 'increasing' ? TrendingUp : trend === 'decreasing' ? TrendingDown : Activity;

  // Determine glow color based on threat level
  const glowColor = level === 'severe' || level === 'critical' ? 'shadow-[0_0_20px_rgba(239,68,68,0.4)]' :
                    level === 'high' ? 'shadow-[0_0_20px_rgba(245,158,11,0.3)]' :
                    level === 'elevated' ? 'shadow-[0_0_20px_rgba(234,179,8,0.3)]' :
                    'shadow-[0_0_15px_rgba(59,130,246,0.2)]';

  // ITALIAN FLAG LED color based on level
  const getItalianLED = () => {
    if (level === 'severe' || level === 'critical') {
      return { green: false, white: false, red: true };
    } else if (level === 'high') {
      return { green: false, white: true, red: false };
    } else if (level === 'elevated') {
      return { green: false, white: true, red: true };
    } else if (level === 'guarded') {
      return { green: true, white: true, red: false };
    } else {
      return { green: true, white: false, red: false };
    }
  };

  const ledStatus = getItalianLED();

  return (
    <div className={`border-2 rounded-lg p-4 ${colorClass} relative overflow-hidden ${glowColor} backdrop-blur-sm`}>
      {/* Animated scan line effect */}
      <div className="absolute inset-0 overflow-hidden">
        <div className="absolute inset-0 bg-gradient-to-b from-transparent via-current/5 to-transparent animate-scan-line" />
      </div>

      {/* Military-style corner brackets */}
      <div className="absolute top-0 left-0 w-4 h-4 border-t border-l border-current opacity-40" />
      <div className="absolute top-0 right-0 w-4 h-4 border-t border-r border-current opacity-40" />
      <div className="absolute bottom-0 left-0 w-4 h-4 border-b border-l border-current opacity-40" />
      <div className="absolute bottom-0 right-0 w-4 h-4 border-b border-r border-current opacity-40" />

      {/* Radial gradient background */}
      <div className="absolute inset-0 bg-gradient-radial from-current/10 via-transparent to-transparent" />

      <div className="relative z-10">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            <Shield size={24} className={`${level === 'severe' || level === 'critical' ? 'animate-pulse' : ''}`} />
            <div>
              <span className="text-xs font-bold uppercase tracking-wider opacity-80 block">
                National Threat Level
              </span>
              <span className="text-[10px] opacity-60">Government Networks</span>
            </div>
          </div>
          <div className="flex flex-col items-end gap-1">
            {/* ITALIAN FLAG LED INDICATOR */}
            <div className="flex items-center gap-0.5 mb-1">
              <div className={`w-2 h-4 rounded-sm ${ledStatus.green ? 'bg-green-500 shadow-[0_0_8px_rgba(34,197,94,0.8)]' : 'bg-gray-700'} ${ledStatus.green ? 'animate-pulse' : ''}`} title="Verde" />
              <div className={`w-2 h-4 rounded-sm ${ledStatus.white ? 'bg-white shadow-[0_0_8px_rgba(255,255,255,0.8)]' : 'bg-gray-700'} ${ledStatus.white ? 'animate-pulse' : ''}`} style={{ animationDelay: '0.15s' }} title="Bianco" />
              <div className={`w-2 h-4 rounded-sm ${ledStatus.red ? 'bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.8)]' : 'bg-gray-700'} ${ledStatus.red ? 'animate-pulse' : ''}`} style={{ animationDelay: '0.3s' }} title="Rosso" />
            </div>
            <div className="flex items-center gap-1 text-xs">
              <TrendIcon size={16} className={trend === 'increasing' ? 'animate-pulse' : ''} />
              <span className="capitalize font-semibold text-[11px]">{trend}</span>
            </div>
            <span className="text-[10px] opacity-60">Score: {score}%</span>
          </div>
        </div>

        {/* Threat level display */}
        <div className="mb-3 text-center">
          <h2 className="text-4xl font-black uppercase tracking-tight mb-1 drop-shadow-[0_0_15px_currentColor]">
            {level}
          </h2>
        </div>

        {/* Enhanced progress bar with glow */}
        <div className="relative mb-3">
          <div className="w-full bg-cyber-bg/50 rounded-full h-2 overflow-hidden border border-current/30">
            <div
              className={`h-full rounded-full transition-all duration-1000 relative ${
                level === 'severe' || level === 'critical' ? 'bg-red-500 shadow-[0_0_15px_rgba(239,68,68,0.8)] animate-pulse-subtle' :
                level === 'high' ? 'bg-white shadow-[0_0_12px_rgba(255,255,255,0.7)]' :
                level === 'elevated' ? 'bg-yellow-500 shadow-[0_0_12px_rgba(234,179,8,0.6)]' :
                level === 'guarded' ? 'bg-white shadow-[0_0_10px_rgba(255,255,255,0.5)]' : 'bg-green-500'
              }`}
              style={{ width: `${score}%` }}
            >
              <div className="absolute inset-0 bg-gradient-to-r from-transparent via-white/20 to-transparent animate-shimmer" />
            </div>
          </div>
        </div>

        {/* Level indicators with Italian colors */}
        <div className="flex justify-between text-[10px] opacity-70 mb-2 px-1">
          <span className="flex flex-col items-center gap-0.5">
            <span className="text-green-400">●</span>
            <span>Low</span>
          </span>
          <span className="flex flex-col items-center gap-0.5">
            <span className="text-white">●</span>
            <span>Guarded</span>
          </span>
          <span className="flex flex-col items-center gap-0.5">
            <span className="text-yellow-400">●</span>
            <span>Elevated</span>
          </span>
          <span className="flex flex-col items-center gap-0.5">
            <span className="text-white">●</span>
            <span>High</span>
          </span>
          <span className="flex flex-col items-center gap-0.5">
            <span className="text-red-400">●</span>
            <span>Severe</span>
          </span>
        </div>

        <div className="flex items-center justify-between text-[10px] pt-2 border-t border-current/30">
          <span className="flex items-center gap-1.5">
            {/* ITALIAN FLAG LED - LIVE STATUS */}
            <div className="flex items-center gap-0.5">
              <div className="w-1.5 h-3 bg-green-500 rounded-sm animate-pulse" />
              <div className="w-1.5 h-3 bg-white rounded-sm animate-pulse" style={{ animationDelay: '0.15s' }} />
              <div className="w-1.5 h-3 bg-red-500 rounded-sm animate-pulse" style={{ animationDelay: '0.3s' }} />
            </div>
            LIVE MONITORING
          </span>
          <span className="opacity-60 font-mono">{new Date().toLocaleTimeString()}</span>
        </div>
      </div>
    </div>
  );
}

ThreatLevelIndicator.propTypes = {
  threatLevel: PropTypes.shape({
    level: PropTypes.string,
    score: PropTypes.number,
    trend: PropTypes.string
  }).isRequired
};
