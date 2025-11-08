import PropTypes from 'prop-types';
import { CheckCircle, AlertCircle } from 'lucide-react';

/**
 * Data Source Indicator Component
 * Shows active data sources with Italian flag LED indicators
 */
export default function DataSourceIndicator({ sources, realData }) {
  if (!sources || sources.length === 0) {
    return (
      <div className="flex items-center gap-2 text-xs text-gray-400">
        <AlertCircle size={14} />
        <span>No data sources configured</span>
      </div>
    );
  }

  return (
    <div className="flex items-center gap-2 flex-wrap text-xs">
      <div className="flex items-center gap-1 text-green-400">
        <CheckCircle size={14} />
        <span className="font-semibold text-[11px]">Live Data:</span>
      </div>
      {sources.map((source, idx) => (
        <span key={idx} className="flex items-center gap-1 text-gray-400 text-[11px]">
          {/* ITALIAN FLAG LED INDICATOR */}
          {source.status === 'active' && (
            <div className="flex items-center gap-0.5">
              <div className="w-1.5 h-3 bg-green-500 rounded-sm animate-pulse" title="Verde - Attivo" />
              <div className="w-1.5 h-3 bg-white rounded-sm animate-pulse" style={{ animationDelay: '0.15s' }} title="Bianco - Connesso" />
              <div className="w-1.5 h-3 bg-red-500 rounded-sm animate-pulse" style={{ animationDelay: '0.3s' }} title="Rosso - Monitoraggio" />
            </div>
          )}
          {source.name}
        </span>
      ))}
    </div>
  );
}

DataSourceIndicator.propTypes = {
  sources: PropTypes.array,
  realData: PropTypes.bool
};
