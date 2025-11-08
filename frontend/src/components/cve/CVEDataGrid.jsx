'use client';

import React, { useCallback, memo } from 'react';
import PropTypes from 'prop-types';
import {
  AlertTriangle,
  Clock,
  Database,
  Shield,
  Target,
  Globe,
  AlertCircle,
  Loader2,
  ChevronDown,
  Maximize2,
  TrendingUp
} from 'lucide-react';
import { formatDateShort, getSeverityBadgeClass, getSeverityIconClass } from '../../utils/cveUtils';

// Memoized CVE Row Component for better performance
const CVERow = memo(({ cve, isSelected, provider, onClick, onOpenDetail }) => {
  const isMock = cve.source === 'Mock' || cve.source === 'mock';
  const isDatabase = cve.source === 'Database' || provider === 'database';

  return (
    <button
      onClick={() => onClick(cve)}
      className={`w-full text-left p-4 rounded-lg border transition-all ${
        isSelected
          ? 'bg-cyber-primary/10 border-cyber-primary shadow-lg shadow-cyber-primary/20'
          : 'bg-cyber-card border-cyber-border hover:border-cyber-primary/60 hover:bg-cyber-border/40'
      }`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex-1">
          <div className="flex flex-wrap items-center gap-2 mb-2">
            <span className="font-mono text-sm text-cyber-primary font-bold">{cve.id}</span>
            <span className={`px-2 py-0.5 rounded-full text-xs font-semibold ${getSeverityBadgeClass(cve.severity)}`}>
              {cve.severity.toUpperCase()}
            </span>
            {cve.cvss ? (
              <span className="text-xs text-gray-400 font-mono">CVSS {cve.cvss.toFixed(1)}</span>
            ) : null}

            {/* EPSS Score */}
            {(cve.epss_score != null && cve.epss_score !== undefined) && (
              <span className="text-xs bg-orange-500/10 text-orange-400 px-2 py-0.5 rounded border border-orange-500/40 flex items-center gap-1 font-mono">
                <TrendingUp size={10} /> EPSS {(parseFloat(cve.epss_score) * 100).toFixed(2)}%
              </span>
            )}

            {/* Source Indicators */}
            {isDatabase && (
              <span className="text-xs bg-blue-500/10 text-blue-400 px-2 py-0.5 rounded border border-blue-500/40 flex items-center gap-1">
                <Database size={10} /> Local
              </span>
            )}
            {provider === 'nvd' && (
              <span className="text-xs bg-green-500/10 text-green-400 px-2 py-0.5 rounded border border-green-500/40 flex items-center gap-1">
                <Shield size={10} /> NVD
              </span>
            )}
            {provider === 'opencti' && (
              <span className="text-xs bg-orange-500/10 text-orange-400 px-2 py-0.5 rounded border border-orange-500/40 flex items-center gap-1">
                <Target size={10} /> OpenCTI
              </span>
            )}
            {provider === 'circl' && (
              <span className="text-xs bg-purple-500/10 text-purple-400 px-2 py-0.5 rounded border border-purple-500/40 flex items-center gap-1">
                <Globe size={10} /> CIRCL
              </span>
            )}
            {isMock && (
              <span className="text-xs bg-red-500/10 text-red-400 px-2 py-0.5 rounded border border-red-500/40 flex items-center gap-1">
                <AlertCircle size={10} /> Mock Data
              </span>
            )}

            {/* Threat Indicators */}
            {cve.cisa_kev && (
              <span className="text-xs bg-red-600 text-white px-2 py-0.5 rounded font-bold animate-pulse">
                CISA KEV
              </span>
            )}
            {cve.exploited_in_wild && (
              <span className="text-xs bg-red-700 text-white px-2 py-0.5 rounded font-bold">
                Exploited
              </span>
            )}
            {cve.apt_groups && cve.apt_groups.length > 0 && (
              <span className="text-xs bg-purple-500/10 text-purple-400 px-2 py-0.5 rounded border border-purple-500/40 flex items-center gap-1 font-semibold">
                {cve.apt_groups.join(', ')}
              </span>
            )}

            <span className="text-xs text-gray-400 flex items-center gap-1">
              <Clock size={12} /> {formatDateShort(cve.published)}
            </span>
          </div>
          <p className="text-sm text-gray-300 line-clamp-2">{cve.summary}</p>
        </div>

        <div className="flex flex-col items-end gap-2">
          <AlertTriangle className={`flex-shrink-0 ${getSeverityIconClass(cve.severity)}`} size={20} />
          <div
            onClick={(e) => {
              e.stopPropagation();
              onOpenDetail(cve);
            }}
            className="text-xs text-cyber-primary hover:text-cyber-text flex items-center gap-1 transition-colors cursor-pointer"
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.stopPropagation();
                onOpenDetail(cve);
              }
            }}
          >
            <Maximize2 size={14} />
            Details
          </div>
        </div>
      </div>
    </button>
  );
});

CVERow.displayName = 'CVERow';

CVERow.propTypes = {
  cve: PropTypes.shape({
    id: PropTypes.string.isRequired,
    severity: PropTypes.string.isRequired,
    cvss: PropTypes.number,
    epss_score: PropTypes.number,
    source: PropTypes.string,
    summary: PropTypes.string,
    published: PropTypes.string,
    cisa_kev: PropTypes.bool,
    exploited_in_wild: PropTypes.bool,
    apt_groups: PropTypes.arrayOf(PropTypes.string)
  }).isRequired,
  isSelected: PropTypes.bool.isRequired,
  provider: PropTypes.string.isRequired,
  onClick: PropTypes.func.isRequired,
  onOpenDetail: PropTypes.func.isRequired
};

// Main Data Grid Component
export default function CVEDataGrid({
  cves,
  loading,
  provider,
  selectedCVE,
  onSelectCVE,
  onOpenDetailModal,
  dbCveCount,
  hasMore,
  loadingMore,
  onLoadMore,
  activeKeyword
}) {
  const handleSelectCVE = useCallback((cve) => {
    onSelectCVE(cve);
  }, [onSelectCVE]);

  const handleOpenDetail = useCallback((cve) => {
    onOpenDetailModal(cve);
  }, [onOpenDetailModal]);

  if (cves.length === 0) {
    return (
      <div className="glass p-6 rounded-lg border border-cyber-border">
        <div className="flex items-start justify-between mb-4">
          <div>
            <h3 className="text-lg font-semibold text-cyber-text">
              {provider === 'database' ? 'Imported CVEs' : activeKeyword ? `Results for "${activeKeyword}"` : 'Results'}
            </h3>
          </div>
        </div>
        <div className="text-sm text-gray-400">
          {provider === 'database'
            ? 'No CVEs in database. Use the import tool above to download CVEs from NVD.'
            : 'No CVEs found with current filters. Try changing provider or keyword.'
          }
        </div>
      </div>
    );
  }

  return (
    <div className="glass p-6 rounded-lg border border-cyber-border">
      <div className="flex items-start justify-between mb-4">
        <div>
          <h3 className="text-lg font-semibold text-cyber-text">
            {provider === 'database' ? 'Imported CVEs' : activeKeyword ? `Results for "${activeKeyword}"` : 'Results'}
          </h3>
          <p className="text-xs text-gray-400">
            {cves.length} CVEs displayed
            {provider === 'database' && dbCveCount > cves.length && (
              <span className="ml-1">of {dbCveCount} total</span>
            )}
          </p>
        </div>
        {loading && (
          <div className="flex items-center gap-2 text-sm text-gray-400">
            <Loader2 size={16} className="animate-spin" />
            Loading...
          </div>
        )}
      </div>

      {/* Virtual Scrolling Container */}
      <div className="space-y-3 max-h-[600px] overflow-y-auto pr-1">
        {cves.map((cve) => (
          <CVERow
            key={cve.id}
            cve={cve}
            isSelected={selectedCVE?.id === cve.id}
            provider={provider}
            onClick={handleSelectCVE}
            onOpenDetail={handleOpenDetail}
          />
        ))}
      </div>

      {/* Load More Button */}
      {provider === 'database' && hasMore && (
        <div className="mt-4 flex flex-col items-center gap-2">
          <button
            onClick={onLoadMore}
            disabled={loadingMore}
            className="px-6 py-3 bg-cyber-primary/10 border border-cyber-primary/40 rounded-lg text-cyber-primary font-semibold hover:bg-cyber-primary/20 transition-all disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-2"
          >
            {loadingMore ? (
              <>
                <Loader2 size={16} className="animate-spin" />
                Loading... ({cves.length}/{dbCveCount})
              </>
            ) : (
              <>
                <ChevronDown size={16} />
                Load More CVEs ({dbCveCount - cves.length} remaining)
              </>
            )}
          </button>

          {/* Progress bar */}
          <div className="w-64 h-2 bg-cyber-card rounded-full overflow-hidden">
            <div
              className="h-full bg-cyber-primary transition-all duration-300"
              style={{ width: `${(cves.length / dbCveCount) * 100}%` }}
            />
          </div>
          <p className="text-xs text-gray-400">
            {cves.length} of {dbCveCount} CVEs loaded ({Math.round((cves.length / dbCveCount) * 100)}%)
          </p>
        </div>
      )}
    </div>
  );
}

CVEDataGrid.propTypes = {
  cves: PropTypes.arrayOf(
    PropTypes.shape({
      id: PropTypes.string.isRequired,
      severity: PropTypes.string.isRequired,
      cvss: PropTypes.number,
      summary: PropTypes.string,
      published: PropTypes.string
    })
  ).isRequired,
  loading: PropTypes.bool.isRequired,
  provider: PropTypes.string.isRequired,
  selectedCVE: PropTypes.object,
  onSelectCVE: PropTypes.func.isRequired,
  onOpenDetailModal: PropTypes.func.isRequired,
  dbCveCount: PropTypes.number,
  hasMore: PropTypes.bool,
  loadingMore: PropTypes.bool,
  onLoadMore: PropTypes.func,
  activeKeyword: PropTypes.string
};
