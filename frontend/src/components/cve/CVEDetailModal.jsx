'use client';

import React, { memo } from 'react';
import {
  X,
  Loader2,
  ExternalLink,
  Clock,
  RefreshCcw,
  Database,
  Shield,
  Globe,
  Target,
  TrendingUp
} from 'lucide-react';
import { formatDate, getSeverityBadgeClass, getSeverityIconClass, getProviderLabel } from '../../utils/cveUtils';

const CVEDetailModal = memo(({ show, cve, details, loading, provider, onClose }) => {
  if (!show || !cve) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
      <div className="bg-cyber-bg border-2 border-cyber-primary rounded-lg max-w-4xl w-full max-h-[90vh] overflow-hidden shadow-2xl shadow-cyber-primary/20">
        {/* Modal Header */}
        <div className="flex items-start justify-between p-6 border-b border-cyber-border bg-gradient-to-r from-cyber-primary/10 to-transparent">
          <div className="flex-1">
            <div className="flex items-center gap-3 mb-2">
              <h2 className="text-2xl font-bold text-cyber-text font-mono">{cve.id}</h2>
              <span className={`px-3 py-1 rounded-full text-xs font-bold ${getSeverityBadgeClass(cve.severity)}`}>
                {cve.severity.toUpperCase()}
              </span>
              {cve.cvss && (
                <span className="text-sm text-gray-300 font-mono">
                  CVSS: <span className={`font-bold ${getSeverityIconClass(cve.severity)}`}>
                    {cve.cvss.toFixed(1)}
                  </span>
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {cve.cisa_kev && (
                <span className="text-xs bg-red-600 text-white px-2 py-1 rounded font-bold animate-pulse">
                  CISA KEV - Known Exploited
                </span>
              )}
              {cve.exploited_in_wild && (
                <span className="text-xs bg-red-700 text-white px-2 py-1 rounded font-bold">
                  Actively Exploited in the Wild
                </span>
              )}
              {cve.apt_groups && cve.apt_groups.length > 0 && (
                <span className="text-xs bg-purple-500/20 text-purple-300 px-2 py-1 rounded border border-purple-500/40">
                  Associated APT: {cve.apt_groups.join(', ')}
                </span>
              )}
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-2 hover:bg-cyber-border rounded-lg transition-colors"
          >
            <X size={24} className="text-gray-400 hover:text-cyber-text" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-6 overflow-y-auto max-h-[calc(90vh-200px)]">
          {loading ? (
            <div className="flex items-center justify-center py-12">
              <Loader2 size={32} className="animate-spin text-cyber-primary" />
            </div>
          ) : (
            <div className="space-y-6">
              {/* Description */}
              <div>
                <h3 className="text-lg font-semibold text-cyber-text mb-2">Description</h3>
                <p className="text-gray-300 leading-relaxed">
                  {details?.description || cve.summary || 'No description available'}
                </p>
              </div>

              {/* Key Information Grid */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="p-4 bg-cyber-card border border-cyber-border rounded-lg">
                  <p className="text-xs text-gray-400 mb-1 flex items-center gap-2">
                    <Clock size={14} />
                    Published
                  </p>
                  <p className="text-cyber-text font-semibold">{formatDate(cve.published)}</p>
                </div>
                <div className="p-4 bg-cyber-card border border-cyber-border rounded-lg">
                  <p className="text-xs text-gray-400 mb-1 flex items-center gap-2">
                    <RefreshCcw size={14} />
                    Modified
                  </p>
                  <p className="text-cyber-text font-semibold">{formatDate(cve.modified)}</p>
                </div>
                <div className="p-4 bg-cyber-card border border-cyber-border rounded-lg">
                  <p className="text-xs text-gray-400 mb-1 flex items-center gap-2">
                    <Database size={14} />
                    Source
                  </p>
                  <p className="text-cyber-text font-semibold">{getProviderLabel(provider)}</p>
                </div>
              </div>

              {/* EPSS Score */}
              {(cve?.epss_score || details?.epss_score) && (
                <div className="p-4 bg-gradient-to-r from-orange-500/10 to-transparent border border-orange-500/30 rounded-lg">
                  <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-2">
                      <TrendingUp size={18} className="text-orange-400" />
                      <h3 className="text-sm font-semibold text-cyber-text">
                        EPSS Exploit Probability
                      </h3>
                    </div>
                    <span className="text-2xl font-bold text-orange-400">
                      {((parseFloat(cve?.epss_score || details?.epss_score) || 0) * 100).toFixed(2)}%
                    </span>
                  </div>
                  <div className="mb-3 h-2 bg-cyber-card rounded-full overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-green-500 via-yellow-500 to-red-500 transition-all duration-500"
                      style={{ width: `${((parseFloat(cve?.epss_score || details?.epss_score) || 0) * 100).toFixed(2)}%` }}
                    />
                  </div>
                  <div className="flex items-center justify-between text-xs">
                    <p className="text-gray-400">
                      Probability that this vulnerability will be exploited in the next 30 days
                    </p>
                    {(cve?.epss_percentile || details?.epss_percentile) && (
                      <span className="text-gray-400">
                        Percentile: <span className="text-orange-400 font-semibold">{parseFloat(cve?.epss_percentile || details?.epss_percentile).toFixed(2)}%</span>
                      </span>
                    )}
                  </div>
                </div>
              )}

              {/* Official Links */}
              <div>
                <h3 className="text-lg font-semibold text-cyber-text mb-3 flex items-center gap-2">
                  <ExternalLink size={18} className="text-cyber-primary" />
                  Official Sources
                </h3>
                <div className="flex flex-wrap gap-3">
                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${cve.id}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="px-4 py-2 bg-blue-500/10 text-blue-400 border border-blue-500/40 rounded-lg hover:bg-blue-500/20 text-sm font-semibold flex items-center gap-2 transition-all"
                  >
                    <Database size={16} />
                    NVD Database
                    <ExternalLink size={14} />
                  </a>
                  <a
                    href={`https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cve.id}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="px-4 py-2 bg-green-500/10 text-green-400 border border-green-500/40 rounded-lg hover:bg-green-500/20 text-sm font-semibold flex items-center gap-2 transition-all"
                  >
                    <Shield size={16} />
                    MITRE CVE
                    <ExternalLink size={14} />
                  </a>
                  <a
                    href={`https://www.cve.org/CVERecord?id=${cve.id}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="px-4 py-2 bg-purple-500/10 text-purple-400 border border-purple-500/40 rounded-lg hover:bg-purple-500/20 text-sm font-semibold flex items-center gap-2 transition-all"
                  >
                    <Globe size={16} />
                    CVE.org
                    <ExternalLink size={14} />
                  </a>
                </div>
              </div>

              {/* Vulnerable Products */}
              {(details?.vulnerable_products || cve.vulnerable_products)?.length > 0 && (
                <div>
                  <h3 className="text-lg font-semibold text-cyber-text mb-3 flex items-center gap-2">
                    <Target size={18} className="text-cyber-primary" />
                    Affected Products ({(details?.vulnerable_products || cve.vulnerable_products).length})
                  </h3>
                  <div className="grid grid-cols-1 gap-2 max-h-64 overflow-y-auto">
                    {(details?.vulnerable_products || cve.vulnerable_products).map((product, idx) => (
                      <div
                        key={idx}
                        className="px-4 py-2 bg-black/40 border border-cyber-border rounded text-sm text-gray-300"
                      >
                        {product}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* References */}
              {(details?.references || cve.references)?.length > 0 && (
                <div>
                  <h3 className="text-lg font-semibold text-cyber-text mb-3 flex items-center gap-2">
                    <ExternalLink size={18} className="text-cyber-primary" />
                    References ({(details?.references || cve.references).length})
                  </h3>
                  <ul className="space-y-2 max-h-48 overflow-y-auto">
                    {(details?.references || cve.references).slice(0, 15).map((reference, idx) => {
                      const url = typeof reference === 'string' ? reference : reference?.url || '';
                      const label = typeof reference === 'string' ? reference : reference?.type || reference?.url || 'Reference';
                      return (
                        <li key={idx}>
                          <a
                            href={url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-sm text-cyber-primary hover:text-cyber-text hover:underline break-words flex items-center gap-2"
                          >
                            <ExternalLink size={12} />
                            {label}
                          </a>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Modal Footer */}
        <div className="flex items-center justify-between p-6 border-t border-cyber-border bg-cyber-card/30">
          <div className="text-xs text-gray-400">
            Viewing details for <span className="text-cyber-primary font-mono">{cve.id}</span>
          </div>
          <button
            onClick={onClose}
            className="px-6 py-2 bg-cyber-primary text-cyber-bg rounded-lg font-semibold hover:bg-cyber-primary/90 transition-all"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
});

CVEDetailModal.displayName = 'CVEDetailModal';

export default CVEDetailModal;
