'use client';

import { useEffect, useState } from 'react';
import PropTypes from 'prop-types';
import {
  X,
  ExternalLink,
  Shield,
  Target,
  AlertTriangle,
  Clock,
  FileText,
  Copy,
  Check,
  Loader2,
  TrendingUp,
  Bug,
  Info
} from 'lucide-react';
import { getCVEDetails } from '../services/api';
import OSVEnrichButton from './OSVEnrichButton';

export default function CVEDetailModal({ cveId, onClose, provider = 'nvd' }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [copiedField, setCopiedField] = useState(null);

  useEffect(() => {
    loadDetails();
  }, [cveId, provider]);

  const loadDetails = async () => {
    try {
      setLoading(true);
      setError(null);
      const response = await getCVEDetails(cveId, provider);

      if (response.success) {
        let cveData = response.data;

        // Parse references if it's a JSON string
        if (cveData.references && typeof cveData.references === 'string') {
          try {
            cveData.references = JSON.parse(cveData.references);
          } catch (e) {
            console.warn('Failed to parse references:', e);
            cveData.references = [];
          }
        }

        // Ensure references is an array
        if (!Array.isArray(cveData.references)) {
          cveData.references = [];
        }

        setData(cveData);
      } else {
        setError(response.error || 'Failed to load CVE details');
      }
    } catch (err) {
      setError(err.message || 'Failed to load CVE details');
    } finally {
      setLoading(false);
    }
  };

  const copyToClipboard = (text, field) => {
    navigator.clipboard.writeText(text);
    setCopiedField(field);
    setTimeout(() => setCopiedField(null), 2000);
  };

  const formatDate = (date) => {
    if (!date) return 'Unknown';
    return new Date(date).toLocaleString();
  };

  const getSeverityColor = (severity) => {
    const sev = (severity || '').toLowerCase();
    if (sev === 'critical') return 'text-red-400 bg-red-500/10 border-red-500/40';
    if (sev === 'high') return 'text-orange-300 bg-orange-500/10 border-orange-500/40';
    if (sev === 'medium') return 'text-yellow-300 bg-yellow-500/10 border-yellow-500/40';
    if (sev === 'low') return 'text-green-300 bg-green-500/10 border-green-500/40';
    return 'text-gray-300 bg-gray-500/10 border-gray-500/40';
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
      <div className="relative w-full max-w-4xl max-h-[90vh] bg-cyber-bg rounded-xl border border-cyber-border shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="sticky top-0 z-10 flex items-center justify-between p-6 bg-cyber-card border-b border-cyber-border">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-primary/10 flex items-center justify-center">
              <Bug className="text-cyber-primary" size={20} />
            </div>
            <div>
              <h2 className="text-xl font-bold text-cyber-text">{cveId}</h2>
              <p className="text-xs text-gray-400">Vulnerability Details</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-2 hover:bg-cyber-border rounded-lg transition-colors text-gray-400 hover:text-cyber-text"
          >
            <X size={20} />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 overflow-y-auto max-h-[calc(90vh-100px)]">
          {loading && (
            <div className="flex flex-col items-center justify-center py-12 gap-3">
              <Loader2 size={24} className="animate-spin text-cyber-primary" />
              <p className="text-sm text-gray-400">Loading vulnerability details...</p>
            </div>
          )}

          {error && (
            <div className="flex items-start gap-3 p-4 bg-red-500/10 border border-red-500/40 rounded-lg text-red-400">
              <AlertTriangle size={20} className="flex-shrink-0 mt-0.5" />
              <div>
                <p className="font-semibold">Error loading details</p>
                <p className="text-sm mt-1">{error}</p>
              </div>
            </div>
          )}

          {!loading && !error && data && (
            <div className="space-y-6">
              {/* Summary Card */}
              <div className="glass p-6 rounded-lg border border-cyber-border space-y-4">
                <div className="flex items-start justify-between gap-4">
                  <div className="flex-1">
                    <div className="flex items-center gap-2 mb-3">
                      <span className={`px-3 py-1 rounded-full text-xs font-semibold border ${getSeverityColor(data.severity)}`}>
                        {(data.severity || 'unknown').toUpperCase()}
                      </span>
                      {data.cvss && (
                        <span className="px-3 py-1 bg-cyber-primary/10 text-cyber-primary rounded-full text-xs font-semibold border border-cyber-primary/40">
                          CVSS {data.cvss.toFixed(1)}
                        </span>
                      )}
                      {data.exploited_in_wild && (
                        <span className="px-3 py-1 bg-red-500/10 text-red-400 rounded-full text-xs font-semibold border border-red-500/40 flex items-center gap-1">
                          <AlertTriangle size={16} />
                          Exploited in Wild
                        </span>
                      )}
                    </div>
                    <p className="text-gray-300 leading-relaxed">
                      {data.description || data.summary || 'No description available'}
                    </p>
                  </div>
                </div>

                {data.cvss_v3_vector && (
                  <div className="flex items-center gap-2 bg-black/40 px-4 py-2 rounded border border-cyber-border">
                    <FileText size={16} className="text-cyber-primary" />
                    <code className="flex-1 text-xs font-mono text-cyber-primary">
                      {data.cvss_v3_vector || data.cvss_vector}
                    </code>
                    <button
                      onClick={() => copyToClipboard(data.cvss_v3_vector || data.cvss_vector, 'cvss')}
                      className="p-1 hover:bg-white/10 rounded transition-colors"
                    >
                      {copiedField === 'cvss' ? (
                        <Check size={16} className="text-green-400" />
                      ) : (
                        <Copy size={16} className="text-gray-400" />
                      )}
                    </button>
                  </div>
                )}
              </div>

              {/* OSV Enrichment Button */}
              <OSVEnrichButton cveId={cveId} onEnrichmentComplete={loadDetails} />

              {/* Metadata Grid */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <MetadataCard
                  icon={Clock}
                  title="Published"
                  value={formatDate(data.published || data.published_at)}
                />
                <MetadataCard
                  icon={Clock}
                  title="Last Modified"
                  value={formatDate(data.modified || data.modified_at)}
                />
                {data.cwe && (
                  <MetadataCard
                    icon={Bug}
                    title="CWE Classification"
                    value={data.cwe}
                  />
                )}
                {data.vendor && (
                  <MetadataCard
                    icon={Info}
                    title="Vendor"
                    value={data.vendor}
                  />
                )}
              </div>

              {/* EPSS Score */}
              {(data.epss_score != null && data.epss_score !== undefined) && (
                <div className="glass p-4 rounded-lg border border-cyber-border">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <TrendingUp size={16} className="text-cyber-primary" />
                      <span className="text-sm font-semibold text-cyber-text">
                        EPSS Exploit Probability
                      </span>
                    </div>
                    <span className="text-lg font-bold text-cyber-primary">
                      {(parseFloat(data.epss_score) * 100).toFixed(2)}%
                    </span>
                  </div>
                  <div className="mt-2 h-2 bg-cyber-card rounded-full overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-green-500 via-yellow-500 to-red-500 transition-all duration-500"
                      style={{ width: `${parseFloat(data.epss_score) * 100}%` }}
                    />
                  </div>
                  <div className="flex items-center justify-between mt-2">
                    <p className="text-xs text-gray-400">
                      Probability that this vulnerability will be exploited in the next 30 days
                    </p>
                    {data.epss_percentile && (
                      <span className="text-xs text-gray-400">
                        Percentile: <span className="text-cyber-primary font-semibold">{parseFloat(data.epss_percentile).toFixed(2)}%</span>
                      </span>
                    )}
                  </div>
                </div>
              )}

              {/* MITRE ATT&CK TTPs */}
              {data.mitre_attack && data.mitre_attack.length > 0 && (
                <div className="glass p-5 rounded-lg border border-cyber-border">
                  <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-2 mb-3">
                    <Target size={16} className="text-cyber-primary" />
                    MITRE ATT&CK Techniques
                  </h3>
                  <div className="flex flex-wrap gap-2">
                    {data.mitre_attack.map((technique) => (
                      <a
                        key={technique}
                        href={`https://attack.mitre.org/techniques/${technique.split(' ')[0]}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="px-3 py-1.5 bg-cyber-primary/10 text-cyber-primary rounded border border-cyber-primary/40 text-xs font-mono hover:bg-cyber-primary/20 transition-colors flex items-center gap-1"
                      >
                        {technique}
                        <ExternalLink size={16} />
                      </a>
                    ))}
                  </div>
                </div>
              )}

              {/* APT Groups */}
              {data.apt_groups && data.apt_groups.length > 0 && (
                <div className="glass p-5 rounded-lg border border-red-500/40 bg-red-500/5">
                  <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-2 mb-3">
                    <Shield size={16} className="text-red-400" />
                    Associated Threat Actors
                  </h3>
                  <div className="flex flex-wrap gap-2">
                    {data.apt_groups.map((group) => (
                      <span
                        key={group}
                        className="px-3 py-1.5 bg-red-500/10 border border-red-500/40 text-red-300 rounded text-xs font-semibold"
                      >
                        {group}
                      </span>
                    ))}
                  </div>
                  <p className="text-xs text-gray-400 mt-3">
                    These APT groups are known to exploit this vulnerability
                  </p>
                </div>
              )}

              {/* Vulnerable Products */}
              {data.vulnerable_products && data.vulnerable_products.length > 0 && (
                <div className="glass p-5 rounded-lg border border-cyber-border">
                  <h3 className="text-sm font-semibold text-cyber-text mb-3">
                    Affected Products ({data.vulnerable_products.length})
                  </h3>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 max-h-48 overflow-y-auto pr-2">
                    {data.vulnerable_products.map((product, idx) => (
                      <div
                        key={idx}
                        className="px-3 py-2 bg-black/40 border border-cyber-border rounded text-xs text-gray-300"
                      >
                        {product}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Official CVE Resources */}
              {data.official_links && (
                <div className="glass p-5 rounded-lg border border-cyber-primary/40">
                  <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-2 mb-3">
                    <ExternalLink size={16} />
                    Official CVE Resources
                  </h3>
                  <div className="flex flex-wrap gap-2">
                    <a
                      href={data.official_links.nvd}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="px-3 py-2 bg-cyber-primary/10 text-cyber-primary rounded border border-cyber-primary/40 text-xs hover:bg-cyber-primary/20 flex items-center gap-1"
                    >
                      NVD Database <ExternalLink size={12} />
                    </a>
                    <a
                      href={data.official_links.mitre}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="px-3 py-2 bg-cyber-primary/10 text-cyber-primary rounded border border-cyber-primary/40 text-xs hover:bg-cyber-primary/20 flex items-center gap-1"
                    >
                      MITRE CVE <ExternalLink size={12} />
                    </a>
                    <a
                      href={data.official_links.cve_org}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="px-3 py-2 bg-cyber-primary/10 text-cyber-primary rounded border border-cyber-primary/40 text-xs hover:bg-cyber-primary/20 flex items-center gap-1"
                    >
                      CVE.org <ExternalLink size={12} />
                    </a>
                  </div>
                </div>
              )}

              {/* References */}
              {data.references && data.references.length > 0 && (
                <div className="glass p-5 rounded-lg border border-cyber-border">
                  <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-2 mb-3">
                    <ExternalLink size={16} />
                    External References
                  </h3>
                  <div className="space-y-2">
                    {data.references.slice(0, 10).map((ref, idx) => (
                      <a
                        key={idx}
                        href={ref}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="block px-3 py-2 bg-black/40 border border-cyber-border rounded text-xs text-cyber-primary hover:border-cyber-primary/60 hover:bg-cyber-primary/5 transition-all break-all"
                      >
                        {ref}
                      </a>
                    ))}
                  </div>
                </div>
              )}

              {/* Patch Status */}
              {data.patch_available !== undefined && (
                <div
                  className={`glass p-4 rounded-lg border ${
                    data.patch_available
                      ? 'border-green-500/40 bg-green-500/5'
                      : 'border-red-500/40 bg-red-500/5'
                  }`}
                >
                  <div className="flex items-center gap-3">
                    <Shield
                      size={20}
                      className={data.patch_available ? 'text-green-400' : 'text-red-400'}
                    />
                    <div>
                      <h3 className="text-sm font-semibold text-cyber-text">
                        {data.patch_available ? 'Patch Available' : 'No Patch Available'}
                      </h3>
                      <p className="text-xs text-gray-400 mt-1">
                        {data.patch_available
                          ? 'A security patch is available. Update immediately.'
                          : 'No official patch is available yet. Consider mitigations.'}
                      </p>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function MetadataCard({ icon: Icon, title, value }) {
  return (
    <div className="glass p-4 rounded-lg border border-cyber-border">
      <div className="flex items-center gap-2 text-gray-400 mb-1">
        <Icon size={16} />
        <span className="text-xs font-semibold">{title}</span>
      </div>
      <p className="text-sm text-cyber-text font-medium">{value || 'N/A'}</p>
    </div>
  );
}

CVEDetailModal.propTypes = {
  cveId: PropTypes.string.isRequired,
  onClose: PropTypes.func.isRequired,
  provider: PropTypes.string
};

MetadataCard.propTypes = {
  icon: PropTypes.elementType.isRequired,
  title: PropTypes.string.isRequired,
  value: PropTypes.string
};
