'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import {
  X,
  ExternalLink,
  Shield,
  AlertTriangle,
  Target,
  Zap,
  TrendingUp,
  Clock,
  Info,
  Copy,
  CheckCircle,
  Loader2
} from 'lucide-react';
import {
  getCVEDetails,
  getKEVByCVE,
  getEnrichedCVE
} from '../services/api';
import {
  formatDate,
  formatDateShort,
  getSeverityBadgeClass,
  normalizeSeverity
} from '../utils/cveUtils';

export default function CVEDetailPanel({ cve, onClose }) {
  const [enrichedData, setEnrichedData] = useState(null);
  const [kevData, setKevData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    loadEnrichedData();
  }, [cve.cve_id]);

  const loadEnrichedData = async () => {
    setLoading(true);

    try {
      // Load enriched CVE data from vendors
      const enrichedResponse = await getEnrichedCVE(cve.cve_id, {
        vendors: ['cisco-esa', 'cisco-firepower', 'palo-alto'],
        timeout: 10000
      });

      if (enrichedResponse.success) {
        setEnrichedData(enrichedResponse.data);
      }

      // Check if CVE is in CISA KEV catalog
      const kevResponse = await getKEVByCVE(cve.cve_id);
      if (kevResponse.success && kevResponse.data) {
        setKevData(kevResponse.data);
      }
    } catch (err) {
      console.error('Error loading enriched data:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleCopy = (text) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const severity = normalizeSeverity(cve.severity, cve.cvss_score || cve.cvss);
  const epssScore = enrichedData?.epss_score || cve.epss_score;
  const priorityScore = enrichedData?.priority_score || cve.priority_score;

  return (
    <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
      <div className="bg-cyber-card border border-cyber-border rounded-lg max-w-4xl w-full max-h-[90vh] overflow-auto">
        {/* Header */}
        <div className="sticky top-0 bg-cyber-card border-b border-cyber-border px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Shield className="text-cyber-primary" size={24} />
            <div>
              <h2 className="text-xl font-bold text-cyber-primary">{cve.cve_id}</h2>
              <p className="text-sm text-gray-400">Vulnerability Details</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-2 hover:bg-cyber-border rounded-lg transition-all text-gray-400 hover:text-gray-300"
          >
            <X size={20} />
          </button>
        </div>

        {/* Content */}
        <div className="px-6 py-4 space-y-6">
          {/* Severity and Scores */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
              <p className="text-xs text-gray-400 mb-1">Severity</p>
              <span className={`inline-block px-3 py-1 rounded text-sm font-semibold ${getSeverityBadgeClass(severity)}`}>
                {severity.toUpperCase()}
              </span>
            </div>

            <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
              <p className="text-xs text-gray-400 mb-1">CVSS Score</p>
              <p className="text-2xl font-bold text-cyber-text">
                {cve.cvss_score || cve.cvss || 'N/A'}
              </p>
            </div>

            {epssScore && (
              <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
                <p className="text-xs text-gray-400 mb-1">EPSS Score</p>
                <p className="text-2xl font-bold text-orange-400">
                  {(epssScore * 100).toFixed(2)}%
                </p>
              </div>
            )}

            {priorityScore && (
              <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
                <p className="text-xs text-gray-400 mb-1">Priority Score</p>
                <p className="text-2xl font-bold text-red-400">{priorityScore}</p>
              </div>
            )}
          </div>

          {/* CISA KEV Alert */}
          {kevData && (
            <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-4">
              <div className="flex items-center gap-2 mb-2">
                <Zap className="text-red-400" size={20} />
                <h3 className="font-semibold text-red-400">CISA Known Exploited Vulnerability</h3>
              </div>
              <p className="text-sm text-gray-300 mb-2">{kevData.vulnerability_name}</p>
              <div className="grid grid-cols-2 gap-4 text-sm">
                <div>
                  <span className="text-gray-400">Date Added:</span>
                  <span className="ml-2 text-gray-300">{formatDateShort(kevData.date_added)}</span>
                </div>
                <div>
                  <span className="text-gray-400">Due Date:</span>
                  <span className="ml-2 text-red-400">{formatDateShort(kevData.due_date)}</span>
                </div>
                <div className="col-span-2">
                  <span className="text-gray-400">Required Action:</span>
                  <span className="ml-2 text-gray-300">{kevData.required_action}</span>
                </div>
              </div>
            </div>
          )}

          {/* Description */}
          <div>
            <h3 className="font-semibold text-cyber-text mb-2 flex items-center gap-2">
              <Info size={18} />
              Description
            </h3>
            <p className="text-gray-300 bg-cyber-bg border border-cyber-border rounded-lg p-4">
              {cve.description || cve.summary || 'No description available'}
            </p>
          </div>

          {/* Metadata */}
          <div>
            <h3 className="font-semibold text-cyber-text mb-3 flex items-center gap-2">
              <Clock size={18} />
              Timeline
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="bg-cyber-bg border border-cyber-border rounded-lg p-3">
                <p className="text-xs text-gray-400 mb-1">Published</p>
                <p className="text-sm text-gray-300">{formatDate(cve.published)}</p>
              </div>
              {cve.last_modified && (
                <div className="bg-cyber-bg border border-cyber-border rounded-lg p-3">
                  <p className="text-xs text-gray-400 mb-1">Last Modified</p>
                  <p className="text-sm text-gray-300">{formatDate(cve.last_modified)}</p>
                </div>
              )}
            </div>
          </div>

          {/* Affected Products */}
          {cve.vulnerable_products && cve.vulnerable_products.length > 0 && (
            <div>
              <h3 className="font-semibold text-cyber-text mb-3 flex items-center gap-2">
                <Target size={18} />
                Affected Products
              </h3>
              <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4 max-h-48 overflow-auto">
                <ul className="space-y-1">
                  {cve.vulnerable_products.map((product, idx) => (
                    <li key={idx} className="text-sm text-gray-300 font-mono">
                      {product}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {/* Vendor Enrichments */}
          {enrichedData && enrichedData.vendor_data && Object.keys(enrichedData.vendor_data).length > 0 && (
            <div>
              <h3 className="font-semibold text-cyber-text mb-3 flex items-center gap-2">
                <TrendingUp size={18} />
                Vendor Intelligence
              </h3>
              <div className="space-y-2">
                {Object.entries(enrichedData.vendor_data).map(([vendor, data]) => (
                  <div key={vendor} className="bg-cyber-bg border border-cyber-border rounded-lg p-3">
                    <p className="text-sm font-semibold text-cyber-primary mb-1 capitalize">
                      {vendor.replace(/-/g, ' ')}
                    </p>
                    {data.advisory_url && (
                      <a
                        href={data.advisory_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-xs text-blue-400 hover:text-blue-300 flex items-center gap-1"
                      >
                        View Advisory <ExternalLink size={12} />
                      </a>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* References */}
          {cve.references && cve.references.length > 0 && (
            <div>
              <h3 className="font-semibold text-cyber-text mb-3 flex items-center gap-2">
                <ExternalLink size={18} />
                References
              </h3>
              <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4 max-h-48 overflow-auto">
                <ul className="space-y-2">
                  {cve.references.map((ref, idx) => (
                    <li key={idx}>
                      <a
                        href={ref.url || ref}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-sm text-blue-400 hover:text-blue-300 break-all flex items-center gap-2"
                      >
                        <ExternalLink size={14} />
                        {ref.url || ref}
                      </a>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {/* Copy CVE ID */}
          <div className="flex gap-3">
            <button
              onClick={() => handleCopy(cve.cve_id)}
              className="flex-1 px-4 py-2 bg-cyber-border hover:bg-cyber-border/70 text-gray-300 rounded-lg transition-all flex items-center justify-center gap-2"
            >
              {copied ? <CheckCircle size={18} /> : <Copy size={18} />}
              {copied ? 'Copied!' : 'Copy CVE ID'}
            </button>
            <a
              href={`https://nvd.nist.gov/vuln/detail/${cve.cve_id}`}
              target="_blank"
              rel="noopener noreferrer"
              className="flex-1 px-4 py-2 bg-cyber-primary text-cyber-bg font-medium rounded-lg hover:bg-cyber-primary/90 transition-all flex items-center justify-center gap-2"
            >
              <ExternalLink size={18} />
              View on NVD
            </a>
          </div>
        </div>
      </div>
    </div>
  );
}

CVEDetailPanel.propTypes = {
  cve: PropTypes.shape({
    cve_id: PropTypes.string.isRequired,
    severity: PropTypes.string,
    cvss_score: PropTypes.number,
    cvss: PropTypes.number,
    epss_score: PropTypes.number,
    priority_score: PropTypes.number,
    description: PropTypes.string,
    summary: PropTypes.string,
    published: PropTypes.string,
    last_modified: PropTypes.string,
    vulnerable_products: PropTypes.arrayOf(PropTypes.string),
    references: PropTypes.arrayOf(
      PropTypes.oneOfType([
        PropTypes.string,
        PropTypes.shape({
          url: PropTypes.string
        })
      ])
    )
  }).isRequired,
  onClose: PropTypes.func.isRequired
};
