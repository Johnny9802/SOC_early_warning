'use client';

import { useState } from 'react';
import PropTypes from 'prop-types';
import { Sparkles, Loader2, CheckCircle2, XCircle, Package, AlertTriangle } from 'lucide-react';

/**
 * OSV Enrichment Button Component
 * Triggers CVE enrichment with OSV.dev data and displays results
 */
export default function OSVEnrichButton({ cveId, onEnrichmentComplete }) {
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3001';

  const handleEnrich = async () => {
    try {
      setLoading(true);
      setError(null);
      setResult(null);

      const response = await fetch(`${API_BASE_URL}/api/fleetdm/v1/cve/${cveId}/enrich`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
      });

      const data = await response.json();

      if (data.success) {
        setResult(data);
        if (onEnrichmentComplete) {
          onEnrichmentComplete(data);
        }
      } else {
        setError(data.error || 'Failed to enrich CVE');
      }
    } catch (err) {
      setError(err.message || 'Network error');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-3">
      {/* Enrich Button */}
      <button
        onClick={handleEnrich}
        disabled={loading}
        className="flex items-center gap-2 px-4 py-2 bg-purple-500/10 hover:bg-purple-500/20 border border-purple-500/30 rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed text-purple-400 hover:text-purple-300"
      >
        {loading ? (
          <>
            <Loader2 size={16} className="animate-spin" />
            <span className="text-sm font-medium">Enriching with OSV.dev...</span>
          </>
        ) : (
          <>
            <Sparkles size={16} />
            <span className="text-sm font-medium">Enrich with OSV.dev</span>
          </>
        )}
      </button>

      {/* Success Result */}
      {result && result.enriched && (
        <div className="p-4 bg-green-500/10 border border-green-500/30 rounded-lg">
          <div className="flex items-start gap-3">
            <CheckCircle2 size={20} className="text-green-400 flex-shrink-0 mt-0.5" />
            <div className="flex-1">
              <p className="font-semibold text-green-400 mb-2">Successfully Enriched!</p>

              {result.affectedPackages && result.affectedPackages.length > 0 && (
                <div className="space-y-2">
                  <p className="text-sm text-gray-300">
                    Found <strong>{result.affectedPackages.length}</strong> affected package(s):
                  </p>
                  <div className="flex flex-wrap gap-2">
                    {result.affectedPackages.map((pkg, idx) => (
                      <div
                        key={idx}
                        className="flex items-center gap-1 px-2 py-1 bg-purple-500/20 text-purple-300 rounded text-xs font-mono border border-purple-500/40"
                      >
                        <Package size={14} />
                        {pkg}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {result.osvIds && result.osvIds.length > 0 && (
                <div className="mt-3 pt-3 border-t border-green-500/20">
                  <p className="text-xs text-gray-400">
                    OSV IDs: <span className="text-green-400 font-mono">{result.osvIds.join(', ')}</span>
                  </p>
                </div>
              )}

              {result.ecosystems && result.ecosystems.length > 0 && (
                <div className="mt-2">
                  <p className="text-xs text-gray-400">
                    Ecosystems: <span className="text-green-400">{result.ecosystems.join(', ')}</span>
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* No Data Found */}
      {result && !result.enriched && (
        <div className="p-4 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
          <div className="flex items-start gap-3">
            <AlertTriangle size={20} className="text-yellow-400 flex-shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold text-yellow-400">No OSV Data Found</p>
              <p className="text-sm text-gray-300 mt-1">
                {result.message || 'This CVE is not tracked in OSV.dev database (focuses on open-source packages)'}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Error */}
      {error && (
        <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-lg">
          <div className="flex items-start gap-3">
            <XCircle size={20} className="text-red-400 flex-shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold text-red-400">Enrichment Failed</p>
              <p className="text-sm text-gray-300 mt-1">{error}</p>
            </div>
          </div>
        </div>
      )}

      {/* Info */}
      {!result && !loading && !error && (
        <div className="p-3 bg-blue-500/10 border border-blue-500/30 rounded-lg">
          <p className="text-xs text-gray-300">
            <strong className="text-blue-400">OSV.dev enrichment</strong> adds package-level vulnerability data
            (npm, PyPI, Maven, etc.) for open-source dependencies.
          </p>
        </div>
      )}
    </div>
  );
}

OSVEnrichButton.propTypes = {
  cveId: PropTypes.string.isRequired,
  onEnrichmentComplete: PropTypes.func
};
