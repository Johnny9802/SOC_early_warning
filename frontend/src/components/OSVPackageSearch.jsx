'use client';

import { useState } from 'react';
import { Search, Package, Loader2, AlertTriangle, ExternalLink, Shield } from 'lucide-react';

/**
 * OSV Package Search Component
 * Allows users to search for vulnerabilities in specific packages
 */
export default function OSVPackageSearch() {
  const [ecosystem, setEcosystem] = useState('npm');
  const [packageName, setPackageName] = useState('');
  const [version, setVersion] = useState('');
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState(null);
  const [error, setError] = useState(null);

  const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3001';

  const ecosystems = [
    { value: 'npm', label: 'npm (Node.js)', icon: '📦' },
    { value: 'PyPI', label: 'PyPI (Python)', icon: '🐍' },
    { value: 'Go', label: 'Go', icon: '🔵' },
    { value: 'Maven', label: 'Maven (Java)', icon: '☕' },
    { value: 'RubyGems', label: 'RubyGems (Ruby)', icon: '💎' },
    { value: 'NuGet', label: 'NuGet (.NET)', icon: '🔷' },
    { value: 'crates.io', label: 'Crates.io (Rust)', icon: '🦀' },
    { value: 'Packagist', label: 'Packagist (PHP)', icon: '🐘' },
  ];

  const handleSearch = async (e) => {
    e.preventDefault();

    if (!packageName.trim()) {
      setError('Package name is required');
      return;
    }

    try {
      setLoading(true);
      setError(null);
      setResults(null);

      const params = new URLSearchParams({
        ecosystem,
        package: packageName.trim(),
      });

      if (version.trim()) {
        params.append('version', version.trim());
      }

      const response = await fetch(`${API_BASE_URL}/api/fleetdm/v1/osv?${params}`);
      const data = await response.json();

      if (data.success) {
        setResults(data);
      } else {
        setError(data.error || 'Failed to search OSV');
      }
    } catch (err) {
      setError(err.message || 'Network error');
    } finally {
      setLoading(false);
    }
  };

  const getSeverityColor = (severity) => {
    const sev = (severity || '').toLowerCase();
    if (sev.includes('critical')) return 'text-red-400 bg-red-500/10 border-red-500/40';
    if (sev.includes('high')) return 'text-orange-400 bg-orange-500/10 border-orange-500/40';
    if (sev.includes('moderate') || sev.includes('medium')) return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/40';
    if (sev.includes('low')) return 'text-green-400 bg-green-500/10 border-green-500/40';
    return 'text-gray-400 bg-gray-500/10 border-gray-500/40';
  };

  return (
    <div className="space-y-4">
      {/* Search Form */}
      <form onSubmit={handleSearch} className="glass p-6 rounded-lg border border-cyber-border space-y-4">
        <div className="flex items-center gap-3 mb-4">
          <div className="w-10 h-10 rounded-full bg-purple-500/10 flex items-center justify-center">
            <Package className="text-purple-400" size={20} />
          </div>
          <div>
            <h3 className="text-lg font-bold text-cyber-text">OSV Package Search</h3>
            <p className="text-sm text-gray-400">Search vulnerabilities in open-source packages</p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {/* Ecosystem Selector */}
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Ecosystem
            </label>
            <select
              value={ecosystem}
              onChange={(e) => setEcosystem(e.target.value)}
              className="w-full px-3 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:border-cyber-primary focus:ring-1 focus:ring-cyber-primary"
            >
              {ecosystems.map((eco) => (
                <option key={eco.value} value={eco.value}>
                  {eco.icon} {eco.label}
                </option>
              ))}
            </select>
          </div>

          {/* Package Name */}
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Package Name <span className="text-red-400">*</span>
            </label>
            <input
              type="text"
              value={packageName}
              onChange={(e) => setPackageName(e.target.value)}
              placeholder="e.g., lodash"
              className="w-full px-3 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text placeholder-gray-500 focus:outline-none focus:border-cyber-primary focus:ring-1 focus:ring-cyber-primary"
              required
            />
          </div>

          {/* Version (Optional) */}
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Version <span className="text-gray-500">(optional)</span>
            </label>
            <input
              type="text"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              placeholder="e.g., 4.17.19"
              className="w-full px-3 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text placeholder-gray-500 focus:outline-none focus:border-cyber-primary focus:ring-1 focus:ring-cyber-primary"
            />
          </div>
        </div>

        <button
          type="submit"
          disabled={loading}
          className="w-full flex items-center justify-center gap-2 px-4 py-3 bg-purple-500/10 hover:bg-purple-500/20 border border-purple-500/30 rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed text-purple-400 hover:text-purple-300 font-medium"
        >
          {loading ? (
            <>
              <Loader2 size={18} className="animate-spin" />
              Searching OSV.dev...
            </>
          ) : (
            <>
              <Search size={18} />
              Search Vulnerabilities
            </>
          )}
        </button>
      </form>

      {/* Error Message */}
      {error && (
        <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-lg">
          <div className="flex items-start gap-3">
            <AlertTriangle size={20} className="text-red-400 flex-shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold text-red-400">Search Failed</p>
              <p className="text-sm text-gray-300 mt-1">{error}</p>
            </div>
          </div>
        </div>
      )}

      {/* Results */}
      {results && (
        <div className="space-y-4">
          {/* Summary */}
          <div className="glass p-4 rounded-lg border border-cyber-border">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-gray-400">Search Results</p>
                <p className="text-xl font-bold text-cyber-primary">
                  {results.total} {results.total === 1 ? 'vulnerability' : 'vulnerabilities'} found
                </p>
              </div>
              <div className="text-right">
                <p className="text-sm text-gray-400">Package</p>
                <p className="text-lg font-semibold text-cyber-text">
                  {ecosystem}:{packageName}{version && `@${version}`}
                </p>
              </div>
            </div>
          </div>

          {/* No Results */}
          {results.total === 0 && (
            <div className="text-center py-12">
              <Shield size={48} className="mx-auto text-green-400 mb-3" />
              <p className="text-lg font-semibold text-green-400">No vulnerabilities found!</p>
              <p className="text-sm text-gray-400 mt-2">
                This package version appears to be secure according to OSV.dev
              </p>
            </div>
          )}

          {/* Vulnerability List */}
          {results.vulnerabilities && results.vulnerabilities.length > 0 && (
            <div className="space-y-3">
              {results.vulnerabilities.map((vuln, idx) => (
                <div
                  key={idx}
                  className="glass p-5 rounded-lg border border-cyber-border hover:border-purple-500/50 transition-colors"
                >
                  <div className="flex items-start justify-between gap-4 mb-3">
                    <div className="flex-1">
                      <h4 className="text-lg font-semibold text-cyber-primary mb-1">
                        {vuln.id}
                      </h4>
                      <p className="text-sm text-gray-300">
                        {vuln.summary || 'No summary available'}
                      </p>
                    </div>
                    {vuln.database_specific?.severity && (
                      <span className={`px-3 py-1 rounded-full text-xs font-semibold border whitespace-nowrap ${getSeverityColor(vuln.database_specific.severity)}`}>
                        {vuln.database_specific.severity.toUpperCase()}
                      </span>
                    )}
                  </div>

                  {vuln.details && (
                    <p className="text-sm text-gray-400 mb-3 line-clamp-2">
                      {vuln.details}
                    </p>
                  )}

                  <div className="flex items-center justify-between pt-3 border-t border-cyber-border">
                    <div className="flex items-center gap-4 text-xs text-gray-500">
                      {vuln.published && (
                        <span>Published: {new Date(vuln.published).toLocaleDateString()}</span>
                      )}
                      {vuln.modified && (
                        <span>Modified: {new Date(vuln.modified).toLocaleDateString()}</span>
                      )}
                    </div>
                    {vuln.references && vuln.references.length > 0 && (
                      <a
                        href={vuln.references[0].url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="flex items-center gap-1 text-xs text-cyber-primary hover:underline"
                      >
                        View Details
                        <ExternalLink size={12} />
                      </a>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
