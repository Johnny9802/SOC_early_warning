'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import {
  Flame,
  AlertTriangle,
  Shield,
  TrendingUp,
  Clock,
  Target,
  ExternalLink,
  Loader2,
  AlertCircle,
  CheckCircle,
  ArrowUp,
  ArrowDown,
  Minus,
  Filter
} from 'lucide-react';

const PRIORITY_COLORS = {
  'immediate': 'bg-red-600 text-white border-red-500 animate-pulse',
  'urgent': 'bg-red-500/20 text-red-400 border-red-500/40',
  'high': 'bg-orange-500/20 text-orange-400 border-orange-500/40',
  'medium': 'bg-yellow-500/20 text-yellow-400 border-yellow-500/40',
  'critical': 'bg-purple-500/20 text-purple-400 border-purple-500/40'
};

const SEVERITY_COLORS = {
  'critical': 'text-red-400',
  'high': 'text-orange-400',
  'medium': 'text-yellow-400',
  'low': 'text-green-400'
};

export default function CriticalCVEPanel({ devices }) {
  const [criticalCVEs, setCriticalCVEs] = useState([]);
  const [recommendations, setRecommendations] = useState([]);
  const [riskSummary, setRiskSummary] = useState(null);
  const [kevStatus, setKevStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedPriority, setSelectedPriority] = useState('all');
  const [sortBy, setSortBy] = useState('riskScore'); // riskScore, cvssScore, published

  useEffect(() => {
    loadCriticalData();
  }, []);

  const loadCriticalData = async () => {
    try {
      setLoading(true);
      setError(null);

      // Load critical priorities, risk summary, and KEV status in parallel
      const [criticalRes, summaryRes, kevRes] = await Promise.all([
        fetch('http://localhost:3001/api/cvemaps/critical-priorities'),
        fetch('http://localhost:3001/api/cvemaps/risk-summary'),
        fetch('http://localhost:3001/api/cvemaps/kev-status')
      ]);

      const criticalData = await criticalRes.json();
      const summaryData = await summaryRes.json();
      const kevData = await kevRes.json();

      if (criticalData.success) {
        setCriticalCVEs(criticalData.criticalCVEs || []);
        setRecommendations(criticalData.recommendations || []);
      }

      if (summaryData.success) {
        setRiskSummary(summaryData.summary);
      }

      if (kevData.success) {
        setKevStatus(kevData);
      }
    } catch (err) {
      setError('Failed to load critical CVE data');
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const getSortedCVEs = () => {
    let filtered = criticalCVEs;

    // Filter by priority
    if (selectedPriority !== 'all') {
      filtered = filtered.filter(cve => cve.priority === selectedPriority);
    }

    // Sort
    const sorted = [...filtered].sort((a, b) => {
      switch (sortBy) {
        case 'riskScore':
          return b.riskScore - a.riskScore;
        case 'cvssScore':
          return b.cvssScore - a.cvssScore;
        case 'published':
          return new Date(b.published) - new Date(a.published);
        default:
          return 0;
      }
    });

    return sorted;
  };

  const formatDate = (dateString) => {
    if (!dateString) return 'N/A';
    const date = new Date(dateString);
    return date.toLocaleDateString();
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center p-12">
        <Loader2 className="animate-spin text-cyber-primary" size={32} />
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-6 bg-red-500/10 border border-red-500/40 rounded-lg">
        <div className="flex items-center gap-3 text-red-400">
          <AlertCircle size={24} />
          <div>
            <p className="font-semibold">Failed to load critical CVE data</p>
            <p className="text-sm mt-1">{error}</p>
          </div>
        </div>
      </div>
    );
  }

  const sortedCVEs = getSortedCVEs();

  return (
    <div className="space-y-6">
      {/* Risk Summary Header */}
      {riskSummary && (
        <div className="glass p-6 rounded-lg border border-cyber-border">
          <div className="flex items-start justify-between mb-4">
            <div>
              <h2 className="text-2xl font-bold text-cyber-text">Risk Overview</h2>
              <p className="text-sm text-gray-400 mt-1">
                {riskSummary.overview.affectedDevices} of {riskSummary.overview.totalDevices} devices affected
              </p>
            </div>
            {riskSummary.recommendation && (
              <div className={`px-4 py-2 rounded-lg border ${
                riskSummary.recommendation.level === 'critical' ? 'bg-red-500/10 border-red-500/40 text-red-400' :
                riskSummary.recommendation.level === 'high' ? 'bg-orange-500/10 border-orange-500/40 text-orange-400' :
                riskSummary.recommendation.level === 'medium' ? 'bg-yellow-500/10 border-yellow-500/40 text-yellow-400' :
                'bg-green-500/10 border-green-500/40 text-green-400'
              }`}>
                <p className="text-sm font-semibold uppercase">{riskSummary.recommendation.level}</p>
              </div>
            )}
          </div>

          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            <div className="p-4 bg-cyber-card rounded-lg border border-cyber-border">
              <div className="flex items-center gap-2 mb-2">
                <Shield className="text-cyber-primary" size={20} />
                <p className="text-xs text-gray-400">Total Vulnerabilities</p>
              </div>
              <p className="text-2xl font-bold text-cyber-text">{riskSummary.overview.totalVulnerabilities}</p>
            </div>

            <div className="p-4 bg-red-500/10 rounded-lg border border-red-500/40">
              <div className="flex items-center gap-2 mb-2">
                <Flame className="text-red-400" size={20} />
                <p className="text-xs text-red-300">Critical</p>
              </div>
              <p className="text-2xl font-bold text-red-400">{riskSummary.breakdown.critical}</p>
            </div>

            <div className="p-4 bg-orange-500/10 rounded-lg border border-orange-500/40">
              <div className="flex items-center gap-2 mb-2">
                <AlertTriangle className="text-orange-400" size={20} />
                <p className="text-xs text-orange-300">High</p>
              </div>
              <p className="text-2xl font-bold text-orange-400">{riskSummary.breakdown.high}</p>
            </div>

            <div className="p-4 bg-purple-500/10 rounded-lg border border-purple-500/40">
              <div className="flex items-center gap-2 mb-2">
                <Target className="text-purple-400 animate-pulse" size={20} />
                <p className="text-xs text-purple-300">KEV</p>
              </div>
              <p className="text-2xl font-bold text-purple-400">{riskSummary.breakdown.kev}</p>
            </div>

            <div className="p-4 bg-cyber-card rounded-lg border border-cyber-border">
              <div className="flex items-center gap-2 mb-2">
                <TrendingUp className="text-cyber-primary" size={20} />
                <p className="text-xs text-gray-400">Avg Risk Score</p>
              </div>
              <p className="text-2xl font-bold text-cyber-primary">{riskSummary.overview.averageRiskScore}</p>
            </div>
          </div>

          {/* Recommendation Message */}
          {riskSummary.recommendation && (
            <div className="mt-4 p-4 bg-cyber-card/50 rounded-lg border border-cyber-border">
              <p className="text-sm text-gray-300 mb-3">{riskSummary.recommendation.message}</p>
              <div className="space-y-2">
                {riskSummary.recommendation.actions.map((action, idx) => (
                  <div key={idx} className="flex items-start gap-2">
                    <CheckCircle className="text-cyber-primary flex-shrink-0 mt-0.5" size={16} />
                    <p className="text-xs text-gray-400">{action}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* KEV Alert */}
      {kevStatus && kevStatus.kevCount > 0 && (
        <div className="glass p-4 rounded-lg border-2 border-purple-500 bg-purple-500/10 animate-pulse">
          <div className="flex items-center gap-3">
            <Target className="text-purple-400" size={24} />
            <div className="flex-1">
              <p className="font-bold text-purple-300">
                {kevStatus.kevCount} Known Exploited Vulnerabilities (KEV) Detected
              </p>
              <p className="text-sm text-purple-400 mt-1">
                Affecting {kevStatus.affectedDevices} devices - Immediate action required
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Filters and Sorting */}
      <div className="flex flex-wrap items-center gap-4">
        <div className="flex items-center gap-2">
          <Filter className="text-gray-400" size={18} />
          <span className="text-sm text-gray-400">Priority:</span>
          <div className="flex gap-2">
            {['all', 'immediate', 'urgent', 'high', 'medium'].map(priority => (
              <button
                key={priority}
                onClick={() => setSelectedPriority(priority)}
                className={`px-3 py-1 rounded-lg text-xs font-semibold transition-all ${
                  selectedPriority === priority
                    ? 'bg-cyber-primary text-cyber-bg'
                    : 'bg-cyber-card border border-cyber-border text-gray-400 hover:text-cyber-text'
                }`}
              >
                {priority.charAt(0).toUpperCase() + priority.slice(1)}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-2 ml-auto">
          <span className="text-sm text-gray-400">Sort by:</span>
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            className="px-3 py-1 bg-cyber-card border border-cyber-border rounded-lg text-sm text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
          >
            <option value="riskScore">Risk Score</option>
            <option value="cvssScore">CVSS Score</option>
            <option value="published">Published Date</option>
          </select>
        </div>
      </div>

      {/* Critical CVEs List */}
      <div className="space-y-3">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-lg font-bold text-cyber-text">
            Critical Vulnerabilities ({sortedCVEs.length})
          </h3>
        </div>

        {sortedCVEs.length === 0 ? (
          <div className="text-center py-12 text-gray-400">
            <Shield size={48} className="mx-auto mb-4 opacity-50" />
            <p>No critical vulnerabilities found</p>
            <p className="text-sm mt-2">Your network appears to be secure</p>
          </div>
        ) : (
          sortedCVEs.map((cve, index) => (
            <div
              key={`${cve.cveId}-${cve.deviceId}-${index}`}
              className="glass p-4 rounded-lg border border-cyber-border hover:border-cyber-primary/60 transition-all"
            >
              <div className="flex items-start gap-4">
                {/* Priority Indicator */}
                <div className="flex-shrink-0 w-12 h-12 rounded-lg bg-gradient-to-br from-red-600 to-red-900 flex items-center justify-center">
                  <p className="text-white font-bold text-lg">{cve.riskScore}</p>
                </div>

                {/* CVE Details */}
                <div className="flex-1">
                  <div className="flex flex-wrap items-center gap-2 mb-2">
                    <h4 className="font-mono text-cyber-primary font-bold">{cve.cveId}</h4>
                    <span className={`px-2 py-0.5 rounded text-xs font-semibold ${
                      PRIORITY_COLORS[cve.priority] || PRIORITY_COLORS.medium
                    }`}>
                      {cve.priority?.toUpperCase()}
                    </span>
                    <span className={`px-2 py-0.5 bg-black/40 rounded text-xs font-semibold ${
                      SEVERITY_COLORS[cve.severity] || 'text-gray-400'
                    }`}>
                      {cve.severity?.toUpperCase()}
                    </span>
                    {cve.isKev && (
                      <span className="px-2 py-0.5 bg-purple-600 text-white rounded text-xs font-bold animate-pulse">
                        KEV
                      </span>
                    )}
                    <span className="text-xs text-gray-400 font-mono">
                      CVSS: {cve.cvssScore?.toFixed(1) || 'N/A'}
                    </span>
                  </div>

                  {/* Device Info */}
                  <div className="flex items-center gap-4 text-sm mb-2">
                    <div className="flex items-center gap-1">
                      <Target className="text-gray-400" size={14} />
                      <span className="text-gray-300">{cve.deviceName}</span>
                    </div>
                    <span className="text-gray-500">•</span>
                    <span className="text-gray-400">{cve.deviceType}</span>
                    {cve.published && (
                      <>
                        <span className="text-gray-500">•</span>
                        <div className="flex items-center gap-1">
                          <Clock className="text-gray-400" size={14} />
                          <span className="text-gray-400">{formatDate(cve.published)}</span>
                        </div>
                      </>
                    )}
                  </div>

                  {/* Risk Components */}
                  <div className="flex items-center gap-4 text-xs">
                    <div>
                      <span className="text-gray-400">CVSS:</span>
                      <span className="ml-1 text-cyber-primary font-semibold">{cve.components?.cvss || 0}</span>
                    </div>
                    <div>
                      <span className="text-gray-400">KEV:</span>
                      <span className="ml-1 text-purple-400 font-semibold">{cve.components?.kev || 0}</span>
                    </div>
                    <div>
                      <span className="text-gray-400">Exposure:</span>
                      <span className="ml-1 text-orange-400 font-semibold">{cve.components?.exposure || 0}</span>
                    </div>
                    <div>
                      <span className="text-gray-400">Attack Vector:</span>
                      <span className="ml-1 text-red-400 font-semibold">{cve.components?.attackVector || 0}</span>
                    </div>
                  </div>
                </div>

                {/* Actions */}
                <div className="flex flex-col gap-2">
                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${cve.cveId}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="px-3 py-1 bg-cyber-primary/10 text-cyber-primary border border-cyber-primary/40 rounded text-xs font-semibold hover:bg-cyber-primary/20 transition-all flex items-center gap-1"
                  >
                    Details
                    <ExternalLink size={12} />
                  </a>
                </div>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Recommendations by Device */}
      {recommendations && recommendations.length > 0 && (
        <div className="glass p-6 rounded-lg border border-cyber-border">
          <h3 className="text-lg font-bold text-cyber-text mb-4 flex items-center gap-2">
            <AlertTriangle className="text-orange-400" size={20} />
            Remediation Recommendations
          </h3>

          <div className="space-y-3">
            {recommendations.map((rec, index) => (
              <div
                key={index}
                className={`p-4 rounded-lg border ${
                  rec.priority === 'immediate' ? 'bg-red-500/10 border-red-500/40' :
                  rec.priority === 'urgent' ? 'bg-orange-500/10 border-orange-500/40' :
                  rec.priority === 'high' ? 'bg-yellow-500/10 border-yellow-500/40' :
                  'bg-cyber-card border-cyber-border'
                }`}
              >
                <div className="flex items-start justify-between mb-2">
                  <div className="flex-1">
                    <div className="flex items-center gap-2 mb-1">
                      <h4 className="font-semibold text-cyber-text">{rec.deviceName}</h4>
                      <span className={`px-2 py-0.5 rounded text-xs font-bold ${
                        PRIORITY_COLORS[rec.priority] || PRIORITY_COLORS.medium
                      }`}>
                        {rec.priority?.toUpperCase()}
                      </span>
                    </div>
                    <p className="text-sm text-gray-400">{rec.deviceType}</p>
                  </div>
                  <div className="flex gap-4 text-sm">
                    <div className="text-center">
                      <p className="text-gray-400">CVEs</p>
                      <p className="text-cyber-primary font-bold">{rec.vulnerabilityCount}</p>
                    </div>
                    {rec.kevCount > 0 && (
                      <div className="text-center">
                        <p className="text-gray-400">KEV</p>
                        <p className="text-purple-400 font-bold">{rec.kevCount}</p>
                      </div>
                    )}
                  </div>
                </div>

                <div className="mt-3 pt-3 border-t border-cyber-border/50">
                  <p className="text-sm text-gray-300 font-semibold mb-2">Recommended Action:</p>
                  <p className="text-sm text-gray-400">{rec.action}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

CriticalCVEPanel.propTypes = {
  devices: PropTypes.array
};
