'use client';

import { useState, useEffect, useMemo } from 'react';
import PropTypes from 'prop-types';
import {
  Shield, AlertTriangle, Clock, ExternalLink, Search, Filter,
  RefreshCw, Calendar, Skull, CheckCircle, XCircle, ChevronDown,
  ChevronUp, Download, Copy, TrendingUp, Database, Activity
} from 'lucide-react';
import {
  getKEVCatalog,
  getKEVStats,
  getKEVVendors,
  syncKEVCatalog,
  crossReferenceKEV
} from '../services/api';
import EnhancedCrossReferencePanel from './EnhancedCrossReferencePanel';

// Stats Card Component
function StatsCard({ title, value, icon: Icon, color, subtitle, trend }) {
  return (
    <div className="glass p-6 rounded-lg border border-cyber-border hover:border-cyber-primary/50 transition-all">
      <div className="flex items-start justify-between mb-3">
        <div>
          <p className="text-sm text-gray-400 mb-1">{title}</p>
          <p className={`text-3xl font-bold ${color}`}>{value}</p>
          {subtitle && (
            <p className="text-xs text-gray-400 mt-1">{subtitle}</p>
          )}
        </div>
        <div className={`p-3 rounded-lg ${color.replace('text-', 'bg-')}/10`}>
          <Icon size={24} className={color} />
        </div>
      </div>
      {trend && (
        <div className="flex items-center gap-1 text-xs text-gray-400">
          <TrendingUp size={12} />
          <span>{trend}</span>
        </div>
      )}
    </div>
  );
}

// Due Date Badge Component
function DueDateBadge({ dueDate }) {
  if (!dueDate) return null;

  const now = new Date();
  const due = new Date(dueDate);
  const diffMs = due - now;
  const isOverdue = diffMs < 0;
  const days = Math.abs(Math.ceil(diffMs / (1000 * 60 * 60 * 24)));

  if (isOverdue) {
    return (
      <div className="flex items-center gap-2 px-3 py-1 bg-red-500/10 border border-red-500/40 rounded-lg">
        <AlertTriangle className="text-red-500" size={14} />
        <span className="text-red-400 text-xs font-semibold">
          OVERDUE {days}d
        </span>
      </div>
    );
  }

  const urgencyClass = days <= 7
    ? 'bg-red-500/10 border-red-500/40 text-red-400'
    : days <= 14
    ? 'bg-orange-500/10 border-orange-500/40 text-orange-400'
    : 'bg-green-500/10 border-green-500/40 text-green-400';

  return (
    <div className={`flex items-center gap-2 px-3 py-1 border rounded-lg ${urgencyClass}`}>
      <Clock size={14} />
      <span className="text-xs font-semibold">{days}d left</span>
    </div>
  );
}

// KEV Table Row Component
function KEVTableRow({ kev, onClick }) {
  const isOverdue = kev.due_date && new Date(kev.due_date) < new Date();

  return (
    <tr
      onClick={onClick}
      className={`border-b border-cyber-border hover:bg-cyber-card/50 cursor-pointer transition-colors ${
        isOverdue ? 'bg-red-500/5 border-l-4 border-l-red-500' : ''
      }`}
    >
      <td className="px-4 py-3">
        <div className="font-mono text-cyber-primary font-semibold">
          {kev.cve_id}
        </div>
        {kev.known_ransomware_campaign_use && (
          <div className="flex items-center gap-1 mt-1">
            <Skull size={12} className="text-purple-400" />
            <span className="text-[10px] text-purple-400 font-semibold">RANSOMWARE</span>
          </div>
        )}
      </td>
      <td className="px-4 py-3">
        <div className="text-sm text-gray-300">{kev.vendor_project}</div>
        <div className="text-xs text-gray-400">{kev.product}</div>
      </td>
      <td className="px-4 py-3">
        <div className="text-sm text-gray-300 line-clamp-2">
          {kev.vulnerability_name}
        </div>
      </td>
      <td className="px-4 py-3">
        <div className="text-xs text-gray-400">
          {new Date(kev.date_added).toLocaleDateString()}
        </div>
      </td>
      <td className="px-4 py-3">
        <DueDateBadge dueDate={kev.due_date} />
      </td>
      <td className="px-4 py-3">
        <button className="text-cyber-primary hover:text-cyber-primary/80 transition-colors">
          <ExternalLink size={16} />
        </button>
      </td>
    </tr>
  );
}

// KEV Detail Modal Component
function KEVDetailModal({ kev, onClose }) {
  const [crossRefLoading, setCrossRefLoading] = useState(false);
  const [crossRefResult, setCrossRefResult] = useState(null);
  const [showCrossRefPanel, setShowCrossRefPanel] = useState(false);

  const handleCrossReference = async () => {
    setCrossRefLoading(true);
    try {
      const result = await crossReferenceKEV(kev.cve_id);
      if (result.success) {
        setCrossRefResult(result);
        setShowCrossRefPanel(true);
      }
    } catch (error) {
      console.error('Cross-reference failed:', error);
    } finally {
      setCrossRefLoading(false);
    }
  };

  const copyToClipboard = (text) => {
    navigator.clipboard.writeText(text);
  };

  return (
    <div className="fixed inset-0 bg-black/50 backdrop-blur-sm z-50 flex items-center justify-center p-4">
      <div className="bg-cyber-card border border-cyber-border rounded-lg max-w-4xl w-full max-h-[90vh] overflow-y-auto">
        {/* Header */}
        <div className="sticky top-0 bg-cyber-card border-b border-cyber-border p-6 flex items-start justify-between">
          <div className="flex-1">
            <div className="flex items-center gap-3">
              <h2 className="text-2xl font-bold text-cyber-primary">{kev.cve_id}</h2>
              <button
                onClick={() => copyToClipboard(kev.cve_id)}
                className="p-2 hover:bg-cyber-border rounded-lg transition-colors"
                title="Copy CVE ID"
              >
                <Copy size={16} className="text-gray-400" />
              </button>
            </div>
            <p className="text-gray-300 mt-2">{kev.vulnerability_name}</p>
          </div>
          <button
            onClick={onClose}
            className="p-2 hover:bg-cyber-border rounded-lg transition-colors"
          >
            <XCircle size={24} className="text-gray-400" />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 space-y-6">
          {/* Required Action */}
          <div className="glass p-6 rounded-lg border-2 border-cyber-primary/40 bg-cyber-primary/5">
            <div className="flex items-start gap-3">
              <AlertTriangle className="text-cyber-primary flex-shrink-0 mt-1" size={24} />
              <div>
                <h3 className="text-lg font-bold text-cyber-text mb-2">
                  Required Action (CISA Directive)
                </h3>
                <p className="text-gray-300 leading-relaxed">{kev.required_action}</p>
              </div>
            </div>
            <div className="mt-4 pt-4 border-t border-cyber-border">
              <p className="text-xs text-gray-400">
                <span className="font-semibold">BOD 22-01:</span> Federal agencies must
                remediate vulnerabilities by the specified due date.
              </p>
            </div>
          </div>

          {/* Metadata Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Date Added */}
            <div className="glass p-4 rounded-lg">
              <div className="flex items-center gap-2 mb-2">
                <Calendar size={16} className="text-cyber-primary" />
                <h4 className="text-sm font-semibold text-gray-400">Date Added to KEV</h4>
              </div>
              <p className="text-lg font-bold text-cyber-text">
                {new Date(kev.date_added).toLocaleDateString('en-US', {
                  year: 'numeric',
                  month: 'long',
                  day: 'numeric'
                })}
              </p>
            </div>

            {/* Due Date */}
            <div className="glass p-4 rounded-lg">
              <div className="flex items-center gap-2 mb-2">
                <Clock size={16} className="text-orange-400" />
                <h4 className="text-sm font-semibold text-gray-400">Remediation Due Date</h4>
              </div>
              {kev.due_date ? (
                <div className="flex items-center gap-2">
                  <p className="text-lg font-bold text-cyber-text">
                    {new Date(kev.due_date).toLocaleDateString('en-US', {
                      year: 'numeric',
                      month: 'long',
                      day: 'numeric'
                    })}
                  </p>
                  <DueDateBadge dueDate={kev.due_date} />
                </div>
              ) : (
                <p className="text-gray-400">No due date specified</p>
              )}
            </div>

            {/* Vendor */}
            <div className="glass p-4 rounded-lg">
              <h4 className="text-sm font-semibold text-gray-400 mb-2">Vendor</h4>
              <p className="text-lg font-bold text-cyber-text">{kev.vendor_project}</p>
            </div>

            {/* Product */}
            <div className="glass p-4 rounded-lg">
              <h4 className="text-sm font-semibold text-gray-400 mb-2">Product</h4>
              <p className="text-lg font-bold text-cyber-text">{kev.product}</p>
            </div>
          </div>

          {/* Ransomware Flag */}
          {kev.known_ransomware_campaign_use && (
            <div className="glass p-4 rounded-lg border border-purple-500/40 bg-purple-500/5">
              <div className="flex items-center gap-3">
                <Skull size={24} className="text-purple-400" />
                <div>
                  <h4 className="font-semibold text-purple-400">Known Ransomware Campaign</h4>
                  <p className="text-sm text-gray-300 mt-1">
                    This vulnerability is known to be used in ransomware campaigns
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* Description */}
          {kev.short_description && (
            <div className="glass p-4 rounded-lg">
              <h4 className="text-sm font-semibold text-gray-400 mb-2">Description</h4>
              <p className="text-gray-300">{kev.short_description}</p>
            </div>
          )}

          {/* External Links */}
          <div className="glass p-4 rounded-lg">
            <h4 className="text-sm font-semibold text-gray-400 mb-3">Official Sources</h4>
            <div className="flex flex-wrap gap-2">
              <a
                href={`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${kev.cve_id}`}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-2 px-4 py-2 bg-cyber-primary/10 border border-cyber-primary/40 text-cyber-primary rounded-lg hover:bg-cyber-primary/20 transition-colors"
              >
                <Shield size={16} />
                <span>CISA KEV</span>
                <ExternalLink size={14} />
              </a>
              <a
                href={`https://nvd.nist.gov/vuln/detail/${kev.cve_id}`}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-2 px-4 py-2 bg-blue-500/10 border border-blue-500/40 text-blue-400 rounded-lg hover:bg-blue-500/20 transition-colors"
              >
                <Database size={16} />
                <span>NVD</span>
                <ExternalLink size={14} />
              </a>
              <a
                href={`https://cve.mitre.org/cgi-bin/cvename.cgi?name=${kev.cve_id}`}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-2 px-4 py-2 bg-green-500/10 border border-green-500/40 text-green-400 rounded-lg hover:bg-green-500/20 transition-colors"
              >
                <Activity size={16} />
                <span>MITRE</span>
                <ExternalLink size={14} />
              </a>
            </div>
          </div>

          {/* Cross-Reference Section */}
          <div className="glass p-6 rounded-lg border border-cyber-border">
            <h4 className="text-lg font-semibold text-cyber-text mb-3 flex items-center gap-2">
              <Activity size={20} className="text-cyber-primary" />
              Threat Intelligence Analysis
            </h4>
            <p className="text-sm text-gray-400 mb-4">
              Get comprehensive threat intelligence including APT groups, malware, and risk assessment
            </p>

            <button
              onClick={handleCrossReference}
              disabled={crossRefLoading}
              className="flex items-center gap-2 px-6 py-3 bg-cyber-primary text-cyber-bg rounded-lg hover:bg-cyber-primary/80 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
            >
              <Search size={18} />
              <span>{crossRefLoading ? 'Analyzing...' : 'Run Analysis'}</span>
            </button>

            {crossRefResult && !showCrossRefPanel && (
              <div className="mt-4 p-4 bg-cyber-primary/10 border border-cyber-primary/40 rounded-lg">
                <p className="text-sm text-cyber-primary">
                  ✓ Analysis complete - Click "Run Analysis" again to view full report
                </p>
              </div>
            )}
          </div>
        </div>

        {/* Enhanced Cross-Reference Panel */}
        {showCrossRefPanel && crossRefResult && (
          <EnhancedCrossReferencePanel
            result={crossRefResult}
            onClose={() => setShowCrossRefPanel(false)}
          />
        )}
      </div>
    </div>
  );
}

// Main Component
export default function RealTimeThreatTab() {
  // Data state
  const [kevs, setKevs] = useState([]);
  const [stats, setStats] = useState(null);
  const [vendors, setVendors] = useState([]);

  // UI state
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [syncing, setSyncing] = useState(false);

  // Filter state
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedVendor, setSelectedVendor] = useState('');
  const [showRansomwareOnly, setShowRansomwareOnly] = useState(false);
  const [showOverdueOnly, setShowOverdueOnly] = useState(false);
  const [showFilters, setShowFilters] = useState(false);

  // Modal state
  const [selectedKEV, setSelectedKEV] = useState(null);

  // Pagination
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize] = useState(50);

  // Load initial data
  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    try {
      setLoading(true);
      setError(null);

      const [catalogRes, statsRes, vendorsRes] = await Promise.all([
        getKEVCatalog({ limit: 1000, sortBy: 'date_added', order: 'desc' }),
        getKEVStats(),
        getKEVVendors()
      ]);

      if (catalogRes.success) {
        setKevs(catalogRes.data || []);
      }

      if (statsRes.success) {
        setStats(statsRes.data);
      }

      if (vendorsRes.success) {
        setVendors(vendorsRes.data || []);
      }
    } catch (err) {
      setError(err.message || 'Failed to load KEV data');
    } finally {
      setLoading(false);
    }
  };

  const handleSync = async () => {
    try {
      setSyncing(true);
      await syncKEVCatalog();
      await loadData();
    } catch (err) {
      console.error('Sync failed:', err);
    } finally {
      setSyncing(false);
    }
  };

  // Filter and sort KEVs
  const filteredKevs = useMemo(() => {
    return kevs.filter(kev => {
      // Search filter
      if (searchTerm) {
        const search = searchTerm.toLowerCase();
        if (!kev.cve_id.toLowerCase().includes(search) &&
            !kev.vulnerability_name.toLowerCase().includes(search) &&
            !kev.vendor_project.toLowerCase().includes(search) &&
            !kev.product.toLowerCase().includes(search)) {
          return false;
        }
      }

      // Vendor filter
      if (selectedVendor && !kev.vendor_project.includes(selectedVendor)) {
        return false;
      }

      // Ransomware filter
      if (showRansomwareOnly && !kev.known_ransomware_campaign_use) {
        return false;
      }

      // Overdue filter
      if (showOverdueOnly) {
        const now = new Date();
        const due = new Date(kev.due_date);
        if (due >= now) return false;
      }

      return true;
    });
  }, [kevs, searchTerm, selectedVendor, showRansomwareOnly, showOverdueOnly]);

  // Paginate
  const paginatedKevs = useMemo(() => {
    const startIndex = (currentPage - 1) * pageSize;
    return filteredKevs.slice(startIndex, startIndex + pageSize);
  }, [filteredKevs, currentPage, pageSize]);

  const totalPages = Math.ceil(filteredKevs.length / pageSize);

  // Calculate derived stats
  const derivedStats = useMemo(() => {
    const now = new Date();
    return {
      total: filteredKevs.length,
      critical: filteredKevs.filter(k => {
        const dueDate = new Date(k.due_date);
        const daysToDue = Math.ceil((dueDate - now) / (1000 * 60 * 60 * 24));
        return daysToDue <= 14 && daysToDue > 0;
      }).length,
      overdue: filteredKevs.filter(k => new Date(k.due_date) < now).length,
      ransomware: filteredKevs.filter(k => k.known_ransomware_campaign_use).length,
      thisWeek: filteredKevs.filter(k => {
        const added = new Date(k.date_added);
        const daysAgo = Math.ceil((now - added) / (1000 * 60 * 60 * 24));
        return daysAgo <= 7;
      }).length
    };
  }, [filteredKevs]);

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[600px]">
        <div className="text-center">
          <RefreshCw className="animate-spin text-cyber-primary mx-auto mb-4" size={48} />
          <p className="text-gray-400">Loading CISA KEV Catalog...</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex items-center justify-center min-h-[600px]">
        <div className="text-center">
          <AlertTriangle className="text-red-500 mx-auto mb-4" size={48} />
          <p className="text-red-400 mb-4">{error}</p>
          <button
            onClick={loadData}
            className="px-6 py-3 bg-cyber-primary text-cyber-bg rounded-lg hover:bg-cyber-primary/80 transition-colors"
          >
            Retry
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-3xl font-bold text-cyber-text mb-2 glow-text">
            Real-Time Threats - CISA KEV
          </h1>
          <p className="text-gray-400">
            Known Exploited Vulnerabilities actively exploited in the wild
          </p>
        </div>
        <button
          onClick={handleSync}
          disabled={syncing}
          className="flex items-center gap-2 px-4 py-2 bg-cyber-primary/10 border border-cyber-primary/40 text-cyber-primary rounded-lg hover:bg-cyber-primary/20 transition-colors disabled:opacity-50"
        >
          <RefreshCw size={18} className={syncing ? 'animate-spin' : ''} />
          <span>{syncing ? 'Syncing...' : 'Sync Now'}</span>
        </button>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
        <StatsCard
          title="Total KEVs"
          value={derivedStats.total}
          icon={Shield}
          color="text-cyber-primary"
          subtitle="In catalog"
        />
        <StatsCard
          title="Critical"
          value={derivedStats.critical}
          icon={AlertTriangle}
          color="text-orange-400"
          subtitle="Due within 14 days"
        />
        <StatsCard
          title="Overdue"
          value={derivedStats.overdue}
          icon={Clock}
          color="text-red-400"
          subtitle="Past due date"
        />
        <StatsCard
          title="Ransomware"
          value={derivedStats.ransomware}
          icon={Skull}
          color="text-purple-400"
          subtitle="Used in campaigns"
        />
        <StatsCard
          title="This Week"
          value={derivedStats.thisWeek}
          icon={TrendingUp}
          color="text-green-400"
          subtitle="Recently added"
        />
      </div>

      {/* Quick Filters */}
      <div className="glass p-4 rounded-lg border border-cyber-border">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-lg font-semibold text-cyber-text">Filters & Search</h3>
          <button
            onClick={() => setShowFilters(!showFilters)}
            className="flex items-center gap-2 text-cyber-primary hover:text-cyber-primary/80 transition-colors"
          >
            <Filter size={18} />
            <span>{showFilters ? 'Hide' : 'Show'} Filters</span>
            {showFilters ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
          </button>
        </div>

        <div className="flex flex-wrap gap-3 mb-4">
          {/* Search */}
          <div className="flex-1 min-w-[300px]">
            <div className="relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" size={18} />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search CVE ID, vendor, product..."
                className="w-full pl-10 pr-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text placeholder-gray-400 focus:outline-none focus:border-cyber-primary"
              />
            </div>
          </div>

          {/* Quick Filter Buttons */}
          <button
            onClick={() => setShowRansomwareOnly(!showRansomwareOnly)}
            className={`px-4 py-2 rounded-lg border transition-colors ${
              showRansomwareOnly
                ? 'bg-purple-500/20 border-purple-500/40 text-purple-400'
                : 'bg-cyber-card border-cyber-border text-gray-400 hover:border-purple-500/40'
            }`}
          >
            Ransomware Only
          </button>

          <button
            onClick={() => setShowOverdueOnly(!showOverdueOnly)}
            className={`px-4 py-2 rounded-lg border transition-colors ${
              showOverdueOnly
                ? 'bg-red-500/20 border-red-500/40 text-red-400'
                : 'bg-cyber-card border-cyber-border text-gray-400 hover:border-red-500/40'
            }`}
          >
            Overdue Only
          </button>

          {(searchTerm || selectedVendor || showRansomwareOnly || showOverdueOnly) && (
            <button
              onClick={() => {
                setSearchTerm('');
                setSelectedVendor('');
                setShowRansomwareOnly(false);
                setShowOverdueOnly(false);
              }}
              className="px-4 py-2 bg-red-500/10 border border-red-500/40 text-red-400 rounded-lg hover:bg-red-500/20 transition-colors"
            >
              Clear All
            </button>
          )}
        </div>

        {/* Advanced Filters */}
        {showFilters && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-4 border-t border-cyber-border">
            <div>
              <label className="block text-sm text-gray-400 mb-2">Vendor</label>
              <select
                value={selectedVendor}
                onChange={(e) => setSelectedVendor(e.target.value)}
                className="w-full px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:border-cyber-primary"
              >
                <option value="">All Vendors</option>
                {vendors.map(vendor => (
                  <option key={vendor} value={vendor}>{vendor}</option>
                ))}
              </select>
            </div>
          </div>
        )}
      </div>

      {/* Results Table */}
      <div className="glass rounded-lg border border-cyber-border overflow-hidden">
        <div className="p-4 border-b border-cyber-border">
          <h3 className="text-lg font-semibold text-cyber-text">
            KEV Catalog ({filteredKevs.length} entries)
          </h3>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full">
            <thead className="bg-cyber-card/50">
              <tr>
                <th className="px-4 py-3 text-left text-xs font-semibold text-gray-400 uppercase">CVE ID</th>
                <th className="px-4 py-3 text-left text-xs font-semibold text-gray-400 uppercase">Vendor/Product</th>
                <th className="px-4 py-3 text-left text-xs font-semibold text-gray-400 uppercase">Vulnerability</th>
                <th className="px-4 py-3 text-left text-xs font-semibold text-gray-400 uppercase">Added</th>
                <th className="px-4 py-3 text-left text-xs font-semibold text-gray-400 uppercase">Due Date</th>
                <th className="px-4 py-3 text-left text-xs font-semibold text-gray-400 uppercase">Actions</th>
              </tr>
            </thead>
            <tbody>
              {paginatedKevs.map(kev => (
                <KEVTableRow
                  key={kev.cve_id}
                  kev={kev}
                  onClick={() => setSelectedKEV(kev)}
                />
              ))}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {totalPages > 1 && (
          <div className="p-4 border-t border-cyber-border flex items-center justify-between">
            <p className="text-sm text-gray-400">
              Showing {(currentPage - 1) * pageSize + 1}-{Math.min(currentPage * pageSize, filteredKevs.length)} of {filteredKevs.length}
            </p>
            <div className="flex gap-2">
              <button
                onClick={() => setCurrentPage(p => Math.max(1, p - 1))}
                disabled={currentPage === 1}
                className="px-4 py-2 bg-cyber-card border border-cyber-border text-gray-400 rounded-lg hover:border-cyber-primary disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
              >
                Previous
              </button>
              <span className="px-4 py-2 bg-cyber-primary/10 border border-cyber-primary/40 text-cyber-primary rounded-lg">
                Page {currentPage} of {totalPages}
              </span>
              <button
                onClick={() => setCurrentPage(p => Math.min(totalPages, p + 1))}
                disabled={currentPage === totalPages}
                className="px-4 py-2 bg-cyber-card border border-cyber-border text-gray-400 rounded-lg hover:border-cyber-primary disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Detail Modal */}
      {selectedKEV && (
        <KEVDetailModal
          kev={selectedKEV}
          onClose={() => setSelectedKEV(null)}
        />
      )}
    </div>
  );
}

// RealTimeThreatTab doesn't receive any props - it's a standalone component

StatsCard.propTypes = {
  title: PropTypes.string.isRequired,
  value: PropTypes.oneOfType([PropTypes.string, PropTypes.number]).isRequired,
  icon: PropTypes.elementType.isRequired,
  color: PropTypes.string.isRequired,
  subtitle: PropTypes.string,
  trend: PropTypes.shape({
    value: PropTypes.oneOfType([PropTypes.string, PropTypes.number]),
    direction: PropTypes.oneOf(['up', 'down'])
  })
};
