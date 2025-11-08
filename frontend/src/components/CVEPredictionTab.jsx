'use client';

import { useState, useEffect, useMemo } from 'react';
import PropTypes from 'prop-types';

// API Base URL from environment variable
const API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3001';
import {
  Shield,
  Target,
  TrendingUp,
  AlertTriangle,
  Activity,
  Settings,
  Info,
  Download,
  RefreshCcw,
  Users,
  Zap,
  BarChart3,
  PieChart,
  Flame,
  CheckCircle2,
  XCircle,
  Loader2,
  ChevronDown,
  ExternalLink,
  Brain
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  Legend,
  PieChart as RechartsPieChart,
  Pie,
  Cell
} from 'recharts';
import CustomTooltip from './Tooltip';
import CopyButton from './CopyButton';
import EPSSPlusCalculator from './EPSSPlusCalculator';
import SafeScoreCalculator from './SafeScoreCalculator';
import BasicRiskCalculator from './BasicRiskCalculator';

const PRIORITY_COLORS = {
  P1: '#dc2626', // red-600
  P2: '#f97316', // orange-500
  P3: '#eab308', // yellow-500
  P4: '#22c55e'  // green-500
};

const CVEPredictionTab = () => {
  const [loading, setLoading] = useState(false);
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedOrg, setSelectedOrg] = useState(1);
  const [organizations, setOrganizations] = useState([]);
  const [scores, setScores] = useState([]);
  const [selectedCVE, setSelectedCVE] = useState(null);
  const [showConfig, setShowConfig] = useState(false);
  const [error, setError] = useState(null);
  const [stats, setStats] = useState({
    total: 0,
    p1: 0,
    p2: 0,
    p3: 0,
    p4: 0
  });
  const [customConfig, setCustomConfig] = useState(null);
  const [calculationType, setCalculationType] = useState('advanced'); // 'advanced', 'standard', 'basic'

  // Load organizations on mount
  useEffect(() => {
    loadOrganizations();
  }, []);

  const loadOrganizations = async () => {
    try {
      // Use API wrapper with CSRF support
      const api = (await import('../services/apiWrapper')).default;
      const response = await api.get('/epss-plus/orgs');

      if (response.data.success) {
        setOrganizations(response.data.orgs || []);
        if (response.data.orgs.length > 0) {
          setSelectedOrg(response.data.orgs[0].id);
        }
      }
    } catch (error) {
      console.error('Error loading organizations:', error);
      setError('Failed to load organizations');
    }
  };

  const getTopCriticalCVEs = async (limit = 50) => {
    try {
      // Use API wrapper with CSRF support
      const api = (await import('../services/apiWrapper')).default;
      const response = await api.get('/epss-plus/top-cves', {
        params: { limit, min_cvss: 7.0 }
      });

      if (response.data.success && response.data.cves && response.data.cves.length > 0) {
        return response.data.cves;
      }

      return [];
    } catch (error) {
      console.error('Error fetching critical CVEs:', error);
      return [];
    }
  };

  const scoreCVEs = async () => {
    setLoading(true);
    setError(null);

    try {
      // Get CVE IDs from search or top critical CVEs
      let cveIds = [];

      if (searchTerm.trim()) {
        // Single CVE search
        cveIds = [searchTerm.trim().toUpperCase()];
      } else {
        // Get top 50 critical CVEs
        cveIds = await getTopCriticalCVEs(50);

        if (cveIds.length === 0) {
          setError('No CVEs found in database. Please import CVEs first.');
          setLoading(false);
          return;
        }
      }

      const requestBody = {
        cve_ids: cveIds,
        org_id: selectedOrg,
        calculation_type: calculationType // Add calculation type to request
      };

      // Add custom config if set
      if (customConfig) {
        requestBody.custom_weights = customConfig;
      }

      // Import api at top of function to use CSRF-enabled wrapper
      const api = (await import('../services/apiWrapper')).default;

      const response = await api.post('/epss-plus/score', requestBody);

      if (!response.data.success) {
        throw new Error(response.data.error || 'Failed to score CVEs');
      }

      setScores(response.data.scores || []);
      setStats(response.data.stats || { total: 0, p1: 0, p2: 0, p3: 0, p4: 0 });

    } catch (error) {
      console.error('Error scoring CVEs:', error);
      setError(error.message || 'Failed to calculate scores. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const viewDetails = async (cveId) => {
    setLoading(true);
    try {
      const api = (await import('../services/apiWrapper')).default;
      const response = await api.get(`/epss-plus/score/${cveId}`, {
        params: { org_id: selectedOrg }
      });

      if (response.data.success) {
        setSelectedCVE(response.data.score);
      } else {
        setError('Failed to load CVE details');
      }
    } catch (error) {
      console.error('Error loading CVE details:', error);
      setError('Failed to load CVE details');
    } finally {
      setLoading(false);
    }
  };

  // Check if any scores have meaningful actor pressure data
  const hasActorPressure = useMemo(() => {
    if (calculationType !== 'advanced') return false;
    return scores.some(s => s.actor_pressure_score && s.actor_pressure_score > 0.01);
  }, [scores, calculationType]);

  const exportResults = () => {
    const headers = ['CVE ID', 'Base Score', 'Final Score', 'Priority', 'Cached'];
    if (hasActorPressure) {
      headers.splice(2, 0, 'Actor Pressure');
    }

    const csv = [
      headers,
      ...scores.map(s => {
        const row = [
          s.cve_id,
          s.epss_plus_base_score || s.base_score || 'N/A',
          hasActorPressure ? (s.actor_pressure_score ? s.actor_pressure_score.toFixed(3) : 'N/A') : null,
          s.final_score || 'N/A',
          s.priority_bucket || 'N/A',
          s.cached ? 'Yes' : 'No'
        ].filter(v => v !== null);
        return row;
      })
    ].map(row => row.join(',')).join('\n');

    const blob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cve-scores-${calculationType}-${new Date().toISOString().split('T')[0]}.csv`;
    a.click();
  };

  // Prepare chart data
  const priorityChartData = useMemo(() => [
    { name: 'P1 Critical', value: stats.p1, color: PRIORITY_COLORS.P1 },
    { name: 'P2 High', value: stats.p2, color: PRIORITY_COLORS.P2 },
    { name: 'P3 Medium', value: stats.p3, color: PRIORITY_COLORS.P3 },
    { name: 'P4 Low', value: stats.p4, color: PRIORITY_COLORS.P4 }
  ].filter(d => d.value > 0), [stats]);

  const topScoresData = useMemo(() => {
    return scores
      .filter(s => s.final_score !== null && !s.error)
      .sort((a, b) => b.final_score - a.final_score)
      .slice(0, 10);
  }, [scores]);

  const selectedOrgData = useMemo(() => {
    return organizations.find(org => org.id === selectedOrg);
  }, [organizations, selectedOrg]);

  return (
    <div className="min-h-screen bg-[#0a0e27] text-gray-100 p-6">
      {/* Header */}
      <div className="mb-8">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center space-x-3">
            <div className="p-3 bg-gradient-to-br from-cyan-500 to-blue-600 rounded-xl">
              <Target className="w-8 h-8 text-white" />
            </div>
            <div>
              <h1 className="text-3xl font-bold bg-gradient-to-r from-cyan-400 to-blue-500 bg-clip-text text-transparent">
                CVE Prediction (EPSS-Plus)
              </h1>
              <p className="text-gray-400 text-sm mt-1">
                Intelligence-driven vulnerability prioritization with Bayesian scoring
              </p>
            </div>
          </div>

          <div className="flex items-center space-x-3">
            {scores.length > 0 && (
              <button
                onClick={exportResults}
                className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 rounded-lg flex items-center space-x-2 transition-colors"
              >
                <Download className="w-4 h-4" />
                <span>Export CSV</span>
              </button>
            )}
          </div>
        </div>

        {/* Info Banner */}
        <div className="bg-blue-500/10 border border-blue-500/30 rounded-lg p-4 flex items-start space-x-3">
          <Info className="w-5 h-5 text-blue-400 flex-shrink-0 mt-0.5" />
          <div className="text-sm text-blue-300">
            {calculationType === 'advanced' && (
              <>
                <strong>Advanced EPSS-Plus:</strong> Combines EPSS probability with real-world signals
                (KEV, Metasploit, PoC), CVSS metrics, EPSS trends, and threat actor intelligence to provide
                accurate risk prioritization. Scores range from 0-100 with priority buckets P1 (Critical) through P4 (Low).
              </>
            )}
            {calculationType === 'standard' && (
              <>
                <strong>Standard EPSS:</strong> Uses base EPSS probability scores directly from FIRST.org
                to assess exploitation likelihood. Simpler calculation without additional intelligence signals.
              </>
            )}
            {calculationType === 'safe' && (
              <>
                <strong>Safe Score:</strong> Weighted formula using only guaranteed CVE data fields present in every record.
                Formula: Score = 100 × (0.50·EPSS + 0.20·CVSS/10 + 0.15·AgeNormalized + 0.10·KEV + 0.05·SeverityWeight).
                Provides reliable scoring even when optional fields are missing.
              </>
            )}
            {calculationType === 'basic' && (
              <>
                <strong>Basic Risk Score:</strong> Simple calculation using CVSS severity scores and KEV status.
                Best for quick triage when detailed threat intelligence is not available.
              </>
            )}
          </div>
        </div>
      </div>

      {/* Calculation Type Selector */}
      <div className="mb-6">
        <div className="flex items-center justify-between mb-3">
          <label className="block text-sm font-medium text-gray-400">
            Calculation Method
          </label>
          <div className="relative group">
            <Info className="w-5 h-5 text-gray-400 hover:text-cyan-400 cursor-help transition-colors" />
            <div className="absolute right-0 top-full mt-2 w-96 bg-gray-900 border border-cyan-500/30 rounded-lg p-4 shadow-xl opacity-0 invisible group-hover:opacity-100 group-hover:visible transition-all z-50">
              <h4 className="font-semibold text-cyan-400 mb-2">Calculation Types Explained</h4>
              <div className="space-y-3 text-xs text-gray-300">
                <div>
                  <strong className="text-cyan-300">Advanced EPSS-Plus:</strong> Bayesian model combining EPSS + KEV + Metasploit + PoC + CVSS + Trends + Actor Intelligence
                </div>
                <div>
                  <strong className="text-blue-300">Standard EPSS:</strong> Base EPSS scores from FIRST.org (exploitation probability only)
                </div>
                <div>
                  <strong className="text-purple-300">Safe Score:</strong> Weighted formula using guaranteed CVE data: Score = 100 × (0.50·EPSS + 0.20·CVSS + 0.15·PublishedAge + 0.10·KEV + 0.05·Severity)
                </div>
                <div>
                  <strong className="text-green-300">Basic Risk:</strong> Simple CVSS × 10 with 1.5× KEV multiplier
                </div>
              </div>
            </div>
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          <button
            onClick={() => setCalculationType('advanced')}
            className={`p-4 rounded-xl border-2 transition-all text-left ${
              calculationType === 'advanced'
                ? 'border-cyan-500 bg-cyan-500/10'
                : 'border-gray-700 bg-gray-900/50 hover:border-gray-600'
            }`}
          >
            <div className="flex items-center space-x-3 mb-2">
              <Brain className={`w-5 h-5 ${calculationType === 'advanced' ? 'text-cyan-400' : 'text-gray-400'}`} />
              <span className={`font-semibold ${calculationType === 'advanced' ? 'text-cyan-400' : 'text-gray-300'}`}>
                Advanced EPSS-Plus
              </span>
            </div>
            <p className="text-xs text-gray-400">
              Full Bayesian scoring with threat intelligence, CVSS metrics, trends, and actor pressure
            </p>
          </button>

          <button
            onClick={() => setCalculationType('standard')}
            className={`p-4 rounded-xl border-2 transition-all text-left ${
              calculationType === 'standard'
                ? 'border-cyan-500 bg-cyan-500/10'
                : 'border-gray-700 bg-gray-900/50 hover:border-gray-600'
            }`}
          >
            <div className="flex items-center space-x-3 mb-2">
              <TrendingUp className={`w-5 h-5 ${calculationType === 'standard' ? 'text-cyan-400' : 'text-gray-400'}`} />
              <span className={`font-semibold ${calculationType === 'standard' ? 'text-cyan-400' : 'text-gray-300'}`}>
                Standard EPSS
              </span>
            </div>
            <p className="text-xs text-gray-400">
              Base EPSS probability scores from FIRST.org without additional signals
            </p>
          </button>

          <button
            onClick={() => setCalculationType('safe')}
            className={`p-4 rounded-xl border-2 transition-all text-left ${
              calculationType === 'safe'
                ? 'border-cyan-500 bg-cyan-500/10'
                : 'border-gray-700 bg-gray-900/50 hover:border-gray-600'
            }`}
          >
            <div className="flex items-center space-x-3 mb-2">
              <CheckCircle2 className={`w-5 h-5 ${calculationType === 'safe' ? 'text-cyan-400' : 'text-gray-400'}`} />
              <span className={`font-semibold ${calculationType === 'safe' ? 'text-cyan-400' : 'text-gray-300'}`}>
                Safe Score
              </span>
            </div>
            <p className="text-xs text-gray-400">
              Weighted formula: 50% EPSS + 20% CVSS + 15% Age + 10% KEV + 5% Severity (guaranteed data only)
            </p>
          </button>

          <button
            onClick={() => setCalculationType('basic')}
            className={`p-4 rounded-xl border-2 transition-all text-left ${
              calculationType === 'basic'
                ? 'border-cyan-500 bg-cyan-500/10'
                : 'border-gray-700 bg-gray-900/50 hover:border-gray-600'
            }`}
          >
            <div className="flex items-center space-x-3 mb-2">
              <Shield className={`w-5 h-5 ${calculationType === 'basic' ? 'text-cyan-400' : 'text-gray-400'}`} />
              <span className={`font-semibold ${calculationType === 'basic' ? 'text-cyan-400' : 'text-gray-300'}`}>
                Basic Risk Score
              </span>
            </div>
            <p className="text-xs text-gray-400">
              Simple CVSS-based scoring with KEV status for quick vulnerability triage
            </p>
          </button>
        </div>
      </div>

      {/* Calculation Type Configurators */}
      {calculationType === 'advanced' && (
        <div className="mb-6">
          <EPSSPlusCalculator
            onCalculate={(config) => {
              setCustomConfig(config);
              // Auto-recalculate if we have scores
              if (scores.length > 0) {
                scoreCVEs();
              }
            }}
          />
        </div>
      )}

      {calculationType === 'safe' && (
        <div className="mb-6">
          <SafeScoreCalculator
            onCalculate={(config) => {
              setCustomConfig(config);
              // Auto-recalculate if we have scores
              if (scores.length > 0) {
                scoreCVEs();
              }
            }}
          />
        </div>
      )}

      {calculationType === 'basic' && (
        <div className="mb-6">
          <BasicRiskCalculator
            onCalculate={(config) => {
              setCustomConfig(config);
              // Auto-recalculate if we have scores
              if (scores.length > 0) {
                scoreCVEs();
              }
            }}
          />
        </div>
      )}

      {/* Search and Filters */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
        <div className="md:col-span-2">
          <label className="block text-sm font-medium text-gray-400 mb-2">
            Search CVE or analyze top critical vulnerabilities
          </label>
          <input
            type="text"
            placeholder="Enter CVE ID (e.g., CVE-2024-1234) or leave empty for top 50..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full px-4 py-3 bg-gray-900 border border-gray-700 rounded-lg text-gray-100 placeholder-gray-500 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div>
          <label className="block text-sm font-medium text-gray-400 mb-2">
            Organization Profile
          </label>
          <select
            value={selectedOrg}
            onChange={(e) => setSelectedOrg(parseInt(e.target.value))}
            className="w-full px-4 py-3 bg-gray-900 border border-gray-700 rounded-lg text-gray-100 focus:outline-none focus:border-cyan-500"
          >
            {organizations.map(org => (
              <option key={org.id} value={org.id}>
                {org.org_name} ({org.country})
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Organization Info */}
      {selectedOrgData && (
        <div className="bg-gray-900/50 border border-gray-800 rounded-lg p-4 mb-6">
          <div className="flex items-center space-x-4 text-sm">
            <div className="flex items-center space-x-2">
              <Building2 className="w-4 h-4 text-gray-400" />
              <span className="text-gray-400">Sectors:</span>
              <span className="text-cyan-400">{selectedOrgData.sectors?.join(', ') || 'N/A'}</span>
            </div>
            <div className="flex items-center space-x-2">
              <Globe className="w-4 h-4 text-gray-400" />
              <span className="text-gray-400">Country:</span>
              <span className="text-cyan-400">{selectedOrgData.country}</span>
            </div>
            {selectedOrgData.has_siem && (
              <div className="flex items-center space-x-2 text-green-400">
                <CheckCircle2 className="w-4 h-4" />
                <span>SIEM</span>
              </div>
            )}
            {selectedOrgData.has_edr && (
              <div className="flex items-center space-x-2 text-green-400">
                <CheckCircle2 className="w-4 h-4" />
                <span>EDR</span>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Action Button */}
      <div className="mb-6">
        <button
          onClick={scoreCVEs}
          disabled={loading}
          className="w-full md:w-auto px-8 py-4 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-semibold rounded-xl flex items-center justify-center space-x-3 transition-all shadow-lg hover:shadow-cyan-500/25 disabled:opacity-50 disabled:cursor-not-allowed"
        >
          {loading ? (
            <>
              <Loader2 className="w-5 h-5 animate-spin" />
              <span>Analyzing...</span>
            </>
          ) : (
            <>
              <Zap className="w-5 h-5" />
              <span>
                {calculationType === 'advanced' && 'Calculate EPSS-Plus Scores'}
                {calculationType === 'standard' && 'Calculate EPSS Scores'}
                {calculationType === 'basic' && 'Calculate Risk Scores'}
              </span>
            </>
          )}
        </button>
      </div>

      {/* Error Message */}
      {error && (
        <div className="mb-6 bg-red-500/10 border border-red-500/30 rounded-lg p-4 flex items-start space-x-3">
          <AlertTriangle className="w-5 h-5 text-red-400 flex-shrink-0 mt-0.5" />
          <div>
            <div className="font-semibold text-red-400">Error</div>
            <div className="text-sm text-red-300 mt-1">{error}</div>
          </div>
        </div>
      )}

      {/* Statistics Cards */}
      {scores.length > 0 && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4 mb-6">
          <StatCard
            icon={BarChart3}
            label="Total CVEs"
            value={stats.total}
            color="cyan"
          />
          <StatCard
            icon={Flame}
            label="P1 Critical"
            value={stats.p1}
            color="red"
            subtitle="≤ 72h"
          />
          <StatCard
            icon={AlertTriangle}
            label="P2 High"
            value={stats.p2}
            color="orange"
            subtitle="≤ 7 days"
          />
          <StatCard
            icon={Activity}
            label="P3 Medium"
            value={stats.p3}
            color="yellow"
            subtitle="≤ 30 days"
          />
          <StatCard
            icon={CheckCircle2}
            label="P4 Low"
            value={stats.p4}
            color="green"
            subtitle="Quarterly"
          />
        </div>
      )}

      {/* Charts */}
      {scores.length > 0 && priorityChartData.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
          {/* Priority Distribution */}
          <div className="bg-gray-900/50 border border-gray-800 rounded-xl p-6">
            <h3 className="text-lg font-semibold mb-4 flex items-center space-x-2">
              <PieChart className="w-5 h-5 text-cyan-400" />
              <span>Priority Distribution</span>
            </h3>
            <ResponsiveContainer width="100%" height={300}>
              <RechartsPieChart>
                <Pie
                  data={priorityChartData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  outerRadius={100}
                  label={({ name, value }) => `${name}: ${value}`}
                >
                  {priorityChartData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <RechartsTooltip
                  contentStyle={{
                    backgroundColor: '#1f2937',
                    border: '1px solid #374151',
                    borderRadius: '0.5rem'
                  }}
                />
              </RechartsPieChart>
            </ResponsiveContainer>
          </div>

          {/* Top 10 Scores */}
          {topScoresData.length > 0 && (
            <div className="bg-gray-900/50 border border-gray-800 rounded-xl p-6">
              <h3 className="text-lg font-semibold mb-4 flex items-center space-x-2">
                <BarChart3 className="w-5 h-5 text-cyan-400" />
                <span>Top 10 Highest Scores</span>
              </h3>
              <ResponsiveContainer width="100%" height={300}>
                <BarChart data={topScoresData} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                  <XAxis type="number" domain={[0, 100]} stroke="#9ca3af" />
                  <YAxis
                    type="category"
                    dataKey="cve_id"
                    width={120}
                    stroke="#9ca3af"
                    tick={{ fontSize: 12 }}
                  />
                  <RechartsTooltip
                    contentStyle={{
                      backgroundColor: '#1f2937',
                      border: '1px solid #374151',
                      borderRadius: '0.5rem'
                    }}
                  />
                  <Bar dataKey="final_score" fill="#06b6d4" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      )}

      {/* Actor Pressure Notice */}
      {calculationType === 'advanced' && scores.length > 0 && !hasActorPressure && (
        <div className="mb-6 bg-yellow-500/10 border border-yellow-500/30 rounded-lg p-4 flex items-start space-x-3">
          <Info className="w-5 h-5 text-yellow-400 flex-shrink-0 mt-0.5" />
          <div className="text-sm text-yellow-300">
            <strong>Actor Pressure Not Available:</strong> No relevant threat actor activity was detected for these CVEs.
            The scores shown are based on EPSS probability, real-world signals, and CVSS metrics without threat intelligence contribution.
          </div>
        </div>
      )}

      {/* Results Table */}
      {scores.length > 0 && (
        <div className="bg-gray-900/50 border border-gray-800 rounded-xl overflow-hidden">
          <div className="p-6 border-b border-gray-800">
            <h3 className="text-lg font-semibold flex items-center space-x-2">
              <Shield className="w-5 h-5 text-cyan-400" />
              <span>
                {calculationType === 'advanced' && 'EPSS-Plus Scores'}
                {calculationType === 'standard' && 'EPSS Scores'}
                {calculationType === 'basic' && 'Risk Scores'}
              </span>
              <span className="text-sm text-gray-400 ml-2">
                ({scores.filter(s => !s.error).length} scored successfully)
              </span>
            </h3>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full">
              <thead className="bg-gray-800/50">
                <tr>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                    CVE ID
                  </th>
                  <th className="px-6 py-3 text-center text-xs font-medium text-gray-400 uppercase tracking-wider">
                    Base Score
                  </th>
                  {hasActorPressure && (
                    <th className="px-6 py-3 text-center text-xs font-medium text-gray-400 uppercase tracking-wider">
                      <div className="flex items-center justify-center space-x-1">
                        <span>Actor Pressure</span>
                        <CustomTooltip content="Threat actor intelligence score (0.0-1.0) based on actor targeting, activity trends, and CVE compatibility">
                          <Info className="w-3 h-3 text-gray-500" />
                        </CustomTooltip>
                      </div>
                    </th>
                  )}
                  <th className="px-6 py-3 text-center text-xs font-medium text-gray-400 uppercase tracking-wider">
                    Final Score
                  </th>
                  <th className="px-6 py-3 text-center text-xs font-medium text-gray-400 uppercase tracking-wider">
                    Priority
                  </th>
                  <th className="px-6 py-3 text-center text-xs font-medium text-gray-400 uppercase tracking-wider">
                    Status
                  </th>
                  <th className="px-6 py-3 text-center text-xs font-medium text-gray-400 uppercase tracking-wider">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800">
                {scores.map((score, index) => (
                  <tr
                    key={index}
                    className="hover:bg-gray-800/30 transition-colors"
                  >
                    <td className="px-6 py-4 whitespace-nowrap">
                      <div className="flex items-center space-x-2">
                        <span className="font-mono text-cyan-400">
                          {score.cve_id}
                        </span>
                        <CopyButton text={score.cve_id} />
                      </div>
                    </td>
                    <td className="px-6 py-4 text-center">
                      {score.error ? (
                        <CustomTooltip content={score.error}>
                          <span className="text-gray-500 cursor-help">N/A</span>
                        </CustomTooltip>
                      ) : (
                        <span className="text-lg font-semibold">
                          {score.epss_plus_base_score ?? score.base_score ?? (
                            <CustomTooltip content="Score not available - missing required data">
                              <span className="text-gray-500 cursor-help">N/A</span>
                            </CustomTooltip>
                          )}
                        </span>
                      )}
                    </td>
                    {hasActorPressure && (
                      <td className="px-6 py-4 text-center">
                        {score.error ? (
                          <span className="text-gray-500">-</span>
                        ) : (
                          <span className="text-sm text-gray-400">
                            {score.actor_pressure_score ? score.actor_pressure_score.toFixed(3) : (
                              <CustomTooltip content="No relevant threat actor activity detected for this CVE">
                                <span className="cursor-help">0.000</span>
                              </CustomTooltip>
                            )}
                          </span>
                        )}
                      </td>
                    )}
                    <td className="px-6 py-4 text-center">
                      {score.error ? (
                        <CustomTooltip content={score.error}>
                          <span className="text-gray-500 cursor-help">N/A</span>
                        </CustomTooltip>
                      ) : (
                        <span className="text-xl font-bold text-cyan-400">
                          {score.final_score ?? (
                            <CustomTooltip content="Score calculation failed">
                              <span className="text-gray-500 cursor-help">N/A</span>
                            </CustomTooltip>
                          )}
                        </span>
                      )}
                    </td>
                    <td className="px-6 py-4 text-center">
                      {score.error ? (
                        <CustomTooltip content={score.error}>
                          <span className="text-red-400 text-xs cursor-help">Error</span>
                        </CustomTooltip>
                      ) : score.priority_bucket ? (
                        <PriorityBadge priority={score.priority_bucket} />
                      ) : (
                        <CustomTooltip content="Priority cannot be determined without valid score">
                          <span className="text-gray-500 text-xs cursor-help">N/A</span>
                        </CustomTooltip>
                      )}
                    </td>
                    <td className="px-6 py-4 text-center">
                      {score.cached && (
                        <CustomTooltip content="Result retrieved from cache">
                          <span className="text-xs text-gray-500 flex items-center justify-center space-x-1 cursor-help">
                            <Clock className="w-3 h-3" />
                            <span>Cached</span>
                          </span>
                        </CustomTooltip>
                      )}
                    </td>
                    <td className="px-6 py-4 text-center">
                      {!score.error && score.final_score && (
                        <button
                          onClick={() => viewDetails(score.cve_id)}
                          className="px-3 py-1 bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-400 border border-cyan-600/40 rounded-lg text-sm transition-colors inline-flex items-center space-x-1"
                        >
                          <Brain className="w-3 h-3" />
                          <span>Details</span>
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Detail Modal */}
      {selectedCVE && (
        <CVEDetailModal
          cve={selectedCVE}
          onClose={() => setSelectedCVE(null)}
        />
      )}
    </div>
  );
};

// Sub-components
const StatCard = ({ icon: Icon, label, value, color, subtitle }) => {
  const colorClasses = {
    cyan: 'from-cyan-500 to-blue-600',
    red: 'from-red-500 to-red-700',
    orange: 'from-orange-500 to-orange-700',
    yellow: 'from-yellow-500 to-yellow-700',
    green: 'from-green-500 to-green-700'
  };

  return (
    <div className="bg-gray-900/50 border border-gray-800 rounded-xl p-4">
      <div className={`inline-flex p-2 bg-gradient-to-br ${colorClasses[color]} rounded-lg mb-2`}>
        <Icon className="w-5 h-5 text-white" />
      </div>
      <div className="text-2xl font-bold">{value}</div>
      <div className="text-sm text-gray-400">{label}</div>
      {subtitle && (
        <div className="text-xs text-gray-500 mt-1">{subtitle}</div>
      )}
    </div>
  );
};

const PriorityBadge = ({ priority }) => {
  const configs = {
    P1: { label: 'P1 Critical', color: 'bg-red-500/20 text-red-400 border-red-500/40', icon: Flame },
    P2: { label: 'P2 High', color: 'bg-orange-500/20 text-orange-400 border-orange-500/40', icon: AlertTriangle },
    P3: { label: 'P3 Medium', color: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/40', icon: Activity },
    P4: { label: 'P4 Low', color: 'bg-green-500/20 text-green-400 border-green-500/40', icon: CheckCircle2 }
  };

  const config = configs[priority] || configs.P4;
  const Icon = config.icon;

  return (
    <span className={`inline-flex items-center space-x-1 px-3 py-1 rounded-full text-xs font-medium border ${config.color}`}>
      <Icon className="w-3 h-3" />
      <span>{config.label}</span>
    </span>
  );
};

const CVEDetailModal = ({ cve, onClose }) => {
  return (
    <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-6" onClick={onClose}>
      <div
        className="bg-gray-900 border border-gray-800 rounded-xl max-w-4xl w-full max-h-[90vh] overflow-y-auto"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="p-6">
          {/* Header */}
          <div className="flex items-center justify-between mb-6">
            <div className="flex items-center space-x-3">
              <div className="p-2 bg-cyan-600/20 rounded-lg">
                <Brain className="w-6 h-6 text-cyan-400" />
              </div>
              <div>
                <h2 className="text-2xl font-bold">{cve.cve_id}</h2>
                <p className="text-sm text-gray-400">EPSS-Plus Score Breakdown</p>
              </div>
            </div>
            <button
              onClick={onClose}
              className="p-2 hover:bg-gray-800 rounded-lg transition-colors"
            >
              <XCircle className="w-6 h-6" />
            </button>
          </div>

          {/* Score Summary */}
          <div className={`grid gap-4 mb-6 ${cve.actor_pressure_score && cve.actor_pressure_score > 0.01 ? 'grid-cols-3' : 'grid-cols-2'}`}>
            <div className="bg-gray-800/50 rounded-lg p-4">
              <div className="text-sm text-gray-400 mb-1">Base Score</div>
              <div className="text-3xl font-bold text-cyan-400">
                {cve.epss_plus_base_score ?? cve.base_score ?? (
                  <span className="text-xl text-gray-500">N/A</span>
                )}
              </div>
            </div>
            {cve.actor_pressure_score && cve.actor_pressure_score > 0.01 && (
              <div className="bg-gray-800/50 rounded-lg p-4">
                <div className="text-sm text-gray-400 mb-1 flex items-center space-x-1">
                  <span>Actor Pressure</span>
                  <CustomTooltip content="Threat intelligence contribution from relevant threat actors">
                    <Info className="w-3 h-3" />
                  </CustomTooltip>
                </div>
                <div className="text-3xl font-bold text-orange-400">
                  {(cve.actor_pressure_score * 100).toFixed(1)}%
                </div>
              </div>
            )}
            <div className="bg-gray-800/50 rounded-lg p-4">
              <div className="text-sm text-gray-400 mb-1">Final Score</div>
              <div className="text-3xl font-bold text-green-400">
                {cve.final_score ?? (
                  <span className="text-xl text-gray-500">N/A</span>
                )}
              </div>
              {cve.priority_bucket && (
                <div className="mt-1">
                  <PriorityBadge priority={cve.priority_bucket} />
                </div>
              )}
            </div>
          </div>

          {/* Remediation Timeline */}
          {cve.remediation_timeline && (
            <div className="bg-blue-500/10 border border-blue-500/30 rounded-lg p-4 mb-6">
              <div className="flex items-start space-x-3">
                <Clock className="w-5 h-5 text-blue-400 flex-shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-blue-400">Remediation Timeline</div>
                  <div className="text-sm text-blue-300 mt-1">
                    <strong>{cve.remediation_timeline.deadline}</strong> - {cve.remediation_timeline.urgency}
                  </div>
                  <div className="text-xs text-gray-400 mt-1">
                    {cve.remediation_timeline.description}
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Explainability */}
          {cve.explainability && (
            <div className="space-y-4">
              <h3 className="text-lg font-semibold mb-2">Score Breakdown</h3>

              {/* Signals Applied */}
              {cve.explainability.base_contributions?.signals_applied &&
               cve.explainability.base_contributions.signals_applied.length > 0 && (
                <div className="bg-gray-800/50 rounded-lg p-4">
                  <h4 className="font-semibold mb-3 text-cyan-400">Real-World Signals</h4>
                  <div className="space-y-2">
                    {cve.explainability.base_contributions.signals_applied.map((signal, idx) => (
                      <div key={idx} className="flex items-center justify-between text-sm">
                        <div className="flex items-center space-x-2">
                          <div className={`w-2 h-2 rounded-full ${
                            signal.impact === 'CRITICAL' ? 'bg-red-500' :
                            signal.impact === 'HIGH' ? 'bg-orange-500' :
                            signal.impact === 'MEDIUM' ? 'bg-yellow-500' :
                            'bg-green-500'
                          }`} />
                          <span>{signal.signal}</span>
                        </div>
                        <span className="text-gray-400">
                          {signal.lr ? `LR: ${signal.lr}x` : `Factor: ${signal.factor}`}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Top Threat Actors */}
              {cve.top_actors && cve.top_actors.length > 0 && (
                <div className="bg-gray-800/50 rounded-lg p-4">
                  <h4 className="font-semibold mb-3 text-orange-400 flex items-center space-x-2">
                    <Users className="w-4 h-4" />
                    <span>Top Threat Actors</span>
                  </h4>
                  <div className="space-y-3">
                    {cve.top_actors.map((actor, idx) => (
                      <div key={idx} className="bg-gray-900/50 rounded p-3">
                        <div className="flex items-center justify-between mb-2">
                          <span className="font-semibold">{actor.name}</span>
                          <span className="text-xs text-gray-400">
                            Pressure: {(actor.pressure_contribution * 100).toFixed(1)}%
                          </span>
                        </div>
                        <div className="grid grid-cols-3 gap-2 text-xs text-gray-400">
                          <div>
                            <span className="text-gray-500">Relevance:</span>{' '}
                            {(actor.relevance_to_org * 100).toFixed(0)}%
                          </div>
                          <div>
                            <span className="text-gray-500">Activity:</span>{' '}
                            {(actor.activity_trend * 100).toFixed(0)}%
                          </div>
                          <div>
                            <span className="text-gray-500">Compatibility:</span>{' '}
                            {(actor.cve_compatibility * 100).toFixed(0)}%
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Full Explainability JSON */}
              <details className="bg-gray-800/50 rounded-lg p-4">
                <summary className="font-semibold cursor-pointer text-gray-400 hover:text-cyan-400">
                  Full Technical Details
                </summary>
                <pre className="text-xs text-gray-300 whitespace-pre-wrap mt-3 overflow-x-auto">
                  {JSON.stringify(cve.explainability, null, 2)}
                </pre>
              </details>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

// Missing imports
import { Building2, Globe, Clock } from 'lucide-react';

// CVEPredictionTab doesn't receive any props - it's a standalone component

export default CVEPredictionTab;
