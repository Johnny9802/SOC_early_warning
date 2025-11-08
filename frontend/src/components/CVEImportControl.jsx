'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import { Download, Loader2, ChevronDown, ChevronUp, CheckCircle, AlertCircle, Database } from 'lucide-react';
import { useToast } from './Toast';
import { importCVEs } from '../services/api';
import api from '../services/apiWrapper';

export default function CVEImportControl({ onImportComplete }) {
  const [importing, setImporting] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [lastImport, setLastImport] = useState(null);
  const [jobId, setJobId] = useState(null);
  const [progress, setProgress] = useState(null);
  const [lastError, setLastError] = useState(null);
  const [retryCount, setRetryCount] = useState(0);
  const [showRetention, setShowRetention] = useState(false);

  const [filters, setFilters] = useState({
    product: 'a', // Broad keyword for better results
    os: 'all',
    limit: 50,
    severity: 'all',
    year: 'all', // Last 30 days by default
    provider: 'nvd'
  });

  const toast = useToast();

  // Poll job status every 2 seconds when importing
  useEffect(() => {
    if (!jobId || !importing) return;

    let pollErrors = 0;
    const maxPollErrors = 5; // Allow up to 5 consecutive poll errors

    const pollInterval = setInterval(async () => {
      try {
        const response = await api.get(`/cve/import/${jobId}`);
        const job = response.data.job;

        // Reset error counter on successful poll
        pollErrors = 0;

        if (job) {
          setProgress(job.progress);

          // Check if completed
          if (job.status === 'completed') {
            setImporting(false);
            setJobId(null);
            setProgress(null);

            const importedCount = job.stats?.imported || 0;
            setLastImport({
              count: importedCount,
              timestamp: new Date().toLocaleTimeString()
            });

            toast.success('CVE Import Complete', {
              details: `Successfully imported ${importedCount} CVEs from ${job.sources || 'NVD'}`
            });

            if (onImportComplete) {
              onImportComplete(filters);
            }
          } else if (job.status === 'failed') {
            setImporting(false);
            setJobId(null);
            setProgress(null);

            const errorMessage = job.error || 'Unknown error occurred';
            setLastError({
              title: 'Import Failed',
              details: errorMessage,
              canRetry: true
            });

            toast.error('Import Failed', {
              details: errorMessage,
              duration: 10000
            });
          }
        }
      } catch (error) {
        pollErrors++;
        console.error(`Failed to poll job status (attempt ${pollErrors}/${maxPollErrors}):`, error);

        // If we've exceeded max poll errors, stop polling and show error
        if (pollErrors >= maxPollErrors) {
          setImporting(false);
          setJobId(null);
          setProgress(null);

          const errorDetails = error.message?.includes('404')
            ? 'The import job was not found. It may have been cleaned up or the server restarted. The import may have completed successfully - check your CVE list.'
            : `Lost connection to import job tracker after ${maxPollErrors} attempts. The import may still be running in the background.`;

          setLastError({
            title: 'Import Status Unknown',
            details: errorDetails,
            canRetry: false
          });

          toast.warning('Import Status Unknown', {
            details: errorDetails,
            duration: 10000
          });

          clearInterval(pollInterval);
        }
      }
    }, 2000); // Poll every 2 seconds

    return () => clearInterval(pollInterval);
  }, [jobId, importing, toast, onImportComplete, filters]);

  // Quick preset configurations - Environment-specific + Recent
  const quickPresets = [
    {
      id: 'recent_all',
      label: 'Latest CVEs (Recommended)',
      description: 'Most recent vulnerabilities from last 30 days',
      icon: '⚡',
      filters: { product: 'a', os: 'all', year: 'all', severity: 'all', limit: 50, provider: 'nvd' }
    },
    {
      id: 'windows_os',
      label: 'Windows (All Versions)',
      description: 'Windows OS CVEs - uses broad search',
      icon: '🪟',
      filters: { product: 'wi', os: 'all', year: 'all', severity: 'all', limit: 80, provider: 'nvd' }
    },
    {
      id: 'network_devices',
      label: 'Network & Security Devices',
      description: 'Routers, firewalls, security appliances',
      icon: '🔥',
      filters: { product: 'ro', os: 'all', year: 'all', severity: 'all', limit: 80, provider: 'nvd' }
    },
    {
      id: 'linux_servers',
      label: 'Linux Systems',
      description: 'Linux kernel and distributions',
      icon: '🐧',
      filters: { product: 'li', os: 'all', year: 'all', severity: 'all', limit: 80, provider: 'nvd' }
    },
    {
      id: 'recent_critical',
      label: 'Critical Only (Recent)',
      description: 'High-severity threats from last 30 days',
      icon: '🔴',
      filters: { product: 'a', os: 'all', year: 'all', severity: 'critical', limit: 30, provider: 'nvd' }
    }
  ];

  const handleQuickImport = async (preset) => {
    setFilters(preset.filters);
    await handleImport(preset.filters);
  };

  const handleRetry = () => {
    setRetryCount(prev => prev + 1);
    setLastError(null);
    handleImport();
  };

  const handleImport = async (customFilters = filters) => {
    setImporting(true);
    setProgress(null);
    setLastError(null); // Clear previous errors

    try {
      const response = await importCVEs(customFilters);

      if (response.success) {
        // Check if this is an async job (has jobId) or sync response
        if (response.jobId) {
          // Async import with job tracking
          setJobId(response.jobId);
          toast.info('Import Started', {
            details: 'Importing CVEs in background. Progress will update automatically.'
          });
          // Don't set importing=false here, let the polling handle it
        } else {
          // Old sync import response
          const importedCount = response.imported?.total || response.data?.imported || 0;
          const importInfo = {
            count: importedCount,
            product: customFilters.product,
            timestamp: new Date().toLocaleTimeString()
          };
          setLastImport(importInfo);

          toast.success('CVE Import Complete', {
            details: `Successfully imported ${importedCount} CVEs`
          });

          if (onImportComplete) {
            onImportComplete(customFilters);
          }
          setImporting(false);
        }
      } else {
        throw new Error(response.error || 'Import failed');
      }
    } catch (error) {
      // Enhanced error handling with specific messages
      let errorTitle = 'Import Failed';
      let errorDetails = error.message || 'Unknown error occurred';
      let canRetry = true;

      // Check for specific error types
      if (error.message?.includes('404') || error.message?.includes('not found')) {
        errorTitle = 'Import Endpoint Not Available';
        errorDetails = 'The CVE import service is not responding. This could be because:\n\n' +
                      '1. The backend server is not running\n' +
                      '2. The import endpoint is not properly configured\n' +
                      '3. The API route needs to be registered\n\n' +
                      'Please check the backend server logs and ensure the /api/cve/import endpoint is available.';
        canRetry = true;
      } else if (error.message?.includes('timeout') || error.message?.includes('ECONNABORTED')) {
        errorTitle = 'Request Timeout';
        errorDetails = 'The import request took too long. The server may be processing a large import. Try:\n\n' +
                      '1. Reducing the number of CVEs (lower limit)\n' +
                      '2. Using a more specific filter\n' +
                      '3. Waiting a few minutes and trying again';
        canRetry = true;
      } else if (error.message?.includes('network') || error.message?.includes('ERR_NETWORK')) {
        errorTitle = 'Network Error';
        errorDetails = 'Unable to reach the backend server. Please check:\n\n' +
                      '1. Backend server is running on port 3001\n' +
                      '2. Your network connection\n' +
                      '3. CORS settings are properly configured';
        canRetry = true;
      } else if (error.message?.includes('401') || error.message?.includes('403')) {
        errorTitle = 'Authentication Error';
        errorDetails = 'Not authorized to perform this action. Check your authentication credentials.';
        canRetry = false;
      } else if (error.message?.includes('429') || error.message?.includes('rate limit')) {
        errorTitle = 'Rate Limit Exceeded';
        errorDetails = 'Too many requests to the CVE data source. Please wait a few minutes before trying again.';
        canRetry = true;
      } else if (error.message?.includes('NVD API')) {
        errorTitle = 'NVD API Error';
        errorDetails = 'Error connecting to the National Vulnerability Database API. The NVD service may be temporarily unavailable.';
        canRetry = true;
      }

      toast.error(errorTitle, {
        details: errorDetails,
        duration: 10000 // Show error longer for better readability
      });

      // Store last error for retry functionality
      setLastError({ title: errorTitle, details: errorDetails, canRetry });
      setImporting(false);
    }
  };

  // Data source status indicator
  const getDataSourceStatus = () => {
    if (importing) return { label: 'Importing...', color: 'text-yellow-400', icon: Loader2 };
    if (lastImport) return { label: 'Real-time data from NVD', color: 'text-green-400', icon: CheckCircle };
    return { label: 'Ready to import', color: 'text-blue-400', icon: Database };
  };

  const sourceStatus = getDataSourceStatus();
  const StatusIcon = sourceStatus.icon;

  return (
    <div className="glass p-6 rounded-lg border border-cyber-border">
      {/* Header with Status */}
      <div className="flex items-start justify-between mb-6">
        <div className="flex-1">
          <h3 className="text-xl font-bold text-cyber-text flex items-center gap-2 mb-2">
            <Download size={20} className="text-cyber-primary" />
            CVE Import Center
          </h3>
          <p className="text-sm text-gray-400">
            Import vulnerability data from official sources
          </p>
        </div>
        <div className={`flex items-center gap-2 px-3 py-1.5 rounded-lg border ${
          importing ? 'bg-yellow-500/10 border-yellow-500/40' :
          lastImport ? 'bg-green-500/10 border-green-500/40' :
          'bg-blue-500/10 border-blue-500/40'
        }`}>
          <StatusIcon size={16} className={`${sourceStatus.color} ${importing ? 'animate-spin' : ''}`} />
          <span className={`text-xs font-medium ${sourceStatus.color}`}>
            {sourceStatus.label}
          </span>
        </div>
      </div>

      {/* Last Import Info */}
      {lastImport && !importing && (
        <div className="mb-4 p-3 bg-green-500/5 border border-green-500/20 rounded-lg flex items-center gap-2">
          <CheckCircle size={16} className="text-green-400" />
          <span className="text-sm text-green-300">
            Last updated: {lastImport.count} CVEs imported at {lastImport.timestamp}
          </span>
        </div>
      )}

      {/* Section 1: Quick Import Presets */}
      <div className="mb-6">
        <h4 className="text-sm font-semibold text-gray-300 mb-3 flex items-center gap-2">
          <span className="w-6 h-6 rounded-full bg-cyber-primary/20 flex items-center justify-center text-xs text-cyber-primary">1</span>
          Quick Import Presets
        </h4>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {quickPresets.map((preset) => (
            <button
              key={preset.id}
              onClick={() => handleQuickImport(preset)}
              disabled={importing}
              className="p-4 bg-cyber-card border border-cyber-border rounded-lg text-left hover:border-cyber-primary/60 hover:bg-cyber-primary/5 transition-all disabled:opacity-50 disabled:cursor-not-allowed group"
            >
              <div className="flex items-start gap-3">
                <span className="text-2xl">{preset.icon}</span>
                <div className="flex-1 min-w-0">
                  <div className="font-semibold text-cyber-text text-sm mb-1 group-hover:text-cyber-primary transition-colors">
                    {preset.label}
                  </div>
                  <div className="text-xs text-gray-400 line-clamp-2">
                    {preset.description}
                  </div>
                </div>
              </div>
            </button>
          ))}
        </div>
      </div>

      {/* Section 2: Advanced Filters (Collapsible) */}
      <div className="mb-6">
        <button
          onClick={() => setShowAdvanced(!showAdvanced)}
          className="w-full flex items-center justify-between p-3 bg-cyber-card/50 border border-cyber-border rounded-lg hover:bg-cyber-card transition-all"
        >
          <div className="flex items-center gap-2">
            <span className="w-6 h-6 rounded-full bg-cyber-primary/20 flex items-center justify-center text-xs text-cyber-primary">2</span>
            <span className="text-sm font-semibold text-gray-300">Advanced Filters</span>
            <span className="text-xs text-gray-400">(optional)</span>
          </div>
          {showAdvanced ? <ChevronUp size={20} className="text-gray-400" /> : <ChevronDown size={20} className="text-gray-400" />}
        </button>

        {showAdvanced && (
          <div className="mt-4 p-4 bg-cyber-card/30 border border-cyber-border rounded-lg space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {/* Product */}
              <div>
                <label className="block text-xs font-medium text-gray-400 mb-2">
                  Product/Keyword
                </label>
                <select
                  value={filters.product}
                  onChange={(e) => setFilters({ ...filters, product: e.target.value })}
                  className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                  disabled={importing}
                >
                  <option value="a">All Products (Broad)</option>
                  <option value="server">Windows Server</option>
                  <option value="windows">Microsoft Windows (Generic)</option>
                  <option value="kernel">Linux Kernel</option>
                  <option value="linux">Linux (Generic)</option>
                  <option value="firewall">Firewall (Cisco, Palo Alto, etc.)</option>
                  <option value="cisco">Cisco (All Products)</option>
                  <option value="palo">Palo Alto Networks</option>
                  <option value="vmware">VMware ESXi</option>
                  <option value="apache">Apache Web Server</option>
                  <option value="nginx">Nginx</option>
                  <option value="chrome">Google Chrome</option>
                  <option value="docker">Docker</option>
                  <option value="kubernetes">Kubernetes</option>
                </select>
              </div>

              {/* Operating System */}
              <div>
                <label className="block text-xs font-medium text-gray-400 mb-2">
                  Operating System
                </label>
                <select
                  value={filters.os}
                  onChange={(e) => setFilters({ ...filters, os: e.target.value })}
                  className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                  disabled={importing}
                >
                  <option value="all">All Operating Systems</option>
                  <option value="windows">Windows</option>
                  <option value="linux">Linux</option>
                  <option value="macos">macOS</option>
                  <option value="android">Android</option>
                  <option value="ios">iOS</option>
                </select>
              </div>

              {/* Year - ✅ FIXED: Dynamic year options based on current year */}
              <div>
                <label className="block text-xs font-medium text-gray-400 mb-2">
                  Time Period
                </label>
                <select
                  value={filters.year}
                  onChange={(e) => setFilters({ ...filters, year: e.target.value })}
                  className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                  disabled={importing}
                >
                  <option value="all">Recent (Last 30 Days)</option>
                  {(() => {
                    const currentYear = new Date().getFullYear();
                    const years = [];
                    for (let i = 0; i < 6; i++) {
                      const year = currentYear - i;
                      years.push(
                        <option key={year} value={year}>
                          {year} {i === 0 ? '(Current)' : i === 1 ? '(Comprehensive)' : ''}
                        </option>
                      );
                    }
                    return years;
                  })()}
                </select>
                <p className="text-xs text-gray-500 mt-1">
                  Note: Use current or previous year for best results
                </p>
              </div>

              {/* Severity */}
              <div>
                <label className="block text-xs font-medium text-gray-400 mb-2">
                  Severity Level
                </label>
                <select
                  value={filters.severity}
                  onChange={(e) => setFilters({ ...filters, severity: e.target.value })}
                  className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                  disabled={importing}
                >
                  <option value="all">All Severity Levels</option>
                  <option value="critical">Critical Only (9.0-10.0)</option>
                  <option value="high">High+ (7.0-10.0)</option>
                  <option value="medium">Medium+ (4.0-10.0)</option>
                </select>
              </div>

              {/* Limit */}
              <div>
                <label className="block text-xs font-medium text-gray-400 mb-2">
                  Result Limit
                </label>
                <input
                  type="number"
                  min="10"
                  max="500"
                  step="10"
                  value={filters.limit}
                  onChange={(e) => setFilters({ ...filters, limit: parseInt(e.target.value, 10) })}
                  className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                  disabled={importing}
                />
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Section 3: Big Import Button */}
      <div className="space-y-3">
        {/* Error Display with Retry */}
        {lastError && !importing && (
          <div className="p-4 bg-red-500/10 border border-red-500/40 rounded-lg">
            <div className="flex items-start gap-3 mb-3">
              <AlertCircle className="text-red-400 flex-shrink-0 mt-0.5" size={20} />
              <div className="flex-1">
                <h4 className="text-sm font-semibold text-red-300 mb-2">{lastError.title}</h4>
                <p className="text-xs text-gray-300 whitespace-pre-line">{lastError.details}</p>
                {retryCount > 0 && (
                  <p className="text-xs text-gray-400 mt-2">Retry attempt: {retryCount}</p>
                )}
              </div>
            </div>
            {lastError.canRetry && (
              <button
                onClick={handleRetry}
                className="w-full px-4 py-2 bg-red-500/20 hover:bg-red-500/30 text-red-300 rounded-lg text-sm font-medium transition-all flex items-center justify-center gap-2"
              >
                <Download size={16} />
                Retry Import
              </button>
            )}
          </div>
        )}

        {/* Progress Bar */}
        {importing && progress && (
          <div className="p-4 bg-cyber-primary/5 border border-cyber-primary/30 rounded-lg">
            <div className="flex items-center justify-between mb-2">
              <div className="flex items-center gap-2">
                <Loader2 className="animate-spin text-cyber-primary" size={20} />
                <div>
                  <p className="text-sm text-cyber-text font-medium">Importing CVEs...</p>
                  <p className="text-xs text-gray-400 mt-0.5">
                    {progress.percentage < 100
                      ? 'Fetching data from NVD API and storing in database'
                      : 'Finalizing import...'}
                  </p>
                </div>
              </div>
              <span className="text-sm font-bold text-cyber-primary">
                {progress.percentage}%
              </span>
            </div>

            {/* Progress Bar */}
            <div className="w-full bg-gray-700 rounded-full h-3 mb-3 overflow-hidden">
              <div
                className="h-full bg-gradient-to-r from-cyan-500 to-blue-500 rounded-full transition-all duration-500 ease-out relative overflow-hidden"
                style={{ width: `${progress.percentage}%` }}
              >
                {/* Animated shine effect */}
                <div className="absolute inset-0 bg-gradient-to-r from-transparent via-white/20 to-transparent animate-shimmer" />
              </div>
            </div>

            {/* Stats */}
            <div className="grid grid-cols-3 gap-2 text-xs">
              <div className="text-center p-2 bg-cyber-card/50 rounded">
                <p className="text-gray-400 mb-1">Progress</p>
                <p className="text-cyber-primary font-semibold">
                  {progress.current.toLocaleString()} / {progress.total.toLocaleString()}
                </p>
              </div>
              <div className="text-center p-2 bg-cyber-card/50 rounded">
                <p className="text-gray-400 mb-1">Batch</p>
                <p className="text-cyber-primary font-semibold">
                  {Math.ceil(progress.current / 500)} of {Math.ceil(progress.total / 500)}
                </p>
              </div>
              <div className="text-center p-2 bg-cyber-card/50 rounded">
                <p className="text-gray-400 mb-1">Remaining</p>
                <p className="text-cyber-primary font-semibold">
                  {(progress.total - progress.current).toLocaleString()}
                </p>
              </div>
            </div>

            {/* Info message */}
            {progress.percentage < 30 && (
              <div className="mt-3 text-xs text-gray-400 flex items-center gap-2">
                <AlertCircle size={12} className="text-blue-400" />
                <span>Large imports may take several minutes. Please keep this page open.</span>
              </div>
            )}
          </div>
        )}

        {/* Simple loading (fallback when no progress data) */}
        {importing && !progress && (
          <div className="p-4 bg-cyber-primary/5 border border-cyber-primary/30 rounded-lg text-center">
            <Loader2 className="animate-spin mx-auto mb-2 text-cyber-primary" size={24} />
            <p className="text-sm text-cyber-text font-medium">Starting import...</p>
            <p className="text-xs text-gray-400 mt-1">Please wait</p>
          </div>
        )}

        <button
          onClick={() => handleImport()}
          disabled={importing}
          className="w-full px-6 py-4 bg-gradient-to-r from-green-500 to-green-600 text-white rounded-lg font-bold text-lg hover:from-green-600 hover:to-green-700 disabled:opacity-50 disabled:cursor-not-allowed transition-all flex items-center justify-center gap-3 shadow-lg shadow-green-500/20"
        >
          {importing ? (
            <>
              <Loader2 size={24} className="animate-spin" />
              Importing CVEs...
            </>
          ) : (
            <>
              <Download size={24} />
              Import CVEs Now
            </>
          )}
        </button>

        {/* Info Box */}
        <div className="p-3 bg-blue-500/5 border border-blue-500/20 rounded-lg">
          <div className="flex items-start gap-2">
            <AlertCircle size={16} className="text-blue-400 flex-shrink-0 mt-0.5" />
            <div className="text-xs text-gray-400">
              <p className="font-medium text-blue-300 mb-1">Data Source Information</p>
              <p>CVEs are fetched from <span className="text-cyber-primary font-semibold">CVE.org</span> and <span className="text-cyber-primary font-semibold">NVD</span> (National Vulnerability Database). Data is imported directly to your local database for fast access.</p>
            </div>
          </div>
        </div>

        {/* CVE Retention Policy */}
        <div className="mt-4">
          <button
            onClick={() => setShowRetention(!showRetention)}
            className="w-full flex items-center justify-between p-3 bg-cyber-card/50 border border-cyber-border rounded-lg hover:bg-cyber-card transition-all"
          >
            <div className="flex items-center gap-2">
              <Database size={18} className="text-gray-400" />
              <span className="text-sm font-medium text-gray-300">CVE Retention Settings</span>
            </div>
            {showRetention ? <ChevronUp size={18} className="text-gray-400" /> : <ChevronDown size={18} className="text-gray-400" />}
          </button>

          {showRetention && (
            <div className="mt-3 p-4 bg-cyber-card/30 border border-cyber-border rounded-lg space-y-3">
              <div>
                <h4 className="text-sm font-semibold text-cyber-text mb-2">Data Retention Policy</h4>
                <p className="text-xs text-gray-400 mb-3">
                  CVE data is stored in your local database and automatically managed for optimal performance.
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="p-3 bg-cyber-card border border-cyber-border rounded-lg">
                  <div className="flex items-center gap-2 mb-2">
                    <CheckCircle size={16} className="text-green-400" />
                    <span className="text-xs font-semibold text-gray-300">PostgreSQL Database</span>
                  </div>
                  <p className="text-xs text-gray-400">
                    All imported CVEs are permanently stored in PostgreSQL with full details, CVSS scores, and metadata.
                  </p>
                </div>

                <div className="p-3 bg-cyber-card border border-cyber-border rounded-lg">
                  <div className="flex items-center gap-2 mb-2">
                    <CheckCircle size={16} className="text-blue-400" />
                    <span className="text-xs font-semibold text-gray-300">Redis Cache</span>
                  </div>
                  <p className="text-xs text-gray-400">
                    Recent CVEs are cached in Redis for ultra-fast access. Cache automatically refreshes with new imports.
                  </p>
                </div>
              </div>

              <div className="p-3 bg-yellow-500/5 border border-yellow-500/20 rounded-lg">
                <div className="flex items-start gap-2">
                  <AlertCircle size={14} className="text-yellow-400 flex-shrink-0 mt-0.5" />
                  <div className="text-xs text-gray-400">
                    <p className="font-medium text-yellow-300 mb-1">Best Practices</p>
                    <ul className="list-disc list-inside space-y-1">
                      <li>Import CVEs regularly (weekly recommended) to stay current</li>
                      <li>Use specific filters to avoid importing duplicate data</li>
                      <li>Database size grows with imports - monitor disk space</li>
                      <li>Old CVE data is kept for historical analysis and trending</li>
                    </ul>
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between p-3 bg-cyber-primary/5 border border-cyber-primary/20 rounded-lg">
                <div>
                  <p className="text-xs font-medium text-cyber-text">Estimated Database Size</p>
                  <p className="text-xs text-gray-400 mt-1">
                    {lastImport ? `Last import: ${lastImport.count} CVEs` : 'No imports yet'}
                  </p>
                </div>
                <div className="text-right">
                  <p className="text-xs text-gray-400">Approx. 1-2 KB per CVE</p>
                  <p className="text-xs font-semibold text-cyber-primary">
                    {lastImport ? `~${Math.round(lastImport.count * 1.5)} KB` : '0 KB'}
                  </p>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

CVEImportControl.propTypes = {
  onImportComplete: PropTypes.func
};
