'use client';

import React, { useState, useEffect, useMemo, useCallback } from 'react';
import { Shield, Activity, AlertTriangle, TrendingUp, Download, FileText, Copy, CheckCircle, Filter, AlertCircle, ExternalLink, Clock, ChevronDown, Search, ArrowUp, Plus } from 'lucide-react';
import { getThreatAnalytics, getScanHistory, getPrioritizedCVEs, getConfiguredDevices, getDeviceCVEOverview } from '../services/api';
import CVEDetailModal from './CVEDetailModal';
import DeviceManagementModal from './DeviceManagementModal';
import { BarChart, Bar, LineChart, Line, PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } from 'recharts';
import { getSeverityColor, getSeverityLabel, getSeverityBadgeClass } from '../utils/cveUtils';

const COLORS = ['#00d9ff', '#7c3aed', '#ef4444', '#10b981', '#f59e0b'];

export default function OverviewTab() {
  const [analytics, setAnalytics] = useState(null);
  const [recentScans, setRecentScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [copied, setCopied] = useState(false);
  const [criticalCVEs, setCriticalCVEs] = useState([]);
  const [cveLoading, setCveLoading] = useState(true);
  const [countryFilter, setCountryFilter] = useState('');
  const [organizationFilter, setOrganizationFilter] = useState('');
  const [filterOptions, setFilterOptions] = useState({
    countries: [],
    organizations: [],
    countryToOrganizations: {}
  });
  const [appliedFilters, setAppliedFilters] = useState({
    totalSamples: 0,
    filteredSamples: 0
  });
  const [filterLoading, setFilterLoading] = useState(false);

  // NEW: CVE Modal state
  const [selectedCVE, setSelectedCVE] = useState(null);
  const [showCVEModal, setShowCVEModal] = useState(false);

  // NEW: Device Management Modal
  const [showDeviceModal, setShowDeviceModal] = useState(false);

  // NEW: Time range and device filters
  const [cveTimeRange, setCveTimeRange] = useState(30); // days
  const [configuredDevices, setConfiguredDevices] = useState([]);
  const [selectedDevices, setSelectedDevices] = useState([]);
  const [cveExpanded, setCveExpanded] = useState(true);
  const [alertsOnly, setAlertsOnly] = useState(false); // NEW: Alerts filter
  const [deviceSearch, setDeviceSearch] = useState(''); // NEW: Device search filter
  const [error, setError] = useState(null); // Error state for dashboard

  useEffect(() => {
    loadData();
    loadConfiguredDevices();
  }, []);

  // ✅ FIXED HIGH #2: Add debouncing (500ms) to prevent excessive polling
  useEffect(() => {
    if (configuredDevices.length === 0) {
      return; // Don't load if no devices configured
    }

    // Debounce CVE loading to prevent excessive API calls
    const timeoutId = setTimeout(() => {
      loadCriticalCVEs();
    }, 500); // 500ms debounce

    return () => clearTimeout(timeoutId);
  }, [cveTimeRange, selectedDevices, configuredDevices, alertsOnly]);

  const loadConfiguredDevices = async () => {
    try {
      const result = await getConfiguredDevices();
      if (result.success) {
        setConfiguredDevices(result.devices || []);

        // Try to restore from localStorage, otherwise select all
        const savedDevices = localStorage.getItem('selectedDevices');
        if (savedDevices) {
          try {
            const parsed = JSON.parse(savedDevices);
            // Validate saved devices still exist
            const validDeviceIds = result.devices.map(d => d.id);
            const validSavedDevices = parsed.filter(id => validDeviceIds.includes(id));
            setSelectedDevices(validSavedDevices.length > 0 ? validSavedDevices : validDeviceIds);
          } catch {
            setSelectedDevices(result.devices.map(d => d.id));
          }
        } else {
          // Select all devices by default
          setSelectedDevices(result.devices.map(d => d.id));
        }
      }
    } catch (error) {
      console.error('Failed to load configured devices:', error);
    }
  };

  const loadCriticalCVEs = async (retryCount = 0) => {
    const MAX_RETRIES = 3;

    try {
      setCveLoading(true);
      setError(null);

      // Use device CVE overview endpoint
      const result = await getDeviceCVEOverview({
        severity: 'critical,high',
        days: cveTimeRange,
        deviceIds: selectedDevices.length > 0 ? selectedDevices : undefined,
        limit: 100, // FIXED: Increased from 10 to 100 to show all CVEs in time range
        alertsOnly // NEW: Pass alerts filter
      });

      if (result.success) {
        // Flatten CVEs from all devices
        const allCves = [];
        Object.values(result.overview || {}).forEach(deviceData => {
          if (deviceData.cves && deviceData.cves.length > 0) {
            allCves.push(...deviceData.cves);
          }
        });

        // Deduplicate by CVE ID and sort by CVSS score
        const uniqueCves = Array.from(
          new Map(allCves.map(cve => [cve.cve_id, cve])).values()
        ).sort((a, b) => (b.cvss_score || 0) - (a.cvss_score || 0));

        setCriticalCVEs(uniqueCves.slice(0, 10));

        // Clear any previous errors if successful
        if (uniqueCves.length === 0 && selectedDevices.length > 0) {
          console.warn('No critical CVEs found for selected devices in the specified time range');
        }
      } else {
        throw new Error(result.error || 'Failed to fetch CVE data');
      }
    } catch (error) {
      console.error('Failed to load critical CVEs:', error);

      // Retry logic with exponential backoff
      if (retryCount < MAX_RETRIES) {
        const delay = Math.pow(2, retryCount) * 1000; // 1s, 2s, 4s
        console.log(`Retrying CVE fetch in ${delay/1000}s... (attempt ${retryCount + 1}/${MAX_RETRIES})`);
        setTimeout(() => {
          loadCriticalCVEs(retryCount + 1);
        }, delay);
      } else {
        setError(`CVE Feed Error: ${error.message || 'Unable to fetch CVE data from sources (NVD, CIRCL, CVE.org). Please check your internet connection or try again later.'}`);
        setCriticalCVEs([]); // Clear CVEs on error, don't show stale data
      }
    } finally {
      setCveLoading(false);
    }
  };

  const buildFilterParams = (overrides = {}) => {
    const nextCountry = overrides.country !== undefined ? overrides.country : countryFilter;
    const nextOrganization = overrides.organization !== undefined ? overrides.organization : organizationFilter;

    const params = {};
    if (nextCountry) params.country = nextCountry;
    if (nextOrganization) params.organization = nextOrganization;

    return { params, nextCountry, nextOrganization };
  };

  const loadData = async (overrides = {}, retryCount = 0) => {
    const { silent = false, ...filterOverrides } = overrides;
    const { params, nextCountry, nextOrganization } = buildFilterParams(filterOverrides);
    const MAX_RETRIES = 2;

    try {
      if (silent) {
        setFilterLoading(true);
      } else {
        setLoading(true);
      }
      setError(null);

      const [analyticsRes, scansRes] = await Promise.all([
        getThreatAnalytics(params),
        getScanHistory(10)
      ]);

      if (analyticsRes.success) {
        setAnalytics(analyticsRes.data);

        const filters = analyticsRes.filters || {
          countries: [],
          organizations: [],
          countryToOrganizations: {}
        };
        setFilterOptions(filters);

        if (analyticsRes.applied) {
          setAppliedFilters({
            totalSamples: analyticsRes.applied.totalSamples || 0,
            filteredSamples: analyticsRes.applied.filteredSamples || 0
          });
        }

        const availableCountries = filters.countries || [];
        if (nextCountry && !availableCountries.some(country => country.code === nextCountry)) {
          setCountryFilter('');
        }

        const allowedOrganizations = (() => {
          if (nextCountry && filters.countryToOrganizations?.[nextCountry]) {
            return filters.countryToOrganizations[nextCountry];
          }
          return (filters.organizations || []).map(org => org.name);
        })();

        if (nextOrganization && !allowedOrganizations.includes(nextOrganization)) {
          setOrganizationFilter('');
        }
      } else {
        throw new Error('Failed to load analytics data');
      }

      if (scansRes.success) {
        setRecentScans(scansRes.data);

        if (!analyticsRes.applied) {
          setAppliedFilters({
            totalSamples: scansRes.data.length,
            filteredSamples: scansRes.data.length
          });
        }
      } else {
        throw new Error('Failed to load scan history');
      }
    } catch (error) {
      console.error('Failed to load overview data:', error);

      // Retry logic with exponential backoff
      if (retryCount < MAX_RETRIES) {
        const delay = Math.pow(2, retryCount) * 1000; // 1s, 2s, 4s
        console.log(`Retrying in ${delay/1000}s... (attempt ${retryCount + 1}/${MAX_RETRIES})`);
        setTimeout(() => {
          loadData(overrides, retryCount + 1);
        }, delay);
      } else {
        setError(`Failed to load dashboard data: ${error.message}. Please refresh the page.`);
      }
    } finally {
      if (silent) {
        setFilterLoading(false);
      } else {
        setLoading(false);
      }
    }
  };

  const getScanCountryCode = (scan) => {
    const result = scan?.result || {};
    if (result.abuseIPDB?.countryCode) return result.abuseIPDB.countryCode;
    if (result.shodan?.country_code) return result.shodan.country_code;
    if (result.greynoise?.metadata?.country_code) return result.greynoise.metadata.country_code;
    return null;
  };

  const getScanOrganization = (scan) => {
    const result = scan?.result || {};
    const normalize = (value) => {
      if (!value) return null;
      const trimmed = value.trim();
      if (!trimmed || trimmed.toLowerCase() === 'unknown') return null;
      return trimmed;
    };

    const candidates = [
      normalize(result.shodan?.org),
      normalize(result.greynoise?.metadata?.organization),
      normalize(result.abuseIPDB?.isp),
      normalize(result.abuseIPDB?.domain)
    ];

    return candidates.find(Boolean) || null;
  };

  const matchesActiveFilters = (scan) => {
    const countryCode = getScanCountryCode(scan);
    const organizationName = getScanOrganization(scan);

    const countryMatch = !countryFilter || countryCode === countryFilter;
    const organizationMatch = !organizationFilter || organizationName === organizationFilter;

    return countryMatch && organizationMatch;
  };

  const filteredRecentScans = recentScans.filter(matchesActiveFilters);

  const exportMaliciousIOCs = () => {
    const maliciousScans = filteredRecentScans.filter(scan => {
      const malicious = scan.result?.virusTotal?.malicious || 0;
      return malicious > 0;
    });

    const iocList = maliciousScans.map(scan => scan.ioc).join('\n');
    const blob = new Blob([iocList], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `malicious-iocs-${new Date().toISOString().split('T')[0]}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportSTIXFormat = () => {
    const maliciousScans = filteredRecentScans.filter(scan => {
      const malicious = scan.result?.virusTotal?.malicious || 0;
      return malicious > 0;
    });

    const stixBundle = {
      type: 'bundle',
      id: `bundle--${crypto.randomUUID()}`,
      objects: maliciousScans.map(scan => ({
        type: 'indicator',
        spec_version: '2.1',
        id: `indicator--${crypto.randomUUID()}`,
        created: new Date(scan.timestamp).toISOString(),
        modified: new Date(scan.timestamp).toISOString(),
        name: `Malicious ${scan.type.toUpperCase()}: ${scan.ioc}`,
        pattern: scan.type === 'ip'
          ? `[ipv4-addr:value = '${scan.ioc}']`
          : scan.type === 'domain'
          ? `[domain-name:value = '${scan.ioc}']`
          : `[file:hashes.MD5 = '${scan.ioc}']`,
        pattern_type: 'stix',
        valid_from: new Date(scan.timestamp).toISOString(),
        indicator_types: ['malicious-activity'],
        description: `Detected as malicious by ${scan.result?.virusTotal?.malicious || 0} engines`
      }))
    };

    const blob = new Blob([JSON.stringify(stixBundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `threat-intel-stix-${new Date().toISOString().split('T')[0]}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const copyMaliciousIOCs = () => {
    const maliciousScans = filteredRecentScans.filter(scan => {
      const malicious = scan.result?.virusTotal?.malicious || 0;
      return malicious > 0;
    });

    const iocList = maliciousScans.map(scan => scan.ioc).join('\n');
    navigator.clipboard.writeText(iocList);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const typeData = useMemo(() =>
    analytics ? Object.entries(analytics.byType).map(([name, value]) => ({
      name: name.toUpperCase(),
      value
    })) : [],
    [analytics]
  );

  const countryNameMap = new Map(
    (filterOptions.countries || []).map(country => [country.code, country.name])
  );

  const geoData = useMemo(() =>
    analytics ? Object.entries(analytics.geographicData)
      .map(([code, value]) => ({
        name: countryNameMap.get(code) || code,
        code,
        threats: value
      }))
      .sort((a, b) => b.threats - a.threats)
      .slice(0, 10) : [],
    [analytics, countryNameMap]
  );

  const countryOptions = filterOptions.countries || [];
  const organizationOptions = (() => {
    if (countryFilter && filterOptions.countryToOrganizations?.[countryFilter]) {
      const allowed = new Set(filterOptions.countryToOrganizations[countryFilter]);
      return (filterOptions.organizations || []).filter(org => allowed.has(org.name));
    }
    return filterOptions.organizations || [];
  })();

  const appliedCounts = {
    total: appliedFilters?.totalSamples ?? filteredRecentScans.length,
    filtered: appliedFilters?.filteredSamples ?? filteredRecentScans.length
  };

  const handleCountryChange = async (event) => {
    const value = event.target.value;
    const normalized = value === 'all' ? '' : value;

    let nextOrganization = organizationFilter;
    if (normalized) {
      const allowed = filterOptions.countryToOrganizations?.[normalized] || [];
      if (!allowed.includes(nextOrganization)) {
        nextOrganization = '';
        setOrganizationFilter('');
      }
    }

    setCountryFilter(normalized);
    await loadData({ country: normalized, organization: nextOrganization, silent: true });
  };

  const handleOrganizationChange = async (event) => {
    const value = event.target.value;
    const normalized = value === 'all' ? '' : value;
    setOrganizationFilter(normalized);
    await loadData({ organization: normalized, silent: true });
  };

  const handleResetFilters = async () => {
    setCountryFilter('');
    setOrganizationFilter('');
    await loadData({ country: '', organization: '', silent: true });
  };

  // Device Filter Handlers
  const handleSelectAll = () => {
    const deviceIds = configuredDevices.map(d => d.id);
    setSelectedDevices(deviceIds);
    localStorage.setItem('selectedDevices', JSON.stringify(deviceIds));
  };

  const handleDeselectAll = () => {
    setSelectedDevices([]);
    localStorage.setItem('selectedDevices', JSON.stringify([]));
  };

  const handleDeviceToggle = (deviceId, checked) => {
    let newSelectedDevices;
    if (checked) {
      newSelectedDevices = [...selectedDevices, deviceId];
    } else {
      newSelectedDevices = selectedDevices.filter(id => id !== deviceId);
    }
    setSelectedDevices(newSelectedDevices);
    localStorage.setItem('selectedDevices', JSON.stringify(newSelectedDevices));
  };

  // Filter devices by search query (memoized)
  const filteredDevices = useMemo(() =>
    configuredDevices.filter(device =>
      device.display_name.toLowerCase().includes(deviceSearch.toLowerCase()) ||
      device.vendor.toLowerCase().includes(deviceSearch.toLowerCase()) ||
      (device.device_type && device.device_type.toLowerCase().includes(deviceSearch.toLowerCase()))
    ),
    [configuredDevices, deviceSearch]
  );

  // Get device priority badge color
  const getPriorityColor = (priority) => {
    switch(priority) {
      case 'high': return 'bg-red-500/20 text-red-400 border-red-500/30';
      case 'medium': return 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30';
      case 'low': return 'bg-green-500/20 text-green-400 border-green-500/30';
      default: return 'bg-gray-500/20 text-gray-400 border-gray-500/30';
    }
  };

  // Get device type icon/emoji
  const getDeviceIcon = (deviceType) => {
    const type = (deviceType || '').toLowerCase();
    if (type.includes('firewall')) return '🛡️';
    if (type.includes('server')) return '🖥️';
    if (type.includes('router')) return '📡';
    if (type.includes('switch')) return '🔌';
    if (type.includes('storage')) return '💾';
    if (type.includes('database')) return '🗄️';
    return '📱';
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyber-primary"></div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-3xl font-bold text-cyber-text">Threat Intelligence Overview</h2>
        <p className="text-gray-400 mt-1">Real-time cybersecurity threat monitoring</p>
      </div>

      {/* CVE Time Range & Device Filters */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {/* Time Range Selector */}
        <div className="glass p-4 rounded-lg border border-cyber-border/70">
          <div className="flex items-center gap-2 mb-3">
            <Clock className="w-4 h-4 text-cyber-primary" />
            <span className="text-sm font-semibold text-cyber-text">CVE Time Range</span>
          </div>
          <div className="flex gap-2">
            {[7, 14, 30, 90].map(days => (
              <button
                key={days}
                onClick={() => setCveTimeRange(days)}
                className={`flex-1 px-3 py-2 rounded-lg text-sm font-medium transition-all ${
                  cveTimeRange === days
                    ? 'bg-cyber-primary text-cyber-bg shadow-lg'
                    : 'bg-cyber-card text-gray-400 hover:text-cyber-text border border-cyber-border hover:border-cyber-primary'
                }`}
              >
                {days}d
              </button>
            ))}
          </div>
        </div>

        {/* Alerts Only Toggle */}
        <div className="glass p-4 rounded-lg border border-cyber-border/70">
          <div className="flex items-center gap-2 mb-3">
            <AlertTriangle className="w-4 h-4 text-amber-500" />
            <span className="text-sm font-semibold text-cyber-text">Filter Options</span>
          </div>
          <button
            onClick={() => setAlertsOnly(!alertsOnly)}
            className={`w-full px-4 py-2 rounded-lg text-sm font-medium transition-all ${
              alertsOnly
                ? 'bg-amber-500 text-cyber-bg shadow-lg'
                : 'bg-cyber-card text-gray-400 hover:text-cyber-text border border-cyber-border hover:border-amber-500'
            }`}
          >
            {alertsOnly ? '🔔 Alerts Only (ON)' : '📋 All CVEs'}
          </button>
          <p className="text-xs text-gray-400 mt-2 text-center">
            {alertsOnly ? 'Showing CVEs from CVEFeed alerts' : 'Showing all matching CVEs'}
          </p>
        </div>

        {/* Device Filter - Enhanced with Checkboxes + Add Device Button */}
        <div className="glass p-4 rounded-lg border border-cyber-border/70">
          <div className="flex justify-between items-center mb-3">
            <label className="text-sm font-semibold text-cyber-text">
              Filter by Devices ({selectedDevices.length}/{configuredDevices.length} selected)
            </label>
            <div className="flex gap-2">
              <button
                onClick={() => setShowDeviceModal(true)}
                className="text-xs px-3 py-1.5 bg-cyber-primary hover:bg-cyber-primary/80 rounded transition-colors flex items-center gap-1"
                title="Add new device"
              >
                <Plus size={14} />
                Add Device
              </button>
              <button
                onClick={handleSelectAll}
                disabled={selectedDevices.length === configuredDevices.length}
                className="text-xs px-2 py-1 bg-cyber-primary/20 hover:bg-cyber-primary/30 rounded transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
              >
                Select All
              </button>
              <button
                onClick={handleDeselectAll}
                disabled={selectedDevices.length === 0}
                className="text-xs px-2 py-1 bg-cyber-card hover:bg-cyber-border rounded transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
              >
                Clear
              </button>
            </div>
          </div>

          {/* Search input */}
          {configuredDevices.length > 5 && (
            <div className="mb-3 relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-500 pointer-events-none" />
              <input
                type="text"
                placeholder="Search devices..."
                value={deviceSearch}
                onChange={(e) => setDeviceSearch(e.target.value)}
                className="w-full pl-10 pr-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text text-sm focus:outline-none focus:ring-2 focus:ring-cyber-primary placeholder-gray-500"
              />
              {deviceSearch && (
                <button
                  onClick={() => setDeviceSearch('')}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-400 hover:text-cyber-text"
                >
                  ✕
                </button>
              )}
            </div>
          )}

          {/* Device list with checkboxes */}
          <div className="max-h-48 overflow-y-auto space-y-2 pr-1">
            {filteredDevices.length === 0 ? (
              <p className="text-xs text-gray-400 text-center py-4">No devices found</p>
            ) : (
              filteredDevices.map(device => (
                <label
                  key={device.id}
                  className="flex items-center gap-3 p-2 hover:bg-cyber-card/50 rounded cursor-pointer transition-colors group"
                >
                  <input
                    type="checkbox"
                    checked={selectedDevices.includes(device.id)}
                    onChange={(e) => handleDeviceToggle(device.id, e.target.checked)}
                    className="w-4 h-4 rounded border-cyber-border text-cyber-primary focus:ring-cyber-primary focus:ring-2 cursor-pointer"
                  />
                  <span className="text-lg flex-shrink-0">{getDeviceIcon(device.device_type)}</span>
                  <div className="flex-1 min-w-0">
                    <div className="text-sm text-cyber-text font-medium truncate group-hover:text-cyber-primary transition-colors">
                      {device.display_name}
                    </div>
                    <div className="text-xs text-gray-400 truncate">
                      {device.vendor}
                    </div>
                  </div>
                  <div className="flex gap-1 flex-shrink-0">
                    {device.priority && (
                      <span className={`text-xs px-1.5 py-0.5 rounded border ${getPriorityColor(device.priority)}`}>
                        {String(device.priority).charAt(0).toUpperCase()}
                      </span>
                    )}
                    {device.device_type && (
                      <span className="text-xs px-1.5 py-0.5 bg-gray-500/20 text-gray-400 rounded border border-gray-500/30">
                        {device.device_type.split('_')[0]}
                      </span>
                    )}
                  </div>
                </label>
              ))
            )}
          </div>

          {/* Footer info */}
          <div className="mt-3 pt-3 border-t border-cyber-border/50">
            <p className="text-xs text-gray-400">
              {selectedDevices.length === 0
                ? '⚠️ No devices selected - showing all CVEs'
                : selectedDevices.length === configuredDevices.length
                ? '✓ All devices selected'
                : `${selectedDevices.length} device${selectedDevices.length !== 1 ? 's' : ''} active`}
            </p>
          </div>
        </div>
      </div>

      {/* Error Display */}
      {error && (
        <div className="glass border-l-4 border-red-500 bg-red-900/10 rounded-lg p-4 mb-6">
          <div className="flex items-start gap-3">
            <AlertCircle className="text-red-500 flex-shrink-0 mt-0.5" size={20} />
            <div className="flex-1">
              <h3 className="text-red-400 font-semibold mb-1">Error Loading Data</h3>
              <p className="text-gray-300 text-sm">{error}</p>
            </div>
            <button
              onClick={() => setError(null)}
              className="text-gray-400 hover:text-red-400 transition-colors"
              title="Dismiss error"
            >
              ✕
            </button>
          </div>
        </div>
      )}

      {/* Critical CVE Alert - Collapsible */}
      {!cveLoading && criticalCVEs.length > 0 && (
        <div className="glass border-l-4 border-red-500 bg-red-900/10 rounded-lg overflow-hidden">
          {/* Collapsible Header */}
          <button
            onClick={() => setCveExpanded(!cveExpanded)}
            className="w-full p-5 flex items-center justify-between hover:bg-red-900/5 transition-colors"
          >
            <div className="flex items-center gap-4">
              <AlertCircle className="text-red-500" size={24} />
              <div className="text-left">
                <h3 className="text-lg font-semibold text-red-400">
                  {criticalCVEs.length} Critical CVE{criticalCVEs.length !== 1 ? 's' : ''} - Last {cveTimeRange} Days
                </h3>
                <p className="text-gray-300 text-sm">
                  {selectedDevices.length === configuredDevices.length
                    ? 'All configured devices'
                    : `${selectedDevices.length} device(s) selected`
                  }
                </p>
              </div>
            </div>
            <ChevronDown
              className={`text-red-400 transition-transform ${cveExpanded ? 'rotate-180' : ''}`}
              size={20}
            />
          </button>

          {/* Collapsible Content */}
          {cveExpanded && (
            <div className="px-5 pb-5 space-y-3">
              {criticalCVEs.slice(0, 5).map((cve) => (
                <div key={cve.cve_id} className="bg-gray-900/50 border border-red-900/50 rounded-lg p-4">
                  <div className="flex items-start justify-between gap-4 mb-2">
                    <div className="flex-1">
                      <div className="flex items-center gap-2 mb-1">
                        <button
                          onClick={() => {
                            setSelectedCVE(cve.cve_id);
                            setShowCVEModal(true);
                          }}
                          className="font-mono text-sm font-semibold text-red-400 hover:text-red-300 hover:underline flex items-center gap-1 transition-colors"
                        >
                          {cve.cve_id}
                        </button>
                        <a
                          href={`https://nvd.nist.gov/vuln/detail/${cve.cve_id}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-gray-400 hover:text-gray-300"
                          title="View on NVD"
                        >
                          <ExternalLink size={12} />
                        </a>
                        <span className="text-xs text-gray-500">
                          • {new Date(cve.published_at).toLocaleDateString()}
                        </span>
                      </div>
                      <p className="text-sm text-gray-300 line-clamp-2">
                        {cve.summary || cve.description}
                      </p>
                    </div>
                    <div className="flex flex-col gap-2 text-right flex-shrink-0">
                      {cve.priority_score && (
                        <span className="text-xs font-semibold px-2 py-1 rounded bg-red-600 text-white">
                          Priority: {cve.priority_score}
                        </span>
                      )}
                      {/* Severity Badge with KEV Escalation */}
                      <div className="flex flex-col gap-1">
                        <span
                          className={`text-xs font-semibold px-3 py-1.5 rounded ${getSeverityColor(cve.severity)}`}
                          title={cve.escalated_by_kev ? `Original: ${cve.original_severity?.toUpperCase()} → Escalated by CISA KEV` : ''}
                        >
                          {cve.severity?.toUpperCase() || 'UNKNOWN'}
                        </span>
                        {cve.escalated_by_kev && (
                          <span className="text-[10px] px-2 py-1 bg-red-800/80 text-white rounded flex items-center justify-center gap-1 border border-red-500 font-bold">
                            <ArrowUp size={10} className="inline" />
                            CISA KEV
                          </span>
                        )}
                      </div>
                      <span className={`text-xs font-semibold px-2 py-1 rounded ${
                        cve.severity?.toLowerCase() === 'gravissimo'
                          ? 'bg-red-700 text-white'
                          : cve.severity?.toLowerCase() === 'critical'
                          ? 'bg-red-700 text-white'
                          : cve.severity?.toLowerCase() === 'high'
                          ? 'bg-orange-600 text-white'
                          : 'bg-yellow-600 text-white'
                      }`}>
                        CVSS: {cve.cvss_score || 'N/A'}
                      </span>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2 mt-3">
                    {/* KEV Escalation Badge - Show original severity */}
                    {cve.escalated_by_kev && cve.original_severity && (
                      <span className="text-xs px-2 py-1 bg-red-900/70 text-red-200 rounded border border-red-600 font-semibold">
                        Original: {cve.original_severity.toUpperCase()}
                      </span>
                    )}
                    {cve.kev_data?.ransomware && (
                      <span className="text-xs px-2 py-1 bg-red-900/50 text-red-300 rounded border border-red-700/50 animate-pulse font-bold">
                        🔥 RANSOMWARE
                      </span>
                    )}
                    {cve.kev_data?.due_date && (
                      <span className="text-xs px-2 py-1 bg-amber-900/50 text-amber-300 rounded border border-amber-700/50">
                        KEV Due: {new Date(cve.kev_data.due_date).toLocaleDateString()}
                      </span>
                    )}
                    {cve.epss_score && (
                      <span className="text-xs px-2 py-1 bg-purple-900/50 text-purple-300 rounded border border-purple-700/50">
                        EPSS: {(parseFloat(cve.epss_score) * 100).toFixed(1)}%
                      </span>
                    )}
                    {cve.exploit_available && (
                      <span className="text-xs px-2 py-1 bg-red-900/50 text-red-300 rounded border border-red-700/50">
                        ⚠️ Exploit Available
                      </span>
                    )}
                    {cve.apt_groups && cve.apt_groups.length > 0 && (
                      <span className="text-xs px-2 py-1 bg-orange-900/50 text-orange-300 rounded border border-orange-700/50">
                        APT: {cve.apt_groups.join(', ')}
                      </span>
                    )}
                    {cve.matched_device && (
                      <span className="text-xs px-2 py-1 bg-blue-900/50 text-blue-300 rounded border border-blue-700/50">
                        📱 {cve.matched_device}
                      </span>
                    )}
                  </div>
                </div>
              ))}
              {criticalCVEs.length > 5 && (
                <div className="mt-4 text-center">
                  <button
                    onClick={() => {
                      // Navigate to CVE tab - you may need to adjust this based on your routing
                      window.location.hash = 'cve-tab';
                    }}
                    className="text-sm text-red-400 hover:text-red-200 underline transition-colors"
                  >
                    View all {criticalCVEs.length} critical CVEs in CVE Dashboard →
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Filters */}
      <div className="glass p-5 rounded-lg border border-cyber-border/70 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Filter className="w-4 h-4 text-cyber-primary" />
            <h3 className="text-sm font-semibold text-cyber-text">Filters</h3>
          </div>
          <div className="flex items-center gap-3">
            {filterLoading && (
              <div className="flex items-center gap-2 text-xs text-cyber-primary">
                <span className="inline-block w-3 h-3 border-2 border-cyber-primary border-t-transparent rounded-full animate-spin" />
                Updating…
              </div>
            )}
            <div className="text-xs text-gray-400">
              Showing <span className="text-cyber-primary font-semibold">{appliedCounts.filtered}</span> of <span className="text-cyber-primary font-semibold">{appliedCounts.total}</span> scans
            </div>
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="flex flex-col gap-2">
            <label className="text-xs uppercase tracking-wide text-gray-400">Country</label>
            <select
              value={countryFilter || 'all'}
              onChange={handleCountryChange}
              className="w-full px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
            >
              <option value="all">All countries</option>
              {countryOptions.map(country => (
                <option key={country.code} value={country.code}>
                  {country.name} • {country.count}
                </option>
              ))}
            </select>
          </div>
          <div className="flex flex-col gap-2">
            <label className="text-xs uppercase tracking-wide text-gray-400">Organization</label>
            <select
              value={organizationFilter || 'all'}
              onChange={handleOrganizationChange}
              disabled={organizationOptions.length === 0}
              className={`w-full px-4 py-2 bg-cyber-card border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary ${organizationOptions.length === 0 ? 'border-cyber-border/60 text-gray-400 cursor-not-allowed' : 'border-cyber-border'}`}
            >
              <option value="all">All organizations</option>
              {organizationOptions.map(org => (
                <option key={org.name} value={org.name}>
                  {org.name} • {org.count}
                </option>
              ))}
            </select>
            {organizationFilter && !organizationOptions.some(org => org.name === organizationFilter) && (
              <span className="text-[11px] text-yellow-400">No data for this organization within the selected country.</span>
            )}
          </div>
          <div className="flex items-end">
            <button
              onClick={handleResetFilters}
              disabled={!countryFilter && !organizationFilter}
              className={`w-full px-4 py-2 rounded-lg border transition ${!countryFilter && !organizationFilter ? 'border-cyber-border text-gray-400 cursor-not-allowed bg-cyber-card/40' : 'border-cyber-primary text-cyber-primary hover:bg-cyber-primary/10'}`}
            >
              Reset Filters
            </button>
          </div>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Total Scans"
          value={analytics?.totalScans || 0}
          icon={Activity}
          color="text-cyber-primary"
        />
        <StatCard
          title="Malicious"
          value={analytics?.maliciousCount || 0}
          icon={AlertTriangle}
          color="text-red-500"
        />
        <StatCard
          title="Countries"
          value={Object.keys(analytics?.geographicData || {}).length}
          icon={TrendingUp}
          color="text-green-500"
        />
        <StatCard
          title="Clean"
          value={(analytics?.totalScans || 0) - (analytics?.maliciousCount || 0)}
          icon={Shield}
          color="text-green-500"
        />
      </div>

      {/* SOC Quick Actions */}
      <div className="glass p-6 rounded-lg border border-cyber-primary/30">
        <h3 className="text-lg font-semibold mb-4 text-cyber-text flex items-center gap-2">
          <Shield className="w-5 h-5 text-cyber-primary" />
          SOC Quick Actions
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <button
            onClick={exportMaliciousIOCs}
            className="glass p-4 rounded-lg border border-cyber-border hover:border-cyber-primary transition-all group"
          >
            <div className="flex items-center gap-3">
              <Download className="w-5 h-5 text-cyber-primary group-hover:scale-110 transition-transform" />
              <div className="text-left">
                <p className="font-semibold text-cyber-text">Export IOCs</p>
                <p className="text-xs text-gray-400">Download malicious indicators</p>
              </div>
            </div>
          </button>

          <button
            onClick={exportSTIXFormat}
            className="glass p-4 rounded-lg border border-cyber-border hover:border-cyber-primary transition-all group"
          >
            <div className="flex items-center gap-3">
              <FileText className="w-5 h-5 text-cyber-primary group-hover:scale-110 transition-transform" />
              <div className="text-left">
                <p className="font-semibold text-cyber-text">Export STIX</p>
                <p className="text-xs text-gray-400">STIX 2.1 bundle format</p>
              </div>
            </div>
          </button>

          <button
            onClick={copyMaliciousIOCs}
            className="glass p-4 rounded-lg border border-cyber-border hover:border-cyber-primary transition-all group"
          >
            <div className="flex items-center gap-3">
              {copied ? (
                <CheckCircle className="w-5 h-5 text-green-500" />
              ) : (
                <Copy className="w-5 h-5 text-cyber-primary group-hover:scale-110 transition-transform" />
              )}
              <div className="text-left">
                <p className="font-semibold text-cyber-text">
                  {copied ? 'Copied!' : 'Copy IOCs'}
                </p>
                <p className="text-xs text-gray-400">To clipboard</p>
              </div>
            </div>
          </button>
        </div>

        {/* Threat Summary */}
        <div className="mt-6 p-4 bg-cyber-card rounded-lg border border-yellow-500/30">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-yellow-500 flex-shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold text-yellow-400 mb-1">Threat Intelligence Summary</p>
              <p className="text-sm text-gray-300">
              {analytics?.maliciousCount || 0} malicious indicators detected in the last {appliedCounts.filtered} scans.
                {analytics?.maliciousCount > 0 && (
                  <span className="text-red-400 font-semibold"> Immediate action recommended.</span>
                )}
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Scan Types */}
        <div className="glass p-6 rounded-lg">
          <h3 className="text-lg font-semibold mb-4 text-cyber-text">Scan Types Distribution</h3>
          <ResponsiveContainer width="100%" height={300}>
            <PieChart>
              <Pie
                data={typeData}
                cx="50%"
                cy="50%"
                labelLine={false}
                label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                outerRadius={100}
                fill="#8884d8"
                dataKey="value"
              >
                {typeData.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                ))}
              </Pie>
              <Tooltip />
            </PieChart>
          </ResponsiveContainer>
        </div>

        {/* Top Countries */}
        <div className="glass p-6 rounded-lg">
          <h3 className="text-lg font-semibold mb-4 text-cyber-text">Top Threat Origins</h3>
          <ResponsiveContainer width="100%" height={300}>
            <BarChart data={geoData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e2847" />
              <XAxis dataKey="name" stroke="#64748b" />
              <YAxis stroke="#64748b" />
              <Tooltip
                contentStyle={{ backgroundColor: '#151930', border: '1px solid #1e2847' }}
              />
              <Bar dataKey="threats" fill="#00d9ff" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Recent Scans */}
      <div className="glass p-6 rounded-lg">
        <h3 className="text-lg font-semibold mb-4 text-cyber-text">Recent Scans</h3>
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr className="border-b border-cyber-border text-left">
                <th className="pb-3 text-gray-400 font-medium">IOC</th>
                <th className="pb-3 text-gray-400 font-medium">Type</th>
                <th className="pb-3 text-gray-400 font-medium">Status</th>
                <th className="pb-3 text-gray-400 font-medium">Detections</th>
                <th className="pb-3 text-gray-400 font-medium">Time</th>
              </tr>
            </thead>
            <tbody>
          {filteredRecentScans.length === 0 && (
            <tr>
              <td colSpan={5} className="py-6 text-center text-gray-400 text-sm">
                No scans match the selected filters yet.
              </td>
            </tr>
          )}
          {filteredRecentScans.map((scan, idx) => {
                const malicious = scan.result?.virusTotal?.malicious || 0;
                const total = scan.result?.virusTotal?.total || 0;

                return (
                  <tr key={idx} className="border-b border-cyber-border/50">
                    <td className="py-3 text-cyber-text font-mono text-sm">{scan.ioc}</td>
                    <td className="py-3">
                      <span className="px-2 py-1 bg-cyber-primary/10 text-cyber-primary rounded text-xs">
                        {scan.type.toUpperCase()}
                      </span>
                    </td>
                    <td className="py-3">
                      <span className={`px-2 py-1 rounded text-xs ${
                        malicious > 0
                          ? 'bg-red-500/10 text-red-500'
                          : 'bg-green-500/10 text-green-500'
                      }`}>
                        {malicious > 0 ? 'Malicious' : 'Clean'}
                      </span>
                    </td>
                    <td className="py-3 text-cyber-text">{malicious}/{total}</td>
                    <td className="py-3 text-gray-400 text-sm">
                      {new Date(scan.timestamp).toLocaleString()}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* CVE Detail Modal */}
      {showCVEModal && selectedCVE && (
        <CVEDetailModal
          cveId={selectedCVE}
          onClose={() => {
            setShowCVEModal(false);
            setSelectedCVE(null);
          }}
          provider="database"
        />
      )}

      {/* Device Management Modal */}
      <DeviceManagementModal
        isOpen={showDeviceModal}
        onClose={() => setShowDeviceModal(false)}
        onDeviceAdded={() => {
          loadConfiguredDevices(); // Refresh device list
        }}
      />
    </div>
  );
}

const StatCard = React.memo(({ title, value, icon: Icon, color }) => {
  return (
    <div className="glass p-6 rounded-lg">
      <div className="flex items-center justify-between">
        <div>
          <p className="text-gray-400 text-sm">{title}</p>
          <p className={`text-3xl font-bold mt-2 ${color}`}>{value}</p>
        </div>
        <Icon className={color} size={24} />
      </div>
    </div>
  );
});
