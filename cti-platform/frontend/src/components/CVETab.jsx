'use client';

import { useState, useEffect, useMemo } from 'react';
import PropTypes from 'prop-types';
import {
  AlertTriangle,
  Info,
  Shield,
  Clock,
  Search,
  Target,
  ExternalLink,
  Loader2,
  Globe,
  Filter,
  BarChart3,
  RefreshCcw,
  Flame,
  Activity,
  CheckCircle,
  XCircle,
  AlertCircle,
  Database,
  ChevronDown,
  Download,
  FileJson,
  FileSpreadsheet,
  X,
  SlidersHorizontal,
  Maximize2
} from 'lucide-react';
import CustomTooltip from './Tooltip';
import CopyButton from './CopyButton';
import CVEImportControl from './CVEImportControl';
import VendorFilter from './VendorFilter';
import SortControls from './SortControls';
import DataFreshnessIndicator from './DataFreshnessIndicator';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip as RechartsTooltip
} from 'recharts';
import {
  getWindowsCVEs,
  searchCVEs,
  getCVEDetails,
  getOpenCTICVEs,
  getOpenCTICVE,
  getDatabaseCVEs,
  searchDatabaseCVE,
  searchDatabaseCVEs,
  getCVECount,
  getAllVendorCVEs,
  getVendorCVEs
} from '../services/api';
import {
  formatDate,
  formatDateShort,
  formatRelativeTime,
  normalizeSeverity,
  getSeverityBadgeClass,
  getSeverityIconClass,
  getSortComparator,
  matchesSearchTerm,
  getProviderLabel
} from '../utils/cveUtils';

const PROVIDERS = [
  { id: 'auto', label: 'Auto (Recommended)', description: 'Smart fallback: Database → NVD → CIRCL → OpenCTI' },
  { id: 'database', label: 'Local Database', description: 'Imported CVEs from last year (daily sync at 2 AM)' },
  { id: 'vendor', label: 'Vendor Sources', description: 'Palo Alto, Splunk, Microsoft Exchange' },
  { id: 'nvd', label: 'NVD', description: 'US National Vulnerability Database' },
  { id: 'cve_org', label: 'CVE.org', description: 'Official CVE Services' },
  { id: 'circl', label: 'CIRCL', description: 'Community CVE Feed' },
  { id: 'opencti', label: 'OpenCTI', description: 'Threat Intelligence Platform (requires data import)' }
];

const PRESET_CATEGORIES = [
  'Windows',
  'Linux',
  'Cisco',
  'Palo Alto',
  'F5 BIG-IP',
  'VMware',
  'Apache',
  'Docker',
  'Kubernetes'
];

const SEVERITY_LEVELS = [
  { id: 'gravissimo', label: 'GRAVISSIMO', color: 'bg-gradient-to-r from-red-600 to-red-900 text-white border-2 border-red-500 animate-pulse font-bold' },
  { id: 'critical', label: 'Critical', color: 'bg-red-500/10 text-red-400 border border-red-500/40' },
  { id: 'high', label: 'High', color: 'bg-orange-500/10 text-orange-300 border border-orange-500/40' },
  { id: 'medium', label: 'Medium', color: 'bg-yellow-500/10 text-yellow-300 border border-yellow-500/40' },
  { id: 'low', label: 'Low', color: 'bg-green-500/10 text-green-300 border border-green-500/40' }
];

// Database can handle large result sets - increased from 40 to 1000
// For other providers, keep smaller limit due to API constraints
const DEFAULT_LIMIT = 40;
const DATABASE_DEFAULT_LIMIT = 1000;

// ✅ REMOVED: Old date and severity functions - now using centralized utilities from cveUtils.js

const buildTimelineData = (cves) => {
  const buckets = new Map();

  cves.forEach((cve) => {
    if (!cve.published) return;
    const date = new Date(cve.published);
    if (Number.isNaN(date.getTime())) return;
    const key = date.toISOString().slice(0, 10);
    const bucket = buckets.get(key) || { date: key, total: 0, critical: 0, high: 0 };
    bucket.total += 1;
    // Count GRAVISSIMO as critical for timeline purposes
    if (cve.severity === 'critical' || cve.severity === 'gravissimo') bucket.critical += 1;
    if (cve.severity === 'high') bucket.high += 1;
    buckets.set(key, bucket);
  });

  return Array.from(buckets.values()).sort((a, b) => new Date(a.date) - new Date(b.date));
};

const buildSeverityStats = (cves) => {
  const stats = { gravissimo: 0, critical: 0, high: 0, medium: 0, low: 0 };
  cves.forEach((cve) => {
    if (stats[cve.severity] !== undefined) {
      stats[cve.severity] += 1;
    }
  });
  return stats;
};

const normalizeCVEEntry = (entry, providerId) => {
  // Handle Vendor format
  if (providerId === 'vendor') {
    const cvssScore = parseFloat(entry.cvss_score) || 0;
    const severity = entry.severity || normalizeSeverity(entry.severity, cvssScore);

    return {
      id: entry.cve_id || entry.id,
      summary: entry.summary || entry.description || 'No description available',
      published: entry.published_at || entry.published,
      modified: entry.modified_at || entry.modified,
      cvss: cvssScore,
      cvss_score: cvssScore,
      severity: severity,
      vulnerable_products: entry.vulnerable_products || entry.affected_products || [],
      references: [],
      source: entry.source || (entry.vendor_sources && entry.vendor_sources[0]) || 'Vendor',
      vendor_sources: entry.vendor_sources || [],
      vendor_specific_data: entry.vendor_specific_data || {},
      advisory_url: entry.advisory_url,
      raw: entry
    };
  }

  // Handle OpenCTI format
  if (providerId === 'opencti') {
    const cvssScore = entry.cvss_score || 0;
    const severity = entry.severity || normalizeSeverity(entry.base_severity, cvssScore);

    return {
      id: entry.id || entry.cve_id,
      summary: entry.description || 'No description available',
      published: entry.published || entry.created,
      modified: entry.modified,
      cvss: cvssScore,
      severity: severity,
      vulnerable_products: entry.vulnerable_products || [],
      references: entry.references || [],
      source: entry.source || 'OpenCTI',
      status: entry.status,
      impact: entry.impact,
      attack_vector: entry.attack_vector,
      apt_groups: entry.apt_groups || [],
      raw: entry
    };
  }

  // Handle database format (from Redis/CVE Store)
  if (providerId === 'database') {
    const cvssScore = parseFloat(entry.cvss || entry.cvss_score) || 0;
    const severity = entry.severity || normalizeSeverity(entry.severity, cvssScore);

    return {
      id: entry.cve_id || entry.id,
      summary: entry.description || entry.summary || 'No description available',
      published: entry.published || entry.stored_at || entry.created,
      modified: entry.modified || entry.stored_at,
      cvss: cvssScore,
      severity: severity,
      vulnerable_products: entry.vulnerable_products || [],
      references: entry.references || [],
      source: entry.source || 'Database',
      apt_groups: entry.apt_groups || [],
      cisa_kev: entry.cisa_kev || false,
      exploited_in_wild: entry.exploited_in_wild || false,
      raw: entry
    };
  }

  // Handle NEW database format (from /vulnerabilities/search)
  if (entry.cve_id && entry.published_at) {
    const cvssScore = parseFloat(entry.cvss_score) || 0;
    const severity = entry.severity || normalizeSeverity(entry.severity, cvssScore);

    return {
      id: entry.cve_id, // Use cve_id as primary key
      summary: entry.summary || entry.description || 'No description available',
      published: entry.published_at,
      modified: entry.modified_at,
      cvss: cvssScore,
      severity: severity,
      vulnerable_products: entry.vulnerable_products || [],
      references: entry.references || [],
      source: entry.source || 'Database',
      apt_groups: entry.apt_groups || [],
      cisa_kev: entry.cisa_kev || false,
      exploited_in_wild: entry.exploited_in_wild || false,
      raw: entry
    };
  }

  // Handle OLD NVD/other formats (legacy)
  const cvssScore = typeof entry.cvss === 'number' ? entry.cvss : parseFloat(entry.cvss || 0) || 0;
  const severity = normalizeSeverity(entry.severity, cvssScore);
  const summary = entry.summary || entry.description || 'No summary available';

  const published = entry.published ? new Date(entry.published).toISOString() : null;
  const modified = entry.modified ? new Date(entry.modified).toISOString() : null;

  return {
    id: entry.id,
    summary,
    published,
    modified,
    cvss: cvssScore,
    severity,
    vulnerable_products: entry.vulnerable_products || [],
    references: entry.references || [],
    source: entry.source || getProviderLabel(providerId),
    raw: entry
  };
};

// ✅ ENHANCED: Get data source badge with OpenCTI support
const getDataSourceBadge = (cves, provider) => {
  if (cves.length === 0) return { text: 'No Data', color: 'bg-gray-500/10 text-gray-400 border-gray-500/40', icon: XCircle };

  // Database provider = always real data
  if (provider === 'database') {
    return { text: 'Local Database - Last Year CVEs', color: 'bg-blue-500/10 text-blue-400 border-blue-500/40', icon: Database };
  }

  // OpenCTI provider = threat intelligence platform
  if (provider === 'opencti') {
    const hasData = cves.some(cve => cve.source === 'OpenCTI');
    if (hasData) {
      return { text: 'OpenCTI Threat Intelligence', color: 'bg-purple-500/10 text-purple-400 border-purple-500/40', icon: Target };
    }
    return { text: 'OpenCTI - No Data', color: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/40', icon: AlertCircle };
  }

  // Check for mock data
  const hasMockData = cves.some(cve => cve.source === 'Mock' || cve.source === 'mock');
  const hasRealData = cves.some(cve => cve.source !== 'Mock' && cve.source !== 'mock');

  if (hasMockData && !hasRealData) {
    return { text: 'Mock Data - API unavailable', color: 'bg-red-500/10 text-red-400 border-red-500/40', icon: AlertCircle };
  }

  if (hasRealData) {
    // Check if data includes OpenCTI
    const sources = [...new Set(cves.map(cve => cve.source).filter(s => s && s !== 'Mock' && s !== 'mock'))];
    if (sources.length > 1) {
      return { text: `Multiple Sources: ${sources.join(', ')}`, color: 'bg-green-500/10 text-green-400 border-green-500/40', icon: CheckCircle };
    }
    return { text: `Real Data from ${getProviderLabel(provider)}`, color: 'bg-green-500/10 text-green-400 border-green-500/40', icon: CheckCircle };
  }

  return { text: 'Cached Data', color: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/40', icon: Database };
};

// Export CVE data to CSV
const exportToCSV = (cves, filename = 'cve_export.csv') => {
  if (!cves || cves.length === 0) {
    alert('No CVE data to export');
    return;
  }

  const headers = ['CVE ID', 'Severity', 'CVSS Score', 'Published Date', 'Modified Date', 'Summary', 'Source', 'Vulnerable Products'];
  const rows = cves.map(cve => [
    cve.id || cve.cve_id || '',
    (cve.severity || 'unknown').toUpperCase(),
    cve.cvss || cve.cvss_score || '0',
    formatDate(cve.published),
    formatDate(cve.modified),
    (cve.summary || cve.description || '').replace(/"/g, '""'), // Escape quotes
    cve.source || '',
    (cve.vulnerable_products || []).join('; ')
  ]);

  const csvContent = [
    headers.join(','),
    ...rows.map(row => row.map(cell => `"${cell}"`).join(','))
  ].join('\n');

  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
};

// Export CVE data to JSON
const exportToJSON = (cves, filename = 'cve_export.json') => {
  if (!cves || cves.length === 0) {
    alert('No CVE data to export');
    return;
  }

  const exportData = {
    exportDate: new Date().toISOString(),
    totalCVEs: cves.length,
    cves: cves.map(cve => ({
      cveId: cve.id || cve.cve_id,
      severity: cve.severity,
      cvssScore: cve.cvss || cve.cvss_score,
      publishedDate: cve.published,
      modifiedDate: cve.modified,
      summary: cve.summary || cve.description,
      source: cve.source,
      vulnerableProducts: cve.vulnerable_products || [],
      references: cve.references || [],
      aptGroups: cve.apt_groups || [],
      cisaKev: cve.cisa_kev || false,
      exploitedInWild: cve.exploited_in_wild || false
    }))
  };

  const jsonContent = JSON.stringify(exportData, null, 2);
  const blob = new Blob([jsonContent], { type: 'application/json' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
};

export default function CVETab() {
  // ✅ FIXED: Provider state management - start with auto to try all sources
  const [provider, setProvider] = useState('auto'); // Auto-fallback: tries Database → NVD → CIRCL → OpenCTI
  const [category, setCategory] = useState(''); // Empty when using auto/database
  const [activeKeyword, setActiveKeyword] = useState(''); // Empty initially
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilters, setSeverityFilters] = useState([]);
  const [cves, setCves] = useState([]);
  const [loading, setLoading] = useState(true);
  const [initialized, setInitialized] = useState(false);
  const [error, setError] = useState(null);
  const [selectedCVE, setSelectedCVE] = useState(null);
  const [cveDetails, setCveDetails] = useState(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [lastUpdate, setLastUpdate] = useState(null);
  const [dbCveCount, setDbCveCount] = useState(0);
  // ✅ FIXED: Dynamic year calculation - will always show current year
  const [selectedYear, setSelectedYear] = useState(() => new Date().getFullYear().toString());

  // NEW: Advanced filtering states
  const [cvssRange, setCvssRange] = useState([0, 10]); // CVSS score range
  const [productFilter, setProductFilter] = useState(''); // Product name filter
  const [showFiltersPanel, setShowFiltersPanel] = useState(false); // Toggle advanced filters
  const [showDetailModal, setShowDetailModal] = useState(false); // Detail modal state

  // NEW: Pagination state
  const [currentLimit, setCurrentLimit] = useState(DATABASE_DEFAULT_LIMIT);
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);

  // ✅ NEW: Real-time polling state
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [pollingInterval, setPollingInterval] = useState(null);

  // ✅ FIXED: Vendor filtering state - persisted in localStorage
  const [selectedVendors, setSelectedVendors] = useState(() => {
    try {
      const saved = localStorage.getItem('cve_selected_vendors');
      return saved ? JSON.parse(saved) : [];
    } catch (error) {
      console.warn('Failed to load saved vendor filters:', error);
      return [];
    }
  });

  // NEW: Sorting state
  const [sortBy, setSortBy] = useState('date');
  const [sortDirection, setSortDirection] = useState('desc');

  // Load database CVE count on mount
  useEffect(() => {
    const loadDbCount = async () => {
      try {
        const response = await getCVECount();
        if (response.success) {
          setDbCveCount(response.count || 0);
        }
      } catch (err) {
        console.error('Failed to load database CVE count:', err);
      }
    };
    loadDbCount();
  }, []);

  // ✅ FIXED: Unified effect to prevent duplicate API calls on mount
  useEffect(() => {
    // First load on mount
    if (!initialized) {
      if (provider === 'database') {
        // Load all CVEs from database without keyword
        loadCVEs({
          keyword: '',
          provider: 'database',
          updateSearchInput: false
        });
      } else if (category && category !== 'custom') {
        // Load with preset category for API providers
        loadCVEs({
          keyword: category,
          provider,
          useWindowsEndpoint: category.toLowerCase() === 'windows' && provider !== 'opencti'
        });
      } else {
        // ✅ FIX: Handle default case (auto provider with no category)
        // Load with default keyword to initialize the component
        loadCVEs({
          keyword: 'Windows',
          provider,
          useWindowsEndpoint: provider !== 'opencti' && provider !== 'database',
          updateSearchInput: false
        });
      }
      return;
    }

    // Subsequent loads after provider or category changes
    if (category === 'custom') {
      // Custom search - wait for user to submit
      return;
    }

    const keyword = provider === 'database' ? '' : (category || activeKeyword || '');
    loadCVEs({
      keyword,
      provider,
      useWindowsEndpoint: keyword.toLowerCase() === 'windows' && provider !== 'opencti' && provider !== 'database',
      updateSearchInput: false
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [category, provider, initialized]);

  // ✅ FIXED: Persist vendor selection to localStorage
  useEffect(() => {
    try {
      localStorage.setItem('cve_selected_vendors', JSON.stringify(selectedVendors));
    } catch (error) {
      console.warn('Failed to save vendor filters:', error);
    }
  }, [selectedVendors]);

  // Reload CVEs when vendor selection changes (only if vendor provider is active)
  useEffect(() => {
    if (provider === 'vendor' && initialized) {
      const keyword = activeKeyword || category || 'Windows';
      loadCVEs({
        keyword,
        provider: 'vendor',
        updateSearchInput: false
      });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVendors]);

  // ✅ NEW: Auto-refresh effect for real-time updates
  useEffect(() => {
    if (autoRefresh && initialized) {
      // Poll every 30 seconds for real-time updates
      const interval = setInterval(() => {
        const keyword = provider === 'database' ? '' : (activeKeyword || category || '');
        loadCVEs({
          keyword,
          provider,
          useWindowsEndpoint: keyword.toLowerCase() === 'windows' && provider !== 'opencti' && provider !== 'database',
          updateSearchInput: false
        });
      }, 30000); // 30 seconds

      setPollingInterval(interval);

      return () => {
        if (interval) {
          clearInterval(interval);
        }
      };
    } else if (pollingInterval) {
      // Stop polling if auto-refresh is disabled
      clearInterval(pollingInterval);
      setPollingInterval(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoRefresh, initialized, provider, activeKeyword, category]);

  const timelineData = useMemo(() => buildTimelineData(cves), [cves]);
  const severityStats = useMemo(() => buildSeverityStats(cves), [cves]);
  const dataSourceBadge = useMemo(() => getDataSourceBadge(cves, provider), [cves, provider]);

  // ✅ OPTIMIZED: Single-pass filter + sort for better performance with advanced filters
  const displayedCves = useMemo(() => {
    const trimmedTerm = searchTerm.trim().toLowerCase();
    const activeTerm = (activeKeyword || '').toLowerCase();
    const shouldFilterByText = trimmedTerm && trimmedTerm !== activeTerm;
    const productFilterLower = productFilter.trim().toLowerCase();

    // Single pass: filter and collect in one iteration
    const filtered = cves.filter(cve => {
      // Severity filter
      if (severityFilters.length > 0 && !severityFilters.includes(cve.severity)) {
        return false;
      }

      // CVSS range filter
      const cveScore = parseFloat(cve.cvss || cve.cvss_score || 0);
      if (cveScore < cvssRange[0] || cveScore > cvssRange[1]) {
        return false;
      }

      // Product filter
      if (productFilterLower) {
        const hasMatchingProduct = cve.vulnerable_products?.some(product =>
          product?.toLowerCase().includes(productFilterLower)
        );
        const summaryMatch = cve.summary?.toLowerCase().includes(productFilterLower);
        const descriptionMatch = cve.description?.toLowerCase().includes(productFilterLower);

        if (!hasMatchingProduct && !summaryMatch && !descriptionMatch) {
          return false;
        }
      }

      // Text search filter
      if (shouldFilterByText && !matchesSearchTerm(cve, trimmedTerm)) {
        return false;
      }

      return true;
    });

    // Sort using centralized comparator
    filtered.sort(getSortComparator(sortBy, sortDirection));

    return filtered;
  }, [cves, severityFilters, searchTerm, activeKeyword, sortBy, sortDirection, cvssRange, productFilter]);

  const normalizeKeyword = (value) => {
    const trimmed = value?.trim();
    if (!trimmed) return 'Windows';
    return trimmed;
  };

  const loadCVEs = async ({
    keyword,
    provider: providerId = provider,
    useWindowsEndpoint = false,
    updateSearchInput = false,
    customLimit = null,
    year: yearParam = null
  }) => {
    const normalizedKeyword = normalizeKeyword(keyword);

    try {
      setLoading(true);
      setError(null);

      // Use different limits based on provider
      const limit = customLimit || (providerId === 'database' ? currentLimit : DEFAULT_LIMIT);

      let response;

      // Use database endpoint if database provider selected
      if (providerId === 'database') {
        // Use yearParam if provided, otherwise use selectedYear state
        const effectiveYear = yearParam !== null ? yearParam : selectedYear;
        response = await getDatabaseCVEs(limit, null, effectiveYear);
        // Update database count after fetching
        const countResponse = await getCVECount();
        if (countResponse.success) {
          setDbCveCount(countResponse.count || 0);
          // Check if there are more CVEs to load
          setHasMore(limit < (countResponse.count || 0));
        }
      } else if (providerId === 'vendor') {
        // Use vendor endpoints if vendor provider selected
        if (selectedVendors.length > 0) {
          // Fetch from selected vendors
          response = await getAllVendorCVEs({
            vendors: selectedVendors,
            limit,
            severity: 'CRITICAL,HIGH,MEDIUM,LOW'
          });
        } else {
          // Fetch from all vendors if none selected
          response = await getAllVendorCVEs({
            limit,
            severity: 'CRITICAL,HIGH,MEDIUM,LOW'
          });
        }
      } else if (providerId === 'opencti') {
        // Use OpenCTI endpoint if OpenCTI provider selected
        response = await getOpenCTICVEs(limit);
      } else if (useWindowsEndpoint) {
        response = await getWindowsCVEs(limit, providerId);
      } else {
        response = await searchCVEs(normalizedKeyword, limit, providerId);
      }

      if (response.success) {
        // Handle vendor response format (has cves array instead of data)
        const rawData = providerId === 'vendor'
          ? (response.cves || response.data || [])
          : (response.data || []);

        const data = Array.isArray(rawData)
          ? rawData.map((entry) => normalizeCVEEntry(entry, providerId)).filter((entry) => !!entry.id)
          : [];

        setCves(data);
        setActiveKeyword(normalizedKeyword);
        setLastUpdate(new Date());

        if (updateSearchInput) {
          setSearchTerm(normalizedKeyword);
        } else if (normalizedKeyword.toLowerCase() === 'windows') {
          setSearchTerm('');
        }

        if (!initialized) {
          setInitialized(true);
        }

        if (data.length > 0) {
          const existing = selectedCVE && data.find((item) => item.id === selectedCVE.id);
          handleSelectCVE(existing || data[0]);
        } else {
          setSelectedCVE(null);
          setCveDetails(null);
        }
      } else {
        setError(response.error || 'Failed to load CVEs');
      }
    } catch (err) {
      setError(err.message || 'Failed to load CVEs');
    } finally {
      setLoading(false);
    }
  };

  const handleLoadMore = async () => {
    if (provider !== 'database' || loadingMore || !hasMore) {
      return;
    }

    setLoadingMore(true);
    const newLimit = currentLimit + 100;
    setCurrentLimit(newLimit);

    try {
      const response = await getDatabaseCVEs(newLimit, null, selectedYear);
      if (response.success) {
        const data = Array.isArray(response.data)
          ? response.data.map((entry) => normalizeCVEEntry(entry, provider)).filter((entry) => !!entry.id)
          : [];

        setCves(data);
        setHasMore(newLimit < dbCveCount);
      }
    } catch (err) {
      console.error('Failed to load more CVEs:', err);
    } finally {
      setLoadingMore(false);
    }
  };

  const handleSearchSubmit = async (event) => {
    event.preventDefault();
    if (!searchTerm.trim()) return;

    const normalized = normalizeKeyword(searchTerm);
    setCategory('custom');
    setSearchTerm(normalized);

    // ✅ FIX: Handle database search separately
    if (provider === 'database') {
      try {
        setLoading(true);
        setError(null);

        const response = await searchDatabaseCVEs(normalized, currentLimit, selectedYear);

        if (response.success) {
          const data = Array.isArray(response.data)
            ? response.data.map((entry) => normalizeCVEEntry(entry, provider)).filter((entry) => !!entry.id)
            : [];

          setCves(data);
          setLastUpdate(new Date());

          if (data.length > 0) {
            const existing = selectedCVE && data.find((item) => item.id === selectedCVE.id);
            handleSelectCVE(existing || data[0]);
          } else {
            setSelectedCVE(null);
            setCveDetails(null);
          }
        }
      } catch (err) {
        console.error('Database search failed:', err);
        setError('Search failed. Please try again.');
      } finally {
        setLoading(false);
      }
    } else {
      // Original logic for other providers
      await loadCVEs({
        keyword: normalized,
        provider,
        useWindowsEndpoint: normalized.toLowerCase() === 'windows' && provider !== 'opencti' && provider !== 'database',
        updateSearchInput: true
      });
    }
  };

  const toggleSeverity = (severityId) => {
    setSeverityFilters((prev) => {
      if (prev.includes(severityId)) {
        return prev.filter((item) => item !== severityId);
      }
      return [...prev, severityId];
    });
  };

  const handleRefresh = () => {
    const keyword = activeKeyword || 'Windows';
    // Reset pagination on refresh
    setCurrentLimit(DATABASE_DEFAULT_LIMIT);
    loadCVEs({
      keyword,
      provider,
      useWindowsEndpoint: keyword.toLowerCase() === 'windows' && provider !== 'opencti' && provider !== 'database',
      updateSearchInput: false
    });
  };

  const handleSelectProvider = (providerId) => {
    setProvider(providerId);
    // Reset pagination when switching providers
    setCurrentLimit(providerId === 'database' ? DATABASE_DEFAULT_LIMIT : DEFAULT_LIMIT);
  };

  const handleSelectCVE = async (cve) => {
    setSelectedCVE(cve);
    setCveDetails(null);
    if (!cve) return;

    try {
      setDetailsLoading(true);

      // Use appropriate endpoint based on provider
      let response;
      if (provider === 'database') {
        // For database, search by CVE ID
        response = await searchDatabaseCVE(cve.id);
        if (response.success && response.data && response.data.length > 0) {
          response.data = response.data[0]; // Take first match
        }
      } else if (provider === 'opencti') {
        response = await getOpenCTICVE(cve.id);
      } else {
        response = await getCVEDetails(cve.id, provider);
      }

      if (response.success) {
        setCveDetails(response.data);
      }
    } catch (err) {
      console.error('Failed to load CVE details:', err);
    } finally {
      setDetailsLoading(false);
    }
  };

  // NEW: Handle CVE detail modal opening
  const handleOpenDetailModal = async (cve) => {
    await handleSelectCVE(cve);
    setShowDetailModal(true);
  };

  const handleImportComplete = async (importFilters) => {
    // After import, switch to database provider and refresh
    setProvider('database');

    // Reload database CVE count
    try {
      const countResponse = await getCVECount();
      if (countResponse.success) {
        setDbCveCount(countResponse.count || 0);
      }
    } catch (err) {
      console.error('Failed to reload CVE count:', err);
    }

    // Reset pagination and reload CVEs from database
    setCurrentLimit(DATABASE_DEFAULT_LIMIT);
    setTimeout(() => {
      handleRefresh();
    }, 500);
  };

  const providerInfo = PROVIDERS.find((item) => item.id === provider);

  if (loading && !initialized) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyber-primary"></div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-2">
        <h2 className="text-3xl font-bold text-cyber-text">CVE Vulnerability Intelligence</h2>
        <p className="text-gray-400">
          Real-time CVE data from multiple threat intelligence sources
        </p>
      </div>

      {/* CVE Import Control */}
      <CVEImportControl onImportComplete={handleImportComplete} />

      {/* Data Freshness Indicator - NEW */}
      <DataFreshnessIndicator
        provider={provider}
        lastFetch={lastUpdate}
        cacheAge={lastUpdate ? Date.now() - lastUpdate : null}
        source={cves.length > 0 ? cves[0].source : provider}
        totalResults={provider === 'database' ? dbCveCount : cves.length}
        showRefresh={true}
        onRefresh={handleRefresh}
        isLive={autoRefresh}
      />

      {/* Provider selector */}
      <div className="glass p-4 rounded-lg border border-cyber-border">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div>
            <p className="text-sm font-semibold text-gray-400 flex items-center gap-2">
              <Globe size={16} className="text-cyber-primary" />
              Data Source
            </p>
            <p className="text-xs text-gray-400">
              {providerInfo?.description || 'Select the source to use for CVE intelligence'}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {PROVIDERS.map((item) => (
              <button
                key={item.id}
                onClick={() => handleSelectProvider(item.id)}
                className={`px-4 py-2 rounded-lg text-sm font-semibold transition-all ${
                  provider === item.id
                    ? 'bg-cyber-primary text-cyber-bg shadow-lg shadow-cyber-primary/30'
                    : 'bg-cyber-card text-gray-400 border border-cyber-border hover:text-cyber-text'
                }`}
              >
                {item.label}
                {item.id === 'database' && dbCveCount > 0 && (
                  <span className="ml-1.5 text-xs opacity-70">({dbCveCount})</span>
                )}
              </button>
            ))}
          </div>

          {/* Year Filter (only for database provider) */}
          {provider === 'database' && (
            <div className="mt-4 flex items-center gap-3">
              <label className="text-sm text-gray-400">Filter by Year:</label>
              <div className="flex gap-2">
                {/* ✅ FIXED: Dynamic year generation - will always show current and past 3 years */}
                {(() => {
                  const currentYear = new Date().getFullYear();
                  const yearOptions = ['all', currentYear.toString(), (currentYear - 1).toString(), (currentYear - 2).toString(), (currentYear - 3).toString()];
                  return yearOptions.map((year) => (
                    <button
                      key={year}
                      onClick={() => {
                        setSelectedYear(year);
                        setCurrentLimit(DATABASE_DEFAULT_LIMIT);
                        loadCVEs({ keyword: activeKeyword, provider: 'database', year: year });
                      }}
                      className={`px-3 py-1 rounded text-sm transition-all ${
                        selectedYear === year
                          ? 'bg-cyber-primary text-cyber-bg font-semibold'
                          : 'bg-cyber-card text-gray-400 hover:text-cyber-text border border-cyber-border'
                      }`}
                    >
                      {year === 'all' ? 'All Years' : year}
                    </button>
                  ));
                })()}
              </div>
            </div>
          )}

          {/* Vendor Filter (only for vendor provider) */}
          {provider === 'vendor' && (
            <div className="mt-4">
              <VendorFilter
                selected={selectedVendors}
                onChange={setSelectedVendors}
                disabled={loading}
              />
            </div>
          )}

          {/* Sort Controls */}
          <div className="mt-4">
            <SortControls
              sortBy={sortBy}
              sortDirection={sortDirection}
              onSortChange={(newSortBy, newDirection) => {
                setSortBy(newSortBy);
                setSortDirection(newDirection);
              }}
              disabled={loading}
            />
          </div>
        </div>
      </div>

      {/* Simple Stats - NO DUPLICATES */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="glass p-4 rounded-lg border border-cyber-border">
          <div className="flex items-center gap-2 mb-2">
            <BarChart3 className="text-cyber-primary" size={20} />
            <p className="text-xs text-gray-400">Total CVEs</p>
          </div>
          <p className="text-2xl font-bold text-cyber-text">
            {provider === 'database' ? dbCveCount : cves.length}
          </p>
        </div>
        {severityStats.gravissimo > 0 && (
          <div className="glass p-4 rounded-lg border-2 border-red-600 bg-gradient-to-br from-red-900/20 to-red-600/10 animate-pulse">
            <div className="flex items-center gap-2 mb-2">
              <Flame className="text-red-500 animate-pulse" size={20} />
              <p className="text-xs text-red-300 font-bold">GRAVISSIMO</p>
            </div>
            <p className="text-2xl font-bold text-red-500">{severityStats.gravissimo}</p>
          </div>
        )}
        <div className="glass p-4 rounded-lg border border-red-500/40">
          <div className="flex items-center gap-2 mb-2">
            <Flame className="text-red-400" size={20} />
            <p className="text-xs text-gray-400">Critical</p>
          </div>
          <p className="text-2xl font-bold text-red-400">{severityStats.critical}</p>
        </div>
        <div className="glass p-4 rounded-lg border border-orange-500/40">
          <div className="flex items-center gap-2 mb-2">
            <Shield className="text-orange-300" size={20} />
            <p className="text-xs text-gray-400">High</p>
          </div>
          <p className="text-2xl font-bold text-orange-300">{severityStats.high}</p>
        </div>
        <div className="glass p-4 rounded-lg border border-yellow-500/40">
          <div className="flex items-center gap-2 mb-2">
            <AlertTriangle className="text-yellow-300" size={20} />
            <p className="text-xs text-gray-400">Medium</p>
          </div>
          <p className="text-2xl font-bold text-yellow-300">{severityStats.medium}</p>
        </div>
      </div>

      {/* Search & filters */}
      <div className="glass p-4 rounded-lg border border-cyber-border space-y-4">
        <form className="flex flex-col lg:flex-row gap-3" onSubmit={handleSearchSubmit}>
          <div className="flex-1 flex items-center gap-3 bg-cyber-card border border-cyber-border rounded-lg px-3">
            <Search className="text-gray-400" size={20} />
            <input
              type="text"
              value={searchTerm}
              onChange={(event) => setSearchTerm(event.target.value)}
              placeholder={
                provider === 'opencti'
                  ? "Browse OpenCTI vulnerabilities..."
                  : provider === 'database'
                  ? "Search imported CVEs by ID, product, or description..."
                  : "Search CVE ID, product, vendor..."
              }
              className="flex-1 bg-transparent py-2 text-sm text-cyber-text focus:outline-none"
              // ✅ FIXED: Enable search for database provider
            />
          </div>

          <div className="flex items-center gap-2">
            {provider !== 'opencti' && provider !== 'database' && (
              <select
                value={category}
                onChange={(event) => setCategory(event.target.value)}
                className="px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
              >
                {PRESET_CATEGORIES.map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
                <option value="custom">Custom Search</option>
              </select>
            )}
            {/* ✅ FIXED: Enable search button for database too */}
            <button
              type="submit"
              disabled={loading}
              className="px-4 py-2 bg-cyber-primary text-cyber-bg rounded-lg font-semibold flex items-center gap-2 hover:bg-cyber-primary/90 transition-all disabled:opacity-60"
            >
              {loading ? <Loader2 size={16} className="animate-spin" /> : <Filter size={16} />}
              Search
            </button>
            <button
              type="button"
              onClick={handleRefresh}
              disabled={loading}
              className="px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-gray-400 hover:text-cyber-text flex items-center gap-2 disabled:opacity-50"
              title="Refresh CVEs"
            >
              <RefreshCcw size={16} className={loading ? 'animate-spin' : ''} />
            </button>
            {/* ✅ NEW: Auto-refresh toggle */}
            <button
              type="button"
              onClick={() => setAutoRefresh(!autoRefresh)}
              className={`px-3 py-2 rounded-lg text-sm flex items-center gap-2 transition-all ${
                autoRefresh
                  ? 'bg-cyber-primary text-cyber-bg'
                  : 'bg-cyber-card border border-cyber-border text-gray-400 hover:text-cyber-text'
              }`}
              title={autoRefresh ? 'Auto-refresh enabled (30s)' : 'Enable auto-refresh'}
            >
              <Activity size={16} className={autoRefresh ? 'animate-pulse' : ''} />
              {autoRefresh && <span className="text-xs">Live</span>}
            </button>
            {/* NEW: Advanced Filters Toggle */}
            <button
              type="button"
              onClick={() => setShowFiltersPanel(!showFiltersPanel)}
              className={`px-3 py-2 rounded-lg text-sm flex items-center gap-2 transition-all ${
                showFiltersPanel
                  ? 'bg-cyber-primary text-cyber-bg'
                  : 'bg-cyber-card border border-cyber-border text-gray-400 hover:text-cyber-text'
              }`}
            >
              <SlidersHorizontal size={16} />
              Filters
            </button>
            {/* NEW: Export Dropdown */}
            <div className="relative group">
              <button
                type="button"
                className="px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-gray-400 hover:text-cyber-text flex items-center gap-2"
              >
                <Download size={16} />
                Export
              </button>
              <div className="absolute right-0 top-full mt-2 w-48 bg-cyber-card border border-cyber-border rounded-lg shadow-xl opacity-0 invisible group-hover:opacity-100 group-hover:visible transition-all z-50">
                <button
                  onClick={() => exportToCSV(displayedCves, `cve_export_${new Date().toISOString().split('T')[0]}.csv`)}
                  className="w-full px-4 py-2 text-left text-sm text-gray-300 hover:bg-cyber-border hover:text-cyber-text flex items-center gap-2"
                >
                  <FileSpreadsheet size={14} />
                  Export as CSV
                </button>
                <button
                  onClick={() => exportToJSON(displayedCves, `cve_export_${new Date().toISOString().split('T')[0]}.json`)}
                  className="w-full px-4 py-2 text-left text-sm text-gray-300 hover:bg-cyber-border hover:text-cyber-text flex items-center gap-2"
                >
                  <FileJson size={14} />
                  Export as JSON
                </button>
              </div>
            </div>
          </div>
        </form>

        {/* NEW: Advanced Filters Panel */}
        {showFiltersPanel && (
          <div className="p-4 bg-cyber-card/50 border border-cyber-border/50 rounded-lg space-y-4">
            <div className="flex items-center justify-between mb-3">
              <h4 className="text-sm font-semibold text-cyber-text flex items-center gap-2">
                <SlidersHorizontal size={16} className="text-cyber-primary" />
                Advanced Filters
              </h4>
              <button
                onClick={() => {
                  setCvssRange([0, 10]);
                  setProductFilter('');
                  setSeverityFilters([]);
                }}
                className="text-xs text-gray-400 hover:text-cyber-text"
              >
                Reset All
              </button>
            </div>

            {/* CVSS Score Range */}
            <div className="space-y-2">
              <label className="text-xs text-gray-400 font-semibold">CVSS Score Range: {cvssRange[0].toFixed(1)} - {cvssRange[1].toFixed(1)}</label>
              <div className="flex items-center gap-3">
                <span className="text-xs text-gray-500">0.0</span>
                <input
                  type="range"
                  min="0"
                  max="10"
                  step="0.1"
                  value={cvssRange[0]}
                  onChange={(e) => setCvssRange([parseFloat(e.target.value), cvssRange[1]])}
                  className="flex-1 h-2 bg-cyber-border rounded-lg appearance-none cursor-pointer"
                  style={{
                    background: `linear-gradient(to right, #00d9ff 0%, #00d9ff ${(cvssRange[0] / 10) * 100}%, #1e2847 ${(cvssRange[0] / 10) * 100}%, #1e2847 100%)`
                  }}
                />
                <span className="text-xs text-gray-500">10.0</span>
              </div>
              <div className="flex items-center gap-3">
                <span className="text-xs text-gray-500">Min</span>
                <input
                  type="range"
                  min="0"
                  max="10"
                  step="0.1"
                  value={cvssRange[1]}
                  onChange={(e) => setCvssRange([cvssRange[0], parseFloat(e.target.value)])}
                  className="flex-1 h-2 bg-cyber-border rounded-lg appearance-none cursor-pointer"
                  style={{
                    background: `linear-gradient(to right, #1e2847 0%, #1e2847 ${(cvssRange[1] / 10) * 100}%, #00d9ff ${(cvssRange[1] / 10) * 100}%, #00d9ff 100%)`
                  }}
                />
                <span className="text-xs text-gray-500">Max</span>
              </div>
            </div>

            {/* Product/Vendor Filter */}
            <div className="space-y-2">
              <label className="text-xs text-gray-400 font-semibold">Filter by Product/Vendor</label>
              <input
                type="text"
                value={productFilter}
                onChange={(e) => setProductFilter(e.target.value)}
                placeholder="e.g., Microsoft, Apache, Cisco..."
                className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
              />
            </div>

            {/* Active Filters Summary */}
            <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-cyber-border/50">
              <span className="text-xs text-gray-400">Active filters:</span>
              {severityFilters.length > 0 && (
                <span className="px-2 py-1 bg-cyber-primary/10 text-cyber-primary text-xs rounded border border-cyber-primary/40">
                  {severityFilters.length} severity level{severityFilters.length > 1 ? 's' : ''}
                </span>
              )}
              {(cvssRange[0] > 0 || cvssRange[1] < 10) && (
                <span className="px-2 py-1 bg-cyber-primary/10 text-cyber-primary text-xs rounded border border-cyber-primary/40">
                  CVSS: {cvssRange[0].toFixed(1)}-{cvssRange[1].toFixed(1)}
                </span>
              )}
              {productFilter && (
                <span className="px-2 py-1 bg-cyber-primary/10 text-cyber-primary text-xs rounded border border-cyber-primary/40">
                  Product: {productFilter}
                </span>
              )}
              {severityFilters.length === 0 && cvssRange[0] === 0 && cvssRange[1] === 10 && !productFilter && (
                <span className="text-xs text-gray-500">None</span>
              )}
            </div>
          </div>
        )}


        <div className="flex flex-wrap gap-2">
          {SEVERITY_LEVELS.map((item) => {
            const isActive = severityFilters.includes(item.id);
            const count = severityStats[item.id] || 0;
            return (
              <button
                key={item.id}
                onClick={() => toggleSeverity(item.id)}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all flex items-center gap-1 ${
                  isActive ? item.color : 'bg-cyber-card border border-cyber-border text-gray-400 hover:text-cyber-text'
                }`}
              >
                {item.label}
                <span className="ml-1 text-xs opacity-70">({count})</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Error */}
      {error && (
        <div className="glass p-4 rounded-lg border border-red-500/40 bg-red-500/5">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-3 text-red-400 text-sm">
              <AlertTriangle size={20} />
              <span>{error}</span>
            </div>
            <button
              onClick={() => setError(null)}
              className="text-gray-400 hover:text-red-400 transition-colors"
            >
              <X size={16} />
            </button>
          </div>
        </div>
      )}

      {/* ✅ NEW: Data source badge */}
      {cves.length > 0 && (
        <div className={`glass p-3 rounded-lg border flex items-center gap-3 ${dataSourceBadge.color}`}>
          <dataSourceBadge.icon size={20} />
          <div className="flex-1">
            <p className="text-sm font-semibold">{dataSourceBadge.text}</p>
            {autoRefresh && (
              <p className="text-xs opacity-70">Auto-refreshing every 30 seconds</p>
            )}
          </div>
          {lastUpdate && (
            <p className="text-xs opacity-70">
              Updated {formatRelativeTime(lastUpdate)}
            </p>
          )}
        </div>
      )}

      {/* Timeline Chart */}
      <div className="glass p-6 rounded-lg border border-cyber-border">
        <div className="flex items-center gap-3 mb-4">
          <BarChart3 className="text-cyber-primary" size={20} />
          <h3 className="text-lg font-semibold text-cyber-text">CVE Publication Timeline</h3>
        </div>
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={timelineData}>
              <defs>
                <linearGradient id="colorTotal" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#00d9ff" stopOpacity={0.7} />
                  <stop offset="95%" stopColor="#00d9ff" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e2847" />
              <XAxis dataKey="date" stroke="#64748b" />
              <YAxis stroke="#64748b" />
              <RechartsTooltip contentStyle={{ backgroundColor: '#151930', border: '1px solid #1e2847' }} />
              <Area type="monotone" dataKey="total" stroke="#00d9ff" fill="url(#colorTotal)" name="Total" />
              <Area type="monotone" dataKey="critical" stroke="#ef4444" fillOpacity={0.2} fill="#ef4444" name="Critical" />
              <Area type="monotone" dataKey="high" stroke="#f97316" fillOpacity={0.2} fill="#f97316" name="High" />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Results and details */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="glass p-6 rounded-lg border border-cyber-border xl:col-span-2">
          <div className="flex items-start justify-between mb-4">
            <div>
              <h3 className="text-lg font-semibold text-cyber-text">
                {provider === 'database' ? 'Imported CVEs' : activeKeyword ? `Results for "${activeKeyword}"` : 'Results'}
              </h3>
              <p className="text-xs text-gray-400">
                {displayedCves.length} CVEs displayed
                {provider === 'database' && dbCveCount > cves.length && (
                  <span className="ml-1">of {dbCveCount} total</span>
                )}
              </p>
            </div>
            {loading && (
              <div className="flex items-center gap-2 text-sm text-gray-400">
                <Loader2 size={16} className="animate-spin" />
                Loading...
              </div>
            )}
          </div>

          {displayedCves.length === 0 ? (
            <div className="space-y-4">
              <div className="text-center py-8">
                <div className="inline-flex items-center justify-center w-16 h-16 rounded-full bg-cyber-border/30 mb-4">
                  {provider === 'opencti' ? (
                    <Target className="text-gray-400" size={32} />
                  ) : provider === 'database' ? (
                    <Database className="text-gray-400" size={32} />
                  ) : (
                    <AlertCircle className="text-gray-400" size={32} />
                  )}
                </div>
                <h3 className="text-lg font-semibold text-cyber-text mb-2">
                  {provider === 'database'
                    ? 'No CVEs in Local Database'
                    : provider === 'opencti'
                    ? 'No CVEs from OpenCTI'
                    : 'No CVEs Found'
                  }
                </h3>
                <p className="text-sm text-gray-400 mb-4">
                  {provider === 'database'
                    ? 'Use the import tool above to download CVEs from NVD and other sources.'
                    : provider === 'opencti'
                    ? 'OpenCTI database appears to be empty. Import CVE data in OpenCTI or try another source.'
                    : 'No CVEs match your current filters. Try adjusting your search criteria.'
                  }
                </p>
                {provider === 'opencti' && (
                  <div className="mt-4 p-4 bg-yellow-500/10 border border-yellow-500/40 rounded-lg text-left max-w-md mx-auto">
                    <p className="text-xs text-yellow-300 mb-2 font-semibold">OpenCTI Configuration:</p>
                    <ul className="text-xs text-gray-400 space-y-1">
                      <li>• Ensure OpenCTI is running and accessible</li>
                      <li>• Import CVE data via OpenCTI connectors</li>
                      <li>• Enable NVD CVE connector in OpenCTI settings</li>
                      <li>• Check Data → Connectors in OpenCTI dashboard</li>
                    </ul>
                  </div>
                )}
                {provider !== 'database' && provider !== 'opencti' && (
                  <div className="mt-4 flex flex-wrap gap-2 justify-center">
                    <button
                      onClick={() => setProvider('auto')}
                      className="px-4 py-2 bg-cyber-primary text-cyber-bg rounded-lg text-sm font-semibold hover:bg-cyber-primary/90"
                    >
                      Try Auto Source
                    </button>
                    <button
                      onClick={() => setProvider('database')}
                      className="px-4 py-2 bg-cyber-card border border-cyber-border text-gray-300 rounded-lg text-sm font-semibold hover:bg-cyber-border"
                    >
                      Try Local Database
                    </button>
                  </div>
                )}
              </div>
            </div>
          ) : (
            <>
              <div className="space-y-3 max-h-[600px] overflow-y-auto pr-1">
                {displayedCves.map((cve) => {
                  const isSelected = selectedCVE?.id === cve.id;
                  const isMock = cve.source === 'Mock' || cve.source === 'mock';
                  const isDatabase = cve.source === 'Database' || provider === 'database';
                  return (
                    <button
                      key={cve.id}
                      onClick={() => handleSelectCVE(cve)}
                      className={`w-full text-left p-4 rounded-lg border transition-all ${
                        isSelected
                          ? 'bg-cyber-primary/10 border-cyber-primary shadow-lg shadow-cyber-primary/20'
                          : 'bg-cyber-card border-cyber-border hover:border-cyber-primary/60 hover:bg-cyber-border/40'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex-1">
                          <div className="flex flex-wrap items-center gap-2 mb-2">
                            <span className="font-mono text-sm text-cyber-primary font-bold">{cve.id}</span>
                            <span className={`px-2 py-0.5 rounded-full text-xs font-semibold ${getSeverityBadgeClass(cve.severity)}`}>
                              {cve.severity.toUpperCase()}
                            </span>
                            {cve.cvss ? (
                              <span className="text-xs text-gray-400 font-mono">CVSS {cve.cvss.toFixed(1)}</span>
                            ) : null}
                            {/* Multi-source indicators */}
                            {isDatabase && (
                              <span className="text-xs bg-blue-500/10 text-blue-400 px-2 py-0.5 rounded border border-blue-500/40 flex items-center gap-1">
                                <Database size={10} /> Local
                              </span>
                            )}
                            {provider === 'nvd' && (
                              <span className="text-xs bg-green-500/10 text-green-400 px-2 py-0.5 rounded border border-green-500/40 flex items-center gap-1">
                                <Shield size={10} /> NVD
                              </span>
                            )}
                            {provider === 'opencti' && (
                              <span className="text-xs bg-orange-500/10 text-orange-400 px-2 py-0.5 rounded border border-orange-500/40 flex items-center gap-1">
                                <Target size={10} /> OpenCTI
                              </span>
                            )}
                            {provider === 'circl' && (
                              <span className="text-xs bg-purple-500/10 text-purple-400 px-2 py-0.5 rounded border border-purple-500/40 flex items-center gap-1">
                                <Globe size={10} /> CIRCL
                              </span>
                            )}
                            {isMock && (
                              <span className="text-xs bg-red-500/10 text-red-400 px-2 py-0.5 rounded border border-red-500/40 flex items-center gap-1">
                                <AlertCircle size={10} /> Mock Data
                              </span>
                            )}
                            {cve.cisa_kev && (
                              <span className="text-xs bg-red-600 text-white px-2 py-0.5 rounded font-bold animate-pulse">
                                CISA KEV
                              </span>
                            )}
                            {cve.exploited_in_wild && (
                              <span className="text-xs bg-red-700 text-white px-2 py-0.5 rounded font-bold">
                                Exploited
                              </span>
                            )}
                            {cve.apt_groups && cve.apt_groups.length > 0 && (
                              <span className="text-xs bg-purple-500/10 text-purple-400 px-2 py-0.5 rounded border border-purple-500/40 flex items-center gap-1 font-semibold">
                                🎯 {cve.apt_groups.join(', ')}
                              </span>
                            )}
                            <span className="text-xs text-gray-400 flex items-center gap-1">
                              <Clock size={12} /> {formatDateShort(cve.published)}
                            </span>
                          </div>
                          <p className="text-sm text-gray-300 line-clamp-2">{cve.summary}</p>
                        </div>
                        <div className="flex flex-col items-end gap-2">
                          <AlertTriangle className={`flex-shrink-0 ${getSeverityIconClass(cve.severity)}`} size={20} />
                          <div
                            onClick={(e) => {
                              e.stopPropagation();
                              handleOpenDetailModal(cve);
                            }}
                            className="text-xs text-cyber-primary hover:text-cyber-text flex items-center gap-1 transition-colors cursor-pointer"
                            role="button"
                            tabIndex={0}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter' || e.key === ' ') {
                                e.stopPropagation();
                                handleOpenDetailModal(cve);
                              }
                            }}
                          >
                            <Maximize2 size={14} />
                            Details
                          </div>
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>

              {/* ✅ IMPROVED: Load More Button with progress indicator */}
              {provider === 'database' && hasMore && (
                <div className="mt-4 flex flex-col items-center gap-2">
                  <button
                    onClick={handleLoadMore}
                    disabled={loadingMore}
                    className="px-6 py-3 bg-cyber-primary/10 border border-cyber-primary/40 rounded-lg text-cyber-primary font-semibold hover:bg-cyber-primary/20 transition-all disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-2"
                  >
                    {loadingMore ? (
                      <>
                        <Loader2 size={16} className="animate-spin" />
                        Loading... ({cves.length}/{dbCveCount})
                      </>
                    ) : (
                      <>
                        <ChevronDown size={16} />
                        Load More CVEs ({dbCveCount - cves.length} remaining)
                      </>
                    )}
                  </button>
                  {/* Progress bar */}
                  <div className="w-64 h-2 bg-cyber-card rounded-full overflow-hidden">
                    <div
                      className="h-full bg-cyber-primary transition-all duration-300"
                      style={{ width: `${(cves.length / dbCveCount) * 100}%` }}
                    />
                  </div>
                  <p className="text-xs text-gray-400">
                    {cves.length} of {dbCveCount} CVEs loaded ({Math.round((cves.length / dbCveCount) * 100)}%)
                  </p>
                </div>
              )}
            </>
          )}
        </div>

        <div className="glass p-6 rounded-lg border border-cyber-border">
          {!selectedCVE ? (
            <div className="h-full flex flex-col items-center justify-center text-center text-sm text-gray-400 gap-2">
              <Info size={24} className="text-cyber-primary" />
              <p>Select a CVE to view technical details and recommendations.</p>
            </div>
          ) : (
            <CveDetailPanel
              cve={selectedCVE}
              details={cveDetails}
              loading={detailsLoading}
              providerLabel={getProviderLabel(provider)}
            />
          )}
        </div>
      </div>

      {/* NEW: Enhanced CVE Detail Modal */}
      {showDetailModal && selectedCVE && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
          <div className="bg-cyber-bg border-2 border-cyber-primary rounded-lg max-w-4xl w-full max-h-[90vh] overflow-hidden shadow-2xl shadow-cyber-primary/20">
            {/* Modal Header */}
            <div className="flex items-start justify-between p-6 border-b border-cyber-border bg-gradient-to-r from-cyber-primary/10 to-transparent">
              <div className="flex-1">
                <div className="flex items-center gap-3 mb-2">
                  <h2 className="text-2xl font-bold text-cyber-text font-mono">{selectedCVE.id}</h2>
                  <span className={`px-3 py-1 rounded-full text-xs font-bold ${getSeverityBadgeClass(selectedCVE.severity)}`}>
                    {selectedCVE.severity.toUpperCase()}
                  </span>
                  {selectedCVE.cvss && (
                    <span className="text-sm text-gray-300 font-mono">
                      CVSS: <span className={`font-bold ${getSeverityIconClass(selectedCVE.severity)}`}>
                        {selectedCVE.cvss.toFixed(1)}
                      </span>
                    </span>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {selectedCVE.cisa_kev && (
                    <span className="text-xs bg-red-600 text-white px-2 py-1 rounded font-bold animate-pulse">
                      CISA KEV - Known Exploited
                    </span>
                  )}
                  {selectedCVE.exploited_in_wild && (
                    <span className="text-xs bg-red-700 text-white px-2 py-1 rounded font-bold">
                      Actively Exploited in the Wild
                    </span>
                  )}
                  {selectedCVE.apt_groups && selectedCVE.apt_groups.length > 0 && (
                    <span className="text-xs bg-purple-500/20 text-purple-300 px-2 py-1 rounded border border-purple-500/40">
                      Associated APT: {selectedCVE.apt_groups.join(', ')}
                    </span>
                  )}
                </div>
              </div>
              <button
                onClick={() => setShowDetailModal(false)}
                className="p-2 hover:bg-cyber-border rounded-lg transition-colors"
              >
                <X size={24} className="text-gray-400 hover:text-cyber-text" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-6 overflow-y-auto max-h-[calc(90vh-200px)]">
              {detailsLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 size={32} className="animate-spin text-cyber-primary" />
                </div>
              ) : (
                <div className="space-y-6">
                  {/* Description */}
                  <div>
                    <h3 className="text-lg font-semibold text-cyber-text mb-2">Description</h3>
                    <p className="text-gray-300 leading-relaxed">
                      {cveDetails?.description || selectedCVE.summary || 'No description available'}
                    </p>
                  </div>

                  {/* Key Information Grid */}
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div className="p-4 bg-cyber-card border border-cyber-border rounded-lg">
                      <p className="text-xs text-gray-400 mb-1 flex items-center gap-2">
                        <Clock size={14} />
                        Published
                      </p>
                      <p className="text-cyber-text font-semibold">{formatDate(selectedCVE.published)}</p>
                    </div>
                    <div className="p-4 bg-cyber-card border border-cyber-border rounded-lg">
                      <p className="text-xs text-gray-400 mb-1 flex items-center gap-2">
                        <RefreshCcw size={14} />
                        Modified
                      </p>
                      <p className="text-cyber-text font-semibold">{formatDate(selectedCVE.modified)}</p>
                    </div>
                    <div className="p-4 bg-cyber-card border border-cyber-border rounded-lg">
                      <p className="text-xs text-gray-400 mb-1 flex items-center gap-2">
                        <Database size={14} />
                        Source
                      </p>
                      <p className="text-cyber-text font-semibold">{getProviderLabel(provider)}</p>
                    </div>
                  </div>

                  {/* Official Links */}
                  <div>
                    <h3 className="text-lg font-semibold text-cyber-text mb-3 flex items-center gap-2">
                      <ExternalLink size={18} className="text-cyber-primary" />
                      Official Sources
                    </h3>
                    <div className="flex flex-wrap gap-3">
                      <a
                        href={`https://nvd.nist.gov/vuln/detail/${selectedCVE.id}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="px-4 py-2 bg-blue-500/10 text-blue-400 border border-blue-500/40 rounded-lg hover:bg-blue-500/20 text-sm font-semibold flex items-center gap-2 transition-all"
                      >
                        <Database size={16} />
                        NVD Database
                        <ExternalLink size={14} />
                      </a>
                      <a
                        href={`https://cve.mitre.org/cgi-bin/cvename.cgi?name=${selectedCVE.id}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="px-4 py-2 bg-green-500/10 text-green-400 border border-green-500/40 rounded-lg hover:bg-green-500/20 text-sm font-semibold flex items-center gap-2 transition-all"
                      >
                        <Shield size={16} />
                        MITRE CVE
                        <ExternalLink size={14} />
                      </a>
                      <a
                        href={`https://www.cve.org/CVERecord?id=${selectedCVE.id}`}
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
                  {(cveDetails?.vulnerable_products || selectedCVE.vulnerable_products)?.length > 0 && (
                    <div>
                      <h3 className="text-lg font-semibold text-cyber-text mb-3 flex items-center gap-2">
                        <Target size={18} className="text-cyber-primary" />
                        Affected Products ({(cveDetails?.vulnerable_products || selectedCVE.vulnerable_products).length})
                      </h3>
                      <div className="grid grid-cols-1 gap-2 max-h-64 overflow-y-auto">
                        {(cveDetails?.vulnerable_products || selectedCVE.vulnerable_products).map((product, idx) => (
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
                  {(cveDetails?.references || selectedCVE.references)?.length > 0 && (
                    <div>
                      <h3 className="text-lg font-semibold text-cyber-text mb-3 flex items-center gap-2">
                        <ExternalLink size={18} className="text-cyber-primary" />
                        References ({(cveDetails?.references || selectedCVE.references).length})
                      </h3>
                      <ul className="space-y-2 max-h-48 overflow-y-auto">
                        {(cveDetails?.references || selectedCVE.references).slice(0, 15).map((reference, idx) => {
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
                Viewing details for <span className="text-cyber-primary font-mono">{selectedCVE.id}</span>
              </div>
              <button
                onClick={() => setShowDetailModal(false)}
                className="px-6 py-2 bg-cyber-primary text-cyber-bg rounded-lg font-semibold hover:bg-cyber-primary/90 transition-all"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ✅ REMOVED: Using centralized utilities from cveUtils.js
// severityBadgeClass -> getSeverityBadgeClass
// severityIconClass -> getSeverityIconClass

function CveDetailPanel({ cve, details, loading, providerLabel }) {
  const data = details || cve.raw || cve;

  // Parse references if it's a JSON string
  let references = data.references || [];
  if (typeof references === 'string') {
    try {
      references = JSON.parse(references);
    } catch (e) {
      console.warn('Failed to parse references:', e);
      references = [];
    }
  }
  // Ensure it's an array
  if (!Array.isArray(references)) {
    references = [];
  }

  const isMock = cve.source === 'Mock' || cve.source === 'mock';

  return (
    <div className="space-y-5">
      <div className="flex items-start justify-between gap-3">
        <div className="flex-1">
          <div className="flex items-center gap-2">
            <p className="font-mono text-cyber-primary text-lg font-bold">{cve.id}</p>
            <CopyButton text={cve.id} label="" size={16} />
          </div>
          <h3 className="text-lg font-semibold text-cyber-text mt-1">Vulnerability Details</h3>
          <p className="text-xs text-gray-400">Data Source: {providerLabel}</p>
        </div>
        {loading && <Loader2 size={20} className="animate-spin text-cyber-primary" />}
      </div>

      {/* Mock Data Warning */}
      {isMock && (
        <div className="p-3 bg-red-500/10 border border-red-500/40 rounded-lg">
          <div className="flex items-center gap-2 text-red-400">
            <AlertCircle size={16} />
            <span className="text-sm font-semibold">Mock Data - API currently unavailable</span>
          </div>
        </div>
      )}

      <div className="space-y-3 text-sm text-gray-300">
        <p>{data.description || cve.summary}</p>

        <div className="grid grid-cols-2 gap-3 text-xs">
          <div className="p-3 bg-cyber-card rounded-lg border border-cyber-border">
            <p className="text-gray-400 mb-1">Published</p>
            <p className="text-cyber-text">{formatDate(data.published || cve.published)}</p>
          </div>
          <div className="p-3 bg-cyber-card rounded-lg border border-cyber-border">
            <p className="text-gray-400 mb-1">Modified</p>
            <p className="text-cyber-text">{formatDate(data.modified || cve.modified)}</p>
          </div>
          <div className="p-3 bg-cyber-card rounded-lg border border-cyber-border">
            <p className="text-gray-400 mb-1">Severity</p>
            <CustomTooltip content="Vulnerability severity based on CVSS score">
              <p className={`font-semibold cursor-help ${getSeverityIconClass(cve.severity)}`}>
                {cve.severity.toUpperCase()}
              </p>
            </CustomTooltip>
          </div>
          <div className="p-3 bg-cyber-card rounded-lg border border-cyber-border">
            <p className="text-gray-400 mb-1">CVSS Score</p>
            <CustomTooltip content="Common Vulnerability Scoring System v3.1">
              <p className={`font-semibold font-mono cursor-help ${getSeverityIconClass(cve.severity)}`}>
                {(cve.cvss || 0).toFixed(1)}
              </p>
            </CustomTooltip>
          </div>
        </div>
      </div>

      {/* ✅ FIXED: Official CVE Source Links - Always shown */}
      {(data.official_links || cve.official_links || cve.id) && (
        <div className="space-y-2 mt-4 pt-4 border-t border-cyber-border">
          <h4 className="text-sm font-semibold text-cyber-text flex items-center gap-2">
            <ExternalLink size={16} className="text-cyber-primary" />
            Official Sources
          </h4>
          <div className="flex flex-wrap gap-2">
            {/* NVD Link */}
            <a
              href={(data.official_links?.nvd || cve.official_links?.nvd) || `https://nvd.nist.gov/vuln/detail/${cve.id}`}
              target="_blank"
              rel="noopener noreferrer"
              className="px-3 py-1.5 bg-blue-500/10 text-blue-400 border border-blue-500/40 rounded-lg hover:bg-blue-500/20 text-xs font-semibold flex items-center gap-1.5 transition-all"
            >
              <Database size={12} />
              NVD Database
              <ExternalLink size={12} />
            </a>

            {/* MITRE Link */}
            <a
              href={(data.official_links?.mitre || cve.official_links?.mitre) || `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cve.id}`}
              target="_blank"
              rel="noopener noreferrer"
              className="px-3 py-1.5 bg-green-500/10 text-green-400 border border-green-500/40 rounded-lg hover:bg-green-500/20 text-xs font-semibold flex items-center gap-1.5 transition-all"
            >
              <Shield size={12} />
              MITRE CVE
              <ExternalLink size={12} />
            </a>

            {/* CVE.org Link */}
            <a
              href={(data.official_links?.cve_org || cve.official_links?.cve_org) || `https://www.cve.org/CVERecord?id=${cve.id}`}
              target="_blank"
              rel="noopener noreferrer"
              className="px-3 py-1.5 bg-purple-500/10 text-purple-400 border border-purple-500/40 rounded-lg hover:bg-purple-500/20 text-xs font-semibold flex items-center gap-1.5 transition-all"
            >
              <Globe size={12} />
              CVE.org
              <ExternalLink size={12} />
            </a>

            {/* OpenCTI Link (if available) */}
            {(data.opencti_url || cve.opencti_url) && (
              <a
                href={data.opencti_url || cve.opencti_url}
                target="_blank"
                rel="noopener noreferrer"
                className="px-3 py-1.5 bg-orange-500/10 text-orange-400 border border-orange-500/40 rounded-lg hover:bg-orange-500/20 text-xs font-semibold flex items-center gap-1.5 transition-all"
              >
                <Target size={12} />
                OpenCTI Platform
                <ExternalLink size={12} />
              </a>
            )}
          </div>
        </div>
      )}

      {data.vulnerable_products && data.vulnerable_products.length > 0 && (
        <div className="space-y-2">
          <h4 className="text-sm font-semibold text-cyber-text">Affected Products</h4>
          <div className="grid grid-cols-1 gap-2 max-h-48 overflow-y-auto pr-2">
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

      {references.length > 0 && (
        <div className="space-y-2">
          <h4 className="text-sm font-semibold text-cyber-text flex items-center gap-2">
            <ExternalLink size={16} />
            References
          </h4>
          <ul className="space-y-1 text-xs text-cyber-primary max-h-32 overflow-y-auto pr-2">
            {references.slice(0, 10).map((reference, idx) => {
              const url = typeof reference === 'string' ? reference : reference?.url || '';
              const label = typeof reference === 'string' ? reference : reference?.type || reference?.url || 'Reference';
              return (
                <li key={idx}>
                  <a href={url} target="_blank" rel="noopener noreferrer" className="hover:underline break-words flex items-center gap-1">
                    <ExternalLink size={10} />
                    {label}
                  </a>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </div>
  );
}

// CVETab doesn't receive any props - it's a standalone component
