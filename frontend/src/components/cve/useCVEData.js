import { useState, useEffect, useCallback } from 'react';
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
  getCVERealtime
} from '../../services/api';

const DATABASE_DEFAULT_LIMIT = 1000;
const DEFAULT_LIMIT = 40;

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

  // Handle database format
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

  // Handle NEW database format
  if (entry.cve_id && entry.published_at) {
    const cvssScore = parseFloat(entry.cvss_score) || 0;
    const severity = entry.severity || normalizeSeverity(entry.severity, cvssScore);

    return {
      id: entry.cve_id,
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

const normalizeSeverity = (severity, cvssScore) => {
  if (severity) return severity.toLowerCase();
  if (cvssScore >= 9.0) return 'critical';
  if (cvssScore >= 7.0) return 'high';
  if (cvssScore >= 4.0) return 'medium';
  return 'low';
};

const getProviderLabel = (providerId) => {
  const labels = {
    auto: 'Auto',
    database: 'Database',
    vendor: 'Vendor',
    nvd: 'NVD',
    cve_org: 'CVE.org',
    circl: 'CIRCL',
    opencti: 'OpenCTI'
  };
  return labels[providerId] || providerId;
};

export const useCVEData = () => {
  const [cves, setCves] = useState([]);
  const [loading, setLoading] = useState(true);
  const [initialized, setInitialized] = useState(false);
  const [error, setError] = useState(null);
  const [lastUpdate, setLastUpdate] = useState(null);
  const [dbCveCount, setDbCveCount] = useState(0);
  const [currentLimit, setCurrentLimit] = useState(DATABASE_DEFAULT_LIMIT);
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);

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

  const loadCVEs = useCallback(async ({
    keyword,
    provider = 'auto',
    useWindowsEndpoint = false,
    updateSearchInput = false,
    customLimit = null,
    year = null,
    selectedVendors = []
  }) => {
    const normalizedKeyword = keyword?.trim() || 'Windows';

    try {
      setLoading(true);
      setError(null);

      const limit = customLimit || (provider === 'database' ? currentLimit : DEFAULT_LIMIT);

      let response;

      if (provider === 'database') {
        response = await getDatabaseCVEs(limit, null, year);
        const countResponse = await getCVECount();
        if (countResponse.success) {
          setDbCveCount(countResponse.count || 0);
          setHasMore(limit < (countResponse.count || 0));
        }
      } else if (provider === 'vendor') {
        if (selectedVendors.length > 0) {
          response = await getAllVendorCVEs({
            vendors: selectedVendors,
            limit,
            severity: 'CRITICAL,HIGH,MEDIUM,LOW'
          });
        } else {
          response = await getAllVendorCVEs({
            limit,
            severity: 'CRITICAL,HIGH,MEDIUM,LOW'
          });
        }
      } else if (provider === 'opencti') {
        response = await getOpenCTICVEs(limit);
      } else if (useWindowsEndpoint) {
        response = await getWindowsCVEs(limit, provider);
      } else {
        response = await searchCVEs(normalizedKeyword, limit, provider);
      }

      if (response.success) {
        const rawData = provider === 'vendor'
          ? (response.cves || response.data || [])
          : (response.data || []);

        const data = Array.isArray(rawData)
          ? rawData.map((entry) => normalizeCVEEntry(entry, provider)).filter((entry) => !!entry.id)
          : [];

        setCves(data);
        setLastUpdate(new Date());

        if (!initialized) {
          setInitialized(true);
        }

        return { success: true, data };
      } else {
        setError(response.error || 'Failed to load CVEs');
        return { success: false, error: response.error };
      }
    } catch (err) {
      setError(err.message || 'Failed to load CVEs');
      return { success: false, error: err.message };
    } finally {
      setLoading(false);
    }
  }, [currentLimit, initialized]);

  const loadMoreCVEs = useCallback(async (provider, selectedYear) => {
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
  }, [currentLimit, dbCveCount, hasMore, loadingMore]);

  const searchDatabaseCVE = useCallback(async (searchTerm, provider, currentLimit, selectedYear) => {
    try {
      setLoading(true);
      setError(null);

      const response = await searchDatabaseCVEs(searchTerm, currentLimit, selectedYear);

      if (response.success) {
        const data = Array.isArray(response.data)
          ? response.data.map((entry) => normalizeCVEEntry(entry, provider)).filter((entry) => !!entry.id)
          : [];

        setCves(data);
        setLastUpdate(new Date());
        return { success: true, data };
      }
      return { success: false };
    } catch (err) {
      console.error('Database search failed:', err);
      setError('Search failed. Please try again.');
      return { success: false, error: err.message };
    } finally {
      setLoading(false);
    }
  }, []);

  const fetchCVEDetails = useCallback(async (cveId, provider) => {
    try {
      let response;

      // Use real-time enrichment for database provider to get EPSS + auto-import
      if (provider === 'database') {
        response = await getCVERealtime(cveId);

        // If real-time fetch fails, fallback to database search
        if (!response.success) {
          response = await searchDatabaseCVE(cveId);
          if (response.success && response.data && response.data.length > 0) {
            response.data = response.data[0];
          }
        }
      } else if (provider === 'opencti') {
        response = await getOpenCTICVE(cveId);
      } else {
        response = await getCVEDetails(cveId, provider);
      }

      if (response.success) {
        return { success: true, data: response.data };
      }
      return { success: false };
    } catch (err) {
      console.error('Failed to load CVE details:', err);
      return { success: false, error: err.message };
    }
  }, []);

  const reloadDbCount = useCallback(async () => {
    try {
      const countResponse = await getCVECount();
      if (countResponse.success) {
        setDbCveCount(countResponse.count || 0);
      }
    } catch (err) {
      console.error('Failed to reload CVE count:', err);
    }
  }, []);

  const resetPagination = useCallback(() => {
    setCurrentLimit(DATABASE_DEFAULT_LIMIT);
  }, []);

  return {
    cves,
    loading,
    initialized,
    error,
    lastUpdate,
    dbCveCount,
    hasMore,
    loadingMore,
    loadCVEs,
    loadMoreCVEs,
    searchDatabaseCVE,
    fetchCVEDetails,
    reloadDbCount,
    resetPagination,
    setError
  };
};
