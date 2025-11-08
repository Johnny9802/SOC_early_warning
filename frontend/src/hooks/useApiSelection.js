import { useState, useEffect, useCallback } from 'react';

const STORAGE_KEY = 'cti_api_selection';
const DEFAULT_APIS = ['virustotal', 'abuseipdb', 'shodan', 'greynoise', 'otx', 'maxmind'];

/**
 * Custom hook for managing API selection with localStorage persistence
 * @param {string} iocType - Type of IOC (ip, domain, hash)
 * @returns {Object} Selection state and handlers
 */
export function useApiSelection(iocType = 'ip') {
  const [selectedApis, setSelectedApis] = useState([]);
  const [isLoading, setIsLoading] = useState(true);

  // Define which APIs support which IOC types
  const API_SUPPORT = {
    virustotal: ['ip', 'domain', 'hash'],
    abuseipdb: ['ip'],
    shodan: ['ip'],
    greynoise: ['ip'],
    otx: ['ip', 'domain', 'hash'],
    maxmind: ['ip']
  };

  // Load from localStorage on mount
  useEffect(() => {
    try {
      const stored = localStorage.getItem(STORAGE_KEY);
      if (stored) {
        const parsed = JSON.parse(stored);
        const typedSelection = parsed[iocType] || [];

        // Filter to only include APIs that support this IOC type
        const validSelection = typedSelection.filter(apiId =>
          API_SUPPORT[apiId]?.includes(iocType)
        );

        setSelectedApis(validSelection.length > 0 ? validSelection : getDefaultsForType(iocType));
      } else {
        setSelectedApis(getDefaultsForType(iocType));
      }
    } catch (error) {
      console.error('Failed to load API selection from localStorage:', error);
      setSelectedApis(getDefaultsForType(iocType));
    } finally {
      setIsLoading(false);
    }
  }, [iocType]);

  // Get default APIs for a specific IOC type
  const getDefaultsForType = useCallback((type) => {
    return DEFAULT_APIS.filter(apiId => API_SUPPORT[apiId]?.includes(type));
  }, []);

  // Save to localStorage
  const saveSelection = useCallback((apis) => {
    try {
      const stored = localStorage.getItem(STORAGE_KEY);
      const parsed = stored ? JSON.parse(stored) : {};

      parsed[iocType] = apis;

      localStorage.setItem(STORAGE_KEY, JSON.stringify(parsed));
      setSelectedApis(apis);
    } catch (error) {
      console.error('Failed to save API selection to localStorage:', error);
    }
  }, [iocType]);

  // Update selection
  const updateSelection = useCallback((apis) => {
    // Validate that all selected APIs support the current IOC type
    const validApis = apis.filter(apiId => API_SUPPORT[apiId]?.includes(iocType));
    saveSelection(validApis);
  }, [iocType, saveSelection]);

  // Toggle a single API
  const toggleApi = useCallback((apiId) => {
    const newSelection = selectedApis.includes(apiId)
      ? selectedApis.filter(id => id !== apiId)
      : [...selectedApis, apiId];

    updateSelection(newSelection);
  }, [selectedApis, updateSelection]);

  // Select all APIs for current IOC type
  const selectAll = useCallback(() => {
    updateSelection(getDefaultsForType(iocType));
  }, [iocType, updateSelection, getDefaultsForType]);

  // Deselect all APIs
  const deselectAll = useCallback(() => {
    updateSelection([]);
  }, [updateSelection]);

  // Reset to defaults
  const resetToDefaults = useCallback(() => {
    selectAll();
  }, [selectAll]);

  // Check if an API is selected
  const isSelected = useCallback((apiId) => {
    return selectedApis.includes(apiId);
  }, [selectedApis]);

  // Get selection for API call (converts to backend format)
  const getSelectionForScan = useCallback(() => {
    // If no APIs selected, use all available for this type
    if (selectedApis.length === 0) {
      return getDefaultsForType(iocType);
    }
    return selectedApis;
  }, [selectedApis, iocType, getDefaultsForType]);

  return {
    selectedApis,
    isLoading,
    updateSelection,
    toggleApi,
    selectAll,
    deselectAll,
    resetToDefaults,
    isSelected,
    getSelectionForScan,
    API_SUPPORT
  };
}

/**
 * Custom hook for managing API usage statistics
 * @param {Function} getApiUsageFn - Function to fetch API usage from backend
 * @returns {Object} Usage state and refresh handler
 */
export function useApiUsageStats(getApiUsageFn) {
  const [usageStats, setUsageStats] = useState([]);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState(null);

  const refresh = useCallback(async () => {
    if (!getApiUsageFn) return;

    setIsLoading(true);
    setError(null);

    try {
      const response = await getApiUsageFn();
      if (response.success && response.data) {
        setUsageStats(response.data);
      } else {
        throw new Error(response.error || 'Failed to load API usage');
      }
    } catch (err) {
      console.error('Failed to load API usage:', err);
      setError(err.message);
      setUsageStats([]);
    } finally {
      setIsLoading(false);
    }
  }, [getApiUsageFn]);

  // Auto-refresh on mount
  useEffect(() => {
    refresh();
  }, [refresh]);

  // Get usage for specific API
  const getApiUsage = useCallback((apiId) => {
    return usageStats.find(u =>
      u.service?.toLowerCase().includes(apiId.toLowerCase())
    );
  }, [usageStats]);

  // Check if API is configured
  const isConfigured = useCallback((apiId) => {
    const usage = getApiUsage(apiId);
    return usage?.metadata?.configured !== false;
  }, [getApiUsage]);

  // Check if API has quota remaining
  const hasQuotaRemaining = useCallback((apiId) => {
    const usage = getApiUsage(apiId);
    if (!usage) return true; // Unknown, assume available

    const quota = usage.quota ?? null;
    const used = usage.used ?? 0;

    if (quota === null) return true; // No quota limit

    return (quota - used) > 0;
  }, [getApiUsage]);

  return {
    usageStats,
    isLoading,
    error,
    refresh,
    getApiUsage,
    isConfigured,
    hasQuotaRemaining
  };
}
