'use client';

import { useState, useEffect } from 'react';
import {
  Search,
  Filter,
  AlertTriangle,
  Shield,
  ExternalLink,
  Loader2,
  TrendingUp,
  Activity,
  Clock,
  ChevronDown,
  ChevronUp,
  Target,
  Zap
} from 'lucide-react';
import {
  getConfiguredDevices,
  getDeviceCVEOverview,
  getPrioritizedCVEs,
  getKEVByCVE
} from '../services/api';
import {
  formatDateShort,
  formatRelativeTime,
  getSeverityBadgeClass,
  normalizeSeverity
} from '../utils/cveUtils';
import CVEDetailPanel from './CVEDetailPanel';
import VulnerabilityFilters from './VulnerabilityFilters';

export default function CVEListView() {
  const [devices, setDevices] = useState([]);
  const [cveData, setCveData] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filters, setFilters] = useState({
    severity: ['critical', 'high'],
    days: 30,
    alertsOnly: false,
    searchTerm: ''
  });
  const [selectedCVE, setSelectedCVE] = useState(null);
  const [expandedDevices, setExpandedDevices] = useState({});
  const [showFilters, setShowFilters] = useState(false);

  useEffect(() => {
    loadData();
  }, [filters.severity, filters.days, filters.alertsOnly]);

  const loadData = async () => {
    setLoading(true);
    setError(null);

    try {
      // Load devices
      const devicesResponse = await getConfiguredDevices();
      if (devicesResponse.success) {
        const activeDevices = (devicesResponse.devices || []).filter(d => d.active);
        setDevices(activeDevices);

        // Load CVE overview for all devices
        const cveResponse = await getDeviceCVEOverview({
          severity: filters.severity.join(','),
          days: filters.days,
          limit: 10,
          alertsOnly: filters.alertsOnly
        });

        if (cveResponse.success) {
          setCveData(cveResponse.overview || {});
          // Auto-expand first device
          if (Object.keys(cveResponse.overview || {}).length > 0) {
            const firstKey = Object.keys(cveResponse.overview)[0];
            setExpandedDevices({ [firstKey]: true });
          }
        } else {
          setError(cveResponse.error || 'Failed to load CVE data');
        }
      } else {
        setError(devicesResponse.error || 'Failed to load devices');
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const toggleDeviceExpansion = (deviceKey) => {
    setExpandedDevices(prev => ({
      ...prev,
      [deviceKey]: !prev[deviceKey]
    }));
  };

  const handleFilterChange = (newFilters) => {
    setFilters(prev => ({ ...prev, ...newFilters }));
  };

  const filteredCveData = Object.entries(cveData).reduce((acc, [deviceKey, data]) => {
    if (!filters.searchTerm) {
      acc[deviceKey] = data;
      return acc;
    }

    const term = filters.searchTerm.toLowerCase();
    const filteredCves = data.cves.filter(cve =>
      cve.cve_id?.toLowerCase().includes(term) ||
      cve.description?.toLowerCase().includes(term) ||
      cve.summary?.toLowerCase().includes(term)
    );

    if (filteredCves.length > 0) {
      acc[deviceKey] = {
        ...data,
        cves: filteredCves,
        count: filteredCves.length
      };
    }

    return acc;
  }, {});

  const totalCVEs = Object.values(filteredCveData).reduce((sum, data) => sum + data.count, 0);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <Loader2 className="animate-spin text-cyber-primary" size={32} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Statistics */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-gray-400">Total Devices</p>
              <p className="text-2xl font-bold text-cyber-primary">{devices.length}</p>
            </div>
            <Shield size={32} className="text-cyber-primary opacity-50" />
          </div>
        </div>

        <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-gray-400">Total CVEs</p>
              <p className="text-2xl font-bold text-orange-400">{totalCVEs}</p>
            </div>
            <AlertTriangle size={32} className="text-orange-400 opacity-50" />
          </div>
        </div>

        <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-gray-400">Time Range</p>
              <p className="text-2xl font-bold text-blue-400">{filters.days} days</p>
            </div>
            <Clock size={32} className="text-blue-400 opacity-50" />
          </div>
        </div>

        <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-gray-400">Severity Filter</p>
              <p className="text-lg font-semibold text-gray-300 capitalize">
                {filters.severity.join(', ')}
              </p>
            </div>
            <Activity size={32} className="text-gray-400 opacity-50" />
          </div>
        </div>
      </div>

      {/* Search and Filters */}
      <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
        <div className="flex flex-col md:flex-row gap-4">
          <div className="flex-1 relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" size={20} />
            <input
              type="text"
              value={filters.searchTerm}
              onChange={(e) => setFilters(prev => ({ ...prev, searchTerm: e.target.value }))}
              placeholder="Search CVEs by ID or description..."
              className="w-full pl-10 pr-4 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text focus:border-cyber-primary focus:outline-none"
            />
          </div>
          <button
            onClick={() => setShowFilters(!showFilters)}
            className="px-4 py-2 bg-cyber-border hover:bg-cyber-border/70 text-gray-300 rounded-lg transition-all flex items-center gap-2"
          >
            <Filter size={18} />
            Filters
            {showFilters ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
          </button>
        </div>

        {showFilters && (
          <div className="mt-4 pt-4 border-t border-cyber-border">
            <VulnerabilityFilters filters={filters} onFilterChange={handleFilterChange} />
          </div>
        )}
      </div>

      {error && (
        <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-lg text-red-400 flex items-center gap-2">
          <AlertTriangle size={18} />
          {error}
        </div>
      )}

      {/* CVE List by Device */}
      {devices.length === 0 ? (
        <div className="text-center py-12 bg-cyber-card border border-cyber-border rounded-lg">
          <Shield size={48} className="mx-auto text-gray-600 mb-4" />
          <p className="text-gray-400">No devices configured</p>
          <p className="text-sm text-gray-500 mt-2">
            Add devices in the Device Management tab to start monitoring CVEs
          </p>
        </div>
      ) : Object.keys(filteredCveData).length === 0 ? (
        <div className="text-center py-12 bg-cyber-card border border-cyber-border rounded-lg">
          <AlertTriangle size={48} className="mx-auto text-gray-600 mb-4" />
          <p className="text-gray-400">No CVEs found matching your criteria</p>
          <p className="text-sm text-gray-500 mt-2">
            Try adjusting your filters or time range
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {Object.entries(filteredCveData).map(([deviceKey, data]) => {
            const isExpanded = expandedDevices[deviceKey];
            const device = data.device;

            return (
              <div
                key={deviceKey}
                className="bg-cyber-card border border-cyber-border rounded-lg overflow-hidden"
              >
                {/* Device Header */}
                <button
                  onClick={() => toggleDeviceExpansion(deviceKey)}
                  className="w-full px-6 py-4 flex items-center justify-between hover:bg-cyber-border/30 transition-all"
                >
                  <div className="flex items-center gap-4">
                    <Shield size={24} className="text-cyber-primary" />
                    <div className="text-left">
                      <h3 className="font-semibold text-cyber-text">{device.name}</h3>
                      <p className="text-sm text-gray-400">
                        {device.vendor} / {device.product} - Priority: {device.priority}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-4">
                    <span className="px-3 py-1 bg-orange-500/20 text-orange-400 border border-orange-500/40 rounded-full text-sm font-semibold">
                      {data.count} CVEs
                    </span>
                    {isExpanded ? <ChevronUp size={20} /> : <ChevronDown size={20} />}
                  </div>
                </button>

                {/* CVE List */}
                {isExpanded && (
                  <div className="border-t border-cyber-border">
                    {data.cves.length === 0 ? (
                      <div className="px-6 py-8 text-center text-gray-400">
                        No CVEs found for this device
                      </div>
                    ) : (
                      <div className="divide-y divide-cyber-border">
                        {data.cves.map(cve => {
                          const severity = normalizeSeverity(cve.severity, cve.cvss_score || cve.cvss);

                          return (
                            <div
                              key={cve.cve_id}
                              className="px-6 py-4 hover:bg-cyber-border/20 transition-all cursor-pointer"
                              onClick={() => setSelectedCVE(cve)}
                            >
                              <div className="flex items-start justify-between gap-4">
                                <div className="flex-1">
                                  <div className="flex items-center gap-3 mb-2">
                                    <h4 className="font-semibold text-cyber-primary">
                                      {cve.cve_id}
                                    </h4>
                                    <span className={`px-2 py-1 rounded text-xs font-semibold ${getSeverityBadgeClass(severity)}`}>
                                      {severity.toUpperCase()}
                                    </span>
                                    {cve.has_alert && (
                                      <span className="px-2 py-1 bg-yellow-500/20 text-yellow-400 border border-yellow-500/40 rounded text-xs font-semibold flex items-center gap-1">
                                        <Zap size={12} />
                                        ALERT
                                      </span>
                                    )}
                                  </div>
                                  <p className="text-sm text-gray-300 line-clamp-2">
                                    {cve.description || cve.summary || 'No description available'}
                                  </p>
                                  <div className="flex items-center gap-4 mt-2 text-xs text-gray-400">
                                    <span>CVSS: {cve.cvss_score || cve.cvss || 'N/A'}</span>
                                    <span>Published: {formatDateShort(cve.published)}</span>
                                    <span>{formatRelativeTime(cve.published)}</span>
                                  </div>
                                </div>
                                <div className="flex items-center gap-2">
                                  <Target size={16} className="text-gray-400" />
                                  <ExternalLink size={16} className="text-gray-400" />
                                </div>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}

                    {data.count > data.cves.length && (
                      <div className="px-6 py-3 bg-cyber-border/30 text-center text-sm text-gray-400">
                        Showing {data.cves.length} of {data.count} CVEs
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* CVE Detail Modal */}
      {selectedCVE && (
        <CVEDetailPanel
          cve={selectedCVE}
          onClose={() => setSelectedCVE(null)}
        />
      )}
    </div>
  );
}
