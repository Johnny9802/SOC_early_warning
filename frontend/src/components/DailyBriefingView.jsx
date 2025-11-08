'use client';

import { useState, useEffect } from 'react';
import {
  FileText,
  AlertTriangle,
  Shield,
  TrendingUp,
  Zap,
  Clock,
  Target,
  Activity,
  Loader2,
  ExternalLink,
  Download
} from 'lucide-react';
import {
  getDeviceCVEOverview,
  getCriticalKEVs,
  getConfiguredDevices
} from '../services/api';
import {
  formatDateShort,
  getSeverityBadgeClass,
  normalizeSeverity
} from '../utils/cveUtils';

export default function DailyBriefingView() {
  const [briefingData, setBriefingData] = useState({
    criticalCves: [],
    kevAlerts: [],
    deviceSummary: {},
    statistics: {
      totalCritical: 0,
      totalHigh: 0,
      affectedDevices: 0,
      kevCount: 0
    }
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedDate, setSelectedDate] = useState(new Date().toISOString().split('T')[0]);

  useEffect(() => {
    loadBriefingData();
  }, [selectedDate]);

  const loadBriefingData = async () => {
    setLoading(true);
    setError(null);

    try {
      // Load critical CVEs for configured devices
      const cveResponse = await getDeviceCVEOverview({
        severity: 'critical,high',
        days: 7,
        limit: 20,
        alertsOnly: false
      });

      // Load CISA KEV critical items
      const kevResponse = await getCriticalKEVs(20, 30);

      // Load device list
      const devicesResponse = await getConfiguredDevices();

      if (cveResponse.success && kevResponse.success && devicesResponse.success) {
        // Collect all CVEs from all devices
        const allCves = [];
        Object.values(cveResponse.overview || {}).forEach(deviceData => {
          allCves.push(...deviceData.cves);
        });

        // Count statistics
        const criticalCount = allCves.filter(cve => {
          const sev = normalizeSeverity(cve.severity, cve.cvss_score);
          return sev === 'critical';
        }).length;

        const highCount = allCves.filter(cve => {
          const sev = normalizeSeverity(cve.severity, cve.cvss_score);
          return sev === 'high';
        }).length;

        setBriefingData({
          criticalCves: allCves.slice(0, 10),
          kevAlerts: kevResponse.data?.vulnerabilities || [],
          deviceSummary: cveResponse.overview || {},
          statistics: {
            totalCritical: criticalCount,
            totalHigh: highCount,
            affectedDevices: Object.keys(cveResponse.overview || {}).length,
            kevCount: kevResponse.data?.total || 0
          }
        });
      } else {
        setError('Failed to load briefing data');
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const exportBriefing = () => {
    const briefing = {
      date: selectedDate,
      generated: new Date().toISOString(),
      statistics: briefingData.statistics,
      criticalCves: briefingData.criticalCves.map(cve => ({
        id: cve.cve_id,
        severity: normalizeSeverity(cve.severity, cve.cvss_score),
        cvss: cve.cvss_score || cve.cvss,
        description: cve.description || cve.summary,
        published: cve.published
      })),
      kevAlerts: briefingData.kevAlerts.map(kev => ({
        cve_id: kev.cve_id,
        name: kev.vulnerability_name,
        vendor: kev.vendor_project,
        product: kev.product,
        dueDate: kev.due_date
      }))
    };

    const blob = new Blob([JSON.stringify(briefing, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vulnerability-briefing-${selectedDate}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <Loader2 className="animate-spin text-cyber-primary" size={32} />
      </div>
    );
  }

  const { statistics, criticalCves, kevAlerts, deviceSummary } = briefingData;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold text-cyber-text flex items-center gap-2">
            <FileText size={24} className="text-cyber-primary" />
            Daily Security Briefing
          </h2>
          <p className="text-sm text-gray-400 mt-1">
            Critical vulnerabilities and threat summary for {selectedDate}
          </p>
        </div>
        <button
          onClick={exportBriefing}
          className="px-4 py-2 bg-cyber-primary text-cyber-bg font-medium rounded-lg hover:bg-cyber-primary/90 transition-all flex items-center gap-2"
        >
          <Download size={18} />
          Export
        </button>
      </div>

      {error && (
        <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-lg text-red-400 flex items-center gap-2">
          <AlertTriangle size={18} />
          {error}
        </div>
      )}

      {/* Statistics */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-gradient-to-br from-red-500/10 to-red-500/5 border border-red-500/30 rounded-lg p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-gray-400">Critical CVEs</p>
              <p className="text-3xl font-bold text-red-400">{statistics.totalCritical}</p>
            </div>
            <AlertTriangle size={32} className="text-red-400 opacity-50" />
          </div>
        </div>

        <div className="bg-gradient-to-br from-orange-500/10 to-orange-500/5 border border-orange-500/30 rounded-lg p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-gray-400">High Severity</p>
              <p className="text-3xl font-bold text-orange-400">{statistics.totalHigh}</p>
            </div>
            <Shield size={32} className="text-orange-400 opacity-50" />
          </div>
        </div>

        <div className="bg-gradient-to-br from-yellow-500/10 to-yellow-500/5 border border-yellow-500/30 rounded-lg p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-gray-400">CISA KEV Alerts</p>
              <p className="text-3xl font-bold text-yellow-400">{statistics.kevCount}</p>
            </div>
            <Zap size={32} className="text-yellow-400 opacity-50" />
          </div>
        </div>

        <div className="bg-gradient-to-br from-blue-500/10 to-blue-500/5 border border-blue-500/30 rounded-lg p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-gray-400">Affected Devices</p>
              <p className="text-3xl font-bold text-blue-400">{statistics.affectedDevices}</p>
            </div>
            <Target size={32} className="text-blue-400 opacity-50" />
          </div>
        </div>
      </div>

      {/* CISA KEV Alerts */}
      {kevAlerts.length > 0 && (
        <div className="bg-cyber-card border border-cyber-border rounded-lg p-6">
          <h3 className="text-lg font-semibold text-cyber-text mb-4 flex items-center gap-2">
            <Zap size={20} className="text-yellow-400" />
            CISA Known Exploited Vulnerabilities
          </h3>
          <div className="space-y-3">
            {kevAlerts.slice(0, 5).map((kev, idx) => (
              <div
                key={idx}
                className="bg-yellow-500/5 border border-yellow-500/30 rounded-lg p-4"
              >
                <div className="flex items-start justify-between mb-2">
                  <div>
                    <h4 className="font-semibold text-yellow-400">{kev.cve_id}</h4>
                    <p className="text-sm text-gray-300">{kev.vulnerability_name}</p>
                  </div>
                  <span className="text-xs text-gray-400">
                    Due: {formatDateShort(kev.due_date)}
                  </span>
                </div>
                <div className="text-sm text-gray-400">
                  <span className="font-medium">Vendor:</span> {kev.vendor_project} |{' '}
                  <span className="font-medium">Product:</span> {kev.product}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Critical CVEs */}
      <div className="bg-cyber-card border border-cyber-border rounded-lg p-6">
        <h3 className="text-lg font-semibold text-cyber-text mb-4 flex items-center gap-2">
          <AlertTriangle size={20} className="text-red-400" />
          Top Critical & High Vulnerabilities
        </h3>
        <div className="space-y-3">
          {criticalCves.length === 0 ? (
            <div className="text-center py-8 text-gray-400">
              No critical or high severity CVEs found
            </div>
          ) : (
            criticalCves.map((cve, idx) => {
              const severity = normalizeSeverity(cve.severity, cve.cvss_score || cve.cvss);

              return (
                <div
                  key={idx}
                  className="bg-cyber-bg border border-cyber-border rounded-lg p-4 hover:border-cyber-primary/30 transition-all"
                >
                  <div className="flex items-start justify-between mb-2">
                    <div className="flex items-center gap-2">
                      <h4 className="font-semibold text-cyber-primary">{cve.cve_id}</h4>
                      <span className={`px-2 py-1 rounded text-xs font-semibold ${getSeverityBadgeClass(severity)}`}>
                        {severity.toUpperCase()}
                      </span>
                    </div>
                    <div className="text-right">
                      <p className="text-xs text-gray-400">CVSS</p>
                      <p className="text-lg font-bold text-orange-400">
                        {cve.cvss_score || cve.cvss || 'N/A'}
                      </p>
                    </div>
                  </div>
                  <p className="text-sm text-gray-300 line-clamp-2 mb-2">
                    {cve.description || cve.summary || 'No description available'}
                  </p>
                  <div className="flex items-center justify-between text-xs text-gray-400">
                    <span>Published: {formatDateShort(cve.published)}</span>
                    <a
                      href={`https://nvd.nist.gov/vuln/detail/${cve.cve_id}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-blue-400 hover:text-blue-300 flex items-center gap-1"
                    >
                      Details <ExternalLink size={12} />
                    </a>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Device Summary */}
      <div className="bg-cyber-card border border-cyber-border rounded-lg p-6">
        <h3 className="text-lg font-semibold text-cyber-text mb-4 flex items-center gap-2">
          <Shield size={20} />
          Device Impact Summary
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {Object.entries(deviceSummary).map(([deviceKey, data]) => (
            <div
              key={deviceKey}
              className="bg-cyber-bg border border-cyber-border rounded-lg p-4"
            >
              <h4 className="font-semibold text-cyber-text mb-1">{data.device.name}</h4>
              <p className="text-xs text-gray-400 mb-3">
                {data.device.vendor} / {data.device.product}
              </p>
              <div className="flex items-center justify-between">
                <span className="text-sm text-gray-300">CVEs:</span>
                <span className="px-2 py-1 bg-orange-500/20 text-orange-400 border border-orange-500/40 rounded text-sm font-semibold">
                  {data.count}
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Recommendations */}
      <div className="bg-blue-500/10 border border-blue-500/30 rounded-lg p-6">
        <h3 className="text-lg font-semibold text-blue-400 mb-4 flex items-center gap-2">
          <TrendingUp size={20} />
          Security Recommendations
        </h3>
        <ul className="space-y-3 text-gray-300">
          <li className="flex items-start gap-3">
            <div className="w-6 h-6 rounded-full bg-blue-500/20 flex items-center justify-center flex-shrink-0 mt-0.5">
              <span className="text-blue-400 font-bold text-xs">1</span>
            </div>
            <div>
              <p className="font-medium">Prioritize CISA KEV remediation</p>
              <p className="text-sm text-gray-400">
                Address {statistics.kevCount} known exploited vulnerabilities before their due dates
              </p>
            </div>
          </li>
          <li className="flex items-start gap-3">
            <div className="w-6 h-6 rounded-full bg-blue-500/20 flex items-center justify-center flex-shrink-0 mt-0.5">
              <span className="text-blue-400 font-bold text-xs">2</span>
            </div>
            <div>
              <p className="font-medium">Update critical systems</p>
              <p className="text-sm text-gray-400">
                {statistics.totalCritical} critical vulnerabilities require immediate patching
              </p>
            </div>
          </li>
          <li className="flex items-start gap-3">
            <div className="w-6 h-6 rounded-full bg-blue-500/20 flex items-center justify-center flex-shrink-0 mt-0.5">
              <span className="text-blue-400 font-bold text-xs">3</span>
            </div>
            <div>
              <p className="font-medium">Review high severity items</p>
              <p className="text-sm text-gray-400">
                Schedule patching for {statistics.totalHigh} high severity vulnerabilities
              </p>
            </div>
          </li>
        </ul>
      </div>
    </div>
  );
}
