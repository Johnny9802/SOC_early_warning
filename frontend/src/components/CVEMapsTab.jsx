'use client';

import { useState, useEffect } from 'react';
import {
  Map,
  Settings,
  AlertTriangle,
  Activity,
  RefreshCcw,
  Download,
  Loader2,
  Shield,
  Target,
  Zap
} from 'lucide-react';
import NetworkDeviceManager from './NetworkDeviceManager';
import NetworkTopologyViewer from './NetworkTopologyViewer';
import CriticalCVEPanel from './CriticalCVEPanel';

const TABS = [
  { id: 'topology', label: 'Network Map', icon: Map, description: 'Visual network topology with vulnerability overlay' },
  { id: 'critical', label: 'Critical CVEs', icon: AlertTriangle, description: 'Prioritized vulnerabilities requiring immediate attention' },
  { id: 'devices', label: 'Device Management', icon: Settings, description: 'Manage network infrastructure inventory' }
];

export default function CVEMapsTab() {
  const [activeTab, setActiveTab] = useState('topology');
  const [devices, setDevices] = useState([]);
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(false);
  const [scanningDevice, setScanningDevice] = useState(null);
  const [lastSync, setLastSync] = useState(null);

  useEffect(() => {
    loadStats();
  }, []);

  const loadStats = async () => {
    try {
      const response = await fetch('http://localhost:3001/api/cvemaps/risk-summary');
      const data = await response.json();

      if (data.success) {
        setStats(data.summary);
      }
    } catch (err) {
      console.error('Failed to load stats:', err);
    }
  };

  const handleDevicesChange = (newDevices) => {
    setDevices(newDevices);
    loadStats();
  };

  const handleScanAll = async () => {
    if (!devices || devices.length === 0) {
      alert('No devices to scan. Please add devices first.');
      return;
    }

    if (!confirm(`Scan all ${devices.length} devices for vulnerabilities?`)) {
      return;
    }

    setLoading(true);
    let scanned = 0;
    let failed = 0;

    try {
      for (const device of devices) {
        setScanningDevice(device.name);

        try {
          const response = await fetch(`http://localhost:3001/api/cvemaps/devices/${device.id}/scan`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ sources: ['database', 'cvemap'] })
          });

          const data = await response.json();

          if (data.success) {
            scanned++;
          } else {
            failed++;
          }
        } catch (err) {
          console.error(`Failed to scan device ${device.name}:`, err);
          failed++;
        }

        // Small delay to avoid overwhelming the server
        await new Promise(resolve => setTimeout(resolve, 500));
      }

      setLastSync(new Date());
      alert(`Scan complete!\nSuccessful: ${scanned}\nFailed: ${failed}`);
      loadStats();
    } catch (err) {
      console.error('Scan failed:', err);
      alert('Scan failed. Please try again.');
    } finally {
      setLoading(false);
      setScanningDevice(null);
    }
  };

  const handleDefectDojoSync = async () => {
    if (!confirm('Sync vulnerability data with DefectDojo?')) {
      return;
    }

    setLoading(true);

    try {
      const response = await fetch('http://localhost:3001/api/cvemaps/sync-defectdojo', {
        method: 'POST'
      });

      const data = await response.json();

      if (data.success) {
        alert('DefectDojo sync successful!');
        setLastSync(new Date());
        loadStats();
      } else {
        alert(`DefectDojo sync failed: ${data.error}`);
      }
    } catch (err) {
      console.error('DefectDojo sync failed:', err);
      alert('DefectDojo sync failed. Please check your configuration.');
    } finally {
      setLoading(false);
    }
  };

  const exportReport = () => {
    // Generate comprehensive report
    const report = {
      generatedAt: new Date().toISOString(),
      summary: stats,
      devices: devices.map(d => ({
        id: d.id,
        name: d.name,
        type: d.device_type,
        vendor: d.vendor,
        product: d.product,
        version: d.version,
        exposureLevel: d.exposure_level,
        totalCVEs: d.total_cves,
        criticalCVEs: d.critical_cves,
        kevCVEs: d.kev_cves
      }))
    };

    const dataStr = JSON.stringify(report, null, 2);
    const dataBlob = new Blob([dataStr], { type: 'application/json' });
    const url = URL.createObjectURL(dataBlob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `cve-maps-report-${new Date().toISOString().split('T')[0]}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const currentTab = TABS.find(tab => tab.id === activeTab);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="glass p-6 rounded-lg border border-cyber-border">
        <div className="flex items-start justify-between mb-4">
          <div>
            <h1 className="text-3xl font-bold text-cyber-primary glow-text flex items-center gap-3">
              <Map size={32} />
              CVE Maps
            </h1>
            <p className="text-gray-400 mt-2">
              Network topology visualization and vulnerability risk management
            </p>
          </div>

          <div className="flex gap-3">
            <button
              onClick={exportReport}
              disabled={loading}
              className="px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-gray-300 hover:text-cyber-text flex items-center gap-2 transition-all disabled:opacity-50"
            >
              <Download size={16} />
              Export Report
            </button>
            <button
              onClick={handleDefectDojoSync}
              disabled={loading}
              className="px-4 py-2 bg-purple-500/10 border border-purple-500/40 text-purple-400 rounded-lg font-semibold flex items-center gap-2 hover:bg-purple-500/20 transition-all disabled:opacity-50"
            >
              <Shield size={16} />
              Sync DefectDojo
            </button>
            <button
              onClick={handleScanAll}
              disabled={loading || !devices || devices.length === 0}
              className="px-4 py-2 bg-cyber-primary text-cyber-bg rounded-lg font-semibold flex items-center gap-2 hover:bg-cyber-primary/90 transition-all disabled:opacity-50"
            >
              {loading ? (
                <>
                  <Loader2 size={16} className="animate-spin" />
                  {scanningDevice ? `Scanning ${scanningDevice}...` : 'Scanning...'}
                </>
              ) : (
                <>
                  <Target size={16} />
                  Scan All Devices
                </>
              )}
            </button>
          </div>
        </div>

        {/* Quick Stats */}
        {stats && (
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            <div className="p-3 bg-cyber-card/50 rounded-lg border border-cyber-border/50">
              <div className="flex items-center gap-2 mb-1">
                <Activity className="text-cyber-primary" size={16} />
                <p className="text-xs text-gray-400">Total Devices</p>
              </div>
              <p className="text-xl font-bold text-cyber-text">{stats.overview.totalDevices}</p>
            </div>

            <div className="p-3 bg-cyber-card/50 rounded-lg border border-cyber-border/50">
              <div className="flex items-center gap-2 mb-1">
                <Shield className="text-orange-400" size={16} />
                <p className="text-xs text-gray-400">Affected Devices</p>
              </div>
              <p className="text-xl font-bold text-orange-400">{stats.overview.affectedDevices}</p>
            </div>

            <div className="p-3 bg-red-500/10 rounded-lg border border-red-500/40">
              <div className="flex items-center gap-2 mb-1">
                <AlertTriangle className="text-red-400" size={16} />
                <p className="text-xs text-red-300">Critical CVEs</p>
              </div>
              <p className="text-xl font-bold text-red-400">{stats.breakdown.critical}</p>
            </div>

            <div className="p-3 bg-purple-500/10 rounded-lg border border-purple-500/40">
              <div className="flex items-center gap-2 mb-1">
                <Zap className="text-purple-400 animate-pulse" size={16} />
                <p className="text-xs text-purple-300">KEV</p>
              </div>
              <p className="text-xl font-bold text-purple-400">{stats.breakdown.kev}</p>
            </div>

            <div className="p-3 bg-cyber-card/50 rounded-lg border border-cyber-border/50">
              <div className="flex items-center gap-2 mb-1">
                <Target className="text-cyber-primary" size={16} />
                <p className="text-xs text-gray-400">Avg Risk Score</p>
              </div>
              <p className="text-xl font-bold text-cyber-primary">{stats.overview.averageRiskScore}</p>
            </div>
          </div>
        )}

        {/* Last Sync Info */}
        {lastSync && (
          <div className="mt-4 pt-4 border-t border-cyber-border/50 flex items-center gap-2 text-xs text-gray-400">
            <RefreshCcw size={12} />
            <span>Last scan: {lastSync.toLocaleString()}</span>
          </div>
        )}
      </div>

      {/* Integration Status */}
      <div className="glass p-4 rounded-lg border border-cyber-border">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2">
              <div className="w-2 h-2 rounded-full bg-green-500"></div>
              <span className="text-sm text-gray-300">Local Database</span>
            </div>
            <div className="flex items-center gap-2">
              <div className="w-2 h-2 rounded-full bg-blue-500"></div>
              <span className="text-sm text-gray-300">CVEMap/vulnx</span>
            </div>
            <div className="flex items-center gap-2">
              <div className="w-2 h-2 rounded-full bg-gray-500"></div>
              <span className="text-sm text-gray-300">DefectDojo (Optional)</span>
            </div>
          </div>
          <p className="text-xs text-gray-400">
            Multi-source CVE intelligence with CISA KEV tracking
          </p>
        </div>
      </div>

      {/* Tabs */}
      <div className="glass rounded-lg border border-cyber-border overflow-hidden">
        <div className="flex border-b border-cyber-border">
          {TABS.map(tab => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;

            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`flex-1 px-6 py-4 flex items-center justify-center gap-3 transition-all ${
                  isActive
                    ? 'bg-cyber-primary/10 text-cyber-primary border-b-2 border-cyber-primary'
                    : 'text-gray-400 hover:text-gray-300 hover:bg-cyber-border/30'
                }`}
                title={tab.description}
              >
                <Icon size={20} />
                <span className="font-semibold">{tab.label}</span>
              </button>
            );
          })}
        </div>

        <div className="p-6">
          {/* Tab Description */}
          {currentTab && (
            <div className="mb-6 p-4 bg-cyber-card/30 border border-cyber-border/50 rounded-lg">
              <p className="text-sm text-gray-300">{currentTab.description}</p>
            </div>
          )}

          {/* Tab Content */}
          {activeTab === 'topology' && (
            <NetworkTopologyViewer
              devices={devices}
              onDeviceClick={(device) => {
                // Could open device details modal
              }}
            />
          )}

          {activeTab === 'critical' && (
            <CriticalCVEPanel devices={devices} />
          )}

          {activeTab === 'devices' && (
            <NetworkDeviceManager onDevicesChange={handleDevicesChange} />
          )}
        </div>
      </div>

      {/* Help Text */}
      <div className="glass p-4 rounded-lg border border-cyber-border/50 bg-cyber-card/20">
        <div className="flex items-start gap-3">
          <Shield className="text-cyber-primary flex-shrink-0 mt-0.5" size={18} />
          <div className="text-sm text-gray-400 space-y-2">
            <p><strong className="text-cyber-text">Getting Started:</strong></p>
            <ul className="list-disc list-inside space-y-1 ml-2">
              <li>Add your network devices using the <strong>Device Management</strong> tab</li>
              <li>Click <strong>Scan All Devices</strong> to discover vulnerabilities</li>
              <li>View prioritized risks in the <strong>Critical CVEs</strong> tab</li>
              <li>Visualize your network security posture in the <strong>Network Map</strong></li>
              <li>Optionally sync with DefectDojo for advanced vulnerability management</li>
            </ul>
          </div>
        </div>
      </div>
    </div>
  );
}
