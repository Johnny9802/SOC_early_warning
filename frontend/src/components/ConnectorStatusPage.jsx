'use client';

import { useState, useEffect } from 'react';
import {
  Database,
  Wifi,
  WifiOff,
  AlertCircle,
  CheckCircle,
  XCircle,
  RefreshCcw,
  ExternalLink,
  Clock,
  Activity,
  Zap
} from 'lucide-react';

export default function ConnectorStatusPage() {
  const [connectors, setConnectors] = useState([]);
  const [loading, setLoading] = useState(true);
  const [lastUpdate, setLastUpdate] = useState(new Date());
  const [error, setError] = useState(null);

  const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3001';

  // Fetch real connector status from API
  const fetchConnectorStatus = async () => {
    try {
      setLoading(true);
      setError(null);

      const response = await fetch(`${API_BASE_URL}/api/connectors/status`);
      const data = await response.json();

      if (data.success && data.connectors) {
        // Transform API data to UI format
        const transformedConnectors = data.connectors.map(connector => {
          // Map status from API to UI format
          const statusMap = {
            'healthy': 'online',
            'idle': 'online',
            'running': 'online',
            'stale': 'degraded',
            'error': 'offline',
            'unknown': 'offline'
          };

          // Calculate time ago for lastSync
          const getTimeAgo = (timestamp) => {
            if (!timestamp) return 'Never';
            const date = new Date(timestamp);
            const now = new Date();
            const seconds = Math.floor((now - date) / 1000);

            if (seconds < 60) return `${seconds} seconds ago`;
            const minutes = Math.floor(seconds / 60);
            if (minutes < 60) return `${minutes} minute${minutes > 1 ? 's' : ''} ago`;
            const hours = Math.floor(minutes / 60);
            if (hours < 24) return `${hours} hour${hours > 1 ? 's' : ''} ago`;
            const days = Math.floor(hours / 24);
            return `${days} day${days > 1 ? 's' : ''} ago`;
          };

          // Calculate uptime percentage
          const calculateUptime = (stats) => {
            if (!stats || !stats.totalImports) return 'N/A';
            const total = stats.totalImports + (stats.errorCount || 0);
            if (total === 0) return '100%';
            const uptime = ((stats.totalImports / total) * 100).toFixed(1);
            return `${uptime}%`;
          };

          return {
            id: connector.id,
            name: connector.name,
            type: connector.type,
            status: statusMap[connector.status] || 'offline',
            url: connector.description || 'Internal service',
            lastSync: getTimeAgo(connector.lastSync),
            errorCount: connector.stats?.errorCount || 0,
            uptime: calculateUptime(connector.stats),
            description: connector.description
          };
        });

        setConnectors(transformedConnectors);
        setLastUpdate(new Date());
      } else {
        setError(data.error || 'Failed to fetch connector status');
        setConnectors([]);
      }
    } catch (err) {
      console.error('Connector status fetch error:', err);
      setError(err.message || 'Network error');
      setConnectors([]);
    } finally {
      setLoading(false);
    }
  };

  // Handle trigger sync for connectors
  const handleTriggerSync = async (connectorId, type) => {
    try {
      let endpoint = '';
      if (type === 'fleetdm') {
        endpoint = `${API_BASE_URL}/api/fleetdm/v1/sync/trigger`;
      } else if (type === 'osv') {
        // OSV enrichment would need a specific entity, for now just notify
        alert('OSV enrichment requires selecting specific CVEs from the Vulnerability Dashboard');
        return;
      }

      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'hourly', forceRefresh: true })
      });

      const data = await response.json();

      if (data.success) {
        alert(`Sync triggered successfully! Fetching ${data.fetched || 0} CVEs...`);
        // Refresh status after 2 seconds
        setTimeout(fetchConnectorStatus, 2000);
      } else {
        alert(`Sync failed: ${data.error || 'Unknown error'}`);
      }
    } catch (error) {
      console.error('Trigger sync error:', error);
      alert(`Failed to trigger sync: ${error.message}`);
    }
  };

  // Handle OpenCTI manual sync
  const handleOpenCTISync = async (syncType) => {
    try {
      const endpoint = `${API_BASE_URL}/api/opencti/sync/${syncType}`;

      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ limit: 100, forceRefresh: true })
      });

      const data = await response.json();

      if (data.success) {
        const summary = data.results.map(r => `${r.type}: ${r.added} added, ${r.updated} updated`).join('\n');
        alert(`OpenCTI sync completed!\n\n${summary}`);
      } else {
        alert(`OpenCTI sync failed: ${data.error || 'Unknown error'}`);
      }
    } catch (error) {
      console.error('OpenCTI sync error:', error);
      alert(`Failed to trigger OpenCTI sync: ${error.message}`);
    }
  };

  useEffect(() => {
    fetchConnectorStatus();
    // Auto-refresh every 30 seconds
    const interval = setInterval(fetchConnectorStatus, 30000);
    return () => clearInterval(interval);
  }, []);

  // Mock connector data - BACKUP FALLBACK (only used if API fails)
  const mockConnectors = [
    {
      id: 'opencti',
      name: 'OpenCTI',
      type: 'Threat Intelligence',
      status: 'online',
      url: 'http://localhost:8080',
      lastSync: '2 minutes ago',
      errorCount: 0,
      uptime: '99.9%',
      description: 'Cyber Threat Intelligence platform integration'
    },
    {
      id: 'virustotal',
      name: 'VirusTotal',
      type: 'IOC Enrichment',
      status: 'online',
      url: 'https://www.virustotal.com/api/v3',
      lastSync: '5 minutes ago',
      errorCount: 0,
      uptime: '100%',
      description: 'File and URL reputation checking'
    },
    {
      id: 'abuseipdb',
      name: 'AbuseIPDB',
      type: 'IP Reputation',
      status: 'online',
      url: 'https://api.abuseipdb.com/api/v2',
      lastSync: '3 minutes ago',
      errorCount: 0,
      uptime: '99.7%',
      description: 'IP address abuse reports'
    },
    {
      id: 'nvd',
      name: 'NVD (NIST)',
      type: 'CVE Database',
      status: 'online',
      url: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
      lastSync: '1 hour ago',
      errorCount: 0,
      uptime: '98.5%',
      description: 'National Vulnerability Database'
    },
    {
      id: 'cisa-kev',
      name: 'CISA KEV',
      type: 'Vulnerability Intel',
      status: 'online',
      url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      lastSync: '30 minutes ago',
      errorCount: 0,
      uptime: '100%',
      description: 'Known Exploited Vulnerabilities catalog'
    },
    {
      id: 'greynoise',
      name: 'GreyNoise',
      type: 'Network Intelligence',
      status: 'online',
      url: 'https://api.greynoise.io/v3',
      lastSync: '10 minutes ago',
      errorCount: 0,
      uptime: '99.2%',
      description: 'Internet scanner classification'
    },
    {
      id: 'shodan',
      name: 'Shodan',
      type: 'Network Intelligence',
      status: 'degraded',
      url: 'https://api.shodan.io',
      lastSync: '45 minutes ago',
      errorCount: 3,
      uptime: '95.1%',
      description: 'Internet-connected device search'
    },
    {
      id: 'otx',
      name: 'AlienVault OTX',
      type: 'Threat Intelligence',
      status: 'online',
      url: 'https://otx.alienvault.com/api/v1',
      lastSync: '15 minutes ago',
      errorCount: 0,
      uptime: '99.8%',
      description: 'Open Threat Exchange pulses'
    },
    {
      id: 'misp',
      name: 'MISP',
      type: 'Threat Sharing',
      status: 'offline',
      url: 'http://misp.local',
      lastSync: 'N/A',
      errorCount: 12,
      uptime: '0%',
      description: 'Malware Information Sharing Platform'
    },
    {
      id: 'fleetdm',
      name: 'FleetDM',
      type: 'Asset Management',
      status: 'online',
      url: 'http://localhost:8081',
      lastSync: '20 minutes ago',
      errorCount: 0,
      uptime: '99.5%',
      description: 'Endpoint and vulnerability management'
    },
    {
      id: 'osv',
      name: 'OSV.dev',
      type: 'Open Source Vulns',
      status: 'online',
      url: 'https://api.osv.dev/v1',
      lastSync: '25 minutes ago',
      errorCount: 0,
      uptime: '100%',
      description: 'Open Source Vulnerability database'
    },
    {
      id: 'maxmind',
      name: 'MaxMind GeoIP',
      type: 'Geolocation',
      status: 'online',
      url: 'Local database',
      lastSync: '1 hour ago',
      errorCount: 0,
      uptime: '100%',
      description: 'IP geolocation services'
    }
  ];

  // Remove duplicate loadConnectors - use fetchConnectorStatus instead

  const getStatusColor = (status) => {
    switch (status) {
      case 'online':
        return 'text-green-400 bg-green-500/10 border-green-500/30';
      case 'degraded':
        return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30';
      case 'offline':
        return 'text-red-400 bg-red-500/10 border-red-500/30';
      default:
        return 'text-gray-400 bg-gray-500/10 border-gray-500/30';
    }
  };

  const getStatusIcon = (status) => {
    switch (status) {
      case 'online':
        return <CheckCircle size={20} className="text-green-400" />;
      case 'degraded':
        return <AlertCircle size={20} className="text-yellow-400" />;
      case 'offline':
        return <XCircle size={20} className="text-red-400" />;
      default:
        return <WifiOff size={20} className="text-gray-400" />;
    }
  };

  const stats = {
    total: connectors.length,
    online: connectors.filter(c => c.status === 'online').length,
    degraded: connectors.filter(c => c.status === 'degraded').length,
    offline: connectors.filter(c => c.status === 'offline').length
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="text-center">
          <RefreshCcw size={48} className="text-cyber-primary animate-spin mx-auto mb-4" />
          <p className="text-gray-400">Loading connector status...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold text-cyber-primary glow-text flex items-center gap-3">
            <Database size={32} />
            Data Source Connectors
          </h1>
          <p className="text-sm text-gray-400 mt-2">
            Monitor integration health and connectivity status
          </p>
        </div>
        <button
          onClick={fetchConnectorStatus}
          className="px-4 py-2 bg-cyber-primary/10 hover:bg-cyber-primary/20 border border-cyber-primary/30 rounded-lg text-cyber-primary font-medium transition-all flex items-center gap-2"
        >
          <RefreshCcw size={16} />
          Refresh
        </button>
      </div>

      {/* Stats Overview */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-xs text-gray-400 uppercase tracking-wider">Total Connectors</p>
              <p className="text-2xl font-bold text-cyber-text mt-1">{stats.total}</p>
            </div>
            <Database size={32} className="text-gray-400" />
          </div>
        </div>

        <div className="bg-cyber-card border border-green-500/30 rounded-lg p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-xs text-gray-400 uppercase tracking-wider">Online</p>
              <p className="text-2xl font-bold text-green-400 mt-1">{stats.online}</p>
            </div>
            <Wifi size={32} className="text-green-400" />
          </div>
        </div>

        <div className="bg-cyber-card border border-yellow-500/30 rounded-lg p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-xs text-gray-400 uppercase tracking-wider">Degraded</p>
              <p className="text-2xl font-bold text-yellow-400 mt-1">{stats.degraded}</p>
            </div>
            <AlertCircle size={32} className="text-yellow-400" />
          </div>
        </div>

        <div className="bg-cyber-card border border-red-500/30 rounded-lg p-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-xs text-gray-400 uppercase tracking-wider">Offline</p>
              <p className="text-2xl font-bold text-red-400 mt-1">{stats.offline}</p>
            </div>
            <WifiOff size={32} className="text-red-400" />
          </div>
        </div>
      </div>

      {/* Last Update */}
      <div className="flex items-center gap-2 text-xs text-gray-400">
        <Clock size={14} />
        <span>Last updated: {lastUpdate.toLocaleTimeString()}</span>
      </div>

      {/* Connectors Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {connectors.map((connector) => (
          <div
            key={connector.id}
            className={`bg-cyber-card border rounded-lg p-5 hover:border-cyber-primary/50 transition-all ${getStatusColor(connector.status)}`}
          >
            {/* Header */}
            <div className="flex items-start justify-between mb-4">
              <div className="flex items-center gap-3">
                {getStatusIcon(connector.status)}
                <div>
                  <h3 className="text-lg font-bold text-cyber-text">{connector.name}</h3>
                  <p className="text-xs text-gray-400">{connector.type}</p>
                </div>
              </div>
              <span className={`px-2 py-1 rounded text-xs font-semibold uppercase ${
                connector.status === 'online'
                  ? 'bg-green-500/20 text-green-400'
                  : connector.status === 'degraded'
                    ? 'bg-yellow-500/20 text-yellow-400'
                    : 'bg-red-500/20 text-red-400'
              }`}>
                {connector.status}
              </span>
            </div>

            {/* Description */}
            <p className="text-sm text-gray-400 mb-4">{connector.description}</p>

            {/* Metrics */}
            <div className="grid grid-cols-3 gap-4 mb-4 pb-4 border-b border-cyber-border">
              <div>
                <p className="text-xs text-gray-400">Last Sync</p>
                <p className="text-sm font-medium text-cyber-text mt-1">{connector.lastSync}</p>
              </div>
              <div>
                <p className="text-xs text-gray-400">Errors</p>
                <p className={`text-sm font-medium mt-1 ${connector.errorCount > 0 ? 'text-red-400' : 'text-green-400'}`}>
                  {connector.errorCount}
                </p>
              </div>
              <div>
                <p className="text-xs text-gray-400">Uptime</p>
                <p className="text-sm font-medium text-cyber-text mt-1">{connector.uptime}</p>
              </div>
            </div>

            {/* Actions */}
            <div className="flex items-center gap-2 mt-4 pt-4 border-t border-cyber-border">
              {connector.id === 'fleetdm-nvd-connector' && (
                <button
                  onClick={() => handleTriggerSync(connector.id, 'fleetdm')}
                  className="flex-1 px-3 py-2 bg-cyber-primary/10 hover:bg-cyber-primary/20 border border-cyber-primary/30 rounded text-xs font-medium text-cyber-primary transition-all flex items-center justify-center gap-2"
                >
                  <RefreshCcw size={14} />
                  Trigger CVE Sync
                </button>
              )}
              {connector.id === 'cve-osv-enricher' && (
                <button
                  onClick={() => handleTriggerSync(connector.id, 'osv')}
                  className="flex-1 px-3 py-2 bg-purple-500/10 hover:bg-purple-500/20 border border-purple-500/30 rounded text-xs font-medium text-purple-400 transition-all flex items-center justify-center gap-2"
                >
                  <Zap size={14} />
                  Trigger Enrichment
                </button>
              )}
              <div className="flex items-center gap-2 text-xs text-gray-500 truncate flex-1">
                <span className="truncate">{connector.url}</span>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* OpenCTI Manual Sync Section */}
      <div className="bg-cyber-card border border-cyber-border rounded-lg p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-lg font-bold text-cyber-text">OpenCTI Manual Sync</h3>
            <p className="text-sm text-gray-400 mt-1">Trigger manual synchronization with OpenCTI platform</p>
          </div>
          <Database size={24} className="text-cyber-primary" />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <button
            onClick={() => handleOpenCTISync('all')}
            className="px-4 py-3 bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 rounded-lg text-sm font-medium text-cyan-400 transition-all flex items-center justify-center gap-2"
          >
            <Zap size={16} />
            Sync All Entities
          </button>

          <button
            onClick={() => handleOpenCTISync('threat-actors')}
            className="px-4 py-3 bg-red-500/10 hover:bg-red-500/20 border border-red-500/30 rounded-lg text-sm font-medium text-red-400 transition-all flex items-center justify-center gap-2"
          >
            <AlertCircle size={16} />
            Sync Threat Actors
          </button>

          <button
            onClick={() => handleOpenCTISync('malware')}
            className="px-4 py-3 bg-purple-500/10 hover:bg-purple-500/20 border border-purple-500/30 rounded-lg text-sm font-medium text-purple-400 transition-all flex items-center justify-center gap-2"
          >
            <XCircle size={16} />
            Sync Malware
          </button>
        </div>
      </div>

      {/* Info Banner */}
      <div className="bg-cyber-primary/5 border border-cyber-primary/30 rounded-lg p-4 flex items-start gap-3">
        <Activity size={20} className="text-cyber-primary flex-shrink-0 mt-0.5" />
        <div className="text-sm">
          <p className="text-cyber-text font-medium">Connector Health Monitoring</p>
          <p className="text-gray-400 mt-1">
            All data sources are monitored in real-time. If a connector goes offline, the platform will automatically retry and alert administrators.
          </p>
        </div>
      </div>
    </div>
  );
}
