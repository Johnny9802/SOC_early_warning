'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import {
  Shield, Search, Download, Filter, FileCode, FileJson, AlertTriangle,
  Hash, Globe, Server, Mail, RefreshCw, ExternalLink, Copy, Check,
  Loader2, ChevronDown, ChevronUp, Target, Database, TrendingUp
} from 'lucide-react';
import axios from 'axios';

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3001';

const IOC_TYPES = [
  { id: 'all', label: 'All IOCs', icon: Shield, color: 'text-gray-400' },
  { id: 'ipv4-addr', label: 'IP Addresses', icon: Server, color: 'text-blue-400' },
  { id: 'domain-name', label: 'Domains', icon: Globe, color: 'text-green-400' },
  { id: 'file-hash-md5', label: 'MD5 Hashes', icon: Hash, color: 'text-purple-400' },
  { id: 'file-hash-sha256', label: 'SHA256 Hashes', icon: Hash, color: 'text-purple-400' },
  { id: 'url', label: 'URLs', icon: Globe, color: 'text-cyan-400' },
  { id: 'email-addr', label: 'Email', icon: Mail, color: 'text-yellow-400' }
];

const SEVERITY_COLORS = {
  critical: 'bg-red-500/20 text-red-400 border-red-500/30',
  high: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
  medium: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
  low: 'bg-green-500/20 text-green-400 border-green-500/30'
};

export default function IOCIntelligenceTab() {
  const [iocs, setIocs] = useState([]);
  const [stats, setStats] = useState(null);
  const [aptGroups, setAptGroups] = useState([]);
  const [loading, setLoading] = useState(true);
  const [searchTerm, setSearchTerm] = useState('');
  const [typeFilter, setTypeFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [copiedId, setCopiedId] = useState(null);
  const [expandedGroups, setExpandedGroups] = useState(false);

  useEffect(() => {
    fetchIOCs();
  }, []);

  const fetchIOCs = async () => {
    try {
      setLoading(true);
      const response = await axios.get(`${API_BASE}/api/ioc/italy`);

      if (response.data.success) {
        setIocs(response.data.data.iocs);
        setStats(response.data.data.stats);
        setAptGroups(response.data.data.aptGroups);
      }
    } catch (error) {
      console.error('Error fetching IOCs:', error);
    } finally {
      setLoading(false);
    }
  };

  const copyToClipboard = (text, id) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const exportYARA = () => {
    const domains = filteredIOCs.filter(ioc => ioc.type === 'domain-name').slice(0, 100);
    const ips = filteredIOCs.filter(ioc => ioc.type === 'ipv4-addr').slice(0, 100);

    const yaraRule = `rule APT_Italia_IOCs {
    meta:
        description = "IOCs for APT groups targeting Italy"
        author = "Soc Early Warnings Deck"
        date = "${new Date().toISOString().split('T')[0]}"
        reference = "National Security Command Center"
        apt_groups = "${aptGroups.slice(0, 5).map(a => a.name).join(', ')}"

    strings:
${domains.map((ioc, i) => `        $domain${i} = "${ioc.value}" nocase`).join('\n')}
${ips.map((ioc, i) => `        $ip${i} = "${ioc.value}"`).join('\n')}

    condition:
        any of them
}`;

    downloadFile(yaraRule, `apt_italia_iocs_${Date.now()}.yar`, 'text/plain');
  };

  const exportSigma = () => {
    const sigmaRule = {
      title: "APT Italia IOC Detection",
      id: `apt-italia-${Date.now()}`,
      description: `Detects IOCs from ${aptGroups.length} APT groups targeting Italy`,
      author: "Soc Early Warnings Deck",
      date: new Date().toISOString().split('T')[0],
      references: aptGroups.slice(0, 5).map(apt => apt.name),
      logsource: {
        category: "network_connection",
        product: "firewall"
      },
      detection: {
        selection_domains: {
          DestinationHostname: filteredIOCs
            .filter(i => i.type === 'domain-name')
            .slice(0, 100)
            .map(i => i.value)
        },
        selection_ips: {
          DestinationIp: filteredIOCs
            .filter(i => i.type === 'ipv4-addr')
            .slice(0, 100)
            .map(i => i.value)
        },
        condition: "selection_domains or selection_ips"
      },
      falsepositives: [
        "Legitimate traffic to compromised infrastructure",
        "Shared hosting environments"
      ],
      level: "high",
      tags: [
        "attack.command_and_control",
        "attack.exfiltration",
        "attack.initial_access"
      ]
    };

    downloadFile(JSON.stringify(sigmaRule, null, 2), `apt_italia_detection_${Date.now()}.yml`, 'application/x-yaml');
  };

  const exportSTIX = () => {
    const stixBundle = {
      type: "bundle",
      id: `bundle--${generateUUID()}`,
      spec_version: "2.1",
      objects: filteredIOCs.slice(0, 500).map(ioc => ({
        type: "indicator",
        spec_version: "2.1",
        id: `indicator--${generateUUID()}`,
        created: ioc.firstSeen,
        modified: ioc.lastSeen,
        name: `${ioc.aptGroup} - ${ioc.type} - ${ioc.value}`,
        description: ioc.description,
        pattern: ioc.pattern || `[${ioc.type}:value = '${ioc.value}']`,
        pattern_type: "stix",
        valid_from: ioc.firstSeen,
        valid_until: ioc.lastSeen,
        labels: [...ioc.tags, "malicious-activity"],
        confidence: ioc.confidence,
        external_references: [{
          source_name: ioc.source,
          description: `IOC from ${ioc.aptGroup} targeting Italy`
        }]
      }))
    };

    downloadFile(JSON.stringify(stixBundle, null, 2), `apt_italia_stix_${Date.now()}.json`, 'application/json');
  };

  const exportCSV = () => {
    const headers = ['IOC Value', 'Type', 'APT Group', 'Severity', 'Confidence', 'First Seen', 'Source'];
    const rows = filteredIOCs.map(ioc => [
      ioc.value,
      ioc.type,
      ioc.aptGroup,
      ioc.severity,
      ioc.confidence,
      new Date(ioc.firstSeen).toISOString(),
      ioc.source
    ]);

    const csv = [headers, ...rows].map(row => row.map(cell => `"${cell}"`).join(',')).join('\n');
    downloadFile(csv, `apt_italia_iocs_${Date.now()}.csv`, 'text/csv');
  };

  const downloadFile = (content, filename, mimeType) => {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const generateUUID = () => {
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
      const r = Math.random() * 16 | 0;
      const v = c === 'x' ? r : (r & 0x3 | 0x8);
      return v.toString(16);
    });
  };

  const filteredIOCs = iocs.filter(ioc => {
    const matchesSearch = ioc.value.toLowerCase().includes(searchTerm.toLowerCase()) ||
                         ioc.aptGroup.toLowerCase().includes(searchTerm.toLowerCase()) ||
                         ioc.description?.toLowerCase().includes(searchTerm.toLowerCase());
    const matchesType = typeFilter === 'all' || ioc.type === typeFilter;
    const matchesSeverity = severityFilter === 'all' || ioc.severity === severityFilter;

    return matchesSearch && matchesType && matchesSeverity;
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-cyber-card border border-cyber-border rounded-lg p-6">
        <div className="flex items-center justify-between flex-wrap gap-4">
          <div>
            <h1 className="text-2xl font-bold text-cyber-text flex items-center gap-3">
              <Shield className="w-8 h-8 text-cyber-primary" />
              IOC Intelligence - Italia 🇮🇹
            </h1>
            <p className="text-sm text-gray-400 mt-1">
              Indicators of Compromise from APT groups targeting Italy
            </p>
          </div>

          {/* Export Buttons */}
          <div className="flex items-center gap-2 flex-wrap">
            <button
              onClick={fetchIOCs}
              disabled={loading}
              className="px-4 py-2 bg-cyber-border hover:bg-cyber-border/70 rounded-lg text-sm flex items-center gap-2 transition-all disabled:opacity-50"
              title="Refresh data"
            >
              <RefreshCw size={16} className={loading ? 'animate-spin' : ''} />
              Refresh
            </button>
            <button
              onClick={exportCSV}
              className="px-4 py-2 bg-cyber-border hover:bg-cyber-border/70 rounded-lg text-sm flex items-center gap-2 transition-all"
              title="Export as CSV"
            >
              <Database size={16} />
              CSV
            </button>
            <button
              onClick={exportYARA}
              className="px-4 py-2 bg-purple-500/20 hover:bg-purple-500/30 border border-purple-500/30 rounded-lg text-sm flex items-center gap-2 transition-all text-purple-400"
              title="Export as YARA rule"
            >
              <FileCode size={16} />
              YARA
            </button>
            <button
              onClick={exportSigma}
              className="px-4 py-2 bg-blue-500/20 hover:bg-blue-500/30 border border-blue-500/30 rounded-lg text-sm flex items-center gap-2 transition-all text-blue-400"
              title="Export as Sigma rule"
            >
              <FileJson size={16} />
              Sigma
            </button>
            <button
              onClick={exportSTIX}
              className="px-4 py-2 bg-cyber-primary hover:bg-cyber-primary/80 text-cyber-bg rounded-lg text-sm flex items-center gap-2 transition-all font-semibold"
              title="Export as STIX 2.1"
            >
              <Download size={16} />
              STIX
            </button>
          </div>
        </div>
      </div>

      {/* Stats Cards */}
      {stats && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="bg-cyber-card border border-cyber-border rounded-lg p-4 hover:border-cyber-primary/50 transition-colors">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-xs text-gray-400 uppercase tracking-wider">Total IOCs</p>
                <p className="text-3xl font-bold text-cyber-primary mt-1">{iocs.length}</p>
              </div>
              <Target className="w-10 h-10 text-cyber-primary opacity-50" />
            </div>
          </div>

          <div className="bg-cyber-card border border-cyber-border rounded-lg p-4 hover:border-red-500/50 transition-colors">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-xs text-gray-400 uppercase tracking-wider">APT Groups</p>
                <p className="text-3xl font-bold text-red-400 mt-1">{aptGroups.length}</p>
              </div>
              <AlertTriangle className="w-10 h-10 text-red-400 opacity-50" />
            </div>
          </div>

          <div className="bg-cyber-card border border-cyber-border rounded-lg p-4 hover:border-orange-500/50 transition-colors">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-xs text-gray-400 uppercase tracking-wider">IP Addresses</p>
                <p className="text-3xl font-bold text-orange-400 mt-1">
                  {stats.byType['ipv4-addr'] || 0}
                </p>
              </div>
              <Server className="w-10 h-10 text-orange-400 opacity-50" />
            </div>
          </div>

          <div className="bg-cyber-card border border-cyber-border rounded-lg p-4 hover:border-yellow-500/50 transition-colors">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-xs text-gray-400 uppercase tracking-wider">Domains</p>
                <p className="text-3xl font-bold text-yellow-400 mt-1">
                  {stats.byType['domain-name'] || 0}
                </p>
              </div>
              <Globe className="w-10 h-10 text-yellow-400 opacity-50" />
            </div>
          </div>
        </div>
      )}

      {/* APT Groups Panel */}
      <div className="bg-cyber-card border border-cyber-border rounded-lg overflow-hidden">
        <button
          onClick={() => setExpandedGroups(!expandedGroups)}
          className="w-full flex items-center justify-between p-4 hover:bg-cyber-border/30 transition-colors"
        >
          <div className="flex items-center gap-3">
            <AlertTriangle className="w-5 h-5 text-red-400" />
            <div className="text-left">
              <h3 className="font-semibold text-cyber-text">APT Groups Targeting Italy</h3>
              <p className="text-xs text-gray-400">{aptGroups.length} threat actors identified</p>
            </div>
          </div>
          {expandedGroups ? <ChevronUp size={20} className="text-gray-400" /> : <ChevronDown size={20} className="text-gray-400" />}
        </button>

        {expandedGroups && (
          <div className="p-4 border-t border-cyber-border bg-cyber-bg/50">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {aptGroups.map(apt => (
                <div
                  key={apt.id}
                  className="p-3 bg-cyber-card border border-cyber-border rounded-lg hover:border-red-500/30 transition-colors"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex-1 min-w-0">
                      <p className="font-semibold text-sm text-cyber-text truncate">{apt.name}</p>
                      {apt.aliases && apt.aliases.length > 0 && (
                        <p className="text-xs text-gray-400 truncate">
                          aka: {apt.aliases.slice(0, 2).join(', ')}
                        </p>
                      )}
                      {apt.sophistication && (
                        <span className="inline-block mt-2 px-2 py-0.5 bg-red-500/20 text-red-400 rounded text-xs">
                          {apt.sophistication}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Filters */}
      <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          {/* Search */}
          <div className="md:col-span-2 relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" size={16} />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search IOCs, APT groups, descriptions..."
              className="w-full pl-10 pr-4 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-sm text-cyber-text focus:outline-none focus:border-cyber-primary placeholder-gray-400"
            />
          </div>

          {/* Type Filter */}
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="px-4 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-sm text-cyber-text focus:outline-none focus:border-cyber-primary"
          >
            {IOC_TYPES.map(type => (
              <option key={type.id} value={type.id}>{type.label}</option>
            ))}
          </select>

          {/* Severity Filter */}
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-4 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-sm text-cyber-text focus:outline-none focus:border-cyber-primary"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>

        <div className="mt-3 flex items-center justify-between text-sm">
          <span className="text-gray-400">
            Showing <span className="text-cyber-primary font-semibold">{filteredIOCs.length}</span> of {iocs.length} IOCs
          </span>
          {stats && (
            <div className="flex items-center gap-4">
              <span className="text-gray-400">
                Sources: <span className="text-cyan-400">{Object.keys(stats.bySource).length}</span>
              </span>
            </div>
          )}
        </div>
      </div>

      {/* IOC Table */}
      <div className="bg-cyber-card border border-cyber-border rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead className="bg-cyber-bg border-b border-cyber-border">
              <tr>
                <th className="px-4 py-3 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">
                  IOC Value
                </th>
                <th className="px-4 py-3 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">
                  Type
                </th>
                <th className="px-4 py-3 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">
                  APT Group
                </th>
                <th className="px-4 py-3 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">
                  Severity
                </th>
                <th className="px-4 py-3 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">
                  Confidence
                </th>
                <th className="px-4 py-3 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">
                  First Seen
                </th>
                <th className="px-4 py-3 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-cyber-border">
              {loading ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center">
                    <Loader2 className="w-8 h-8 text-cyber-primary animate-spin mx-auto mb-2" />
                    <p className="text-gray-400">Loading IOCs...</p>
                  </td>
                </tr>
              ) : filteredIOCs.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center">
                    <Database className="w-8 h-8 text-gray-600 mx-auto mb-2" />
                    <p className="text-gray-400">No IOCs found matching your filters</p>
                  </td>
                </tr>
              ) : (
                filteredIOCs.map(ioc => (
                  <tr key={ioc.id} className="hover:bg-cyber-border/30 transition-colors">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <code className="text-sm text-cyber-text font-mono break-all">{ioc.value}</code>
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <span className="px-2 py-1 bg-cyber-border rounded text-xs font-mono">
                        {ioc.type}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span className="text-sm text-cyber-text">{ioc.aptGroup}</span>
                    </td>
                    <td className="px-4 py-3">
                      <span className={`px-2 py-1 rounded text-xs font-semibold border ${SEVERITY_COLORS[ioc.severity]}`}>
                        {ioc.severity.toUpperCase()}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <div className="flex-1 bg-cyber-border rounded-full h-2 overflow-hidden">
                          <div
                            className="h-full bg-gradient-to-r from-green-500 to-cyan-500 transition-all"
                            style={{ width: `${ioc.confidence}%` }}
                          />
                        </div>
                        <span className="text-xs text-gray-400 w-10">{ioc.confidence}%</span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-sm text-gray-400">
                      {new Date(ioc.firstSeen).toLocaleDateString()}
                    </td>
                    <td className="px-4 py-3">
                      <button
                        onClick={() => copyToClipboard(ioc.value, ioc.id)}
                        className="p-2 hover:bg-cyber-border rounded transition-colors"
                        title="Copy IOC"
                      >
                        {copiedId === ioc.id ? (
                          <Check size={16} className="text-green-400" />
                        ) : (
                          <Copy size={16} className="text-gray-400" />
                        )}
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

IOCIntelligenceTab.propTypes = {};
