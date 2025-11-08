'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import { Shield, CheckCircle, XCircle, AlertCircle, Settings } from 'lucide-react';
import CustomTooltip from './Tooltip';

const API_CONFIGS = [
  {
    id: 'virustotal',
    name: 'VirusTotal',
    description: '70+ AV engines, comprehensive threat analysis',
    icon: '🛡️',
    supports: ['ip', 'domain', 'hash'],
    rateLimit: 'Free: 4/min, 500/day',
    cost: 'Free tier available',
    color: 'blue'
  },
  {
    id: 'abuseipdb',
    name: 'AbuseIPDB',
    description: 'IP abuse database with global reports',
    icon: '🚫',
    supports: ['ip'],
    rateLimit: 'Free: 1000/day',
    cost: 'Free tier available',
    color: 'red'
  },
  {
    id: 'shodan',
    name: 'Shodan',
    description: 'Internet device search engine',
    icon: '🔍',
    supports: ['ip'],
    rateLimit: 'Free: 1/sec, 100/month',
    cost: 'Paid plans from $49/month',
    color: 'green'
  },
  {
    id: 'greynoise',
    name: 'GreyNoise',
    description: 'Distinguish noise from real threats',
    icon: '🎯',
    supports: ['ip'],
    rateLimit: 'Community: 50/day',
    cost: 'Community tier available',
    color: 'purple'
  },
  {
    id: 'otx',
    name: 'AlienVault OTX',
    description: 'Open threat intelligence community',
    icon: '👽',
    supports: ['ip', 'domain', 'hash'],
    rateLimit: 'No strict limits',
    cost: 'Free',
    color: 'cyan'
  },
  {
    id: 'maxmind',
    name: 'MaxMind GeoIP2',
    description: 'Geolocation and ASN intelligence',
    icon: '🌍',
    supports: ['ip'],
    rateLimit: 'Based on plan',
    cost: 'Free tier available',
    color: 'yellow'
  },
  {
    id: 'whoisxml',
    name: 'WhoisXML API',
    description: 'WHOIS data, domain reputation & DNS lookup',
    icon: '📋',
    supports: ['domain', 'ip'],
    rateLimit: 'Based on plan',
    cost: 'Free tier available',
    color: 'indigo'
  },
  {
    id: 'vulners',
    name: 'Vulners',
    description: 'Vulnerability database with exploit intelligence',
    icon: '🔓',
    supports: ['cve', 'software'],
    rateLimit: 'Free: 1000/day',
    cost: 'Free tier available',
    color: 'orange'
  },
  {
    id: 'abusech',
    name: 'Abuse.ch',
    description: 'ThreatFox IOCs & URLhaus malicious URLs',
    icon: '☠️',
    supports: ['ip', 'domain', 'hash', 'url'],
    rateLimit: 'No strict limits',
    cost: 'Free',
    color: 'red'
  },
  {
    id: 'leak8',
    name: 'Leak-Lookup',
    description: 'Data breach detection for emails & domains',
    icon: '💧',
    supports: ['email', 'domain'],
    rateLimit: 'Based on plan',
    cost: 'Paid service',
    color: 'teal'
  }
];

export default function ApiSelector({
  selectedApis,
  onSelectionChange,
  apiUsage = [],
  iocType = 'ip',
  compact = false
}) {
  const [localSelection, setLocalSelection] = useState(selectedApis || []);
  const [showAdvanced, setShowAdvanced] = useState(false);

  useEffect(() => {
    setLocalSelection(selectedApis || []);
  }, [selectedApis]);

  const handleToggle = (apiId) => {
    const newSelection = localSelection.includes(apiId)
      ? localSelection.filter(id => id !== apiId)
      : [...localSelection, apiId];

    setLocalSelection(newSelection);
    onSelectionChange(newSelection);
  };

  const handleSelectAll = () => {
    const allSupported = API_CONFIGS
      .filter(api => api.supports.includes(iocType))
      .map(api => api.id);
    setLocalSelection(allSupported);
    onSelectionChange(allSupported);
  };

  const handleDeselectAll = () => {
    setLocalSelection([]);
    onSelectionChange([]);
  };

  const getApiStatus = (apiId) => {
    const usage = apiUsage.find(u => u.service?.toLowerCase().includes(apiId.toLowerCase()));

    if (!usage) {
      return { status: 'unknown', label: 'No data', color: 'gray' };
    }

    if (usage.metadata?.configured === false) {
      return { status: 'unconfigured', label: 'API key missing', color: 'red' };
    }

    const quota = usage.quota ?? null;
    const used = usage.used ?? 0;
    const remaining = quota != null ? Math.max(quota - used, 0) : null;

    if (quota != null && remaining <= 0) {
      return { status: 'exceeded', label: 'Limit reached', color: 'red' };
    }

    if (quota != null && remaining != null) {
      const percentUsed = quota > 0 ? (used / quota) * 100 : 0;
      if (percentUsed >= 80) {
        return { status: 'warning', label: `${remaining} left`, color: 'yellow' };
      }
      return { status: 'available', label: `${remaining} left`, color: 'green' };
    }

    return { status: 'available', label: `${used} used`, color: 'cyan' };
  };

  const supportedApis = API_CONFIGS.filter(api => api.supports.includes(iocType));
  const unsupportedApis = API_CONFIGS.filter(api => !api.supports.includes(iocType));

  if (compact) {
    return (
      <div className="glass border border-cyber-border rounded-lg p-4">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            <Settings className="w-4 h-4 text-cyber-primary" />
            <h3 className="text-sm font-semibold text-cyber-text">Active APIs</h3>
            <span className="text-xs text-gray-400">
              ({localSelection.length}/{supportedApis.length})
            </span>
          </div>
          <div className="flex gap-2">
            <button
              onClick={handleSelectAll}
              className="text-xs text-cyber-primary hover:underline"
            >
              Select All
            </button>
            <span className="text-gray-600">|</span>
            <button
              onClick={handleDeselectAll}
              className="text-xs text-gray-400 hover:underline"
            >
              Clear
            </button>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          {supportedApis.map(api => {
            const isSelected = localSelection.includes(api.id);
            const status = getApiStatus(api.id);

            return (
              <CustomTooltip
                key={api.id}
                content={
                  <div className="text-xs">
                    <div className="font-semibold mb-1">{api.name}</div>
                    <div className="text-gray-300 mb-2">{api.description}</div>
                    <div className="text-gray-400">Status: {status.label}</div>
                    <div className="text-gray-400">Rate: {api.rateLimit}</div>
                  </div>
                }
              >
                <button
                  onClick={() => handleToggle(api.id)}
                  className={`px-3 py-1.5 rounded-lg border-2 text-xs font-semibold transition-all ${
                    isSelected
                      ? 'bg-cyber-primary/20 border-cyber-primary text-cyber-primary'
                      : 'bg-cyber-card border-cyber-border text-gray-400 hover:border-cyber-primary/50'
                  } ${status.status === 'unconfigured' ? 'opacity-50' : ''}`}
                >
                  <span className="mr-1">{api.icon}</span>
                  {api.name}
                  {isSelected && <CheckCircle className="inline w-3 h-3 ml-1" />}
                </button>
              </CustomTooltip>
            );
          })}
        </div>
      </div>
    );
  }

  return (
    <div className="glass border border-cyber-border rounded-lg p-6">
      <div className="flex items-center justify-between mb-6">
        <div className="flex items-center gap-3">
          <Shield className="w-6 h-6 text-cyber-primary" />
          <div>
            <h3 className="text-lg font-semibold text-cyber-text">API Configuration</h3>
            <p className="text-sm text-gray-400">
              Select which threat intelligence sources to query for {iocType.toUpperCase()} scans
            </p>
          </div>
        </div>
        <div className="flex gap-2">
          <button
            onClick={handleSelectAll}
            className="px-3 py-2 bg-cyber-primary/20 border border-cyber-primary text-cyber-primary rounded-lg text-sm font-semibold hover:bg-cyber-primary/30 transition-all"
          >
            Select All
          </button>
          <button
            onClick={handleDeselectAll}
            className="px-3 py-2 bg-cyber-card border border-cyber-border text-gray-400 rounded-lg text-sm hover:border-cyber-primary/50 transition-all"
          >
            Deselect All
          </button>
        </div>
      </div>

      <div className="mb-4 flex items-center justify-between p-3 bg-cyber-card/50 rounded-lg border border-cyber-border/50">
        <div className="flex items-center gap-2 text-sm">
          <AlertCircle className="w-4 h-4 text-cyber-primary" />
          <span className="text-gray-300">
            Selected: <span className="font-semibold text-cyber-primary">{localSelection.length}</span> APIs
          </span>
        </div>
        <button
          onClick={() => setShowAdvanced(!showAdvanced)}
          className="text-xs text-gray-400 hover:text-cyber-primary transition-colors"
        >
          {showAdvanced ? 'Hide' : 'Show'} Details
        </button>
      </div>

      {/* Supported APIs */}
      <div className="space-y-3 mb-6">
        <h4 className="text-sm font-semibold text-gray-400 uppercase tracking-wide">
          Available for {iocType.toUpperCase()}
        </h4>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {supportedApis.map(api => {
            const isSelected = localSelection.includes(api.id);
            const status = getApiStatus(api.id);

            return (
              <div
                key={api.id}
                onClick={() => handleToggle(api.id)}
                className={`p-4 rounded-lg border-2 cursor-pointer transition-all ${
                  isSelected
                    ? 'bg-cyber-primary/10 border-cyber-primary shadow-lg shadow-cyber-primary/20'
                    : 'bg-cyber-card border-cyber-border hover:border-cyber-primary/50'
                } ${status.status === 'unconfigured' ? 'opacity-60' : ''}`}
              >
                <div className="flex items-start justify-between mb-2">
                  <div className="flex items-center gap-2">
                    <span className="text-2xl">{api.icon}</span>
                    <div>
                      <h4 className="font-semibold text-cyber-text text-sm">{api.name}</h4>
                      <p className="text-xs text-gray-400">{api.description}</p>
                    </div>
                  </div>
                  {isSelected ? (
                    <CheckCircle className="w-5 h-5 text-cyber-primary flex-shrink-0" />
                  ) : (
                    <div className="w-5 h-5 border-2 border-gray-600 rounded-full flex-shrink-0" />
                  )}
                </div>

                {showAdvanced && (
                  <div className="mt-3 pt-3 border-t border-cyber-border/50 space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-gray-400">Status:</span>
                      <span className={`font-semibold ${
                        status.color === 'green' ? 'text-green-400' :
                        status.color === 'yellow' ? 'text-yellow-400' :
                        status.color === 'red' ? 'text-red-400' :
                        status.color === 'cyan' ? 'text-cyan-400' :
                        'text-gray-400'
                      }`}>
                        {status.label}
                      </span>
                    </div>
                    <div className="flex items-start justify-between text-xs">
                      <span className="text-gray-400">Rate Limit:</span>
                      <span className="text-gray-300 text-right">{api.rateLimit}</span>
                    </div>
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-gray-400">Cost:</span>
                      <span className="text-gray-300">{api.cost}</span>
                    </div>
                    <div className="flex flex-wrap gap-1 mt-2">
                      {api.supports.map(type => (
                        <span
                          key={type}
                          className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                            type === iocType
                              ? 'bg-cyber-primary/20 text-cyber-primary border border-cyber-primary/50'
                              : 'bg-cyber-card text-gray-500 border border-cyber-border/50'
                          }`}
                        >
                          {type.toUpperCase()}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {status.status === 'unconfigured' && (
                  <div className="mt-2 flex items-center gap-1 text-xs text-red-400">
                    <XCircle className="w-3 h-3" />
                    <span>API key not configured</span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Unsupported APIs */}
      {unsupportedApis.length > 0 && showAdvanced && (
        <div className="space-y-3">
          <h4 className="text-sm font-semibold text-gray-500 uppercase tracking-wide">
            Not Available for {iocType.toUpperCase()}
          </h4>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {unsupportedApis.map(api => (
              <div
                key={api.id}
                className="p-4 rounded-lg border-2 border-cyber-border/30 bg-cyber-card/30 opacity-50"
              >
                <div className="flex items-center gap-2">
                  <span className="text-xl opacity-50">{api.icon}</span>
                  <div>
                    <h4 className="font-semibold text-gray-500 text-sm">{api.name}</h4>
                    <p className="text-xs text-gray-500">Only supports: {api.supports.join(', ')}</p>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

ApiSelector.propTypes = {
  selectedApis: PropTypes.arrayOf(PropTypes.string).isRequired,
  onSelectionChange: PropTypes.func.isRequired,
  apiUsage: PropTypes.arrayOf(PropTypes.shape({
    service: PropTypes.string,
    quota: PropTypes.number,
    used: PropTypes.number,
    metadata: PropTypes.shape({
      configured: PropTypes.bool
    })
  })),
  iocType: PropTypes.oneOf(['ip', 'domain', 'hash']),
  compact: PropTypes.bool
};
