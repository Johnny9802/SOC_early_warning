'use client';

import { useEffect, useState, useRef } from 'react';
import PropTypes from 'prop-types';
import { Search, Download, AlertCircle, ChevronDown, ChevronUp, Zap } from 'lucide-react';
import { scanIOC, exportRule, getApiUsage } from '../services/api';
import CopyButton from './CopyButton';
import CustomTooltip from './Tooltip';
import { useToast } from './Toast';
import DataSourceIndicator from './DataSourceIndicator';

const VENDORS = [
  'Kaspersky', 'McAfee', 'Sophos', 'ESET', 'Bitdefender',
  'Avast', 'AVG', 'Norton', 'Trend Micro', 'Fortinet'
];

const PLATFORMS = [
  {
    id: 'all',
    name: 'All Platforms',
    description: 'Comprehensive scan using all available services',
    useFor: 'Initial triage and maximum coverage',
    supports: ['ip', 'domain', 'hash']
  },
  {
    id: 'virustotal',
    name: 'VirusTotal',
    description: '70+ AV engines, hash/domain/IP analysis',
    useFor: 'File hashes, domain reputation, historical data',
    supports: ['ip', 'domain', 'hash']
  },
  {
    id: 'abuseipdb',
    name: 'AbuseIPDB',
    description: 'IP abuse database with global reports',
    useFor: 'IP reputation, abuse history, geolocation',
    supports: ['ip']
  },
  {
    id: 'shodan',
    name: 'Shodan',
    description: 'Internet-connected device search engine',
    useFor: 'Open ports, services, vulnerabilities on IPs',
    supports: ['ip']
  },
  {
    id: 'greynoise',
    name: 'GreyNoise',
    description: 'Internet noise vs targeted attacks',
    useFor: 'Distinguish noise from real threats, RIOT benign services',
    supports: ['ip']
  },
  {
    id: 'otx',
    name: 'AlienVault OTX',
    description: 'Open threat exchange community',
    useFor: 'Threat pulses, IOC context, related indicators',
    supports: ['ip', 'domain', 'hash']
  }
];

const PLATFORM_GUIDES = {
  all: {
    summary: 'Attiva tutte le integrazioni disponibili (VirusTotal, AbuseIPDB, Shodan, GreyNoise, AlienVault OTX) per avere una vista completa e correlata dell\'indicatore.',
    coverage: { ip: true, domain: true, hash: true },
    bestWhen: [
      'Primo triage di un indicatore ad alto rischio',
      'Preparazione di report o briefing per incidenti in corso',
      'Validazione di IOC provenienti da fonti non affidabili'
    ],
    strengths: [
      'Massima copertura dati con correlazioni multi-vendor',
      'Riduce i falsi negativi grazie a fonti eterogenee',
      'Mantiene storico per arricchire le decisioni del SOC'
    ],
    considerations: [
      'Richiede piu tempo di esecuzione e puo consumare piu crediti API',
      'Verifica i rate limit se lanciato in modo massivo',
      'Per IP rumorosi potrebbero arrivare risultati sovrabbondanti'
    ],
    tips: [
      'Usalo per la fase di triage o per confermare escalation critiche.',
      'Abbina il risultato a ricerche mirate nei log aziendali per contestualizzare.'
    ]
  },
  virustotal: {
    summary: 'Aggrega le analisi di oltre 70 motori antivirus, intel su domini/IP e IOC correlati.',
    coverage: { ip: true, domain: true, hash: true },
    bestWhen: [
      'Verifica reputazione rapida di hash o domini sospetti',
      'Analisi di allegati malevoli e campioni malware',
      'Confronto storico di indicatori già osservati'
    ],
    strengths: [
      'Database ampissimo di risultati storici',
      'Rileva correlazioni automatiche con IOC simili',
      'Ottimo per domini e hash sconosciuti'
    ],
    considerations: [
      'Versione gratuita limitata nei rate limit',
      'I risultati possono includere falsi positivi: verifica manualmente',
      'Per IP dinamici i dati potrebbero essere datati'
    ],
    tips: [
      'Perfetto per un controllo veloce prima di bloccare un IOC.',
      'Se disponibile, confronta il punteggio con AbuseIPDB per IP.'
    ]
  },
  abuseipdb: {
    summary: 'Community globale focalizzata sugli IP maliziosi, con punteggi di abuso e contesto geografico.',
    coverage: { ip: true, domain: false, hash: false },
    bestWhen: [
      'Analisi di scanning proveniente da IP sospetti',
      'Valutazione della priorità di blocco firewall',
      'Integrazione con playbook di risposta su IP malevoli'
    ],
    strengths: [
      'Punteggio di abuso semplice da interpretare',
      'Fonti crowdsourced aggiornate in tempo quasi reale',
      'Include storico di segnalazioni e categorie di abuso'
    ],
    considerations: [
      'Solo IP (nessun dominio/hash)',
      'Richiede API key per volumi elevati',
      'Non distingue tra rumore e attacchi mirati'
    ],
    tips: [
      'Combinalo con GreyNoise per separare noise vs targeted.',
      'Blocca subito IP >60 di punteggio abuso durante incidenti.'
    ]
  },
  shodan: {
    summary: 'Scanner globale che mostra servizi esposti, porte aperte e vulnerabilità note su un IP.',
    coverage: { ip: true, domain: false, hash: false },
    bestWhen: [
      'Valutare rapidamente la superficie di attacco di un host',
      'Validare l\'esposizione di asset aziendali individuati',
      'Contestualizzare IOC con informazioni su servizi e banner'
    ],
    strengths: [
      'Fotografia dettagliata di porte e servizi esposti',
      'Integra CVE note e informazioni certificati TLS',
      'Molto utile per asset discovery non autorizzato'
    ],
    considerations: [
      'Solo IP pubblici, niente domini/hash',
      'Richiede credenziali Shodan valide',
      'Dati possono essere datati se l\'host e variato di recente'
    ],
    tips: [
      'Usalo per capire quali servizi bloccare o monitorare.',
      'Ottimo complemento ai risultati di Threat Intelligence.'
    ]
  },
  greynoise: {
    summary: 'Distingue il "rumore" della rete (scanners automatici) dagli attacchi mirati su IP.',
    coverage: { ip: true, domain: false, hash: false },
    bestWhen: [
      'Prioritizzare eventi di sicurezza basati su IP',
      'Evitare escalation su scansioni casuali note',
      'Verificare se un IP è parte di campagne ricorrenti'
    ],
    strengths: [
      'Classifica gli IP come noise, benigni (RIOT) o malevoli',
      'Riduce in modo drastico i falsi positivi',
      'Fornisce tag e motivazioni sul comportamento osservato'
    ],
    considerations: [
      'Solo IP; niente supporto dominio/hash',
      'API full richiedono abbonamento',
      'Copertura limitata per alcuni paesi'
    ],
    tips: [
      'Usalo prima di aprire un incidente completo.',
      'Se indicato come noise, valuta se combinare con AbuseIPDB.'
    ]
  },
  otx: {
    summary: 'Piattaforma collaborativa di Threat Intelligence con pulse, TTP e IOC correlati.',
    coverage: { ip: true, domain: true, hash: true },
    bestWhen: [
      'Ricerca di campagne APT o malware note',
      'Contestualizzare IOC con MITRE ATT&CK e tecniche',
      'Costruire detection rules basate su intelligence open'
    ],
    strengths: [
      'Ampia community con aggiornamenti frequenti',
      'Collega gli IOC a threat actor e campagne',
      'Supporta feed STIX/TAXII per automazione'
    ],
    considerations: [
      'Qualita dei pulse variabile: valutare attendibilita dell\'autore',
      'Possibile latenza nel arrivo di nuovi IOC',
      'Per volumi elevati serve token API'
    ],
    tips: [
      'Perfetto per arricchire gli IOC di contesto MITRE.',
      'Integra i pulse rilevanti nel tuo SIEM/CTI platform.'
    ]
  }
};

const EXAMPLE_IOCS = {
  ip: '8.8.8.8, 1.1.1.1, 192.168.1.1',
  domain: 'example.com, malicious-site.com',
  hash: 'MD5, SHA-1, or SHA-256 hash'
};

export default function DetectionTab() {
  const [ioc, setIoc] = useState('');
  const [type, setType] = useState('ip');
  const [platform, setPlatform] = useState('all');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [showRecommendations, setShowRecommendations] = useState(false);
  const [showApiConfig, setShowApiConfig] = useState(false);
  const [usageSummary, setUsageSummary] = useState([]);
  const [selectedAPIs, setSelectedAPIs] = useState({
    virustotal: true,
    abuseipdb: true,
    shodan: true,
    greynoise: true,
    otx: true,
    urlscan: true
  });
  const inputRef = useRef(null);
  const toast = useToast();

  const selectedPlatform = PLATFORMS.find((p) => p.id === platform) || PLATFORMS[0];
  const platformGuide = PLATFORM_GUIDES[platform] || PLATFORM_GUIDES.all;

  // Auto-focus input on mount
  useEffect(() => {
    if (inputRef.current) {
      inputRef.current.focus();
    }
  }, []);

  // Keyboard shortcut (Ctrl+K or Cmd+K)
  useEffect(() => {
    const handleKeyPress = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault();
        if (inputRef.current) {
          inputRef.current.focus();
        }
      }
    };

    window.addEventListener('keydown', handleKeyPress);
    return () => window.removeEventListener('keydown', handleKeyPress);
  }, []);

  const loadUsage = async () => {
    try {
      const response = await getApiUsage();
      if (response.success) {
        setUsageSummary(response.data);
      }
    } catch (err) {
      console.error('Failed to load API usage:', err);
    }
  };

  useEffect(() => {
    loadUsage();
  }, []);

  const handleScan = async () => {
    if (!ioc.trim()) return;

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      // Build API selection parameter
      const enabledAPIs = Object.entries(selectedAPIs)
        .filter(([_, enabled]) => enabled)
        .map(([api]) => api);

      const response = await scanIOC(ioc, type, platform, { apis: enabledAPIs });
      if (response.success) {
        setResult(response.data);
        if (response.data?.apiUsage) {
          setUsageSummary(response.data.apiUsage);
        } else {
          loadUsage();
        }

        // Show success toast with platform info
        if (!response.data.mock) {
          toast.success('Scan completed', {
            details: `Source: ${response.data.sources}`
          });
        } else {
          toast.warning('Using mockup data', {
            details: 'Some API keys are not configured'
          });
        }
      } else {
        setError(response.error || 'Scan failed');
      }
    } catch (err) {
      setError(err.message || 'Failed to scan IOC');
    } finally {
      setLoading(false);
    }
  };

  const handleExport = async (format) => {
    try {
      const response = await exportRule(format, ioc, type, result);
      if (response.success) {
        // Download file
        const blob = new Blob([response.data.rule], { type: 'text/plain' });
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        const filename = `${ioc.replace(/[^a-zA-Z0-9]/g, '_')}.${format === 'trellix' ? 'xml' : format === 'sigma' ? 'yml' : 'yar'}`;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        document.body.removeChild(a);

        toast.success(`${format.toUpperCase()} rule exported`, {
          details: `File saved as ${filename}`
        });
      }
    } catch (err) {
      console.error('Export failed:', err);
      toast.error('Export failed', {
        details: err.message
      });
    }
  };

  const getVendorDetections = () => {
    if (!result?.virusTotal?.last_analysis_results) return [];

    // Get all engines that detected something, plus top vendors
    const allEngines = result.virusTotal.last_analysis_results;
    const detectedEngines = [];
    const cleanEngines = [];

    Object.entries(allEngines).forEach(([engine, data]) => {
      const detected = data.category === 'malicious' || data.category === 'suspicious';
      const item = {
        name: engine,
        detected,
        result: data.result || (detected ? 'Malicious' : 'Clean'),
        category: data.category
      };

      if (detected) {
        detectedEngines.push(item);
      } else if (VENDORS.includes(engine)) {
        // Only show clean results for major vendors
        cleanEngines.push(item);
      }
    });

    // Sort: detected first (by name), then clean vendors
    return [
      ...detectedEngines.sort((a, b) => a.name.localeCompare(b.name)),
      ...cleanEngines.sort((a, b) => a.name.localeCompare(b.name))
    ];
  };

  const getMitigationGuidance = () => {
    if (!result) return [];

    const vtMalicious = result.virusTotal?.malicious || 0;
    const guidance = [];

    if (vtMalicious > 0) {
      guidance.push('Escalate the indicator to Tier-2 and open an incident in the SOC ticketing system.');
      guidance.push('Hunt for additional occurrences of this IOC across SIEM, EDR, and proxy logs.');
    } else {
      guidance.push('Monitor the indicator for recurrence and keep it in the watchlist for 48 hours.');
    }

    if (type === 'ip') {
      guidance.push('Implement a temporary block on perimeter firewalls and validate there are no business dependencies.');
    } else if (type === 'domain') {
      guidance.push('Add the domain to DNS sinkhole/block lists and alert users for potential phishing campaigns.');
    } else if (type === 'hash') {
      guidance.push('Distribute the hash to EDR blocklists and trigger on-access scans on high-value endpoints.');
    }

    if ((result.abuseIPDB?.abuseConfidenceScore || 0) >= 60) {
      guidance.push('Notify the incident response team that the source is known for abusive activity in AbuseIPDB.');
    }

    return guidance;
  };

  const usageStatus = (item) => {
    if (!item) {
      return {
        label: 'No data',
        className: 'text-gray-400'
      };
    }

    if (item.metadata?.configured === false) {
      return {
        label: 'API key missing',
        className: 'text-red-400'
      };
    }

    const quota = item.quota ?? null;
    const used = item.used ?? 0;
    const remaining = quota != null ? Math.max(quota - used, 0) : null;

    if (quota == null) {
      return {
        label: `${used} calls today`,
        className: 'text-cyber-primary'
      };
    }

    if (remaining <= 0) {
      return {
        label: 'Limit reached',
        className: 'text-red-400'
      };
    }

    const percentUsed = quota > 0 ? (used / quota) * 100 : 0;

    if (percentUsed >= 80) {
      return {
        label: `${remaining} remaining`,
        className: 'text-yellow-400'
      };
    }

    return {
      label: `${remaining} remaining`,
      className: 'text-green-400'
    };
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-3xl font-bold text-cyber-text">IOC Scanner</h2>
          <p className="text-gray-400 mt-1">Scan IPs, domains, and file hashes for threats</p>
        </div>
        {result && (
          <DataSourceIndicator
            isLive={!result.mock}
            source={result.sources || 'Unknown'}
          />
        )}
      </div>

      {/* PRIORITY: SCANNER INPUT - MOVED TO TOP */}
      <div className="glass p-6 rounded-lg border-2 border-cyber-primary/30 shadow-lg shadow-cyber-primary/10">
        <div className="flex items-center gap-2 mb-4">
          <Zap className="w-5 h-5 text-cyber-primary" />
          <h3 className="text-lg font-semibold text-cyber-text">Quick Scan</h3>
          <span className="ml-auto text-xs text-gray-400 font-mono">
            Press <kbd className="px-2 py-1 bg-cyber-card border border-cyber-border rounded text-cyber-primary">Ctrl+K</kbd> to focus
          </span>
        </div>

        <div className="flex gap-3">
          {/* IOC Type Selector - Compact */}
          <select
            value={type}
            onChange={(e) => setType(e.target.value)}
            className="px-4 py-4 bg-cyber-card border-2 border-cyber-border rounded-lg text-cyber-text font-semibold focus:outline-none focus:ring-2 focus:ring-cyber-primary focus:border-cyber-primary transition-all"
          >
            <option value="ip">IP Address</option>
            <option value="domain">Domain</option>
            <option value="hash">File Hash</option>
          </select>

          {/* Large Search Input */}
          <input
            ref={inputRef}
            type="text"
            value={ioc}
            onChange={(e) => setIoc(e.target.value)}
            onKeyPress={(e) => e.key === 'Enter' && handleScan()}
            placeholder={`Enter ${type} to scan... (e.g., ${EXAMPLE_IOCS[type]})`}
            className="flex-1 px-6 py-4 text-xl bg-cyber-card border-2 border-cyber-border rounded-lg text-cyber-text placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-cyber-primary focus:border-cyber-primary transition-all"
          />

          {/* Prominent Scan Button */}
          <button
            onClick={handleScan}
            disabled={loading || !ioc.trim()}
            className="px-8 py-4 bg-gradient-to-r from-cyber-primary to-cyan-400 text-cyber-bg rounded-lg font-bold text-lg hover:shadow-lg hover:shadow-cyber-primary/50 disabled:opacity-50 disabled:cursor-not-allowed disabled:hover:shadow-none flex items-center gap-3 transition-all transform hover:scale-105 active:scale-95"
          >
            <Search size={24} />
            {loading ? 'Scanning...' : 'SCAN'}
          </button>
        </div>

        {/* API Selection - Collapsible */}
        <div className="mt-4">
          <button
            onClick={() => setShowApiConfig(!showApiConfig)}
            className="flex items-center gap-2 text-sm text-cyber-primary hover:text-cyan-400 transition-colors font-semibold"
          >
            {showApiConfig ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
            API Configuration {showApiConfig ? '(Hide)' : '(Show)'}
          </button>

          {showApiConfig && (
            <div className="mt-4 p-4 bg-cyber-card/50 rounded-lg border border-cyber-border">
              <div className="flex items-center justify-between mb-3">
                <span className="text-sm font-semibold text-cyber-text">Select APIs to Use</span>
                <div className="flex gap-2">
                  <button
                    onClick={() => setSelectedAPIs({
                      virustotal: true,
                      abuseipdb: true,
                      shodan: true,
                      greynoise: true,
                      otx: true,
                      urlscan: true
                    })}
                    className="text-xs px-2 py-1 bg-cyber-primary/20 text-cyber-primary rounded hover:bg-cyber-primary/30 transition-colors"
                  >
                    Select All
                  </button>
                  <button
                    onClick={() => setSelectedAPIs({
                      virustotal: false,
                      abuseipdb: false,
                      shodan: false,
                      greynoise: false,
                      otx: false,
                      urlscan: false
                    })}
                    className="text-xs px-2 py-1 bg-cyber-card border border-cyber-border text-gray-400 rounded hover:bg-cyber-border transition-colors"
                  >
                    Deselect All
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
                {Object.entries(selectedAPIs).map(([api, enabled]) => {
                  const apiInfo = getAPIInfo(api, usageSummary);
                  return (
                    <label
                      key={api}
                      className={`flex items-start gap-3 p-3 rounded-lg border cursor-pointer transition-all ${
                        enabled
                          ? 'bg-cyber-primary/10 border-cyber-primary'
                          : 'bg-cyber-card/30 border-cyber-border hover:border-cyber-border/70'
                      } ${!apiInfo.configured ? 'opacity-50' : ''}`}
                    >
                      <input
                        type="checkbox"
                        checked={enabled}
                        onChange={(e) => setSelectedAPIs(prev => ({
                          ...prev,
                          [api]: e.target.checked
                        }))}
                        disabled={!apiInfo.configured}
                        className="mt-1 w-4 h-4 bg-cyber-card border-cyber-border rounded focus:ring-cyber-primary"
                      />
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center justify-between mb-1">
                          <span className={`text-sm font-semibold ${enabled ? 'text-cyber-text' : 'text-gray-400'}`}>
                            {apiInfo.name}
                          </span>
                          {apiInfo.configured ? (
                            <span className="text-[10px] px-1.5 py-0.5 bg-green-500/20 text-green-400 rounded">OK</span>
                          ) : (
                            <span className="text-[10px] px-1.5 py-0.5 bg-red-500/20 text-red-400 rounded">Missing Key</span>
                          )}
                        </div>
                        {apiInfo.usage && (
                          <p className="text-xs text-gray-400">
                            {apiInfo.usage}
                          </p>
                        )}
                        {!apiInfo.configured && (
                          <p className="text-[10px] text-red-400 mt-1">
                            API key not configured
                          </p>
                        )}
                      </div>
                    </label>
                  );
                })}
              </div>

              <div className="mt-3 text-xs text-gray-400 flex items-center gap-2">
                <AlertCircle size={12} />
                <span>
                  {Object.values(selectedAPIs).filter(Boolean).length} APIs selected •
                  Unconfigured APIs will be skipped automatically
                </span>
              </div>
            </div>
          )}
        </div>

        {/* Advanced Options - Collapsible */}
        <div className="mt-4">
          <button
            onClick={() => setShowAdvanced(!showAdvanced)}
            className="flex items-center gap-2 text-sm text-gray-400 hover:text-cyber-primary transition-colors"
          >
            {showAdvanced ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
            Advanced Options {showAdvanced ? '(Hide)' : '(Show)'}
          </button>

          {showAdvanced && (
            <div className="mt-4 pt-4 border-t border-cyber-border/50">
              <div className="bg-cyber-card/50 rounded-lg p-4">
                <div className="flex items-center justify-between mb-3">
                  <label className="text-sm font-semibold text-cyber-text">
                    Threat Intelligence Platform
                  </label>
                  <button
                    onClick={() => setShowRecommendations(!showRecommendations)}
                    className="text-xs text-cyber-primary hover:underline font-semibold"
                  >
                    {showRecommendations ? 'Hide' : 'Show'} Recommendations
                  </button>
                </div>

                <select
                  value={platform}
                  onChange={(e) => setPlatform(e.target.value)}
                  className="w-full px-4 py-3 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                >
                  {PLATFORMS.map(p => (
                    <option key={p.id} value={p.id}>{p.name} - {p.description}</option>
                  ))}
                </select>

                <DetectionAdvisor platform={selectedPlatform} guide={platformGuide} />

                {/* Platform Recommendations */}
                {showRecommendations && (
                  <div className="mt-4 grid grid-cols-1 md:grid-cols-2 gap-3">
                    {PLATFORMS.filter(p => p.id !== 'all').map(p => (
                      <div
                        key={p.id}
                        className={`p-3 rounded-lg border transition-all cursor-pointer ${
                          platform === p.id
                            ? 'bg-cyber-primary/10 border-cyber-primary'
                            : 'bg-cyber-card/50 border-cyber-border hover:border-cyber-primary/50'
                        }`}
                        onClick={() => setPlatform(p.id)}
                      >
                        <div className="flex items-center justify-between mb-1">
                          <span className="font-semibold text-sm text-cyber-text">{p.name}</span>
                          {platform === p.id && (
                            <span className="text-xs bg-cyber-primary text-cyber-bg px-2 py-0.5 rounded">Selected</span>
                          )}
                        </div>
                        <p className="text-xs text-gray-400 mb-2">{p.description}</p>
                        <p className="text-xs text-cyber-primary">
                          <strong>Best for:</strong> {p.useFor}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* API Usage - Below scanner */}
      {usageSummary.length > 0 && (
        <div className="glass p-4 rounded-lg border border-cyber-border">
          <div className="flex items-center gap-2 mb-3">
            <AlertCircle className="w-4 h-4 text-cyber-primary" />
            <h3 className="text-sm font-semibold text-cyber-text">API Usage (24h window)</h3>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
            {usageSummary.map((item) => {
              const quota = item.quota ?? null;
              const used = item.used ?? 0;
              const remaining = quota != null ? Math.max(quota - used, 0) : null;
              const percent = quota && quota > 0 ? Math.min(100, (used / quota) * 100) : 0;
              const status = usageStatus(item);

              return (
                <div
                  key={item.service}
                  className="bg-cyber-card/60 border border-cyber-border rounded-lg p-3 flex flex-col gap-2"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-semibold text-cyber-text">
                      {item.service}
                    </span>
                    <span className={`text-xs font-semibold ${status.className}`}>
                      {status.label}
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-xs text-gray-400">
                    <span>Used today</span>
                    <span>
                      {used}
                      {quota != null ? ` / ${quota}` : ''}
                    </span>
                  </div>
                  {quota != null && (
                    <div className="w-full h-1.5 bg-cyber-border rounded-full overflow-hidden">
                      <div
                        className="h-full bg-cyber-primary transition-all duration-300"
                        style={{ width: `${percent}%` }}
                      />
                    </div>
                  )}
                  {remaining != null && (
                    <span className="text-[11px] text-gray-400">
                      {remaining} calls remaining
                    </span>
                  )}
                  <span className="text-[11px] text-gray-400">
                    Updated: {item.updatedAt ? new Date(item.updatedAt).toLocaleTimeString() : 'recently'}
                  </span>
                  {item.metadata?.configured === false && (
                    <span className="text-[11px] text-red-400">
                      Provide an API key to enable live intelligence.
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Error */}
      {error && (
        <div className="glass p-4 rounded-lg border border-red-500/30 bg-red-500/5">
          <div className="flex items-center gap-3 text-red-500">
            <AlertCircle size={20} />
            <span>{error}</span>
          </div>
        </div>
      )}

      {/* Results */}
      {result && (
        <div className="space-y-6">
          {/* Response Guidance */}
          {(() => {
            const guidance = getMitigationGuidance();
            return guidance.length > 0 ? (
              <div className="glass p-6 rounded-lg border border-cyber-primary/40 bg-cyber-primary/5">
                <div className="flex items-center gap-3 mb-3">
                  <AlertCircle className="text-cyber-primary" size={20} />
                  <h3 className="text-lg font-semibold text-cyber-text">SOC Playbook Actions</h3>
                </div>
                <ul className="list-disc list-inside text-sm text-gray-300 space-y-1">
                  {guidance.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>
            ) : null;
          })()}

          {/* Overview */}
          <div className="glass p-6 rounded-lg">
            <div className="flex items-center justify-between mb-6">
              <div className="flex items-center gap-3">
                <h3 className="text-xl font-semibold text-cyber-text">Scan Results</h3>
                <CopyButton text={ioc} label="Copy IOC" />
              </div>
              <div className="flex gap-2">
                <CustomTooltip content="Export as YARA rule for malware detection">
                  <button
                    onClick={() => handleExport('yara')}
                    className="px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text hover:bg-cyber-border transition-all flex items-center gap-2"
                  >
                    <Download size={16} />
                    YARA
                  </button>
                </CustomTooltip>
                <CustomTooltip content="Export as Sigma rule for SIEM detection">
                  <button
                    onClick={() => handleExport('sigma')}
                    className="px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text hover:bg-cyber-border transition-all flex items-center gap-2"
                  >
                    <Download size={16} />
                    Sigma
                  </button>
                </CustomTooltip>
                <CustomTooltip content="Export as Trellix rule">
                  <button
                    onClick={() => handleExport('trellix')}
                    className="px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text hover:bg-cyber-border transition-all flex items-center gap-2"
                  >
                    <Download size={16} />
                    Trellix
                  </button>
                </CustomTooltip>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="p-4 bg-cyber-card rounded-lg">
                <p className="text-gray-400 text-sm">Detection Rate</p>
                <p className="text-2xl font-bold text-cyber-primary mt-1">
                  {result.virusTotal?.malicious || 0}/{result.virusTotal?.total || 0}
                </p>
              </div>

              <div className="p-4 bg-cyber-card rounded-lg">
                <p className="text-gray-400 text-sm">Status</p>
                <p className={`text-2xl font-bold mt-1 ${
                  (result.virusTotal?.malicious || 0) > 0 ? 'text-red-500' : 'text-green-500'
                }`}>
                  {(result.virusTotal?.malicious || 0) > 0 ? 'Malicious' : 'Clean'}
                </p>
              </div>

              {result.abuseIPDB && (
                <div className="p-4 bg-cyber-card rounded-lg">
                  <p className="text-gray-400 text-sm">Abuse Score</p>
                  <p className="text-2xl font-bold text-red-500 mt-1">
                    {result.abuseIPDB.abuseConfidenceScore}%
                  </p>
                </div>
              )}
            </div>
          </div>

          {/* Vendor Breakdown */}
          {getVendorDetections().length > 0 && (
            <div className="glass p-6 rounded-lg">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-lg font-semibold text-cyber-text">
                  Antivirus Detections ({getVendorDetections().filter(v => v.detected).length} detected)
                </h3>
                <span className="text-sm text-gray-400">
                  Showing malicious detections + major vendors
                </span>
              </div>
              <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-5 gap-3 max-h-[400px] overflow-y-auto">
                {getVendorDetections().map((vendor, idx) => (
                  <div
                    key={idx}
                    className={`p-3 rounded-lg border ${
                      vendor.detected
                        ? 'bg-red-500/10 border-red-500/30'
                        : 'bg-green-500/10 border-green-500/30'
                    }`}
                  >
                    <p className="font-semibold text-sm text-cyber-text truncate" title={vendor.name}>
                      {vendor.name}
                    </p>
                    <p className={`text-xs mt-1 truncate ${vendor.detected ? 'text-red-500' : 'text-green-500'}`} title={vendor.result}>
                      {vendor.result}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* MaxMind Geolocation */}
          {result.maxmind && (
            <div className="glass p-6 rounded-lg border-2 border-cyber-primary/20">
              <div className="flex items-center gap-3 mb-4">
                <span className="text-2xl">🌍</span>
                <h3 className="text-lg font-semibold text-cyber-text">Geolocation Intelligence</h3>
                <span className="ml-auto text-xs text-gray-400 bg-cyber-card px-3 py-1 rounded-full border border-cyber-border">
                  MaxMind GeoIP2
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {/* Location Info */}
                <div className="bg-cyber-card/50 rounded-lg p-4 space-y-3">
                  <h4 className="text-sm font-semibold text-cyber-primary uppercase tracking-wide">Location</h4>
                  <div className="space-y-2 text-sm">
                    <div className="flex justify-between">
                      <span className="text-gray-400">📍 Full Location:</span>
                      <span className="text-cyber-text font-mono text-right">{result.maxmind.locationString || 'Unknown'}</span>
                    </div>
                    {result.maxmind.city && (
                      <div className="flex justify-between">
                        <span className="text-gray-400">City:</span>
                        <span className="text-cyber-text font-mono">{result.maxmind.city}</span>
                      </div>
                    )}
                    {result.maxmind.region && (
                      <div className="flex justify-between">
                        <span className="text-gray-400">Region:</span>
                        <span className="text-cyber-text font-mono">{result.maxmind.region} ({result.maxmind.regionCode})</span>
                      </div>
                    )}
                    <div className="flex justify-between">
                      <span className="text-gray-400">Country:</span>
                      <span className="text-cyber-text font-mono">{result.maxmind.country} ({result.maxmind.countryCode})</span>
                    </div>
                    {result.maxmind.postalCode && (
                      <div className="flex justify-between">
                        <span className="text-gray-400">Postal Code:</span>
                        <span className="text-cyber-text font-mono">{result.maxmind.postalCode}</span>
                      </div>
                    )}
                    {result.maxmind.timeZone && (
                      <div className="flex justify-between">
                        <span className="text-gray-400">Time Zone:</span>
                        <span className="text-cyber-text font-mono">{result.maxmind.timeZone}</span>
                      </div>
                    )}
                  </div>
                </div>

                {/* Coordinates & Network */}
                <div className="bg-cyber-card/50 rounded-lg p-4 space-y-3">
                  <h4 className="text-sm font-semibold text-cyber-primary uppercase tracking-wide">Network Details</h4>
                  <div className="space-y-2 text-sm">
                    {result.maxmind.latitude && result.maxmind.longitude && (
                      <div className="flex justify-between">
                        <span className="text-gray-400">Coordinates:</span>
                        <span className="text-cyber-text font-mono text-right">
                          {result.maxmind.latitude.toFixed(4)}, {result.maxmind.longitude.toFixed(4)}
                        </span>
                      </div>
                    )}
                    {result.maxmind.accuracyRadius && (
                      <div className="flex justify-between">
                        <span className="text-gray-400">Accuracy:</span>
                        <span className="text-cyber-text font-mono">±{result.maxmind.accuracyRadius} km</span>
                      </div>
                    )}
                    {result.maxmind.isp && (
                      <div className="flex justify-between">
                        <span className="text-gray-400">ISP:</span>
                        <span className="text-cyber-text font-mono text-right">{result.maxmind.isp}</span>
                      </div>
                    )}
                    {result.maxmind.organization && (
                      <div className="flex justify-between">
                        <span className="text-gray-400">Organization:</span>
                        <span className="text-cyber-text font-mono text-right">{result.maxmind.organization}</span>
                      </div>
                    )}
                    {result.maxmind.asn && (
                      <div className="flex justify-between">
                        <span className="text-gray-400">ASN:</span>
                        <span className="text-cyber-text font-mono">
                          AS{result.maxmind.asn}
                          {result.maxmind.asnOrganization && ` - ${result.maxmind.asnOrganization}`}
                        </span>
                      </div>
                    )}
                    {result.maxmind.connectionType && (
                      <div className="flex justify-between">
                        <span className="text-gray-400">Connection:</span>
                        <span className="text-cyber-text font-mono">{result.maxmind.connectionType}</span>
                      </div>
                    )}
                  </div>
                </div>
              </div>

              {/* Risk Assessment */}
              {result.maxmind.riskAssessment && result.maxmind.riskAssessment.flags.length > 0 && (
                <div className={`mt-4 p-4 rounded-lg border-2 ${
                  result.maxmind.riskAssessment.risk === 'high'
                    ? 'bg-red-500/10 border-red-500/50'
                    : result.maxmind.riskAssessment.risk === 'medium'
                    ? 'bg-yellow-500/10 border-yellow-500/50'
                    : 'bg-green-500/10 border-green-500/50'
                }`}>
                  <div className="flex items-center gap-3 mb-2">
                    <AlertCircle className={`${
                      result.maxmind.riskAssessment.risk === 'high'
                        ? 'text-red-500'
                        : result.maxmind.riskAssessment.risk === 'medium'
                        ? 'text-yellow-500'
                        : 'text-green-500'
                    }`} size={20} />
                    <h4 className="text-sm font-semibold text-cyber-text">
                      Risk Assessment: <span className="uppercase">{result.maxmind.riskAssessment.risk}</span> (Score: {result.maxmind.riskAssessment.score}/100)
                    </h4>
                  </div>
                  <p className="text-sm text-gray-300 mb-2">{result.maxmind.riskAssessment.message}</p>
                  <div className="flex flex-wrap gap-2">
                    {result.maxmind.riskAssessment.flags.map((flag, idx) => (
                      <span
                        key={idx}
                        className="px-3 py-1 text-xs font-semibold rounded-full bg-red-500/20 text-red-400 border border-red-500/40"
                      >
                        ⚠️ {flag}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* IP Characteristics */}
              {(result.maxmind.isAnonymous || result.maxmind.isTorExitNode || result.maxmind.isAnonymousProxy ||
                result.maxmind.isHostingProvider || result.maxmind.isPublicProxy || result.maxmind.isResidentialProxy) && (
                <div className="mt-4 bg-cyber-card/30 rounded-lg p-4">
                  <h4 className="text-sm font-semibold text-cyber-primary uppercase tracking-wide mb-3">IP Characteristics</h4>
                  <div className="flex flex-wrap gap-2">
                    {result.maxmind.isTorExitNode && (
                      <span className="px-3 py-1 text-xs font-semibold rounded-full bg-purple-500/20 text-purple-400 border border-purple-500/40">
                        🧅 Tor Exit Node
                      </span>
                    )}
                    {result.maxmind.isAnonymous && (
                      <span className="px-3 py-1 text-xs font-semibold rounded-full bg-yellow-500/20 text-yellow-400 border border-yellow-500/40">
                        🎭 Anonymous IP
                      </span>
                    )}
                    {result.maxmind.isAnonymousProxy && (
                      <span className="px-3 py-1 text-xs font-semibold rounded-full bg-orange-500/20 text-orange-400 border border-orange-500/40">
                        🔒 Anonymous Proxy
                      </span>
                    )}
                    {result.maxmind.isAnonymousVpn && (
                      <span className="px-3 py-1 text-xs font-semibold rounded-full bg-blue-500/20 text-blue-400 border border-blue-500/40">
                        🔐 Anonymous VPN
                      </span>
                    )}
                    {result.maxmind.isHostingProvider && (
                      <span className="px-3 py-1 text-xs font-semibold rounded-full bg-cyan-500/20 text-cyan-400 border border-cyan-500/40">
                        🏢 Hosting Provider
                      </span>
                    )}
                    {result.maxmind.isPublicProxy && (
                      <span className="px-3 py-1 text-xs font-semibold rounded-full bg-pink-500/20 text-pink-400 border border-pink-500/40">
                        🌐 Public Proxy
                      </span>
                    )}
                    {result.maxmind.isResidentialProxy && (
                      <span className="px-3 py-1 text-xs font-semibold rounded-full bg-green-500/20 text-green-400 border border-green-500/40">
                        🏠 Residential Proxy
                      </span>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* AbuseIPDB Details */}
          {result.abuseIPDB && (
            <div className="glass p-6 rounded-lg">
              <h3 className="text-lg font-semibold mb-4 text-cyber-text">Additional Information (AbuseIPDB)</h3>
              <div className="space-y-2 text-sm">
                <div className="flex justify-between">
                  <span className="text-gray-400">Country:</span>
                  <span className="text-cyber-text font-mono">{result.abuseIPDB.countryCode || 'N/A'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-400">ISP:</span>
                  <span className="text-cyber-text font-mono">{result.abuseIPDB.isp || 'N/A'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-400">Reports:</span>
                  <span className="text-cyber-text font-mono">{result.abuseIPDB.totalReports || 0}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-400">Last Reported:</span>
                  <span className="text-cyber-text font-mono">
                    {result.abuseIPDB.lastReportedAt ? new Date(result.abuseIPDB.lastReportedAt).toLocaleString() : 'Never'}
                  </span>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function DetectionAdvisor({ platform, guide }) {
  if (!platform || !guide) return null;

  const coverageItems = [
    { key: 'ip', label: 'IP', supported: !!guide.coverage?.ip },
    { key: 'domain', label: 'Dominio', supported: !!guide.coverage?.domain },
    { key: 'hash', label: 'Hash', supported: !!guide.coverage?.hash }
  ];

  return (
    <div className="mt-4 glass border border-cyber-border/80 rounded-lg p-4 md:p-5">
      <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-4">
        <div className="space-y-2">
          <p className="text-xs font-semibold tracking-wide text-cyber-primary uppercase">
            Guida alla scelta
          </p>
          <h4 className="text-xl font-semibold text-cyber-text">
            {platform.name}
          </h4>
          <p className="text-sm text-gray-400 leading-relaxed">
            {guide.summary}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {coverageItems.map((item) => (
            <CoverageBadge key={item.key} label={item.label} supported={item.supported} />
          ))}
        </div>
      </div>

      <div className="mt-4 grid grid-cols-1 md:grid-cols-3 gap-4">
        <AdvisorList title="Usalo quando" items={guide.bestWhen} />
        <AdvisorList title="Punti di forza" items={guide.strengths} />
        <AdvisorList title="Attenzione a" items={guide.considerations} />
      </div>

      {guide.tips?.length ? (
        <div className="mt-4 bg-cyber-card/60 border border-cyber-primary/30 rounded-lg p-3">
          <p className="text-xs text-gray-400">
            <span className="text-cyber-primary font-semibold">Suggerimenti pratici:</span>{' '}
            {guide.tips.join(' ')}
          </p>
        </div>
      ) : null}
    </div>
  );
}

function AdvisorList({ title, items }) {
  if (!items || items.length === 0) return null;

  return (
    <div className="space-y-2">
      <p className="text-xs font-semibold text-gray-400 uppercase tracking-wide">
        {title}
      </p>
      <ul className="space-y-1">
        {items.map((item, idx) => (
          <li key={idx} className="text-xs text-gray-300 leading-snug">
            • {item}
          </li>
        ))}
      </ul>
    </div>
  );
}

function CoverageBadge({ label, supported }) {
  return (
    <span
      className={`px-3 py-1 rounded-full text-xs font-semibold border ${
        supported
          ? 'border-cyber-primary/50 text-cyber-primary bg-cyber-primary/10'
          : 'border-cyber-border text-gray-400 bg-cyber-card/40'
      }`}
    >
      {label}
    </span>
  );
}

/**
 * Get API information including configuration status and usage
 */
function getAPIInfo(apiKey, usageSummary) {
  const apiNames = {
    virustotal: 'VirusTotal',
    abuseipdb: 'AbuseIPDB',
    shodan: 'Shodan',
    greynoise: 'GreyNoise',
    otx: 'AlienVault OTX',
    urlscan: 'URLScan'
  };

  const usage = usageSummary.find(s => s.service?.toLowerCase() === apiNames[apiKey]?.toLowerCase());

  const configured = usage ? usage.metadata?.configured !== false : false;

  let usageText = null;
  if (usage) {
    if (usage.quota != null) {
      const remaining = Math.max((usage.quota - (usage.used || 0)), 0);
      usageText = `${remaining}/${usage.quota} remaining`;
    } else {
      usageText = `${usage.used || 0} calls today`;
    }
  }

  return {
    name: apiNames[apiKey] || apiKey,
    configured,
    usage: usageText
  };
}

// DetectionTab doesn't receive any props - it's a standalone component
