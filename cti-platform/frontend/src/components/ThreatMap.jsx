'use client';

import { useState, useMemo } from 'react';
import PropTypes from 'prop-types';
import {
  ComposableMap,
  Geographies,
  Geography,
  Marker,
  Line
} from 'react-simple-maps';
import { Shield, Target, AlertTriangle, TrendingUp, X, ExternalLink } from 'lucide-react';

// GeoJSON URL for world map
const GEO_URL = "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json";

// Country coordinates (capital cities approximate)
const COUNTRY_COORDS = {
  'US': [-95.7129, 37.0902],
  'UK': [-3.435973, 55.378051],
  'DE': [10.451526, 51.165691],
  'FR': [2.213749, 46.227638],
  'IT': [12.56738, 41.87194],
  'CN': [104.195397, 35.86166],
  'RU': [105.318756, 61.52401],
  'KP': [127.510093, 40.339852],
  'IR': [53.688046, 32.427908],
  'IN': [78.96288, 20.593684],
  'JP': [138.252924, 36.204824],
  'KR': [127.766922, 35.907757],
  'BR': [-51.92528, -14.235004],
  'AU': [133.775136, -25.274398],
  'CA': [-106.346771, 56.130366],
  'MX': [-102.552784, 23.634501],
  'SA': [45.079162, 23.885942],
  'AE': [53.847818, 23.424076],
  'IL': [34.851612, 31.046051],
  'TR': [35.243322, 38.963745],
  'UA': [31.16558, 48.379433],
  'PL': [19.145136, 51.919438],
  'ES': [-3.74922, 40.463667],
  'SE': [18.643501, 60.128161],
  'NO': [8.468946, 60.472024],
  'FI': [25.748151, 61.92411],
  'NL': [5.291266, 52.132633],
  'BE': [4.469936, 50.503887],
  'CH': [8.227512, 46.818188],
  'AT': [14.550072, 47.516231],
  'CZ': [15.472962, 49.817492],
  'GR': [21.824312, 39.074208],
  'PT': [-8.224454, 39.399872],
  'RO': [24.96676, 45.943161],
  'BG': [25.48583, 42.733883],
  'HU': [19.503304, 47.162494],
  'RS': [21.005859, 44.016521],
  'HR': [15.2, 45.1],
  'SK': [19.699024, 48.669026],
  'SI': [14.995463, 46.151241],
  'DK': [9.501785, 56.26392],
  'IE': [-8.24389, 53.41291],
  'EG': [30.802498, 26.820553],
  'ZA': [22.937506, -30.559482],
  'NG': [8.675277, 9.081999],
  'KE': [37.906193, -0.023559],
  'AR': [-63.616672, -38.416097],
  'CL': [-71.542969, -35.675147],
  'CO': [-74.297333, 4.570868],
  'VE': [-66.58973, 6.42375],
  'PE': [-75.015152, -9.189967],
  'TH': [100.992541, 15.870032],
  'VN': [108.277199, 14.058324],
  'MY': [101.975766, 4.210484],
  'SG': [103.819836, 1.352083],
  'ID': [113.921327, -0.789275],
  'PH': [121.774017, 12.879721],
  'PK': [69.345116, 30.375321],
  'BD': [90.356331, 23.684994],
  'NZ': [174.885971, -40.900557]
};

// Severity colors
const SEVERITY_COLORS = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#10b981'
};

// Get coordinates for a country code
function getCountryCoords(countryCode) {
  const coords = COUNTRY_COORDS[countryCode?.toUpperCase()];
  if (!coords) {
    console.warn(`No coordinates found for country: ${countryCode}`);
    return null;
  }
  return coords;
}

// Threat marker component
function ThreatMarker({ threat, onClick }) {
  const coords = getCountryCoords(threat.destinationCountry || threat.targetCountry);
  if (!coords) return null;

  const severityColor = SEVERITY_COLORS[threat.severity?.toLowerCase()] || SEVERITY_COLORS.medium;
  const isCritical = threat.severity?.toLowerCase() === 'critical';

  return (
    <Marker coordinates={coords} onClick={() => onClick(threat)}>
      <g className="threat-marker cursor-pointer hover:opacity-80 transition-opacity">
        {/* Pulsing background for critical threats */}
        {isCritical && (
          <circle
            r={12}
            fill={severityColor}
            opacity={0.3}
            className="animate-ping"
          />
        )}

        {/* Main marker circle */}
        <circle
          r={8}
          fill={severityColor}
          stroke="#1a1f3a"
          strokeWidth={2}
          opacity={0.9}
        />

        {/* Shield icon */}
        <text
          textAnchor="middle"
          y={1}
          style={{ fontSize: '8px', fill: '#ffffff', fontWeight: 'bold' }}
        >
          ⚠
        </text>
      </g>
    </Marker>
  );
}

// Attack vector line component
function AttackVector({ attack }) {
  const sourceCoords = getCountryCoords(attack.sourceCountry || attack.originCountry);
  const destCoords = getCountryCoords(attack.destinationCountry || attack.targetCountry);

  if (!sourceCoords || !destCoords) return null;

  const severityColor = SEVERITY_COLORS[attack.severity?.toLowerCase()] || SEVERITY_COLORS.medium;

  return (
    <Line
      from={sourceCoords}
      to={destCoords}
      stroke={severityColor}
      strokeWidth={2}
      strokeLinecap="round"
      strokeDasharray="5,5"
      opacity={0.6}
      className="attack-vector"
    />
  );
}

// Threat detail panel component
function ThreatDetailPanel({ threat, onClose }) {
  if (!threat) return null;

  const severityColor = SEVERITY_COLORS[threat.severity?.toLowerCase()] || SEVERITY_COLORS.medium;
  const severityIcon = {
    critical: '🔴',
    high: '🟠',
    medium: '🟡',
    low: '🟢'
  }[threat.severity?.toLowerCase()] || '🟡';

  return (
    <div className="absolute top-4 right-4 w-96 bg-cyber-card border-2 border-purple-500 rounded-lg shadow-2xl z-20 max-h-[80vh] overflow-y-auto">
      {/* Header */}
      <div className="p-4 border-b border-purple-500/30 bg-purple-500/10">
        <div className="flex items-center justify-between mb-2">
          <div className="flex items-center gap-2">
            <Shield className="text-purple-400" size={20} />
            <h3 className="font-bold text-purple-400">THREAT INTELLIGENCE</h3>
          </div>
          <button
            onClick={onClose}
            className="p-1 hover:bg-purple-500/20 rounded transition-colors text-gray-400 hover:text-cyber-text"
          >
            <X size={18} />
          </button>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-xl">{severityIcon}</span>
          <h4 className="text-lg font-semibold text-cyber-text">{threat.name}</h4>
        </div>
      </div>

      {/* Content */}
      <div className="p-4 space-y-4">
        {/* Severity */}
        <div>
          <label className="text-xs uppercase tracking-wide text-gray-400 block mb-1">Severity</label>
          <div className="flex items-center gap-2">
            <span
              className="px-3 py-1 rounded-full text-sm font-bold uppercase"
              style={{
                backgroundColor: `${severityColor}20`,
                color: severityColor,
                borderColor: severityColor
              }}
            >
              {threat.severity}
            </span>
          </div>
        </div>

        {/* Description */}
        {threat.description && (
          <div>
            <label className="text-xs uppercase tracking-wide text-gray-400 block mb-1">Description</label>
            <p className="text-sm text-cyber-text">{threat.description}</p>
          </div>
        )}

        {/* Target Information */}
        <div className="grid grid-cols-2 gap-3">
          {threat.targetCountry && (
            <div>
              <label className="text-xs uppercase tracking-wide text-gray-400 block mb-1">Target Country</label>
              <p className="text-sm text-cyber-text">{threat.targetCountry}</p>
            </div>
          )}

          {threat.targetEntity && (
            <div>
              <label className="text-xs uppercase tracking-wide text-gray-400 block mb-1">Target Entity</label>
              <p className="text-sm text-cyber-text">{threat.targetEntity}</p>
            </div>
          )}
        </div>

        {/* Attack Type */}
        {threat.attackType && (
          <div>
            <label className="text-xs uppercase tracking-wide text-gray-400 block mb-1">Attack Type</label>
            <div className="flex items-center gap-2">
              <Target size={16} className="text-purple-400" />
              <span className="text-sm text-cyber-text capitalize">
                {threat.attackType.replace('_', ' ')}
              </span>
            </div>
          </div>
        )}

        {/* APT Group */}
        {threat.threatActor && (
          <div>
            <label className="text-xs uppercase tracking-wide text-gray-400 block mb-1">Threat Actor</label>
            <div className="px-3 py-2 bg-purple-500/20 border border-purple-500/30 rounded text-sm text-purple-400 font-semibold">
              {threat.threatActor}
            </div>
          </div>
        )}

        {/* MITRE ATT&CK Techniques */}
        {threat.techniques && threat.techniques.length > 0 && (
          <div>
            <label className="text-xs uppercase tracking-wide text-gray-400 block mb-2">
              MITRE ATT&CK Techniques
            </label>
            <div className="flex flex-wrap gap-2">
              {threat.techniques.slice(0, 5).map((technique, idx) => (
                <a
                  key={idx}
                  href={`https://attack.mitre.org/techniques/${technique.replace('.', '/')}/`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="px-2 py-1 bg-cyber-border rounded text-xs font-mono text-cyber-primary hover:bg-cyber-primary/20 transition-colors flex items-center gap-1"
                >
                  {technique}
                  <ExternalLink size={12} />
                </a>
              ))}
              {threat.techniques.length > 5 && (
                <span className="px-2 py-1 text-xs text-gray-400">
                  +{threat.techniques.length - 5} more
                </span>
              )}
            </div>
          </div>
        )}

        {/* Indicators */}
        {threat.indicators && (
          <div>
            <label className="text-xs uppercase tracking-wide text-gray-400 block mb-1">Indicators</label>
            <div className="text-sm text-cyber-text">
              {typeof threat.indicators === 'number' ? (
                <span>{threat.indicators} IOCs detected</span>
              ) : (
                <span>{threat.indicators.length || 0} IOCs detected</span>
              )}
            </div>
          </div>
        )}

        {/* Confidence */}
        <div>
          <label className="text-xs uppercase tracking-wide text-gray-400 block mb-1">Confidence</label>
          <div className="flex items-center gap-3">
            <div className="flex-1 bg-cyber-border rounded-full h-2">
              <div
                className="h-full rounded-full bg-gradient-to-r from-purple-500 to-purple-400"
                style={{ width: `${threat.confidence || 50}%` }}
              />
            </div>
            <span className="text-sm text-cyber-text font-semibold">{threat.confidence || 50}%</span>
          </div>
        </div>

        {/* Status */}
        {threat.status && (
          <div>
            <label className="text-xs uppercase tracking-wide text-gray-400 block mb-1">Status</label>
            <span className={`px-3 py-1 rounded-full text-xs font-semibold uppercase ${
              threat.status === 'active' ? 'bg-red-500/20 text-red-400' :
              threat.status === 'monitoring' ? 'bg-yellow-500/20 text-yellow-400' :
              'bg-gray-500/20 text-gray-400'
            }`}>
              {threat.status}
            </span>
          </div>
        )}

        {/* Sources */}
        {threat.sources && threat.sources.length > 0 && (
          <div>
            <label className="text-xs uppercase tracking-wide text-gray-400 block mb-2">Intelligence Sources</label>
            <div className="flex flex-wrap gap-2">
              {threat.sources.map((source, idx) => (
                <a
                  key={idx}
                  href={source.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 px-2 py-1 bg-cyber-border hover:bg-cyber-primary/20 rounded text-xs text-cyber-primary transition-colors"
                >
                  <ExternalLink size={14} />
                  {source.name}
                  {source.confidence && <span className="opacity-60">({source.confidence}%)</span>}
                </a>
              ))}
            </div>
          </div>
        )}

        {/* Timestamp */}
        {threat.timestamp && (
          <div className="pt-3 border-t border-cyber-border text-xs text-gray-400">
            Detected: {new Date(threat.timestamp).toLocaleString()}
          </div>
        )}
      </div>

      {/* Footer */}
      <div className="p-3 border-t border-purple-500/30 bg-purple-500/5 flex items-center justify-between">
        <div className="flex items-center gap-2 text-xs text-gray-400">
          <Shield size={14} className="text-purple-400" />
          <span>National Cyber Security Command Center</span>
        </div>
        <span className="text-xs text-purple-400 font-semibold">CLASSIFIED</span>
      </div>
    </div>
  );
}

// Main ThreatMap component
export default function ThreatMap({ threats = [], showVectors = true }) {
  const [selectedThreat, setSelectedThreat] = useState(null);
  const [mapPosition, setMapPosition] = useState({ coordinates: [0, 20], zoom: 1 });

  // Process threats for display
  const processedThreats = useMemo(() => {
    return threats.filter(threat => {
      const country = threat.destinationCountry || threat.targetCountry;
      return country && getCountryCoords(country);
    });
  }, [threats]);

  // Get attack vectors (threats with source countries)
  const attackVectors = useMemo(() => {
    return threats.filter(threat => {
      const source = threat.sourceCountry || threat.originCountry;
      const dest = threat.destinationCountry || threat.targetCountry;
      return source && dest && getCountryCoords(source) && getCountryCoords(dest);
    });
  }, [threats]);

  // Count by severity
  const severityCounts = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    processedThreats.forEach(threat => {
      const severity = threat.severity?.toLowerCase() || 'medium';
      if (counts[severity] !== undefined) {
        counts[severity]++;
      }
    });
    return counts;
  }, [processedThreats]);

  return (
    <div className="relative w-full h-[600px] bg-cyber-bg rounded-lg border-2 border-purple-500/30 overflow-hidden">
      {/* Legend */}
      <div className="absolute top-4 left-4 bg-cyber-card border border-purple-500/30 rounded-lg p-3 shadow-lg z-10">
        <div className="flex items-center gap-2 mb-3 pb-2 border-b border-purple-500/30">
          <Shield className="text-purple-400" size={18} />
          <h4 className="text-sm font-bold text-purple-400 uppercase">Threat Map</h4>
        </div>

        <div className="space-y-2">
          {Object.entries(severityCounts).map(([severity, count]) => {
            if (count === 0) return null;
            const color = SEVERITY_COLORS[severity];
            return (
              <div key={severity} className="flex items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-2">
                  <div
                    className="w-3 h-3 rounded-full"
                    style={{ backgroundColor: color }}
                  />
                  <span className="text-cyber-text capitalize">{severity}</span>
                </div>
                <span className="text-gray-400 font-semibold">{count}</span>
              </div>
            );
          })}
        </div>

        {showVectors && attackVectors.length > 0 && (
          <div className="mt-3 pt-2 border-t border-purple-500/30">
            <div className="flex items-center gap-2 text-xs text-gray-400">
              <TrendingUp size={14} />
              <span>{attackVectors.length} attack vectors</span>
            </div>
          </div>
        )}
      </div>

      {/* Stats Badge */}
      <div className="absolute top-4 left-1/2 transform -translate-x-1/2 bg-purple-500/20 border border-purple-500/30 rounded-full px-4 py-2 shadow-lg z-10">
        <div className="flex items-center gap-2 text-sm">
          <AlertTriangle className="text-purple-400" size={16} />
          <span className="font-bold text-purple-400">{processedThreats.length}</span>
          <span className="text-gray-400">Active Threats</span>
        </div>
      </div>

      {/* Map */}
      <ComposableMap
        projection="geoMercator"
        projectionConfig={{
          scale: 140,
          center: [0, 20]
        }}
        className="w-full h-full"
      >
        <Geographies geography={GEO_URL}>
          {({ geographies }) =>
            geographies.map((geo) => (
              <Geography
                key={geo.rsmKey}
                geography={geo}
                fill="#1a1f3a"
                stroke="#2d3748"
                strokeWidth={0.5}
                style={{
                  default: { outline: 'none' },
                  hover: { fill: '#2d3748', outline: 'none' },
                  pressed: { outline: 'none' }
                }}
              />
            ))
          }
        </Geographies>

        {/* Attack Vectors (Lines) */}
        {showVectors && attackVectors.map((attack, idx) => (
          <AttackVector key={`vector-${idx}`} attack={attack} />
        ))}

        {/* Threat Markers */}
        {processedThreats.map((threat, idx) => (
          <ThreatMarker
            key={`marker-${idx}`}
            threat={threat}
            onClick={setSelectedThreat}
          />
        ))}
      </ComposableMap>

      {/* Threat Detail Panel */}
      {selectedThreat && (
        <ThreatDetailPanel
          threat={selectedThreat}
          onClose={() => setSelectedThreat(null)}
        />
      )}

      {/* No data message */}
      {processedThreats.length === 0 && (
        <div className="absolute inset-0 flex items-center justify-center bg-cyber-bg/80 z-10">
          <div className="text-center">
            <Shield className="mx-auto mb-3 text-gray-400" size={48} />
            <p className="text-gray-400">No threat data available for map visualization</p>
            <p className="text-sm text-gray-400 mt-1">Threats will appear as they are detected</p>
          </div>
        </div>
      )}
    </div>
  );
}

ThreatMap.propTypes = {
  threats: PropTypes.arrayOf(
    PropTypes.shape({
      name: PropTypes.string,
      severity: PropTypes.string,
      description: PropTypes.string,
      targetCountry: PropTypes.string,
      destinationCountry: PropTypes.string,
      sourceCountry: PropTypes.string,
      originCountry: PropTypes.string,
      targetEntity: PropTypes.string,
      attackType: PropTypes.string,
      threatActor: PropTypes.string,
      techniques: PropTypes.arrayOf(PropTypes.string),
      indicators: PropTypes.oneOfType([PropTypes.number, PropTypes.array]),
      confidence: PropTypes.number,
      status: PropTypes.string,
      sources: PropTypes.arrayOf(
        PropTypes.shape({
          name: PropTypes.string,
          url: PropTypes.string,
          confidence: PropTypes.number
        })
      ),
      timestamp: PropTypes.string
    })
  ),
  showVectors: PropTypes.bool
};

ThreatMarker.propTypes = {
  threat: PropTypes.object.isRequired,
  onClick: PropTypes.func.isRequired
};

AttackVector.propTypes = {
  attack: PropTypes.object.isRequired
};

ThreatDetailPanel.propTypes = {
  threat: PropTypes.object,
  onClose: PropTypes.func.isRequired
};
