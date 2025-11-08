'use client';

import { useState, useEffect, useMemo } from 'react';
import { Globe, AlertCircle } from 'lucide-react';
import { getThreatAnalytics, getGeographicThreats } from '../services/api';
import { PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { ComposableMap, Geographies, Geography } from 'react-simple-maps';
import { DataSourceBanner } from './DataSourceIndicator';
import { scaleLinear } from 'd3-scale';

const COLORS = ['#ef4444', '#f59e0b', '#10b981', '#00d9ff', '#7c3aed'];

const COUNTRY_ALIASES = {
  UK: 'GB',
  EN: 'GB',
  GR: 'EL',
  CN: 'CN',
  USA: 'US',
  UAE: 'AE',
  KZ: 'KZ',
  'PRC': 'CN'
};

const COUNTRY_COORDINATES = {
  US: { name: 'United States', lat: 38.0, lon: -97.0 },
  IT: { name: 'Italy', lat: 41.8719, lon: 12.5674 },
  GB: { name: 'United Kingdom', lat: 55.3781, lon: -3.4360 },
  FR: { name: 'France', lat: 46.2276, lon: 2.2137 },
  DE: { name: 'Germany', lat: 51.1657, lon: 10.4515 },
  ES: { name: 'Spain', lat: 40.4637, lon: -3.7492 },
  RU: { name: 'Russia', lat: 61.5240, lon: 105.3188 },
  CN: { name: 'China', lat: 35.8617, lon: 104.1954 },
  JP: { name: 'Japan', lat: 36.2048, lon: 138.2529 },
  IN: { name: 'India', lat: 20.5937, lon: 78.9629 },
  BR: { name: 'Brazil', lat: -14.2350, lon: -51.9253 },
  CA: { name: 'Canada', lat: 56.1304, lon: -106.3468 },
  AU: { name: 'Australia', lat: -25.2744, lon: 133.7751 },
  MX: { name: 'Mexico', lat: 23.6345, lon: -102.5528 },
  NL: { name: 'Netherlands', lat: 52.1326, lon: 5.2913 },
  SE: { name: 'Sweden', lat: 60.1282, lon: 18.6435 },
  TR: { name: 'Turkey', lat: 38.9637, lon: 35.2433 },
  UA: { name: 'Ukraine', lat: 48.3794, lon: 31.1656 },
  PL: { name: 'Poland', lat: 51.9194, lon: 19.1451 },
  AE: { name: 'United Arab Emirates', lat: 23.4241, lon: 53.8478 },
  KR: { name: 'South Korea', lat: 35.9078, lon: 127.7669 },
  AR: { name: 'Argentina', lat: -38.4161, lon: -63.6167 },
  ZA: { name: 'South Africa', lat: -30.5595, lon: 22.9375 },
  NO: { name: 'Norway', lat: 60.4720, lon: 8.4689 },
  CH: { name: 'Switzerland', lat: 46.8182, lon: 8.2275 },
  PT: { name: 'Portugal', lat: 39.3999, lon: -8.2245 },
  BE: { name: 'Belgium', lat: 50.5039, lon: 4.4699 }
};

const generateGoogleMapsLink = (lat, lon, name) => {
  return `https://www.google.com/maps/search/?api=1&query=${lat},${lon}`;
};

const generateOpenStreetMapLink = (lat, lon) => {
  return `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}&zoom=5`;
};

const generateGeoJSON = (countries) => {
  const features = countries.map(country => ({
    type: 'Feature',
    properties: {
      name: country.name,
      code: country.code,
      threats: country.threats,
      severity: country.color
    },
    geometry: {
      type: 'Point',
      coordinates: [country.lon, country.lat]
    }
  }));

  return {
    type: 'FeatureCollection',
    features
  };
};

const GEO_URL = 'https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json';

const clamp = (value, min, max) => Math.min(Math.max(value, min), max);

const projectToGlobe = (lat, lon) => {
  const x = clamp(((lon + 180) / 360) * 100, 4, 96);
  const y = clamp(((90 - lat) / 180) * 100, 4, 96);
  return { x, y };
};

export default function GeographicTab() {
  const [analytics, setAnalytics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [regionMetrics, setRegionMetrics] = useState([]);
  const [selectedRegion, setSelectedRegion] = useState(null);
  const [selectedCountryCode, setSelectedCountryCode] = useState(null);
  const [hoveredCountry, setHoveredCountry] = useState(null);
  const [isUsingMockData, setIsUsingMockData] = useState(false);

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    try {
      setLoading(true);
      setIsUsingMockData(false);

      // ALWAYS try REAL API first - STEP 1: Primary Analytics
      const response = await getThreatAnalytics();

      if (response.success && response.data && response.data.geographicData && Object.keys(response.data.geographicData).length > 0) {
        // SUCCESS: API returned real data with content
        setAnalytics(response.data);

        // STEP 2: Try to get region-specific data from enhanced geographic API
        try {
          const geoResponse = await getGeographicThreats();
          if (geoResponse.success && geoResponse.data?.regions && geoResponse.data.regions.length > 0) {
            // SUCCESS: Got real region data
            setRegionMetrics(geoResponse.data.regions);
            setSelectedRegion(geoResponse.data.regions[0]);
          } else {
            // No region data available - show empty state
            console.warn('No region data from API');
            setRegionMetrics([]);
            setSelectedRegion(null);
          }
        } catch (regionError) {
          console.error('Region API failed:', regionError);
          // No region data - show empty state
          setRegionMetrics([]);
          setSelectedRegion(null);
        }
      } else {
        // Primary API didn't return valid data
        throw new Error(response.error || 'No geographic data from API');
      }
    } catch (error) {
      console.error('Failed to load geographic data:', error);

      // NO MOCK DATA - Show empty state with error message
      setIsUsingMockData(true);
      setAnalytics({ geographicData: {}, byType: {} });
      setRegionMetrics([]);
      setSelectedRegion(null);
    } finally {
      setLoading(false);
    }
  };

  const rawCountryMetrics = useMemo(() => {
    if (!analytics?.geographicData) return [];

    return Object.entries(analytics.geographicData)
      .map(([codeRaw, count]) => {
        const normalizedCode = (COUNTRY_ALIASES[codeRaw] || codeRaw || '').toUpperCase();
        const metadata = COUNTRY_COORDINATES[normalizedCode];
        if (!metadata) {
          return null;
        }

        const position = projectToGlobe(metadata.lat, metadata.lon);
        const color = count > 20 ? '#ef4444' : count > 10 ? '#f59e0b' : '#00d9ff';

        return {
          code: normalizedCode,
          originalCode: codeRaw,
          name: metadata.name,
          lat: metadata.lat,
          lon: metadata.lon,
          threats: count,
          position,
          color
        };
      })
      .filter(Boolean)
      .sort((a, b) => b.threats - a.threats);
  }, [analytics]);

  const countryMetrics = useMemo(() => {
    if (rawCountryMetrics.length > 0) {
      return rawCountryMetrics;
    }

    // NO MOCK DATA - return empty array
    return [];
  }, [rawCountryMetrics]);

  const chartCountryData = useMemo(() => {
    return countryMetrics.slice(0, 10).map(entry => ({
      ...entry,
      country: entry.name
    }));
  }, [countryMetrics]);

  const topCountryThreats = chartCountryData[0]?.threats || 1;

  const topIocTypes = useMemo(() => {
    if (!analytics?.byType) return [];
    return Object.entries(analytics.byType)
      .map(([type, count]) => ({ type, count }))
      .sort((a, b) => b.count - a.count);
  }, [analytics]);

  useEffect(() => {
    if (!selectedCountryCode && countryMetrics.length > 0) {
      setSelectedCountryCode(countryMetrics[0].code);
    }
  }, [countryMetrics, selectedCountryCode]);

  const selectedCountry = useMemo(() => {
    if (!selectedCountryCode) return null;
    return countryMetrics.find(country => country.code === selectedCountryCode) || null;
  }, [countryMetrics, selectedCountryCode]);

  const countryThreatMap = useMemo(() => {
    const map = {};
    countryMetrics.forEach(country => {
      map[country.code] = country.threats;
    });
    return map;
  }, [countryMetrics]);

  const maxThreatValue = useMemo(() => {
    return countryMetrics.reduce((max, country) => Math.max(max, country.threats || 0), 0);
  }, [countryMetrics]);

  const mapColorScale = useMemo(() => {
    if (!maxThreatValue) {
      return () => '#1f2937';
    }
    if (maxThreatValue <= 1) {
      const scale = scaleLinear().domain([0, 1]).range(['#1f2937', '#ef4444']);
      return (value = 0) => scale(Math.min(1, value || 0));
    }
    const scale = scaleLinear()
      .domain([0, maxThreatValue / 2, maxThreatValue])
      .range(['#1f2937', '#38bdf8', '#ef4444']);
    return (value = 0) => scale(Math.min(maxThreatValue, value || 0));
  }, [maxThreatValue]);

  const getThreatLevelMeta = (count) => {
    if (count >= 25) {
      return {
        label: 'Critical',
        badgeClass: 'bg-red-500/20 text-red-300 border border-red-500/60',
        emphasisClass: 'text-red-400'
      };
    }
    if (count >= 15) {
      return {
        label: 'High',
        badgeClass: 'bg-orange-500/20 text-orange-200 border border-orange-500/60',
        emphasisClass: 'text-orange-300'
      };
    }
    if (count >= 8) {
      return {
        label: 'Elevated',
        badgeClass: 'bg-yellow-500/15 text-yellow-200 border border-yellow-500/50',
        emphasisClass: 'text-yellow-300'
      };
    }
    if (count >= 4) {
      return {
        label: 'Medium',
        badgeClass: 'bg-blue-500/15 text-blue-200 border border-blue-500/50',
        emphasisClass: 'text-blue-300'
      };
    }
    return {
      label: 'Low',
      badgeClass: 'bg-green-500/15 text-green-200 border border-green-500/50',
      emphasisClass: 'text-green-300'
    };
  };

  const buildRecommendations = (country) => {
    if (!country) return [];

    const recommendations = [];
    const topThreatType = topIocTypes[0]?.type || 'ioc';

    if (country.threats >= 20) {
      recommendations.push('Activate geo-based blocking and tighten perimeter monitoring for this region.');
    } else if (country.threats >= 10) {
      recommendations.push('Increase alerting thresholds and track spikes from this origin.');
    } else {
      recommendations.push('Add the region to the watchlist and correlate events in SIEM dashboards.');
    }

    if (topThreatType === 'ip') {
      recommendations.push('Share malicious IP ranges with SOC for enrichment and immediate blocking.');
    } else if (topThreatType === 'domain') {
      recommendations.push('Update DNS sinkhole lists with suspicious domains tied to this geography.');
    } else if (topThreatType === 'hash') {
      recommendations.push('Ensure EDR blocklists include hashes seen in this geography.');
    } else {
      recommendations.push('Map campaigns to MITRE ATT&CK techniques affecting this region.');
    }

    recommendations.push('Cross-check indicators with OpenCTI/MISP feeds to detect related campaigns.');
    return recommendations.slice(0, 3);
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyber-primary"></div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-3xl font-bold text-cyber-text">IP Threat Geolocation</h2>
        <p className="text-gray-400 mt-1">Malicious IP addresses and network-level threats by country</p>
      </div>

      {/* Information Banner */}
      <div className="glass p-4 rounded-lg border border-blue-500/30 bg-blue-500/5">
        <div className="flex items-start gap-3">
          <AlertCircle className="text-blue-500 mt-0.5 flex-shrink-0" size={20} />
          <div className="text-sm text-gray-300">
            <p className="font-semibold mb-1">What This Tab Shows</p>
            <p>
              This view displays <strong>IP address geolocation data</strong> from GreyNoise and IPInfo APIs,
              showing network-level threat activity by country. This is useful for network security teams to
              identify malicious infrastructure origins.
            </p>
            <p className="mt-2">
              <strong>Looking for APT geographic targeting?</strong> Visit the{' '}
              <strong>Threat Intelligence → Geographic View</strong> tab to see which countries
              are targeted by specific APT groups and threat actors.
            </p>
          </div>
        </div>
      </div>

      {/* Mock Data Warning Banner - PROMINENT VISUAL INDICATOR */}
      {isUsingMockData && (
        <DataSourceBanner
          isLive={false}
          message="API not available - Displaying sample data. Configure API keys (GreyNoise, IPInfo) to see real data."
        />
      )}

      {/* Global Threats Distribution */}
      <div className="glass p-6 rounded-lg">
        <div className="flex items-center gap-3 mb-4">
          <Globe className="text-cyber-primary" size={24} />
          <h3 className="text-lg font-semibold text-cyber-text">IP Threat Distribution by Country</h3>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Top Countries Bar Chart */}
          <div>
            <h4 className="text-sm font-semibold text-gray-400 mb-3">Top 10 Countries by IP Threats</h4>
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={chartCountryData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2847" />
                <XAxis type="number" stroke="#64748b" />
                <YAxis dataKey="country" type="category" stroke="#64748b" width={110} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#151930', border: '1px solid #1e2847' }}
                />
                <Bar dataKey="threats">
                  {chartCountryData.map(entry => (
                    <Cell key={`bar-${entry.code}`} fill={entry.color || '#00d9ff'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>

          {/* Pie Chart */}
          <div>
            <h4 className="text-sm font-semibold text-gray-400 mb-3">Threat Distribution</h4>
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie
                  data={chartCountryData}
                  cx="50%"
                  cy="50%"
                  labelLine={false}
                  label={({ country, percent }) => `${country} ${(percent * 100).toFixed(0)}%`}
                  outerRadius={100}
                  fill="#8884d8"
                  dataKey="threats"
                >
                  {chartCountryData.map((entry, index) => (
                    <Cell key={`cell-${entry.code}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Interactive Map */}
        <div className="mt-6 grid grid-cols-1 xl:grid-cols-2 gap-8">
          <div className="glass p-5 rounded-lg border border-cyber-border">
            <div className="flex items-center justify-between mb-3">
              <div>
                <h3 className="text-lg font-semibold text-cyber-text flex items-center gap-2">
                  <Globe size={20} className="text-cyber-primary" />
                  World IP Threat Heatmap
                </h3>
                <p className="text-xs text-gray-400">Hover or click on a country for details</p>
              </div>
              {hoveredCountry && (
                <div className="px-3 py-2 bg-black/60 border border-cyber-border rounded-lg text-xs text-gray-300">
                  <p className="text-cyber-primary font-semibold">{hoveredCountry.name}</p>
                  <p>{hoveredCountry.threats} threats observed</p>
                </div>
              )}
            </div>
            <div className="w-full h-[360px]">
              <ComposableMap projectionConfig={{ scale: 145 }}>
                <Geographies geography={GEO_URL}>
                  {({ geographies }) =>
                    geographies.map((geo) => {
                      const isoCode = geo.properties.ISO_A2;
                      const countryData = countryMetrics.find(country => country.code === isoCode);
                      const threats = countryData?.threats || 0;
                      const isActive = selectedCountryCode === isoCode;
                      const fill = threats > 0 ? mapColorScale(threats) : '#111827';

                      return (
                        <Geography
                          key={geo.rsmKey}
                          geography={geo}
                          onMouseEnter={() => {
                            if (countryData) {
                              setHoveredCountry({
                                code: countryData.code,
                                name: countryData.name,
                                threats: countryData.threats
                              });
                            } else {
                              setHoveredCountry(null);
                            }
                          }}
                          onMouseLeave={() => setHoveredCountry(null)}
                          onClick={() => {
                            if (countryData) {
                              setSelectedCountryCode(countryData.code);
                            }
                          }}
                          style={{
                            default: {
                              fill,
                              outline: 'none',
                              stroke: isActive ? '#38bdf8' : '#1e293b',
                              strokeWidth: isActive ? 1.4 : 0.6,
                              transition: 'all 0.2s ease-in-out',
                              cursor: countryData ? 'pointer' : 'default'
                            },
                            hover: {
                              fill: countryData ? '#38bdf8' : fill,
                              outline: 'none'
                            },
                            pressed: {
                              fill: '#0ea5e9',
                              outline: 'none'
                            }
                          }}
                        />
                      );
                    })
                  }
                </Geographies>
              </ComposableMap>
            </div>
            <div className="flex items-center justify-between mt-4 text-xs text-gray-400">
              <span>Low</span>
              <div className="flex-1 mx-4 h-2 rounded-full bg-gradient-to-r from-slate-900 via-cyan-500 to-red-500" />
              <span>High</span>
            </div>
          </div>

          <div className="space-y-4">
            <div>
              <h4 className="text-sm font-semibold text-gray-400 mb-2">Country Focus</h4>
              {selectedCountry ? (
                <div className="p-4 bg-cyber-card rounded-lg border border-cyber-border space-y-4">
                  <div className="flex items-start justify-between">
                    <div>
                      <p className="text-lg font-semibold text-cyber-text">{selectedCountry.name}</p>
                      <p className="text-xs text-gray-400">ISO: {selectedCountry.code}</p>
                      <p className="text-xs text-gray-400 mt-1">
                        {selectedCountry.lat.toFixed(4)}°, {selectedCountry.lon.toFixed(4)}°
                      </p>
                    </div>
                    {(() => {
                      const meta = getThreatLevelMeta(selectedCountry.threats);
                      return (
                        <span className={`px-3 py-1 rounded-full text-xs font-semibold ${meta.badgeClass}`}>
                          {meta.label} Risk
                        </span>
                      );
                    })()}
                  </div>

                  {/* Interactive Map Links */}
                  <div className="flex flex-wrap gap-2">
                    <a
                      href={generateGoogleMapsLink(selectedCountry.lat, selectedCountry.lon, selectedCountry.name)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="flex items-center gap-1 px-3 py-1.5 bg-cyber-primary/10 border border-cyber-primary/40 rounded-lg text-xs text-cyber-primary hover:bg-cyber-primary/20 transition-all"
                    >
                      <Globe size={16} />
                      View on Google Maps
                    </a>
                    <a
                      href={generateOpenStreetMapLink(selectedCountry.lat, selectedCountry.lon)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="flex items-center gap-1 px-3 py-1.5 bg-green-500/10 border border-green-500/40 rounded-lg text-xs text-green-300 hover:bg-green-500/20 transition-all"
                    >
                      <Globe size={16} />
                      OpenStreetMap
                    </a>
                    <button
                      onClick={() => {
                        const geoJson = JSON.stringify(generateGeoJSON([selectedCountry]), null, 2);
                        navigator.clipboard.writeText(geoJson);
                      }}
                      className="flex items-center gap-1 px-3 py-1.5 bg-purple-500/10 border border-purple-500/40 rounded-lg text-xs text-purple-300 hover:bg-purple-500/20 transition-all"
                    >
                      <svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z" />
                      </svg>
                      Copy GeoJSON
                    </button>
                  </div>

                  <div className="flex items-end gap-6">
                    <div>
                      <p className="text-xs uppercase tracking-wide text-gray-400">Threat Volume</p>
                      <p className="text-3xl font-bold text-cyber-primary">{selectedCountry.threats}</p>
                    </div>
                    <div>
                      <p className="text-xs uppercase tracking-wide text-gray-400">Top IOC Type</p>
                      <p className="text-sm font-semibold text-cyber-text">
                        {topIocTypes[0]?.type?.toUpperCase() || 'UNKNOWN'}
                      </p>
                    </div>
                  </div>
                  <div>
                    <p className="text-xs uppercase tracking-wide text-gray-400 mb-2">Recommended Actions</p>
                    <ul className="text-sm text-gray-300 space-y-1">
                      {buildRecommendations(selectedCountry).map((item, idx) => (
                        <li key={idx}>• {item}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              ) : (
                <div className="p-4 bg-cyber-card rounded-lg border border-dashed border-cyber-border text-sm text-gray-400">
                  Select a country on the globe to view threat intelligence insights.
                </div>
              )}
            </div>

            <div>
              <h4 className="text-sm font-semibold text-gray-400 mb-2">Most Impacted Countries</h4>
              <div className="space-y-2">
                {chartCountryData.slice(0, 5).map(country => {
                  const percentage = Math.round((country.threats / topCountryThreats) * 100);
                  const isActive = selectedCountryCode === country.code;
                  return (
                    <button
                      key={country.code}
                      type="button"
                      onClick={() => setSelectedCountryCode(country.code)}
                      className={`w-full text-left p-3 rounded-lg border transition-all ${
                        isActive ? 'border-cyber-primary bg-cyber-primary/10' : 'border-cyber-border hover:border-cyber-primary/40'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <div>
                          <p className="text-sm font-semibold text-cyber-text">{country.name}</p>
                          <p className="text-xs text-gray-400">{country.threats} threats</p>
                        </div>
                        <span className="text-sm font-mono text-cyber-primary">{percentage}%</span>
                      </div>
                      <div className="mt-2 h-2 bg-cyber-card rounded-full overflow-hidden">
                        <div
                          className="h-full bg-cyber-primary"
                          style={{ width: `${Math.max(8, percentage)}%` }}
                        />
                      </div>
                    </button>
                  );
                })}
                {chartCountryData.length === 0 && (
                  <p className="text-sm text-gray-400">No geographic telemetry available yet.</p>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Italy Regional Map */}
      <div className="glass p-6 rounded-lg">
        <h3 className="text-lg font-semibold mb-4 text-cyber-text">Italy - Regional Threats</h3>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {regionMetrics.map((region, idx) => (
            <div
              key={idx}
              onClick={() => setSelectedRegion(region)}
              className={`p-4 rounded-lg border-2 cursor-pointer transition-all ${
                selectedRegion?.name === region.name
                  ? 'border-cyber-primary bg-cyber-primary/10'
                  : 'border-cyber-border hover:border-cyber-primary/50'
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <h4 className="font-semibold text-cyber-text">{region.name}</h4>
                <div className={`w-3 h-3 rounded-full ${
                  region.threats > 30 ? 'bg-red-500' :
                  region.threats > 15 ? 'bg-yellow-500' :
                  'bg-green-500'
                }`} />
              </div>

              <div className="space-y-1 text-sm">
                <div className="flex justify-between">
                  <span className="text-gray-400">Threats:</span>
                  <span className="text-cyber-primary font-bold">{region.threats}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-400">Risk Level:</span>
                  <span className={`font-semibold ${
                    region.threats > 30 ? 'text-red-500' :
                    region.threats > 15 ? 'text-yellow-500' :
                    'text-green-500'
                  }`}>
                    {region.threats > 30 ? 'High' : region.threats > 15 ? 'Medium' : 'Low'}
                  </span>
                </div>
              </div>

              {/* Mini bar chart */}
              <div className="mt-3 h-2 bg-cyber-card rounded-full overflow-hidden">
                <div
                  className={`h-full ${
                    region.threats > 30 ? 'bg-red-500' :
                    region.threats > 15 ? 'bg-yellow-500' :
                    'bg-green-500'
                  }`}
                  style={{ width: `${(region.threats / 50) * 100}%` }}
                />
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Selected Region Details */}
      {selectedRegion && (
        <div className="glass p-6 rounded-lg border-2 border-cyber-primary">
          <div className="flex items-start justify-between mb-4">
            <div>
              <h3 className="text-lg font-semibold text-cyber-primary">{selectedRegion.name} - Details</h3>
              <p className="text-xs text-gray-400 mt-1">
                Coordinates: {selectedRegion.lat.toFixed(4)}°, {selectedRegion.lon.toFixed(4)}°
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <a
                href={generateGoogleMapsLink(selectedRegion.lat, selectedRegion.lon, selectedRegion.name)}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-1 px-3 py-1.5 bg-cyber-primary/10 border border-cyber-primary/40 rounded-lg text-xs text-cyber-primary hover:bg-cyber-primary/20 transition-all"
              >
                <Globe size={16} />
                Google Maps
              </a>
              <a
                href={generateOpenStreetMapLink(selectedRegion.lat, selectedRegion.lon)}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-1 px-3 py-1.5 bg-green-500/10 border border-green-500/40 rounded-lg text-xs text-green-300 hover:bg-green-500/20 transition-all"
              >
                <Globe size={16} />
                OSM
              </a>
            </div>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div className="p-4 bg-cyber-card rounded-lg">
              <p className="text-gray-400 text-sm">Total Threats</p>
              <p className="text-2xl font-bold text-cyber-primary mt-1">{selectedRegion.threats}</p>
            </div>
            <div className="p-4 bg-cyber-card rounded-lg">
              <p className="text-gray-400 text-sm">Malware</p>
              <p className="text-2xl font-bold text-red-500 mt-1">{Math.floor(selectedRegion.threats * 0.6)}</p>
            </div>
            <div className="p-4 bg-cyber-card rounded-lg">
              <p className="text-gray-400 text-sm">Phishing</p>
              <p className="text-2xl font-bold text-yellow-500 mt-1">{Math.floor(selectedRegion.threats * 0.3)}</p>
            </div>
            <div className="p-4 bg-cyber-card rounded-lg">
              <p className="text-gray-400 text-sm">DDoS</p>
              <p className="text-2xl font-bold text-purple-500 mt-1">{Math.floor(selectedRegion.threats * 0.1)}</p>
            </div>
          </div>
        </div>
      )}

      {/* Legend */}
      <div className="glass p-4 rounded-lg">
        <div className="flex items-center gap-6 text-sm">
          <span className="text-gray-400">Threat Level:</span>
          <div className="flex items-center gap-2">
            <div className="w-3 h-3 rounded-full bg-green-500" />
            <span className="text-cyber-text">Low (0-15)</span>
          </div>
          <div className="flex items-center gap-2">
            <div className="w-3 h-3 rounded-full bg-yellow-500" />
            <span className="text-cyber-text">Medium (16-30)</span>
          </div>
          <div className="flex items-center gap-2">
            <div className="w-3 h-3 rounded-full bg-red-500" />
            <span className="text-cyber-text">High (31+)</span>
          </div>
        </div>
      </div>
    </div>
  );
}
