'use client';

import { useState, useEffect, useMemo } from 'react';
import PropTypes from 'prop-types';
import { Users, Skull, AlertTriangle, Loader2, Search, Globe, Filter, Target } from 'lucide-react';
import { getOpenCTIThreatActors, getOpenCTIMalware } from '../services/api';
import ThreatActorDetailModal from './ThreatActorDetailModal';
import DataSourceStatus from './DataSourceStatus';
import CountryFilter from './CountryFilter';
import ThreatMap from './ThreatMap';
import { useToast } from './Toast';
import { DataSourceBanner } from './DataSourceIndicator';

// Country name mapping
const COUNTRY_NAMES = {
  US: 'United States', IT: 'Italy', RU: 'Russia', CN: 'China',
  KP: 'North Korea', IR: 'Iran', DE: 'Germany', FR: 'France',
  GB: 'United Kingdom', JP: 'Japan', KR: 'South Korea', IL: 'Israel',
  IN: 'India', BR: 'Brazil', AU: 'Australia', CA: 'Canada',
  MX: 'Mexico', ES: 'Spain', NL: 'Netherlands', SE: 'Sweden',
  PL: 'Poland', TR: 'Turkey', UA: 'Ukraine', VN: 'Vietnam',
  SY: 'Syria', IQ: 'Iraq', AF: 'Afghanistan', PK: 'Pakistan'
};

// Get country flag emoji
function getCountryFlag(countryCode) {
  if (!countryCode || countryCode.length !== 2) return '🌐';
  const codePoints = countryCode
    .toUpperCase()
    .split('')
    .map((char) => 127397 + char.charCodeAt(0));
  return String.fromCodePoint(...codePoints);
}

// Get country name
function getCountryName(code) {
  return COUNTRY_NAMES[code?.toUpperCase()] || code || 'Unknown';
}

// Activity badge component
function ActivityBadge({ date }) {
  if (!date) return null;

  const daysSinceLastSeen = Math.floor((Date.now() - new Date(date).getTime()) / (1000 * 60 * 60 * 24));

  if (daysSinceLastSeen < 7) {
    return (
      <span className="px-2 py-1 bg-red-500/20 text-red-400 rounded text-xs font-semibold border border-red-500/40 flex items-center gap-1">
        <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse"></span>
        Active
      </span>
    );
  }

  if (daysSinceLastSeen < 30) {
    return (
      <span className="px-2 py-1 bg-yellow-500/20 text-yellow-400 rounded text-xs font-semibold border border-yellow-500/40">
        Recent
      </span>
    );
  }

  return (
    <span className="px-2 py-1 bg-gray-500/20 text-gray-400 rounded text-xs font-semibold border border-gray-500/40">
      Inactive
    </span>
  );
}

// Threat level badge
function ThreatLevelBadge({ level }) {
  const levels = {
    advanced: { color: 'red', label: 'Advanced' },
    intermediate: { color: 'yellow', label: 'Intermediate' },
    expert: { color: 'red', label: 'Expert' },
    strategic: { color: 'red', label: 'Strategic' },
    unknown: { color: 'gray', label: 'Unknown' }
  };

  const threat = levels[level?.toLowerCase()] || levels.unknown;
  const colorClasses = {
    red: 'bg-red-500/20 text-red-400 border-red-500/40',
    yellow: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/40',
    gray: 'bg-gray-500/20 text-gray-400 border-gray-500/40'
  };

  return (
    <span className={`px-2 py-1 rounded text-xs font-semibold border ${colorClasses[threat.color]}`}>
      {threat.label}
    </span>
  );
}

export default function ThreatActorsTab() {
  const [actors, setActors] = useState([]);
  const [malware, setMalware] = useState([]);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState('actors');
  const [selectedActor, setSelectedActor] = useState(null);
  const [selectedMalware, setSelectedMalware] = useState(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [showFilters, setShowFilters] = useState(false);
  const toast = useToast();

  // Filter states
  const [originCountryFilter, setOriginCountryFilter] = useState([]);
  const [targetCountryFilter, setTargetCountryFilter] = useState([]);
  const [activityFilter, setActivityFilter] = useState('all'); // all, active, recent, inactive

  // Mock data source status for OpenCTI
  const [dataSources, setDataSources] = useState([]);

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    try {
      setLoading(true);
      const [actorsRes, malwareRes] = await Promise.all([
        getOpenCTIThreatActors(50),
        getOpenCTIMalware(50)
      ]);

      if (actorsRes.success) {
        setActors(actorsRes.data || []);

        // Check if data is real or mockup based on API response
        const isMockup = actorsRes.mock === true;
        const source = actorsRes.source || 'Unknown';

        setDataSources([
          {
            name: source,
            status: isMockup ? 'mockup' : 'online',
            lastFetch: new Date().toISOString()
          }
        ]);

        if (isMockup) {
          toast.warning('Using sample data', {
            details: 'OpenCTI not configured or has no data. Configure OPENCTI_URL and OPENCTI_TOKEN.'
          });
        } else {
          toast.success(`Loaded ${actorsRes.count} threat actors from OpenCTI`, {
            details: `Source: ${source}`
          });
        }
      }

      if (malwareRes.success) {
        setMalware(malwareRes.data || []);

        if (malwareRes.success && !malwareRes.mock) {
          toast.success(`Loaded ${malwareRes.count} malware families from OpenCTI`);
        }
      }
    } catch (error) {
      console.error('Failed to load threat data:', error);
      toast.error('Failed to load threat intelligence', {
        details: error.message
      });
      setDataSources([
        {
          name: 'OpenCTI',
          status: 'offline',
          lastFetch: null
        }
      ]);
    } finally {
      setLoading(false);
    }
  };

  // Get unique countries from actors
  const availableOriginCountries = useMemo(() => {
    const countriesMap = {};
    actors.forEach(actor => {
      if (actor.country) {
        const code = actor.country.toUpperCase();
        if (!countriesMap[code]) {
          countriesMap[code] = {
            code: code,
            name: getCountryName(code),
            count: 0
          };
        }
        countriesMap[code].count++;
      }
    });
    return Object.values(countriesMap).sort((a, b) => b.count - a.count);
  }, [actors]);

  // Get unique target countries (mock data for now - would come from OpenCTI relationships)
  const availableTargetCountries = useMemo(() => {
    // For now, return common target countries
    const commonTargets = ['US', 'IT', 'DE', 'FR', 'GB', 'JP', 'KR', 'UA', 'IL'];
    return commonTargets.map(code => ({
      code,
      name: getCountryName(code),
      count: Math.floor(Math.random() * 10) + 1 // Mock count
    }));
  }, []);

  // Filter actors
  const filteredActors = useMemo(() => {
    return actors.filter(actor => {
      // Search filter
      if (searchTerm) {
        const search = searchTerm.toLowerCase();
        const matchesSearch =
          actor.name?.toLowerCase().includes(search) ||
          actor.description?.toLowerCase().includes(search) ||
          actor.aliases?.some(alias => alias.toLowerCase().includes(search));

        if (!matchesSearch) return false;
      }

      // Origin country filter
      if (originCountryFilter.length > 0) {
        if (!actor.country || !originCountryFilter.includes(actor.country.toUpperCase())) {
          return false;
        }
      }

      // Target country filter (mock - would need API support)
      // For now, we'll skip this filter since we don't have target data
      // if (targetCountryFilter.length > 0) {
      //   // Check if actor targets any of the selected countries
      //   // This would require actor.targets array from API
      // }

      // Activity filter
      if (activityFilter !== 'all' && actor.last_seen) {
        const daysSince = Math.floor((Date.now() - new Date(actor.last_seen).getTime()) / (1000 * 60 * 60 * 24));

        if (activityFilter === 'active' && daysSince >= 7) return false;
        if (activityFilter === 'recent' && (daysSince < 7 || daysSince >= 30)) return false;
        if (activityFilter === 'inactive' && daysSince < 30) return false;
      }

      return true;
    });
  }, [actors, searchTerm, originCountryFilter, targetCountryFilter, activityFilter]);

  const filteredMalware = malware.filter(mal =>
    !searchTerm ||
    mal.name?.toLowerCase().includes(searchTerm.toLowerCase()) ||
    mal.description?.toLowerCase().includes(searchTerm.toLowerCase())
  );

  // Clear all filters
  const clearAllFilters = () => {
    setOriginCountryFilter([]);
    setTargetCountryFilter([]);
    setActivityFilter('all');
    setSearchTerm('');
  };

  const hasActiveFilters = originCountryFilter.length > 0 || targetCountryFilter.length > 0 || activityFilter !== 'all' || searchTerm;

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="flex flex-col items-center gap-3">
          <Loader2 size={48} className="animate-spin text-cyber-primary" />
          <p className="text-sm text-gray-400">Loading threat intelligence...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h2 className="text-3xl font-bold text-cyber-text">Threat Intelligence</h2>
          <p className="text-gray-400 mt-1">Known threat actors and malware families from OpenCTI</p>
        </div>
        <DataSourceStatus sources={dataSources} compact className="md:w-auto" />
      </div>

      {/* Search and Filter Bar */}
      <div className="space-y-4">
        <div className="glass p-4 rounded-lg border border-cyber-border">
          <div className="flex flex-col lg:flex-row gap-3">
            {/* Search */}
            <div className="flex-1 flex items-center gap-3 bg-cyber-card border border-cyber-border rounded-lg px-4 py-2">
              <Search className="text-gray-400" size={20} />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search threat actors, malware, aliases..."
                className="flex-1 bg-transparent text-sm text-cyber-text focus:outline-none"
              />
              {searchTerm && (
                <button
                  onClick={() => setSearchTerm('')}
                  className="text-gray-400 hover:text-cyber-text"
                >
                  ×
                </button>
              )}
            </div>

            {/* Filter Toggle Button */}
            <button
              onClick={() => setShowFilters(!showFilters)}
              className={`px-6 py-2 rounded-lg font-semibold transition-all flex items-center gap-2 ${
                showFilters || hasActiveFilters
                  ? 'bg-cyber-primary text-cyber-bg'
                  : 'bg-cyber-card text-gray-400 hover:text-cyber-text border border-cyber-border'
              }`}
            >
              <Filter size={20} />
              Filters
              {hasActiveFilters && (
                <span className="px-2 py-0.5 bg-white/20 rounded-full text-xs">
                  Active
                </span>
              )}
            </button>
          </div>

          {/* Filter Panel */}
          {showFilters && (
            <div className="mt-4 pt-4 border-t border-cyber-border space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {/* Origin Country Filter */}
                <CountryFilter
                  selectedCountries={originCountryFilter}
                  onChange={setOriginCountryFilter}
                  countries={availableOriginCountries}
                  multiSelect={true}
                />

                {/* Activity Filter */}
                <div>
                  <label className="text-xs uppercase tracking-wide text-gray-400 font-semibold mb-2 block flex items-center gap-2">
                    <Target className="w-4 h-4 text-cyber-primary" />
                    Activity Status
                  </label>
                  <div className="grid grid-cols-4 gap-2">
                    {['all', 'active', 'recent', 'inactive'].map(status => (
                      <button
                        key={status}
                        onClick={() => setActivityFilter(status)}
                        className={`px-3 py-2 rounded-lg text-xs font-semibold transition-all ${
                          activityFilter === status
                            ? 'bg-cyber-primary text-cyber-bg'
                            : 'bg-cyber-card text-gray-400 hover:text-cyber-text border border-cyber-border'
                        }`}
                      >
                        {status.charAt(0).toUpperCase() + status.slice(1)}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Clear Filters Button */}
              {hasActiveFilters && (
                <div className="flex justify-end">
                  <button
                    onClick={clearAllFilters}
                    className="px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm text-gray-400 hover:text-cyber-text hover:border-cyber-primary transition-all"
                  >
                    Clear All Filters
                  </button>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Active Filters Summary */}
        {hasActiveFilters && (
          <div className="flex flex-wrap gap-2 items-center">
            <span className="text-xs text-gray-400">Active filters:</span>
            {originCountryFilter.map(code => (
              <span key={code} className="px-2 py-1 bg-cyber-primary/10 border border-cyber-primary/30 rounded text-xs text-cyber-text flex items-center gap-1">
                {getCountryFlag(code)} {getCountryName(code)}
                <button onClick={() => setOriginCountryFilter(originCountryFilter.filter(c => c !== code))} className="hover:text-cyber-primary">×</button>
              </span>
            ))}
            {activityFilter !== 'all' && (
              <span className="px-2 py-1 bg-cyber-primary/10 border border-cyber-primary/30 rounded text-xs text-cyber-text flex items-center gap-1">
                Activity: {activityFilter}
                <button onClick={() => setActivityFilter('all')} className="hover:text-cyber-primary">×</button>
              </span>
            )}
          </div>
        )}
      </div>

      {/* Tabs */}
      <div className="flex gap-4 overflow-x-auto">
        <button
          onClick={() => setActiveTab('actors')}
          className={`px-6 py-3 rounded-lg font-semibold transition-all whitespace-nowrap ${
            activeTab === 'actors'
              ? 'bg-cyber-primary text-cyber-bg shadow-lg shadow-cyber-primary/30'
              : 'bg-cyber-card text-gray-400 hover:text-cyber-text border border-cyber-border'
          }`}
        >
          <Users className="inline mr-2" size={20} />
          Threat Actors ({filteredActors.length})
        </button>
        <button
          onClick={() => setActiveTab('map')}
          className={`px-6 py-3 rounded-lg font-semibold transition-all whitespace-nowrap ${
            activeTab === 'map'
              ? 'bg-cyber-primary text-cyber-bg shadow-lg shadow-cyber-primary/30'
              : 'bg-cyber-card text-gray-400 hover:text-cyber-text border border-cyber-border'
          }`}
        >
          <Globe className="inline mr-2" size={20} />
          Geographic View ({filteredActors.length})
        </button>
        <button
          onClick={() => setActiveTab('malware')}
          className={`px-6 py-3 rounded-lg font-semibold transition-all whitespace-nowrap ${
            activeTab === 'malware'
              ? 'bg-cyber-primary text-cyber-bg shadow-lg shadow-cyber-primary/30'
              : 'bg-cyber-card text-gray-400 hover:text-cyber-text border border-cyber-border'
          }`}
        >
          <Skull className="inline mr-2" size={20} />
          Malware Families ({filteredMalware.length})
        </button>
      </div>

      {/* Threat Actors - List View */}
      {activeTab === 'actors' && (
        <>
          {filteredActors.length === 0 ? (
            <div className="glass p-12 rounded-lg text-center border border-cyber-border">
              <Users className="mx-auto mb-4 text-gray-400" size={48} />
              <h3 className="text-xl font-semibold text-gray-400 mb-2">
                {hasActiveFilters ? 'No Threat Actors Match Filters' : 'No Threat Actors Available'}
              </h3>
              <p className="text-gray-400 mb-4">
                {hasActiveFilters
                  ? 'Try adjusting your filters'
                  : 'OpenCTI integration not configured or no data available'}
              </p>
              {hasActiveFilters && (
                <button
                  onClick={clearAllFilters}
                  className="px-4 py-2 bg-cyber-primary text-cyber-bg rounded-lg hover:bg-cyber-primary/90 transition-all"
                >
                  Clear Filters
                </button>
              )}
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {filteredActors.map((actor, idx) => (
                <button
                  key={idx}
                  onClick={() => setSelectedActor(actor)}
                  className="glass p-6 rounded-lg border border-cyber-border hover:border-cyber-primary hover:shadow-lg hover:shadow-cyber-primary/20 transition-all text-left"
                >
                  <div className="flex items-start justify-between mb-4">
                    <div className="w-12 h-12 rounded-full bg-cyber-primary/10 flex items-center justify-center border border-cyber-primary/40">
                      <Users className="text-cyber-primary" size={24} />
                    </div>
                    <div className="flex flex-col gap-2">
                      <span className="px-2 py-1 bg-red-500/10 text-red-500 rounded text-xs font-semibold border border-red-500/40">
                        APT
                      </span>
                      <ActivityBadge date={actor.last_seen} />
                    </div>
                  </div>

                  <h3 className="text-lg font-bold text-cyber-text mb-2">{actor.name}</h3>

                  {actor.description && (
                    <p className="text-sm text-gray-400 mb-4 line-clamp-3">{actor.description}</p>
                  )}

                  <div className="space-y-2 text-sm">
                    {actor.aliases && actor.aliases.length > 0 && (
                      <div>
                        <span className="text-gray-400">Aliases:</span>
                        <div className="flex flex-wrap gap-1 mt-1">
                          {actor.aliases.slice(0, 3).map((alias, i) => (
                            <span key={i} className="px-2 py-0.5 bg-cyber-card rounded text-xs text-cyber-text border border-cyber-border">
                              {alias}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {actor.country && (
                      <div className="flex items-center gap-2 pt-2 border-t border-cyber-border">
                        <span className="text-gray-400">Origin:</span>
                        <span className="text-lg">{getCountryFlag(actor.country)}</span>
                        <span className="text-cyber-text font-semibold">{getCountryName(actor.country)}</span>
                      </div>
                    )}

                    {actor.sophistication && (
                      <div className="flex items-center justify-between pt-2">
                        <span className="text-gray-400">Threat Level:</span>
                        <ThreatLevelBadge level={actor.sophistication} />
                      </div>
                    )}

                    {actor.last_seen && (
                      <div className="text-xs text-gray-400 pt-1">
                        Last seen: {new Date(actor.last_seen).toLocaleDateString()}
                      </div>
                    )}
                  </div>
                </button>
              ))}
            </div>
          )}
        </>
      )}

      {/* Geographic Map View */}
      {activeTab === 'map' && (
        <div className="space-y-4">
          <div className="glass p-4 rounded-lg border border-yellow-500/30 bg-yellow-500/5">
            <div className="flex items-start gap-3">
              <AlertTriangle className="text-yellow-500 mt-0.5 flex-shrink-0" size={20} />
              <div className="text-sm text-gray-300">
                <p className="font-semibold mb-1">Geographic Visualization</p>
                <p>
                  This map shows threat actor origins based on available intelligence.
                  Click on markers for detailed information. Target country data requires
                  OpenCTI relationship queries.
                </p>
              </div>
            </div>
          </div>

          <ThreatMap
            threats={filteredActors.map(actor => ({
              name: actor.name,
              destinationCountry: actor.country || 'US', // Use origin as destination for now
              originCountry: actor.country,
              severity: actor.sophistication === 'advanced' || actor.sophistication === 'expert' ? 'high' : 'medium',
              description: actor.description,
              threatActor: actor.name,
              confidence: 70,
              timestamp: actor.last_seen || actor.modified
            }))}
            showVectors={false}
          />
        </div>
      )}

      {/* Malware Families */}
      {activeTab === 'malware' && (
        <>
          {filteredMalware.length === 0 ? (
            <div className="glass p-12 rounded-lg text-center border border-cyber-border">
              <Skull className="mx-auto mb-4 text-gray-400" size={48} />
              <h3 className="text-xl font-semibold text-gray-400 mb-2">
                {searchTerm ? 'No Malware Found' : 'No Malware Data Available'}
              </h3>
              <p className="text-gray-400">
                {searchTerm
                  ? 'Try a different search term'
                  : 'OpenCTI integration not configured or no data available'}
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {filteredMalware.map((mal, idx) => (
                <button
                  key={idx}
                  onClick={() => setSelectedMalware(mal)}
                  className="glass p-6 rounded-lg border border-cyber-border hover:border-red-500/50 hover:shadow-lg hover:shadow-red-500/20 transition-all text-left"
                >
                  <div className="flex items-start justify-between mb-4">
                    <div className="w-12 h-12 rounded-full bg-red-500/10 flex items-center justify-center border border-red-500/40">
                      <Skull className="text-red-500" size={24} />
                    </div>
                    <span className="px-2 py-1 bg-red-500/10 text-red-500 rounded text-xs font-semibold border border-red-500/40">
                      {mal.malware_types?.[0] || 'MALWARE'}
                    </span>
                  </div>

                  <h3 className="text-lg font-bold text-cyber-text mb-2">{mal.name}</h3>

                  {mal.description && (
                    <p className="text-sm text-gray-400 mb-4 line-clamp-3">{mal.description}</p>
                  )}

                  <div className="space-y-2 text-sm">
                    {mal.aliases && mal.aliases.length > 0 && (
                      <div>
                        <span className="text-gray-400">Also known as:</span>
                        <div className="flex flex-wrap gap-1 mt-1">
                          {mal.aliases.slice(0, 3).map((alias, i) => (
                            <span key={i} className="px-2 py-0.5 bg-cyber-card rounded text-xs text-cyber-text border border-cyber-border">
                              {alias}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {mal.capabilities && mal.capabilities.length > 0 && (
                      <div>
                        <span className="text-gray-400">Capabilities:</span>
                        <p className="text-xs text-gray-400 mt-1 line-clamp-2">
                          {mal.capabilities.join(', ')}
                        </p>
                      </div>
                    )}
                  </div>
                </button>
              ))}
            </div>
          )}
        </>
      )}

      {/* Info Box */}
      <div className="glass p-4 rounded-lg border border-yellow-500/30 bg-yellow-500/5">
        <div className="flex items-start gap-3">
          <AlertTriangle className="text-yellow-500 mt-0.5 flex-shrink-0" size={20} />
          <div className="text-sm text-gray-300">
            <p className="font-semibold mb-1">OpenCTI Integration</p>
            <p>
              Threat actor and malware data is sourced from OpenCTI. Configure OpenCTI connection in your .env file
              to enable this feature with live data. Click on any threat actor or malware to view detailed information.
              Use filters to focus on specific regions or activity levels.
            </p>
          </div>
        </div>
      </div>

      {/* Detail Modals */}
      {selectedActor && (
        <ThreatActorDetailModal
          actor={selectedActor}
          onClose={() => setSelectedActor(null)}
        />
      )}

      {selectedMalware && (
        <ThreatActorDetailModal
          actor={selectedMalware}
          onClose={() => setSelectedMalware(null)}
        />
      )}
    </div>
  );
}

// ThreatActorsTab doesn't receive any props - it's a standalone component
