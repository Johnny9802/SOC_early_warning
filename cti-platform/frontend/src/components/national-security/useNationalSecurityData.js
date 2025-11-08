import { useState, useEffect, useCallback } from 'react';

/**
 * Custom hook for managing National Security data fetching
 * Handles all data loading, filtering, and state management
 */
export function useNationalSecurityData(selectedPeriod, selectedCountry, selectedSector, refreshInterval) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [lastUpdated, setLastUpdated] = useState(null);

  // Data states
  const [overview, setOverview] = useState(null);
  const [campaigns, setCampaigns] = useState([]);
  const [allAttacks, setAllAttacks] = useState([]);
  const [displayedAttacks, setDisplayedAttacks] = useState([]);
  const [threatActors, setThreatActors] = useState([]);
  const [attackTechniques, setAttackTechniques] = useState(null);
  const [dataSources, setDataSources] = useState([]);
  const [realData, setRealData] = useState(false);

  // Chart data states
  const [techniqueTimelineData, setTechniqueTimelineData] = useState([]);
  const [actorActivityData, setActorActivityData] = useState([]);
  const [severityDistributionData, setSeverityDistributionData] = useState([]);
  const [attackTimelineData, setAttackTimelineData] = useState([]);
  const [attackTypeBreakdownData, setAttackTypeBreakdownData] = useState([]);

  // Attack counts for filters
  const [attackCounts, setAttackCounts] = useState({
    active: 0,
    historical: 0,
    all: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    apt: 0,
    general: 0
  });

  // Build attack timeline chart (severity over time)
  const buildAttackTimeline = useCallback((attacks) => {
    if (!attacks || attacks.length === 0) {
      setAttackTimelineData([]);
      return;
    }

    const timeData = {};
    attacks.forEach(attack => {
      const date = attack.timestamp || attack.detectedAt || attack.firstSeen;
      if (!date) return;

      const month = new Date(date).toISOString().substring(0, 7);
      if (!timeData[month]) {
        timeData[month] = { month, critical: 0, high: 0, medium: 0, low: 0 };
      }

      const severity = (attack.severity || 'medium').toLowerCase();
      if (timeData[month][severity] !== undefined) {
        timeData[month][severity]++;
      }
    });

    const sortedData = Object.values(timeData).sort((a, b) => a.month.localeCompare(b.month));
    setAttackTimelineData(sortedData);
  }, []);

  // Build severity distribution chart
  const buildSeverityDistribution = useCallback((attacks) => {
    if (!attacks || attacks.length === 0) {
      setSeverityDistributionData([]);
      return;
    }

    const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
    attacks.forEach(attack => {
      const severity = (attack.severity || 'medium').toLowerCase();
      if (severityCounts[severity] !== undefined) {
        severityCounts[severity]++;
      }
    });

    const data = Object.entries(severityCounts)
      .filter(([_, count]) => count > 0)
      .map(([severity, count]) => ({
        severity: severity.charAt(0).toUpperCase() + severity.slice(1),
        count
      }));

    setSeverityDistributionData(data);
  }, []);

  // Build attack type breakdown chart
  const buildAttackTypeBreakdown = useCallback((attacks) => {
    if (!attacks || attacks.length === 0) {
      setAttackTypeBreakdownData([]);
      return;
    }

    const typeMap = {};
    attacks.forEach(attack => {
      const type = attack.type || (attack.threatActor ? 'APT Campaign' : 'Cyber Attack');
      typeMap[type] = (typeMap[type] || 0) + 1;
    });

    const data = Object.entries(typeMap)
      .map(([type, count]) => ({ type, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

    setAttackTypeBreakdownData(data);
  }, []);

  // Calculate attack counts for all filters
  const calculateAttackCounts = useCallback((attacks) => {
    const counts = {
      active: 0,
      historical: 0,
      all: attacks.length,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      apt: 0,
      general: 0
    };

    attacks.forEach(attack => {
      // Status counts
      if (attack.status === 'active') {
        counts.active++;
      } else {
        counts.historical++;
      }

      // Severity counts
      if (attack.severity) {
        counts[attack.severity.toLowerCase()]++;
      }

      // Type counts
      if (attack.threatActor && attack.techniques) {
        counts.apt++;
      } else {
        counts.general++;
      }
    });

    setAttackCounts(counts);
  }, []);

  // Fetch dashboard data
  const fetchDashboardData = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);

      // Fetch all data in parallel
      const [overviewRes, activityRes, actorsRes, techniquesRes, ncscAttacksRes] = await Promise.all([
        fetch(`http://localhost:3001/api/national-security/overview?country=${selectedCountry}&timeRange=${selectedPeriod}`).catch(e => ({ ok: false, status: 503, error: e })),
        fetch(`http://localhost:3001/api/national-security/apt-activity?country=${selectedCountry}${selectedSector !== 'all' ? `&sector=${selectedSector}` : ''}&timeRange=${selectedPeriod}&status=all`).catch(e => ({ ok: false, status: 503, error: e })),
        fetch(`http://localhost:3001/api/national-security/threat-actors?limit=10`).catch(e => ({ ok: false, status: 503, error: e })),
        fetch(`http://localhost:3001/api/national-security/attack-techniques?country=${selectedCountry}&timeRange=${selectedPeriod}`).catch(e => ({ ok: false, status: 503, error: e })),
        fetch(`http://localhost:3001/api/ncscc/active-attacks?limit=100&country=${selectedCountry}`).catch(e => ({ ok: false, status: 503, error: e }))
      ]);

      const [overviewData, activityData, actorsData, techniquesData, ncscAttacksData] = await Promise.all([
        overviewRes.ok ? overviewRes.json() : { success: false, error: 'Service unavailable' },
        activityRes.ok ? activityRes.json() : { success: false, error: 'Service unavailable' },
        actorsRes.ok ? actorsRes.json() : { success: false, error: 'Service unavailable' },
        techniquesRes.ok ? techniquesRes.json() : { success: false, error: 'Service unavailable' },
        ncscAttacksRes.ok ? ncscAttacksRes.json() : { success: false, error: 'Service unavailable' }
      ]);

      // Process overview data
      if (overviewData.success || overviewData.data) {
        const data = overviewData.data || overviewData;
        setOverview(data);
        setDataSources(data.dataSources || []);
        setRealData(data.realData !== false);
      }

      // Process APT campaigns
      if (activityData.success || activityData.data) {
        const data = activityData.data || activityData;
        const campaignsList = data.campaigns || [];
        setCampaigns(campaignsList);
      }

      // Process NCSCC active attacks (general cyber attacks)
      let ncscAttacks = [];
      if (ncscAttacksData.success && ncscAttacksData.data) {
        ncscAttacks = ncscAttacksData.data.attacks || [];
      }

      // Merge all attacks
      const allAttacksList = [...campaigns, ...ncscAttacks];
      setAllAttacks(allAttacksList);
      setDisplayedAttacks(allAttacksList);

      // Calculate counts and build charts
      calculateAttackCounts(allAttacksList);
      buildAttackTimeline(allAttacksList);
      buildSeverityDistribution(allAttacksList);
      buildAttackTypeBreakdown(allAttacksList);

      // Process threat actors
      if (actorsData.success || actorsData.data) {
        const data = actorsData.data || actorsData;
        const actorsList = Array.isArray(data) ? data.slice(0, 6) : [];
        setThreatActors(actorsList);

        // Process for bar chart
        const actorChartData = actorsList
          .slice(0, 8)
          .map(actor => ({
            name: actor.name.length > 20 ? actor.name.substring(0, 20) + '...' : actor.name,
            campaigns: actor.campaigns || 0,
            threatScore: actor.threatScore || 0
          }))
          .sort((a, b) => b.campaigns - a.campaigns);

        setActorActivityData(actorChartData);
      }

      // Process attack techniques
      if (techniquesData.success || techniquesData.data) {
        const data = techniquesData.data || techniquesData;
        setAttackTechniques(data);

        // Process timeline data
        if (data.techniques && data.techniques.length > 0) {
          const topTechniques = data.techniques.slice(0, 5);
          const allMonths = new Set();
          topTechniques.forEach(tech => {
            if (tech.timeSeries) {
              Object.keys(tech.timeSeries).forEach(month => allMonths.add(month));
            }
          });

          const sortedMonths = Array.from(allMonths).sort();
          const timelineData = sortedMonths.map(month => {
            const dataPoint = { month };
            topTechniques.forEach(tech => {
              const techName = tech.id || tech.name;
              dataPoint[techName] = tech.timeSeries?.[month] || 0;
            });
            return dataPoint;
          });

          setTechniqueTimelineData(timelineData);
        }
      }

      setLastUpdated(new Date());
    } catch (err) {
      console.error('Failed to fetch dashboard data:', err);
      setError('Failed to load dashboard data. Please check if backend services are running.');
    } finally {
      setLoading(false);
    }
  }, [selectedPeriod, selectedCountry, selectedSector, calculateAttackCounts, buildAttackTimeline, buildSeverityDistribution, buildAttackTypeBreakdown]);

  // Filter attacks based on criteria
  const filterAttacks = useCallback((attackStatus, selectedSeverity, selectedAttackType) => {
    let filtered = [...allAttacks];

    // Filter by status
    if (attackStatus !== 'all') {
      filtered = filtered.filter(attack => {
        if (attackStatus === 'active') {
          return attack.status === 'active';
        } else if (attackStatus === 'historical') {
          return attack.status !== 'active';
        }
        return true;
      });
    }

    // Filter by severity
    if (selectedSeverity !== 'all') {
      filtered = filtered.filter(attack =>
        attack.severity && attack.severity.toLowerCase() === selectedSeverity
      );
    }

    // Filter by attack type
    if (selectedAttackType !== 'all') {
      filtered = filtered.filter(attack => {
        const isAPT = attack.threatActor && attack.techniques;
        if (selectedAttackType === 'apt') {
          return isAPT;
        } else if (selectedAttackType === 'general') {
          return !isAPT;
        }
        return true;
      });
    }

    setDisplayedAttacks(filtered);
  }, [allAttacks]);

  // Fetch data with configurable refresh interval
  useEffect(() => {
    fetchDashboardData();

    // Setup auto-refresh if interval > 0 (0 = manual only)
    if (refreshInterval > 0) {
      const interval = setInterval(fetchDashboardData, refreshInterval);
      return () => clearInterval(interval);
    }
  }, [fetchDashboardData, refreshInterval]);

  return {
    // Data states
    loading,
    error,
    lastUpdated,
    overview,
    campaigns,
    allAttacks,
    displayedAttacks,
    threatActors,
    attackTechniques,
    dataSources,
    realData,

    // Chart data
    techniqueTimelineData,
    actorActivityData,
    severityDistributionData,
    attackTimelineData,
    attackTypeBreakdownData,

    // Counts
    attackCounts,

    // Methods
    fetchDashboardData,
    filterAttacks
  };
}
