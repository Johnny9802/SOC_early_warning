import { useState, useEffect } from 'react';

/**
 * Custom hook for fetching and managing National Security dashboard data
 */
export function useNationalSecurityData(selectedPeriod, selectedCountry, selectedSector, refreshInterval) {
  const [loading, setLoading] = useState(true);
  const [overview, setOverview] = useState(null);
  const [campaigns, setCampaigns] = useState([]);
  const [allAttacks, setAllAttacks] = useState([]);
  const [threatActors, setThreatActors] = useState([]);
  const [attackTechniques, setAttackTechniques] = useState(null);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [error, setError] = useState(null);
  const [dataSources, setDataSources] = useState([]);
  const [realData, setRealData] = useState(false);

  // Chart data states
  const [techniqueTimelineData, setTechniqueTimelineData] = useState([]);
  const [actorActivityData, setActorActivityData] = useState([]);
  const [severityDistributionData, setSeverityDistributionData] = useState([]);
  const [attackTimelineData, setAttackTimelineData] = useState([]);
  const [attackTypeBreakdownData, setAttackTypeBreakdownData] = useState([]);

  const fetchDashboardData = async () => {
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
        console.log(`[NCSCC] Loaded ${ncscAttacks.length} active attacks from Command Center`);
      }

      // Merge all attacks
      const allAttacksList = [...campaigns, ...ncscAttacks];
      setAllAttacks(allAttacksList);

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

      // Build attack timeline chart (severity over time)
      buildAttackTimeline(allAttacksList);

    } catch (err) {
      console.error('Failed to fetch dashboard data:', err);
      setError('Failed to load dashboard data. Please check if backend services are running.');
    } finally {
      setLoading(false);
      setLastUpdated(new Date());
    }
  };

  // Build attack timeline chart data
  const buildAttackTimeline = (attacks) => {
    const timelineMap = {};

    attacks.forEach(attack => {
      const date = new Date(attack.timestamp || attack.startDate);
      const dateKey = date.toISOString().substring(0, 10); // YYYY-MM-DD

      if (!timelineMap[dateKey]) {
        timelineMap[dateKey] = { date: dateKey, critical: 0, high: 0, medium: 0, low: 0 };
      }

      const severity = attack.severity?.toLowerCase() || 'medium';
      if (timelineMap[dateKey][severity] !== undefined) {
        timelineMap[dateKey][severity]++;
      }
    });

    const timelineData = Object.values(timelineMap).sort((a, b) =>
      new Date(a.date) - new Date(b.date)
    );

    setAttackTimelineData(timelineData);
  };

  // Fetch data with configurable refresh interval
  useEffect(() => {
    fetchDashboardData();

    // Setup auto-refresh if interval > 0 (0 = manual only)
    if (refreshInterval > 0) {
      const interval = setInterval(fetchDashboardData, refreshInterval);
      return () => clearInterval(interval);
    }
  }, [selectedPeriod, selectedCountry, selectedSector, refreshInterval]);

  return {
    loading,
    overview,
    campaigns,
    allAttacks,
    threatActors,
    attackTechniques,
    lastUpdated,
    error,
    dataSources,
    realData,
    techniqueTimelineData,
    actorActivityData,
    severityDistributionData,
    attackTimelineData,
    attackTypeBreakdownData,
    fetchDashboardData,
    setSeverityDistributionData,
    setAttackTypeBreakdownData
  };
}
