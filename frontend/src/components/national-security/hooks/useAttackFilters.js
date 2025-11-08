import { useState, useEffect } from 'react';

/**
 * Custom hook for managing attack filters and counts
 */
export function useAttackFilters(allAttacks) {
  const [attackStatus, setAttackStatus] = useState('all');
  const [selectedSeverity, setSelectedSeverity] = useState('all');
  const [selectedAttackType, setSelectedAttackType] = useState('all');
  const [displayedAttacks, setDisplayedAttacks] = useState([]);
  const [attackCounts, setAttackCounts] = useState({
    active: 0,
    monitoring: 0,
    historical: 0,
    all: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    apt: 0,
    general: 0
  });

  // Calculate attack counts for all filters
  const calculateAttackCounts = (attacks) => {
    const counts = {
      active: 0,
      monitoring: 0,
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
      // Status counts - Now correctly handles 3 states
      if (attack.status === 'active') {
        counts.active++;
      } else if (attack.status === 'monitoring') {
        counts.monitoring++;
        counts.historical++; // monitoring counts also as historical for backward compat
      } else if (attack.status === 'historical') {
        counts.historical++;
      } else {
        // Fallback for any other status
        counts.historical++;
      }

      // Severity counts
      if (attack.severity) {
        counts[attack.severity.toLowerCase()]++;
      }

      // Type counts (APT vs General)
      if (attack.threatActor || (attack.techniques && attack.techniques.length > 0) || attack.dataSource === 'OpenCTI') {
        counts.apt++;
      } else {
        counts.general++;
      }
    });

    setAttackCounts(counts);
  };

  // Filter attacks based on selected filters
  const filterAttacks = () => {
    let filtered = [...allAttacks];

    // Filter by status - Now correctly handles 3 states (active, monitoring, historical)
    if (attackStatus !== 'all') {
      if (attackStatus === 'active') {
        filtered = filtered.filter(a => a.status === 'active');
      } else if (attackStatus === 'historical') {
        // Historical includes both 'monitoring' and 'historical' status
        filtered = filtered.filter(a => a.status === 'monitoring' || a.status === 'historical');
      }
    }

    // Filter by severity
    if (selectedSeverity !== 'all') {
      filtered = filtered.filter(a => a.severity?.toLowerCase() === selectedSeverity);
    }

    // Filter by attack type (APT vs General)
    if (selectedAttackType !== 'all') {
      if (selectedAttackType === 'apt') {
        filtered = filtered.filter(a => a.threatActor || (a.techniques && a.techniques.length > 0) || a.dataSource === 'OpenCTI');
      } else if (selectedAttackType === 'general') {
        filtered = filtered.filter(a => !a.threatActor && (!a.techniques || a.techniques.length === 0) && a.dataSource !== 'OpenCTI');
      }
    }

    // Sort by date (newest first)
    filtered.sort((a, b) => {
      const dateA = new Date(a.timestamp || a.startDate);
      const dateB = new Date(b.timestamp || b.startDate);
      return dateB - dateA;
    });

    setDisplayedAttacks(filtered);
  };

  // Calculate counts when attacks change
  useEffect(() => {
    calculateAttackCounts(allAttacks);
  }, [allAttacks]);

  // Filter attacks when filters change
  useEffect(() => {
    filterAttacks();
  }, [allAttacks, attackStatus, selectedSeverity, selectedAttackType]);

  return {
    attackStatus,
    setAttackStatus,
    selectedSeverity,
    setSelectedSeverity,
    selectedAttackType,
    setSelectedAttackType,
    displayedAttacks,
    attackCounts
  };
}
