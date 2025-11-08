'use client';

import React, { memo } from 'react';
import { Globe } from 'lucide-react';

const PROVIDERS = [
  { id: 'auto', label: 'Auto (Recommended)', description: 'Smart fallback: Database → NVD → CIRCL → OpenCTI' },
  { id: 'database', label: 'Local Database', description: 'Imported CVEs stored locally' },
  { id: 'vendor', label: 'Vendor Sources', description: 'Palo Alto, Splunk, Microsoft Exchange' },
  { id: 'nvd', label: 'NVD', description: 'US National Vulnerability Database' },
  { id: 'cve_org', label: 'CVE.org', description: 'Official CVE Services' },
  { id: 'circl', label: 'CIRCL', description: 'Community CVE Feed' },
  { id: 'opencti', label: 'OpenCTI', description: 'Threat Intelligence Platform (requires data import)' }
];

const CVEProviderSelector = memo(({ provider, onProviderChange, dbCveCount, selectedYear, setSelectedYear, onYearChange }) => {
  const providerInfo = PROVIDERS.find((item) => item.id === provider);

  // Generate year options dynamically
  const currentYear = new Date().getFullYear();
  const yearOptions = ['all', currentYear.toString(), (currentYear - 1).toString(), (currentYear - 2).toString(), (currentYear - 3).toString()];

  return (
    <div className="glass p-4 rounded-lg border border-cyber-border">
      <div className="flex flex-col gap-4">
        <div>
          <p className="text-sm font-semibold text-gray-400 flex items-center gap-2">
            <Globe size={16} className="text-cyber-primary" />
            Data Source
          </p>
          <p className="text-xs text-gray-400">
            {providerInfo?.description || 'Select the source to use for CVE intelligence'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {PROVIDERS.map((item) => (
            <button
              key={item.id}
              onClick={() => onProviderChange(item.id)}
              className={`px-4 py-2 rounded-lg text-sm font-semibold transition-all ${
                provider === item.id
                  ? 'bg-cyber-primary text-cyber-bg shadow-lg shadow-cyber-primary/30'
                  : 'bg-cyber-card text-gray-400 border border-cyber-border hover:text-cyber-text'
              }`}
            >
              {item.label}
              {item.id === 'database' && dbCveCount > 0 && (
                <span className="ml-1.5 text-xs opacity-70">({dbCveCount})</span>
              )}
            </button>
          ))}
        </div>

        {/* Year Filter (only for database provider) */}
        {provider === 'database' && (
          <div className="flex items-center gap-3">
            <label className="text-sm text-gray-400">Filter by Year:</label>
            <div className="flex gap-2">
              {yearOptions.map((year) => (
                <button
                  key={year}
                  onClick={() => onYearChange(year)}
                  className={`px-3 py-1 rounded text-sm transition-all ${
                    selectedYear === year
                      ? 'bg-cyber-primary text-cyber-bg font-semibold'
                      : 'bg-cyber-card text-gray-400 hover:text-cyber-text border border-cyber-border'
                  }`}
                >
                  {year === 'all' ? 'All Years' : year}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
});

CVEProviderSelector.displayName = 'CVEProviderSelector';

export default CVEProviderSelector;
