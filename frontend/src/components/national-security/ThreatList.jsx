'use client';

import React, { memo } from 'react';
import PropTypes from 'prop-types';
import {
  Shield, Globe, Building2, Clock, Bug, FileWarning, AlertTriangle,
  ExternalLink, Database, Map, List
} from 'lucide-react';
import ThreatMap from '../ThreatMap';
import { SEVERITY_COLORS } from './constants';

/**
 * Source Badge Component
 * Displays a linked badge for threat intelligence sources
 */
const SourceBadge = memo(({ source, compact = false }) => {
  if (!source || !source.url) return null;

  return (
    <a
      href={source.url}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex items-center gap-1 px-2 py-0.5 bg-cyber-border hover:bg-cyber-primary/20 rounded text-xs text-cyber-primary transition-colors group"
      title={`${source.name} - Click to view source`}
    >
      <ExternalLink size={12} className="group-hover:scale-110 transition-transform" />
      {!compact && <span className="text-[10px]">{source.name}</span>}
      {source.confidence && <span className="opacity-60 text-[10px]">({source.confidence}%)</span>}
    </a>
  );
});

SourceBadge.displayName = 'SourceBadge';

SourceBadge.propTypes = {
  source: PropTypes.shape({
    url: PropTypes.string,
    name: PropTypes.string,
    confidence: PropTypes.number
  }),
  compact: PropTypes.bool
};

/**
 * Attack Card Component
 * Displays individual attack/threat information
 */
const AttackCard = memo(({ attack, onClick, isAPT = false }) => {
  const severityClass = SEVERITY_COLORS[attack.severity] || SEVERITY_COLORS.medium;
  const severityIcon = attack.severity === 'critical' ? '🔴' :
                       attack.severity === 'high' ? '🟠' :
                       attack.severity === 'medium' ? '🟡' : '🟢';

  // Get attack type display name
  const attackTypeDisplay = {
    'apt_campaign': 'APT Campaign',
    'ddos': 'DDoS Attack',
    'ransomware': 'Ransomware',
    'phishing': 'Phishing',
    'malware': 'Malware',
    'intrusion': 'Intrusion',
    'vulnerability_exploitation': 'Vulnerability Exploit',
    'reconnaissance': 'Reconnaissance'
  }[attack.attackType] || attack.attackType;

  // ITALIAN FLAG LED based on severity
  const getSeverityLED = () => {
    if (attack.severity === 'critical') return 'bg-red-600';
    if (attack.severity === 'high') return 'bg-white';
    if (attack.severity === 'medium') return 'bg-green-500';
    return 'bg-green-600';
  };

  // Extract OpenCTI URL from campaign data
  const openctiUrl = attack.openctiUrl || attack.sources?.find(s =>
    s.name?.toLowerCase().includes('opencti') || s.url?.includes('/dashboard/')
  )?.url;

  return (
    <div
      className={`border-l-4 ${severityClass} bg-cyber-card border border-cyber-border rounded-lg p-3 cursor-pointer hover:border-cyber-primary/50 transition-all`}
      onClick={() => onClick(attack)}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex-1">
          {/* Header with severity LED and name */}
          <div className="flex items-center gap-2 mb-1.5">
            {/* ITALIAN FLAG LED */}
            <div className={`w-1.5 h-4 rounded-sm ${getSeverityLED()} ${attack.severity === 'critical' ? 'animate-pulse' : ''} shadow-[0_0_6px_currentColor]`} />
            <span className="text-sm">{severityIcon}</span>
            <h3 className="font-semibold text-cyber-text text-sm">
              {attack.name || attack.mitreTechnique || attack.attackId || 'Unknown Attack'}
            </h3>
            {isAPT && attack.threatActor && (
              <span className="text-[10px] px-1.5 py-0.5 bg-purple-500/20 text-purple-400 rounded">
                {attack.threatActor}
              </span>
            )}
          </div>

          {/* Attack metadata */}
          <div className="flex items-center gap-3 text-xs text-gray-400 mb-2 flex-wrap">
            {/* Country Target */}
            <span className="flex items-center gap-1">
              <Globe size={12} />
              <span className="text-[11px]">{attack.targetCountry || attack.destinationCountry || 'Multiple'}</span>
            </span>

            {/* Organization Target */}
            {attack.targetEntity && (
              <span className="flex items-center gap-1">
                <Building2 size={12} />
                <span className="text-[11px]">{attack.targetEntity}</span>
              </span>
            )}

            {/* Attack Type */}
            <span className="flex items-center gap-1">
              <Bug size={12} />
              <span className="text-[11px]">{attackTypeDisplay}</span>
            </span>

            {/* Date */}
            <span className="flex items-center gap-1">
              <Clock size={12} />
              <span className="text-[11px]">{new Date(attack.timestamp || attack.startDate).toLocaleDateString()}</span>
            </span>
          </div>

          {/* Description */}
          <p className="text-xs text-gray-300 mb-2 line-clamp-2">
            {attack.description}
          </p>

          {/* OpenCTI Link */}
          {openctiUrl && (
            <div className="mb-2">
              <a
                href={openctiUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-gradient-to-r from-cyan-600/20 to-blue-600/20 hover:from-cyan-600/30 hover:to-blue-600/30 border border-cyan-500/40 hover:border-cyan-400/60 rounded-lg text-cyan-400 hover:text-cyan-300 transition-all text-xs font-semibold group shadow-sm hover:shadow-cyan-500/20"
                onClick={(e) => e.stopPropagation()}
                title="View detailed threat intelligence in OpenCTI"
              >
                <Database size={14} className="group-hover:scale-110 transition-transform" />
                <span>View in OpenCTI</span>
                <ExternalLink size={12} className="group-hover:translate-x-0.5 group-hover:-translate-y-0.5 transition-transform" />
              </a>
            </div>
          )}

          {/* Source Links */}
          {attack.sources && attack.sources.length > 0 && (
            <div className="flex flex-col gap-1 mb-2">
              <div className="flex items-center gap-1.5">
                <ExternalLink size={10} className="text-cyber-primary" />
                <span className="text-[10px] text-gray-400 font-semibold">Additional Sources:</span>
                <span className="text-[9px] text-green-400 bg-green-500/10 px-1.5 py-0.5 rounded">
                  {attack.sources.length} source{attack.sources.length > 1 ? 's' : ''}
                </span>
              </div>
              <div className="flex items-center gap-1.5 flex-wrap">
                {attack.sources.slice(0, 4).map((source, idx) => (
                  <SourceBadge key={idx} source={source} />
                ))}
                {attack.sources.length > 4 && (
                  <span className="text-[10px] text-gray-400">
                    +{attack.sources.length - 4} more
                  </span>
                )}
              </div>
            </div>
          )}

          {/* CVE/Vulnerabilities Section */}
          {attack.vulnerabilities && attack.vulnerabilities.length > 0 && (
            <div className="flex flex-col gap-1 mb-2">
              <div className="flex items-center gap-1.5">
                <AlertTriangle size={10} className="text-orange-400" />
                <span className="text-[10px] text-gray-400 font-semibold">Exploited CVEs:</span>
                <span className="text-[9px] text-orange-400 bg-orange-500/10 px-1.5 py-0.5 rounded">
                  {attack.vulnerabilities.length} CVE{attack.vulnerabilities.length > 1 ? 's' : ''}
                </span>
              </div>
              <div className="flex items-center gap-1.5 flex-wrap">
                {attack.vulnerabilities.slice(0, 5).map((vuln, idx) => (
                  <div key={idx} className="flex items-center gap-1">
                    <a
                      href={vuln.nist_url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-0.5 px-2 py-0.5 bg-orange-500/10 hover:bg-orange-500/20 border border-orange-500/30 hover:border-orange-500/50 rounded text-[10px] text-orange-400 hover:text-orange-300 transition-colors font-mono"
                      onClick={(e) => e.stopPropagation()}
                      title={`View ${vuln.cve_id} on NIST NVD`}
                    >
                      <FileWarning size={10} />
                      <span>{vuln.cve_id}</span>
                    </a>
                    <div className="flex items-center gap-0.5">
                      <a
                        href={vuln.nist_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="px-1.5 py-0.5 bg-blue-500/10 hover:bg-blue-500/20 border border-blue-500/30 rounded text-[9px] text-blue-400 hover:text-blue-300 transition-colors"
                        onClick={(e) => e.stopPropagation()}
                        title={`View ${vuln.cve_id} on NIST NVD`}
                      >
                        NIST
                      </a>
                      <a
                        href={vuln.mitre_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="px-1.5 py-0.5 bg-purple-500/10 hover:bg-purple-500/20 border border-purple-500/30 rounded text-[9px] text-purple-400 hover:text-purple-300 transition-colors"
                        onClick={(e) => e.stopPropagation()}
                        title={`View ${vuln.cve_id} on MITRE CVE`}
                      >
                        MITRE
                      </a>
                      <a
                        href={vuln.cve_org_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="px-1.5 py-0.5 bg-green-500/10 hover:bg-green-500/20 border border-green-500/30 rounded text-[9px] text-green-400 hover:text-green-300 transition-colors"
                        onClick={(e) => e.stopPropagation()}
                        title={`View ${vuln.cve_id} on CVE.org Official Record`}
                      >
                        CVE.org
                      </a>
                    </div>
                  </div>
                ))}
                {attack.vulnerabilities.length > 5 && (
                  <span className="text-[10px] text-gray-400">
                    +{attack.vulnerabilities.length - 5} more
                  </span>
                )}
              </div>
            </div>
          )}

          {/* Techniques for APT */}
          {isAPT && attack.techniques && attack.techniques.length > 0 && (
            <div className="flex items-center gap-1.5 flex-wrap">
              {attack.techniques.slice(0, 3).map((technique, idx) => (
                <a
                  key={idx}
                  href={`https://attack.mitre.org/techniques/${technique.replace('.', '/')}/`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="px-1.5 py-0.5 bg-cyber-border rounded text-[10px] font-mono text-cyber-primary hover:bg-cyber-primary/20 transition-colors"
                  onClick={(e) => e.stopPropagation()}
                >
                  {technique}
                </a>
              ))}
              {attack.techniques.length > 3 && (
                <span className="text-[10px] text-gray-400">
                  +{attack.techniques.length - 3} more
                </span>
              )}
            </div>
          )}

          {/* Indicators for general attacks */}
          {!isAPT && attack.indicators && (
            <div className="text-[10px] text-gray-400">
              {attack.indicators.length || attack.indicators} indicators detected
            </div>
          )}
        </div>

        {/* Right side: Status and confidence */}
        <div className="text-right">
          <div className={`px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase mb-1.5 ${
            attack.status === 'active' ? 'bg-red-500/20 text-red-400' :
            attack.status === 'monitoring' ? 'bg-yellow-500/20 text-yellow-400' :
            'bg-gray-500/20 text-gray-400'
          }`}>
            {attack.status}
          </div>
          <div className="text-[10px] text-gray-400">
            {attack.confidence}% confidence
          </div>
        </div>
      </div>
    </div>
  );
});

AttackCard.displayName = 'AttackCard';

AttackCard.propTypes = {
  attack: PropTypes.object.isRequired,
  onClick: PropTypes.func.isRequired,
  isAPT: PropTypes.bool
};

/**
 * Main Threat List Component
 * Displays threats in list or map view
 */
const ThreatList = memo(({
  displayedAttacks,
  selectedAttackType,
  viewMode,
  setViewMode,
  onAttackClick
}) => {
  return (
    <div className="lg:col-span-2 space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-bold text-cyber-text">
          {selectedAttackType === 'apt' ? 'APT Campaigns' :
           selectedAttackType === 'general' ? 'General Cyber Attacks' :
           'All Cyber Attacks'}
        </h2>

        <div className="flex items-center gap-2">
          <span className="text-xs text-gray-400">
            {displayedAttacks.length} {displayedAttacks.length === 1 ? 'attack' : 'attacks'}
          </span>

          {/* View Mode Toggle */}
          <div className="flex items-center gap-0.5 bg-cyber-card border border-cyber-border rounded-lg p-0.5">
            <button
              onClick={() => setViewMode('list')}
              className={`px-2 py-1 rounded flex items-center gap-1.5 text-xs transition-all ${
                viewMode === 'list'
                  ? 'bg-cyber-primary text-cyber-bg font-semibold'
                  : 'text-gray-400 hover:text-cyber-text'
              }`}
              title="List View"
            >
              <List size={12} />
              <span className="hidden sm:inline text-[10px]">List</span>
            </button>
            <button
              onClick={() => setViewMode('map')}
              className={`px-2 py-1 rounded flex items-center gap-1.5 text-xs transition-all ${
                viewMode === 'map'
                  ? 'bg-purple-500 text-white font-semibold'
                  : 'text-gray-400 hover:text-cyber-text'
              }`}
              title="Map View"
            >
              <Map size={12} />
              <span className="hidden sm:inline text-[10px]">Map</span>
            </button>
          </div>
        </div>
      </div>

      {/* List View */}
      {viewMode === 'list' && (
        <div className="space-y-2 max-h-[600px] overflow-y-auto scrollbar-thin scrollbar-thumb-cyber-border scrollbar-track-transparent">
          {displayedAttacks.length > 0 ? (
            displayedAttacks.map(attack => (
              <AttackCard
                key={attack.id}
                attack={attack}
                onClick={onAttackClick}
                isAPT={attack.threatActor && attack.techniques}
              />
            ))
          ) : (
            <div className="bg-cyber-card border border-cyber-border rounded-lg p-8 text-center">
              <Shield className="mx-auto mb-3 text-gray-300" size={40} />
              <p className="text-gray-400 text-sm">
                No attacks found matching your filters
              </p>
              <p className="text-xs text-gray-400 mt-1.5">
                Try adjusting the severity, attack type, or status filters
              </p>
            </div>
          )}
        </div>
      )}

      {/* Map View */}
      {viewMode === 'map' && (
        <div>
          <ThreatMap
            threats={displayedAttacks}
            showVectors={true}
          />

          {/* Map instructions */}
          <div className="mt-3 p-2 bg-purple-500/10 border border-purple-500/30 rounded-lg">
            <div className="flex items-start gap-2">
              <Map className="text-purple-400 flex-shrink-0 mt-0.5" size={14} />
              <div className="text-xs text-gray-400">
                <p className="font-semibold text-purple-400 mb-0.5 text-[11px]">Interactive Threat Map</p>
                <ul className="space-y-0.5 text-[10px]">
                  <li>• Click on threat markers to view detailed information</li>
                  <li>• Dashed lines show attack vectors from source to target</li>
                  <li>• Colors indicate severity: Red (Critical), Orange (High), Yellow (Medium), Green (Low)</li>
                  <li>• Pulsing markers indicate critical threats requiring immediate attention</li>
                </ul>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
});

ThreatList.displayName = 'ThreatList';

ThreatList.propTypes = {
  displayedAttacks: PropTypes.array.isRequired,
  selectedAttackType: PropTypes.string.isRequired,
  viewMode: PropTypes.string.isRequired,
  setViewMode: PropTypes.func.isRequired,
  onAttackClick: PropTypes.func.isRequired
};

export default ThreatList;
