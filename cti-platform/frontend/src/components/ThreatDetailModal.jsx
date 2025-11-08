'use client';

import PropTypes from 'prop-types';
import { X, ExternalLink, Shield, Target, Clock, AlertTriangle, Database, Link as LinkIcon } from 'lucide-react';

/**
 * ThreatDetailModal - Detailed view of a single threat
 *
 * Shows comprehensive threat information:
 * - Basic details (severity, confidence, timestamp)
 * - Attack vectors and techniques
 * - IOCs (IPs, domains, hashes)
 * - Related APT groups
 * - MITRE ATT&CK mapping
 * - Source attribution
 */
export default function ThreatDetailModal({ threat, onClose }) {
  if (!threat) return null;

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'critical': return 'text-red-400 bg-red-500/10 border-red-500/30';
      case 'high': return 'text-orange-400 bg-orange-500/10 border-orange-500/30';
      case 'medium': return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30';
      case 'low': return 'text-blue-400 bg-blue-500/10 border-blue-500/30';
      default: return 'text-gray-400 bg-gray-500/10 border-gray-500/30';
    }
  };

  return (
    <>
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 transition-opacity"
        onClick={onClose}
      />

      {/* Modal */}
      <div className="fixed inset-0 z-50 overflow-y-auto">
        <div className="flex min-h-full items-center justify-center p-4">
          <div
            className="bg-cyber-card border border-cyber-border rounded-lg shadow-2xl w-full max-w-4xl transform transition-all"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Header */}
            <div className="p-6 border-b border-cyber-border bg-cyber-bg/50">
              <div className="flex items-start justify-between gap-4">
                <div className="flex-1">
                  <div className="flex items-center gap-3 mb-2">
                    <div className={`p-2 rounded-lg border ${getSeverityColor(threat.severity)}`}>
                      <AlertTriangle className="w-5 h-5" />
                    </div>
                    <div>
                      <h2 className="text-xl font-bold text-cyber-text">
                        {threat.name || 'Threat Activity Detected'}
                      </h2>
                      <p className="text-sm text-gray-400 mt-0.5">
                        ID: {threat.id || threat.attackId}
                      </p>
                    </div>
                  </div>

                  {/* Quick Stats */}
                  <div className="flex items-center gap-4 mt-4">
                    <div className={`px-3 py-1 rounded-full border font-semibold text-sm ${getSeverityColor(threat.severity)}`}>
                      {threat.severity?.toUpperCase() || 'UNKNOWN'} SEVERITY
                    </div>
                    {threat.confidence && (
                      <div className="px-3 py-1 rounded-full border border-cyan-500/30 bg-cyan-500/10 text-cyan-400 font-semibold text-sm">
                        {threat.confidence}% CONFIDENCE
                      </div>
                    )}
                    <div className="flex items-center gap-2 text-sm text-gray-400">
                      <Clock className="w-4 h-4" />
                      {new Date(threat.timestamp || threat.created).toLocaleString()}
                    </div>
                  </div>
                </div>

                <button
                  onClick={onClose}
                  className="p-2 hover:bg-cyber-border rounded-lg transition-colors text-gray-400 hover:text-cyber-text"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>
            </div>

            {/* Content */}
            <div className="p-6 space-y-6 max-h-[calc(100vh-300px)] overflow-y-auto">
              {/* Description */}
              {threat.description && (
                <div>
                  <h3 className="text-sm font-semibold text-gray-400 uppercase mb-2">
                    Description
                  </h3>
                  <p className="text-cyber-text leading-relaxed">
                    {threat.description}
                  </p>
                </div>
              )}

              {/* Attack Details Grid */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {/* Attack Type */}
                {threat.attackType && (
                  <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
                    <div className="flex items-center gap-2 mb-2">
                      <Target className="w-4 h-4 text-cyber-primary" />
                      <span className="text-sm font-semibold text-gray-400 uppercase">
                        Attack Type
                      </span>
                    </div>
                    <p className="text-cyber-text font-medium">
                      {threat.attackType}
                    </p>
                  </div>
                )}

                {/* Source */}
                {threat.source && (
                  <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
                    <div className="flex items-center gap-2 mb-2">
                      <Database className="w-4 h-4 text-cyber-primary" />
                      <span className="text-sm font-semibold text-gray-400 uppercase">
                        Data Source
                      </span>
                    </div>
                    <p className="text-cyber-text font-medium">
                      {threat.source}
                    </p>
                  </div>
                )}

                {/* Source Country */}
                {threat.sourceCountry && (
                  <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
                    <div className="flex items-center gap-2 mb-2">
                      <span className="text-sm font-semibold text-gray-400 uppercase">
                        Source Country
                      </span>
                    </div>
                    <p className="text-cyber-text font-medium">
                      {threat.sourceCountry}
                    </p>
                  </div>
                )}

                {/* Destination Country */}
                {(threat.destinationCountry || threat.targetCountry) && (
                  <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
                    <div className="flex items-center gap-2 mb-2">
                      <span className="text-sm font-semibold text-gray-400 uppercase">
                        Target Country
                      </span>
                    </div>
                    <p className="text-cyber-text font-medium">
                      {threat.destinationCountry || threat.targetCountry}
                    </p>
                  </div>
                )}
              </div>

              {/* MITRE ATT&CK */}
              {threat.mitreTechnique && (
                <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
                  <h3 className="text-sm font-semibold text-gray-400 uppercase mb-3 flex items-center gap-2">
                    <Shield className="w-4 h-4 text-cyber-primary" />
                    MITRE ATT&CK Technique
                  </h3>
                  <div className="flex items-start gap-3">
                    <div className="px-3 py-1.5 bg-cyber-primary/20 border border-cyber-primary/30 rounded text-cyber-primary font-mono text-sm">
                      {threat.mitreTechnique}
                    </div>
                    <p className="text-cyber-text flex-1">
                      {threat.mitreDescription || 'Advanced persistent threat technique'}
                    </p>
                  </div>
                </div>
              )}

              {/* IOCs */}
              {(threat.sourceIP || threat.destinationIP || threat.domain) && (
                <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
                  <h3 className="text-sm font-semibold text-gray-400 uppercase mb-3 flex items-center gap-2">
                    <LinkIcon className="w-4 h-4 text-cyber-primary" />
                    Indicators of Compromise (IOCs)
                  </h3>
                  <div className="space-y-2">
                    {threat.sourceIP && (
                      <div className="flex items-center justify-between p-2 bg-cyber-card rounded">
                        <span className="text-xs text-gray-400">Source IP</span>
                        <code className="text-sm font-mono text-cyan-400">{threat.sourceIP}</code>
                      </div>
                    )}
                    {threat.destinationIP && (
                      <div className="flex items-center justify-between p-2 bg-cyber-card rounded">
                        <span className="text-xs text-gray-400">Destination IP</span>
                        <code className="text-sm font-mono text-cyan-400">{threat.destinationIP}</code>
                      </div>
                    )}
                    {threat.domain && (
                      <div className="flex items-center justify-between p-2 bg-cyber-card rounded">
                        <span className="text-xs text-gray-400">Domain</span>
                        <code className="text-sm font-mono text-cyan-400">{threat.domain}</code>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* Additional Sources */}
              {threat.sources && threat.sources.length > 0 && (
                <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
                  <h3 className="text-sm font-semibold text-gray-400 uppercase mb-3">
                    Intelligence Sources ({threat.sources.length})
                  </h3>
                  <div className="space-y-2">
                    {threat.sources.map((source, index) => (
                      <div
                        key={index}
                        className="flex items-center justify-between p-3 bg-cyber-card rounded hover:bg-cyber-border transition-colors"
                      >
                        <div className="flex-1">
                          <p className="font-medium text-cyber-text">{source.name}</p>
                          {source.type && (
                            <p className="text-xs text-gray-400 mt-0.5">{source.type}</p>
                          )}
                        </div>
                        {source.confidence && (
                          <div className="px-2 py-1 bg-cyber-primary/20 text-cyber-primary rounded text-xs font-semibold">
                            {source.confidence}% confidence
                          </div>
                        )}
                        {source.url && (
                          <a
                            href={source.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="ml-3 p-1.5 hover:bg-cyber-primary/20 rounded transition-colors text-cyber-primary"
                            title="View source"
                          >
                            <ExternalLink className="w-4 h-4" />
                          </a>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Adversary Information */}
              {threat.adversary && (
                <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-4">
                  <h3 className="text-sm font-semibold text-red-400 uppercase mb-2">
                    Threat Actor
                  </h3>
                  <p className="text-cyber-text font-medium text-lg">
                    {threat.adversary}
                  </p>
                  {threat.malwareFamilies && threat.malwareFamilies.length > 0 && (
                    <div className="mt-3 flex flex-wrap gap-2">
                      {threat.malwareFamilies.map((malware, index) => (
                        <span
                          key={index}
                          className="px-2 py-1 bg-red-500/20 text-red-400 rounded text-xs font-semibold"
                        >
                          {malware}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Footer */}
            <div className="p-6 border-t border-cyber-border bg-cyber-bg/50">
              <div className="flex items-center justify-between">
                <div className="text-sm text-gray-400">
                  <p>Last updated: {new Date(threat.timestamp || threat.modified || threat.created).toLocaleString()}</p>
                </div>
                <button
                  onClick={onClose}
                  className="px-4 py-2 bg-cyber-primary text-cyber-bg rounded-lg font-medium hover:bg-cyber-primary/90 transition-colors"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}

ThreatDetailModal.propTypes = {
  threat: PropTypes.shape({
    title: PropTypes.string,
    severity: PropTypes.string,
    confidence: PropTypes.number,
    timestamp: PropTypes.string,
    description: PropTypes.string,
    indicators: PropTypes.object,
    attackVectors: PropTypes.array,
    relatedAPT: PropTypes.array,
    mitreAttack: PropTypes.array,
    source: PropTypes.string
  }),
  onClose: PropTypes.func.isRequired
};
