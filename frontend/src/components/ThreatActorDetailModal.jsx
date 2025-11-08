'use client';

import { useState } from 'react';
import PropTypes from 'prop-types';
import {
  X,
  Users,
  Target,
  Globe,
  TrendingUp,
  Shield,
  AlertTriangle,
  ExternalLink,
  Zap,
  Crosshair,
  FileText
} from 'lucide-react';

export default function ThreatActorDetailModal({ actor, onClose }) {
  if (!actor) return null;

  const getSophisticationColor = (level) => {
    const l = (level || '').toLowerCase();
    if (l === 'advanced' || l === 'expert') return 'text-red-400 bg-red-500/10 border-red-500/40';
    if (l === 'intermediate') return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/40';
    if (l === 'minimal' || l === 'novice') return 'text-green-400 bg-green-500/10 border-green-500/40';
    return 'text-gray-400 bg-gray-500/10 border-gray-500/40';
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
      <div className="relative w-full max-w-4xl max-h-[90vh] bg-cyber-bg rounded-xl border border-cyber-border shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="sticky top-0 z-10 flex items-center justify-between p-6 bg-cyber-card border-b border-cyber-border">
          <div className="flex items-center gap-3">
            <div className="w-12 h-12 rounded-full bg-red-500/10 flex items-center justify-center border border-red-500/40">
              <Users className="text-red-400" size={24} />
            </div>
            <div>
              <h2 className="text-xl font-bold text-cyber-text">{actor.name}</h2>
              <p className="text-xs text-gray-400">Threat Actor Profile</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-2 hover:bg-cyber-border rounded-lg transition-colors text-gray-400 hover:text-cyber-text"
          >
            <X size={20} />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 overflow-y-auto max-h-[calc(90vh-100px)] space-y-6">
          {/* Overview Card */}
          <div className="glass p-6 rounded-lg border border-cyber-border">
            <div className="flex flex-wrap items-center gap-2 mb-4">
              <span className="px-3 py-1 bg-red-500/10 text-red-400 rounded-full text-xs font-semibold border border-red-500/40">
                APT GROUP
              </span>
              {actor.sophistication && (
                <span className={`px-3 py-1 rounded-full text-xs font-semibold border ${getSophisticationColor(actor.sophistication)}`}>
                  {actor.sophistication.toUpperCase()} SOPHISTICATION
                </span>
              )}
              {actor.country && (
                <span className="px-3 py-1 bg-cyber-primary/10 text-cyber-primary rounded-full text-xs font-semibold border border-cyber-primary/40 flex items-center gap-1">
                  <Globe size={16} />
                  {actor.country}
                </span>
              )}
            </div>

            <p className="text-gray-300 leading-relaxed">
              {actor.description || 'No description available'}
            </p>
          </div>

          {/* Aliases */}
          {actor.aliases && actor.aliases.length > 0 && (
            <div className="glass p-5 rounded-lg border border-cyber-border">
              <h3 className="text-sm font-semibold text-cyber-text mb-3">Known Aliases</h3>
              <div className="flex flex-wrap gap-2">
                {actor.aliases.map((alias, idx) => (
                  <span
                    key={idx}
                    className="px-3 py-1.5 bg-cyber-card border border-cyber-border rounded text-sm text-gray-300"
                  >
                    {alias}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Motivations & Goals */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {actor.primary_motivation && (
              <div className="glass p-5 rounded-lg border border-cyber-border">
                <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-2 mb-3">
                  <Target size={16} className="text-cyber-primary" />
                  Primary Motivation
                </h3>
                <p className="text-sm text-gray-300">{actor.primary_motivation}</p>
              </div>
            )}

            {actor.secondary_motivations && actor.secondary_motivations.length > 0 && (
              <div className="glass p-5 rounded-lg border border-cyber-border">
                <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-2 mb-3">
                  <Zap size={16} className="text-yellow-400" />
                  Secondary Motivations
                </h3>
                <ul className="text-sm text-gray-300 space-y-1">
                  {actor.secondary_motivations.map((motivation, idx) => (
                    <li key={idx}>• {motivation}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          {/* Goals */}
          {actor.goals && actor.goals.length > 0 && (
            <div className="glass p-5 rounded-lg border border-cyber-border">
              <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-2 mb-3">
                <Crosshair size={16} className="text-red-400" />
                Known Goals & Objectives
              </h3>
              <ul className="text-sm text-gray-300 space-y-2">
                {actor.goals.map((goal, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <span className="text-red-400 mt-1">▸</span>
                    <span>{goal}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Resource Level */}
          {actor.resource_level && (
            <div className="glass p-5 rounded-lg border border-cyber-border">
              <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-2 mb-3">
                <TrendingUp size={16} className="text-green-400" />
                Resource Level
              </h3>
              <div className="flex items-center gap-3">
                <div className="flex-1">
                  <div className="h-3 bg-cyber-card rounded-full overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-green-500 via-yellow-500 to-red-500"
                      style={{
                        width: `${
                          actor.resource_level.toLowerCase() === 'government'
                            ? 100
                            : actor.resource_level.toLowerCase() === 'organization'
                            ? 70
                            : actor.resource_level.toLowerCase() === 'team'
                            ? 50
                            : 30
                        }%`
                      }}
                    />
                  </div>
                </div>
                <span className="text-sm font-semibold text-cyber-primary">
                  {actor.resource_level}
                </span>
              </div>
              <p className="text-xs text-gray-400 mt-2">
                Indicates the level of resources available to this threat actor
              </p>
            </div>
          )}

          {/* Targeted Sectors (if available) */}
          {actor.targeted_sectors && actor.targeted_sectors.length > 0 && (
            <div className="glass p-5 rounded-lg border border-red-500/40 bg-red-500/5">
              <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-2 mb-3">
                <AlertTriangle size={16} className="text-red-400" />
                Targeted Sectors
              </h3>
              <div className="flex flex-wrap gap-2">
                {actor.targeted_sectors.map((sector, idx) => (
                  <span
                    key={idx}
                    className="px-3 py-1.5 bg-red-500/10 border border-red-500/40 text-red-300 rounded text-xs font-semibold"
                  >
                    {sector}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* TTPs - MITRE ATT&CK */}
          {actor.ttps && actor.ttps.length > 0 && (
            <div className="glass p-5 rounded-lg border border-cyber-border">
              <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-2 mb-3">
                <Target size={16} className="text-cyber-primary" />
                Tactics, Techniques & Procedures (TTPs)
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {actor.ttps.map((ttp, idx) => (
                  <a
                    key={idx}
                    href={`https://attack.mitre.org/techniques/${ttp.split(' ')[0]}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="px-3 py-2 bg-black/40 border border-cyber-border rounded text-xs text-cyber-primary hover:border-cyber-primary/60 hover:bg-cyber-primary/5 transition-all flex items-center justify-between"
                  >
                    <span className="font-mono">{ttp}</span>
                    <ExternalLink size={16} />
                  </a>
                ))}
              </div>
            </div>
          )}

          {/* IOCs */}
          {actor.iocs && actor.iocs.length > 0 && (
            <div className="glass p-5 rounded-lg border border-yellow-500/40 bg-yellow-500/5">
              <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-2 mb-3">
                <Shield size={16} className="text-yellow-400" />
                Indicators of Compromise (IOCs)
              </h3>
              <div className="space-y-2 max-h-48 overflow-y-auto pr-2">
                {actor.iocs.map((ioc, idx) => (
                  <div
                    key={idx}
                    className="px-3 py-2 bg-black/40 border border-cyber-border rounded"
                  >
                    <div className="flex items-center justify-between">
                      <code className="text-xs font-mono text-cyber-primary">{ioc.value}</code>
                      <span className="px-2 py-0.5 bg-yellow-500/10 text-yellow-400 rounded text-xs">
                        {ioc.type}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Related Reports */}
          {actor.reports && actor.reports.length > 0 && (
            <div className="glass p-5 rounded-lg border border-cyber-border">
              <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-2 mb-3">
                <FileText size={16} />
                Related Intelligence Reports
              </h3>
              <div className="space-y-2">
                {actor.reports.map((report, idx) => (
                  <a
                    key={idx}
                    href={report.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="block px-3 py-2 bg-black/40 border border-cyber-border rounded hover:border-cyber-primary/60 hover:bg-cyber-primary/5 transition-all"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <span className="text-sm text-cyber-text">{report.title}</span>
                      <ExternalLink size={16} className="text-cyber-primary flex-shrink-0" />
                    </div>
                    {report.date && (
                      <span className="text-xs text-gray-400 mt-1 block">
                        {new Date(report.date).toLocaleDateString()}
                      </span>
                    )}
                  </a>
                ))}
              </div>
            </div>
          )}

          {/* Warning Box */}
          <div className="glass p-4 rounded-lg border border-red-500/40 bg-red-500/5">
            <div className="flex items-start gap-3">
              <AlertTriangle className="text-red-400 flex-shrink-0 mt-0.5" size={20} />
              <div className="text-sm text-gray-300">
                <p className="font-semibold mb-1">Security Advisory</p>
                <p>
                  This threat actor is actively conducting cyber operations. Implement defense-in-depth strategies,
                  monitor for IOCs, and ensure all security patches are applied.
                </p>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

ThreatActorDetailModal.propTypes = {
  actor: PropTypes.shape({
    name: PropTypes.string.isRequired,
    description: PropTypes.string,
    sophistication: PropTypes.string,
    country: PropTypes.string,
    aliases: PropTypes.arrayOf(PropTypes.string),
    primary_motivation: PropTypes.string,
    secondary_motivations: PropTypes.arrayOf(PropTypes.string),
    goals: PropTypes.arrayOf(PropTypes.string),
    resource_level: PropTypes.string,
    targeted_sectors: PropTypes.arrayOf(PropTypes.string),
    ttps: PropTypes.arrayOf(PropTypes.string),
    iocs: PropTypes.arrayOf(
      PropTypes.shape({
        value: PropTypes.string,
        type: PropTypes.string
      })
    ),
    reports: PropTypes.arrayOf(
      PropTypes.shape({
        title: PropTypes.string,
        url: PropTypes.string,
        date: PropTypes.string
      })
    )
  }),
  onClose: PropTypes.func.isRequired
};
