'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import {
  Network,
  Target,
  ShieldAlert,
  Globe,
  Layers,
  AlertTriangle,
  ListChecks,
  Link2,
  Filter,
  Factory
} from 'lucide-react';
import { getThreatGraph } from '../services/api';
// import ThreatIntelGraph3D from './ThreatIntelGraph3D'; // Temporarily disabled

const severityStyles = {
  critical: 'text-red-400 border-red-500/60 bg-red-500/10',
  high: 'text-orange-300 border-orange-500/60 bg-orange-500/10',
  medium: 'text-yellow-300 border-yellow-500/60 bg-yellow-500/10',
  low: 'text-green-300 border-green-500/60 bg-green-500/10'
};

export default function IntelligenceGraphTab() {
  const [graph, setGraph] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    const load = async () => {
      try {
        setLoading(true);
        setError(null);
        const response = await getThreatGraph();
        if (response.success) {
          setGraph(response.data);
        } else {
          setError(response.error || 'Failed to load threat intelligence graph');
        }
      } catch (err) {
        setError(err.message || 'Failed to load threat intelligence graph');
      } finally {
        setLoading(false);
      }
    };

    load();
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyber-primary"></div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="glass p-6 rounded-lg border border-red-500/40 bg-red-500/5">
        <div className="flex items-center gap-3 text-red-400">
          <AlertTriangle size={20} />
          <span>{error}</span>
        </div>
      </div>
    );
  }

  if (!graph) return null;

  const { summary, nodes, relationships, recommendations } = graph;
  const topTechnique = summary.topTechniques?.[0];
  const topHotspot = summary.hotspots?.[0];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-3xl font-bold text-cyber-text">Threat Intelligence Graph</h2>
        <p className="text-gray-400 mt-1">
          Correlate actors, techniques, vulnerabilities, and regions to accelerate SOC decisions
        </p>
      </div>

      {/* Interactive Graph */}
      {/* <ThreatIntelGraph3D graph={graph} /> */}
      <div className="glass rounded-lg border border-cyber-border p-8 text-center">
        <p className="text-gray-400">Interactive threat graph temporarily disabled</p>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <SummaryCard
          icon={Network}
          title="Total Scans"
          value={summary.totalScans}
          subtitle="Last 100 IOC checks"
        />
        <SummaryCard
          icon={ShieldAlert}
          title="Malicious Detections"
          value={summary.maliciousScans}
          subtitle="Requires SOC triage"
        />
        <SummaryCard
          icon={Target}
          title="Top Technique"
          value={topTechnique ? topTechnique.id : 'N/A'}
          subtitle={topTechnique ? topTechnique.name : 'No data'}
        />
      <SummaryCard
        icon={Globe}
        title="Primary Hotspot"
        value={topHotspot ? topHotspot.name : 'Global'}
        subtitle={topHotspot ? `${topHotspot.count} sightings` : 'No geography detected'}
      />
    </div>

    {/* Legend */}
    <div className="glass p-4 rounded-lg border border-cyber-border text-xs text-gray-400 space-y-2">
      <p className="text-sm font-semibold text-cyber-text">Come leggere il grafo</p>
      <ul className="space-y-1 list-disc list-inside">
        <li><span className="text-gray-300">Hotspot geografi</span> evidenziano dove gli indicatori sono più ricorrenti.</li>
        <li><span className="text-gray-300">Actor → Technique</span> mostra le tecniche MITRE ATT&amp;CK più plausibili da presidiare.</li>
        <li><span className="text-gray-300">Malware → Technique</span> collega le famiglie note ai vettori di compromissione.</li>
        <li><span className="text-gray-300">Recommended actions</span> suggerisce le prossime mosse per SOC e Incident Response.</li>
      </ul>
    </div>

    {/* Threat Landscape */}
      <div className="glass p-6 rounded-lg border border-cyber-border">
        <div className="flex items-center gap-3 mb-4">
          <Layers className="text-cyber-primary" size={20} />
          <h3 className="text-lg font-semibold text-cyber-text">Active Threat Landscape</h3>
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <SectionCard title="Hotspot Regions">
            {summary.hotspots?.length ? (
              <ul className="space-y-3">
                {summary.hotspots.map((region, idx) => {
                  const riskKey = typeof region?.risk === 'string' ? region.risk.toLowerCase() : 'unknown';
                  const riskLabel = typeof region?.risk === 'string' ? region.risk.toUpperCase() : 'UNKNOWN';
                  return (
                    <li key={idx} className="flex items-center justify-between text-sm">
                      <span className="text-cyber-text font-medium">{region?.name || region?.code || 'Unknown'}</span>
                      <span className={`px-2 py-0.5 border rounded-full text-xs ${severityStyles[riskKey] || ''}`}>
                        {riskLabel}
                      </span>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <EmptyState message="No geographic telemetry yet." />
            )}
          </SectionCard>

          <SectionCard title="High-Risk Techniques">
            {summary.topTechniques?.length ? (
              <ul className="space-y-3">
                {summary.topTechniques.map((tech, idx) => {
                  const severityKey = typeof tech?.severity === 'string' ? tech.severity.toLowerCase() : 'unknown';
                  const severityLabel = typeof tech?.severity === 'string' ? tech.severity.toUpperCase() : 'UNKNOWN';
                  return (
                    <li key={idx} className="text-sm">
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-cyber-primary">{tech?.id || 'N/A'}</span>
                        <span className={`px-2 py-0.5 border rounded-full text-xs ${severityStyles[severityKey] || ''}`}>
                          {severityLabel}
                        </span>
                      </div>
                      <p className="text-gray-400 mt-1">{tech?.name || 'Unknown technique'}</p>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <EmptyState message="No MITRE techniques detected yet." />
            )}
          </SectionCard>

          <SectionCard title="Repeated Indicators">
            {summary.topIOCs?.length ? (
              <ul className="space-y-3">
                {summary.topIOCs.map((ioc, idx) => (
                  <li key={idx} className="flex items-center justify-between text-sm">
                    <span className="text-cyber-text break-all font-mono">{ioc.value}</span>
                    <span className="px-2 py-0.5 bg-cyber-card rounded-full text-xs text-gray-400">
                      {ioc.count} hits
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <EmptyState message="No repeated malicious IOCs yet." />
            )}
          </SectionCard>
        </div>
      </div>

      {/* Relationships */}
      <div className="glass p-6 rounded-lg border border-cyber-border">
        <div className="flex items-center gap-3 mb-4">
          <Link2 className="text-cyber-primary" size={20} />
          <h3 className="text-lg font-semibold text-cyber-text">Actor & Technique Relationships</h3>
        </div>
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          <div>
            <h4 className="text-sm font-semibold text-gray-400 mb-3">Threat Actors Targets</h4>
            <div className="space-y-3 max-h-[320px] overflow-y-auto pr-2">
              {nodes.actors.map(actor => (
                <div key={actor.id} className="p-4 bg-cyber-card rounded-lg border border-cyber-border">
                  <div className="flex items-center justify-between mb-2">
                    <p className="text-cyber-text font-semibold">{actor.name}</p>
                    <span className="text-xs text-gray-400">{actor.sophistication?.toUpperCase()}</span>
                  </div>
                  <p className="text-xs text-gray-400 mb-2">Motivation: {actor.motivation}</p>
                  <div className="text-xs text-gray-400 mb-2">Target Regions:
                    <span className="ml-2 text-gray-300">{actor.targetRegions.join(', ')}</span>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {actor.primaryTechniques.map(tech => (
                      <span key={tech} className="px-2 py-1 bg-cyber-primary/10 text-cyber-primary rounded text-xs font-mono">
                        {tech}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div>
            <h4 className="text-sm font-semibold text-gray-400 mb-3">Malware & MITRE Coverage</h4>
            <div className="space-y-3 max-h-[320px] overflow-y-auto pr-2">
              {nodes.malware.map(mal => (
                <div key={mal.id} className="p-4 bg-cyber-card rounded-lg border border-cyber-border">
                  <div className="flex items-center justify-between mb-2">
                    <p className="text-cyber-text font-semibold">{mal.name}</p>
                    <span className="text-xs text-gray-400">{(mal.types || []).join(', ') || 'Malware'}</span>
                  </div>
                  {mal.capabilities && mal.capabilities.length > 0 && (
                    <p className="text-xs text-gray-400 mb-2">
                      Capabilities: <span className="text-gray-300">{mal.capabilities.join(', ')}</span>
                    </p>
                  )}
                  <div className="flex flex-wrap gap-2">
                    {mal.associatedTechniques.length ? mal.associatedTechniques.map(tech => (
                      <span key={tech} className="px-2 py-1 bg-cyber-border rounded text-xs font-mono text-gray-300">
                        {tech}
                      </span>
                    )) : (
                      <span className="text-xs text-gray-400">No mapped techniques</span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Technique Deep Dive */}
      <div className="glass p-6 rounded-lg border border-cyber-border">
        <div className="flex items-center gap-3 mb-4">
          <Target className="text-cyber-primary" size={20} />
          <h3 className="text-lg font-semibold text-cyber-text">Technique Coverage</h3>
        </div>
        <div className="space-y-4 max-h-[420px] overflow-y-auto pr-2">
          {nodes.techniques.map(tech => {
            const severityKey = typeof tech?.severity === 'string' ? tech.severity.toLowerCase() : 'unknown';
            const severityLabel = typeof tech?.severity === 'string' ? tech.severity.toUpperCase() : 'UNKNOWN';
            const relatedCves = Array.isArray(tech?.cves) ? tech.cves : [];
            const relatedProducts = Array.isArray(tech?.relatedProducts) ? tech.relatedProducts : [];
            return (
              <div key={tech?.id || `tech-${severityKey}`} className="p-4 bg-cyber-card rounded-lg border border-cyber-border">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-cyber-primary font-mono text-sm">{tech?.id || 'N/A'}</p>
                    <p className="text-cyber-text font-semibold">{tech?.name || 'Unknown technique'}</p>
                  </div>
                  <span className={`px-3 py-1 border rounded-full text-xs ${severityStyles[severityKey] || ''}`}>
                    {severityLabel}
                  </span>
                </div>
                {tech?.description && (
                  <p className="text-xs text-gray-400 mt-2">{tech.description}</p>
                )}
                {relatedCves.length > 0 && (
                  <div className="mt-3 text-xs text-gray-400">
                    <span className="text-gray-400">Related CVEs:</span>
                    <span className="ml-2 text-gray-300 font-mono">{relatedCves.join(', ')}</span>
                  </div>
                )}
                {relatedProducts.length > 0 && (
                  <div className="mt-3 text-xs text-gray-400">
                    <span className="text-gray-400">Key Products:</span>
                    <span className="ml-2 text-gray-300">{relatedProducts.slice(0, 5).join(', ')}</span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Recommendations */}
      <div className="glass p-6 rounded-lg border border-cyber-border">
        <div className="flex items-center gap-3 mb-4">
          <ListChecks className="text-cyber-primary" size={20} />
          <h3 className="text-lg font-semibold text-cyber-text">Recommended Next Actions</h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {recommendations.map((rec, idx) => (
            <div key={idx} className="p-4 bg-cyber-card rounded-lg border border-cyber-border">
              <p className="text-cyber-text font-semibold mb-2">{rec.title}</p>
              <ul className="text-xs text-gray-400 space-y-1">
                {rec.actions.map((action, actionIdx) => (
                  <li key={actionIdx}>• {action}</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function SummaryCard({ icon: Icon, title, value, subtitle }) {
  return (
    <div className="glass p-5 rounded-lg border border-cyber-border">
      <div className="flex items-center gap-3">
        <div className="w-10 h-10 rounded-full bg-cyber-primary/10 flex items-center justify-center">
          <Icon className="text-cyber-primary" size={20} />
        </div>
        <div>
          <p className="text-sm text-gray-400">{title}</p>
          <p className="text-2xl font-bold text-cyber-text">{value ?? 'N/A'}</p>
          <p className="text-xs text-gray-400 mt-1">{subtitle}</p>
        </div>
      </div>
    </div>
  );
}

function SectionCard({ title, children }) {
  return (
    <div className="p-4 bg-cyber-card rounded-lg border border-cyber-border h-full">
      <h4 className="text-sm font-semibold text-gray-400 mb-3">{title}</h4>
      {children}
    </div>
  );
}

function EmptyState({ message }) {
  return (
    <div className="text-xs text-gray-400 italic">{message}</div>
  );
}

// IntelligenceGraphTab doesn't receive any props - it's a standalone component

EmptyState.propTypes = {
  message: PropTypes.string.isRequired
};
