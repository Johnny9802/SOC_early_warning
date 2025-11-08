'use client';

import { useState } from 'react';
import PropTypes from 'prop-types';
import {
  Shield, AlertTriangle, Users, Bug, TrendingUp, Clock,
  CheckCircle, XCircle, ExternalLink, Calendar, Target,
  Activity, Zap, Globe
} from 'lucide-react';

/**
 * Enhanced Cross-Reference Panel
 * Shows APT groups, malware, risk assessment, timeline
 */
export default function EnhancedCrossReferencePanel({ result, onClose }) {
  const [activeTab, setActiveTab] = useState('overview');

  if (!result) return null;

  const { inKEV, found, kevData, databaseEntry, threatIntelligence, riskAssessment, timeline, recommendations } = result;

  // Risk color helper
  const getRiskColor = (level) => {
    switch (level) {
      case 'CRITICAL': return 'text-red-400 bg-red-500/10 border-red-500/40';
      case 'HIGH': return 'text-orange-400 bg-orange-500/10 border-orange-500/40';
      case 'MEDIUM': return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/40';
      case 'LOW': return 'text-blue-400 bg-blue-500/10 border-blue-500/40';
      default: return 'text-gray-400 bg-gray-500/10 border-gray-500/40';
    }
  };

  return (
    <div className="fixed inset-0 bg-black/50 backdrop-blur-sm z-50 flex items-center justify-center p-4 overflow-y-auto">
      <div className="bg-cyber-card border border-cyber-border rounded-lg max-w-6xl w-full max-h-[90vh] overflow-y-auto">
        {/* Header */}
        <div className="sticky top-0 bg-cyber-card border-b border-cyber-border p-6 flex items-center justify-between z-10">
          <div>
            <h2 className="text-2xl font-bold text-cyber-primary mb-1">
              Threat Intelligence Report
            </h2>
            <p className="text-gray-400">Cross-reference: {result.cveId}</p>
          </div>
          <button
            onClick={onClose}
            className="p-2 hover:bg-cyber-border rounded-lg transition-colors"
          >
            <XCircle size={24} className="text-gray-400" />
          </button>
        </div>

        {/* Status Banner */}
        <div className="p-6">
          {!inKEV ? (
            <div className="p-6 bg-blue-500/10 border border-blue-500/40 rounded-lg">
              <div className="flex items-center gap-3">
                <CheckCircle className="text-blue-400" size={32} />
                <div>
                  <h3 className="text-lg font-bold text-blue-400">Not in CISA KEV</h3>
                  <p className="text-gray-300 mt-1">
                    This CVE is not currently in the CISA Known Exploited Vulnerabilities catalog
                  </p>
                </div>
              </div>
            </div>
          ) : found ? (
            <div className="p-6 bg-red-500/10 border-2 border-red-500/40 rounded-lg">
              <div className="flex items-center gap-3 mb-4">
                <AlertTriangle className="text-red-400 animate-pulse" size={32} />
                <div>
                  <h3 className="text-xl font-bold text-red-400">CRITICAL MATCH FOUND</h3>
                  <p className="text-gray-300 mt-1">
                    This KEV exists in your database and requires immediate attention
                  </p>
                </div>
              </div>

              {/* Risk Score */}
              {riskAssessment && (
                <div className="mt-4 p-4 bg-black/30 rounded-lg">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-sm font-semibold text-gray-400">Overall Risk Assessment</span>
                    <span className={`px-3 py-1 rounded-lg text-sm font-bold border ${getRiskColor(riskAssessment.overallRisk)}`}>
                      {riskAssessment.overallRisk}
                    </span>
                  </div>
                  <div className="w-full bg-gray-700 rounded-full h-3 overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-yellow-500 via-orange-500 to-red-500 transition-all duration-500"
                      style={{ width: `${riskAssessment.riskScore}%` }}
                    />
                  </div>
                  <p className="text-xs text-gray-400 mt-2">
                    Risk Score: {riskAssessment.riskScore}/100 - {riskAssessment.recommendation}
                  </p>
                </div>
              )}
            </div>
          ) : (
            <div className="p-6 bg-yellow-500/10 border border-yellow-500/40 rounded-lg">
              <div className="flex items-center gap-3">
                <AlertTriangle className="text-yellow-400" size={32} />
                <div>
                  <h3 className="text-lg font-bold text-yellow-400">In CISA KEV - Not in Your Database</h3>
                  <p className="text-gray-300 mt-1">
                    This vulnerability is actively exploited but not in your imported CVEs
                  </p>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Tabs */}
        {found && (
          <>
            <div className="border-b border-cyber-border px-6">
              <div className="flex gap-4">
                {['overview', 'apt-groups', 'malware', 'timeline', 'recommendations'].map((tab) => (
                  <button
                    key={tab}
                    onClick={() => setActiveTab(tab)}
                    className={`px-4 py-3 font-semibold border-b-2 transition-colors ${
                      activeTab === tab
                        ? 'border-cyber-primary text-cyber-primary'
                        : 'border-transparent text-gray-400 hover:text-gray-300'
                    }`}
                  >
                    {tab.split('-').map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(' ')}
                  </button>
                ))}
              </div>
            </div>

            {/* Tab Content */}
            <div className="p-6">
              {/* Overview Tab */}
              {activeTab === 'overview' && (
                <div className="space-y-6">
                  {/* Database Entry */}
                  {databaseEntry && (
                    <div className="glass p-6 rounded-lg">
                      <h3 className="text-lg font-bold text-cyber-text mb-4 flex items-center gap-2">
                        <Activity size={20} className="text-cyber-primary" />
                        Your Database Entry
                      </h3>
                      <div className="grid grid-cols-2 gap-4">
                        <div>
                          <p className="text-sm text-gray-400">CVE ID</p>
                          <p className="text-lg font-mono text-cyber-primary">{databaseEntry.cve_id}</p>
                        </div>
                        <div>
                          <p className="text-sm text-gray-400">Imported</p>
                          <p className="text-lg text-gray-300">
                            {new Date(databaseEntry.imported_at).toLocaleDateString()}
                          </p>
                        </div>
                        <div>
                          <p className="text-sm text-gray-400">CVSS Score</p>
                          <p className="text-lg font-bold text-red-400">{databaseEntry.cvss_score}</p>
                        </div>
                        <div>
                          <p className="text-sm text-gray-400">Severity</p>
                          <span className={`px-3 py-1 rounded-lg text-sm font-bold ${
                            databaseEntry.severity === 'CRITICAL' ? 'bg-red-500/20 text-red-400' :
                            databaseEntry.severity === 'HIGH' ? 'bg-orange-500/20 text-orange-400' :
                            'bg-yellow-500/20 text-yellow-400'
                          }`}>
                            {databaseEntry.severity}
                          </span>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Risk Factors */}
                  {riskAssessment?.factors && (
                    <div className="glass p-6 rounded-lg">
                      <h3 className="text-lg font-bold text-cyber-text mb-4 flex items-center gap-2">
                        <Target size={20} className="text-orange-400" />
                        Risk Factors
                      </h3>
                      <div className="space-y-3">
                        {riskAssessment.factors.map((factor, idx) => (
                          <div key={idx} className="flex items-start gap-3 p-3 bg-black/30 rounded-lg">
                            <Zap size={16} className="text-orange-400 mt-1 flex-shrink-0" />
                            <div className="flex-1">
                              <div className="flex items-center justify-between mb-1">
                                <p className="font-semibold text-gray-300">{factor.factor}</p>
                                <span className={`px-2 py-0.5 rounded text-xs font-bold ${
                                  factor.impact === 'CRITICAL' ? 'bg-red-500/20 text-red-400' :
                                  factor.impact === 'HIGH' ? 'bg-orange-500/20 text-orange-400' :
                                  'bg-yellow-500/20 text-yellow-400'
                                }`}>
                                  {factor.impact}
                                </span>
                              </div>
                              <p className="text-sm text-gray-400">{factor.description}</p>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* APT Groups Tab */}
              {activeTab === 'apt-groups' && (
                <div className="space-y-4">
                  <h3 className="text-lg font-bold text-cyber-text mb-4 flex items-center gap-2">
                    <Users size={20} className="text-red-400" />
                    APT Groups Known to Exploit This Vulnerability
                  </h3>

                  {threatIntelligence?.aptGroups?.length > 0 ? (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      {threatIntelligence.aptGroups.map((apt, idx) => (
                        <div key={idx} className="glass p-4 rounded-lg border border-red-500/20">
                          <div className="flex items-start justify-between mb-2">
                            <h4 className="font-bold text-red-400">{apt.name}</h4>
                            <span className="px-2 py-0.5 bg-red-500/20 text-red-400 rounded text-xs">
                              {apt.country}
                            </span>
                          </div>
                          {apt.description && (
                            <p className="text-sm text-gray-400 mb-2">{apt.description}</p>
                          )}
                          {apt.aliases?.length > 0 && (
                            <div className="flex flex-wrap gap-1 mt-2">
                              {apt.aliases.map((alias, i) => (
                                <span key={i} className="px-2 py-0.5 bg-gray-700 text-gray-300 rounded text-xs">
                                  {alias}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-center py-8 text-gray-400">
                      <Users size={48} className="mx-auto mb-4 opacity-30" />
                      <p>No APT group attribution data available</p>
                      <p className="text-sm mt-2">This doesn't mean the vulnerability isn't being exploited</p>
                    </div>
                  )}
                </div>
              )}

              {/* Malware Tab */}
              {activeTab === 'malware' && (
                <div className="space-y-4">
                  <h3 className="text-lg font-bold text-cyber-text mb-4 flex items-center gap-2">
                    <Bug size={20} className="text-purple-400" />
                    Associated Malware Families
                  </h3>

                  {threatIntelligence?.malwareFamilies?.length > 0 ? (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      {threatIntelligence.malwareFamilies.map((malware, idx) => (
                        <div key={idx} className="glass p-4 rounded-lg border border-purple-500/20">
                          <div className="flex items-start justify-between mb-2">
                            <h4 className="font-bold text-purple-400">{malware.name}</h4>
                            <span className="px-2 py-0.5 bg-purple-500/20 text-purple-400 rounded text-xs">
                              {malware.type}
                            </span>
                          </div>
                          {malware.description && (
                            <p className="text-sm text-gray-400">{malware.description}</p>
                          )}
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-center py-8 text-gray-400">
                      <Bug size={48} className="mx-auto mb-4 opacity-30" />
                      <p>No associated malware data available</p>
                    </div>
                  )}
                </div>
              )}

              {/* Timeline Tab */}
              {activeTab === 'timeline' && timeline && (
                <div className="space-y-4">
                  <h3 className="text-lg font-bold text-cyber-text mb-4 flex items-center gap-2">
                    <Clock size={20} className="text-blue-400" />
                    Threat Timeline
                  </h3>

                  <div className="relative">
                    {/* Timeline line */}
                    <div className="absolute left-6 top-0 bottom-0 w-0.5 bg-cyber-border" />

                    {/* Timeline events */}
                    <div className="space-y-6">
                      {timeline.map((event, idx) => (
                        <div key={idx} className="relative pl-16">
                          {/* Timeline dot */}
                          <div className="absolute left-4 w-4 h-4 bg-cyber-primary rounded-full border-4 border-cyber-bg" />

                          <div className="glass p-4 rounded-lg">
                            <div className="flex items-start justify-between mb-2">
                              <h4 className="font-bold text-cyber-text">{event.event}</h4>
                              <span className="text-xs text-gray-400">
                                {new Date(event.date).toLocaleDateString()}
                              </span>
                            </div>
                            <p className="text-sm text-gray-400 mb-1">{event.description}</p>
                            <p className="text-xs text-cyber-primary">Source: {event.source}</p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {/* Recommendations Tab */}
              {activeTab === 'recommendations' && recommendations && (
                <div className="space-y-4">
                  <h3 className="text-lg font-bold text-cyber-text mb-4 flex items-center gap-2">
                    <TrendingUp size={20} className="text-green-400" />
                    Recommended Actions
                  </h3>

                  <div className="space-y-3">
                    {recommendations.map((rec, idx) => (
                      <div key={idx} className={`p-4 rounded-lg border ${
                        rec.priority === 'CRITICAL' ? 'bg-red-500/10 border-red-500/40' :
                        rec.priority === 'HIGH' ? 'bg-orange-500/10 border-orange-500/40' :
                        'bg-blue-500/10 border-blue-500/40'
                      }`}>
                        <div className="flex items-start gap-3">
                          <div className={`px-2 py-1 rounded text-xs font-bold ${
                            rec.priority === 'CRITICAL' ? 'bg-red-500/20 text-red-400' :
                            rec.priority === 'HIGH' ? 'bg-orange-500/20 text-orange-400' :
                            'bg-blue-500/20 text-blue-400'
                          }`}>
                            {rec.priority}
                          </div>
                          <div className="flex-1">
                            <h4 className="font-bold text-gray-200 mb-1">{rec.action}</h4>
                            <p className="text-sm text-gray-400">{rec.description}</p>
                            {rec.deadline && (
                              <p className="text-xs text-gray-300 mt-2">
                                Deadline: {new Date(rec.deadline).toLocaleDateString()}
                              </p>
                            )}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </>
        )}

        {/* Footer */}
        <div className="border-t border-cyber-border p-6 flex justify-end gap-3">
          <button
            onClick={onClose}
            className="px-6 py-3 bg-cyber-card border border-cyber-border text-gray-300 rounded-lg hover:bg-cyber-border transition-colors"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}

EnhancedCrossReferencePanel.propTypes = {
  result: PropTypes.shape({
    inKEV: PropTypes.bool,
    found: PropTypes.bool,
    kevData: PropTypes.object,
    databaseEntry: PropTypes.object,
    threatIntelligence: PropTypes.object,
    riskAssessment: PropTypes.object,
    timeline: PropTypes.array,
    recommendations: PropTypes.array
  }),
  onClose: PropTypes.func.isRequired
};
