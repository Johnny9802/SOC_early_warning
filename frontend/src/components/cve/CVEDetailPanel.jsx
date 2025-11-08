'use client';

import React, { memo } from 'react';
import {
  Info,
  ExternalLink,
  Loader2,
  AlertCircle,
  Database,
  Shield,
  Globe,
  Target
} from 'lucide-react';
import CustomTooltip from '../Tooltip';
import CopyButton from '../CopyButton';
import { formatDate, getSeverityIconClass } from '../../utils/cveUtils';

const CVEDetailPanel = memo(({ cve, details, loading, providerLabel }) => {
  if (!cve) {
    return (
      <div className="glass p-6 rounded-lg border border-cyber-border h-full">
        <div className="h-full flex flex-col items-center justify-center text-center text-sm text-gray-400 gap-2">
          <Info size={24} className="text-cyber-primary" />
          <p>Select a CVE to view technical details and recommendations.</p>
        </div>
      </div>
    );
  }

  const data = details || cve.raw || cve;

  // Parse references if it's a JSON string
  let references = data.references || [];
  if (typeof references === 'string') {
    try {
      references = JSON.parse(references);
    } catch (e) {
      console.warn('Failed to parse references:', e);
      references = [];
    }
  }
  if (!Array.isArray(references)) {
    references = [];
  }

  const isMock = cve.source === 'Mock' || cve.source === 'mock';

  return (
    <div className="glass p-6 rounded-lg border border-cyber-border">
      <div className="space-y-5">
        <div className="flex items-start justify-between gap-3">
          <div className="flex-1">
            <div className="flex items-center gap-2">
              <p className="font-mono text-cyber-primary text-lg font-bold">{cve.id}</p>
              <CopyButton text={cve.id} label="" size={16} />
            </div>
            <h3 className="text-lg font-semibold text-cyber-text mt-1">Vulnerability Details</h3>
            <p className="text-xs text-gray-400">Data Source: {providerLabel}</p>
          </div>
          {loading && <Loader2 size={20} className="animate-spin text-cyber-primary" />}
        </div>

        {/* Mock Data Warning */}
        {isMock && (
          <div className="p-3 bg-red-500/10 border border-red-500/40 rounded-lg">
            <div className="flex items-center gap-2 text-red-400">
              <AlertCircle size={16} />
              <span className="text-sm font-semibold">Mock Data - API currently unavailable</span>
            </div>
          </div>
        )}

        <div className="space-y-3 text-sm text-gray-300">
          <p>{data.description || cve.summary}</p>

          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="p-3 bg-cyber-card rounded-lg border border-cyber-border">
              <p className="text-gray-400 mb-1">Published</p>
              <p className="text-cyber-text">{formatDate(data.published || cve.published)}</p>
            </div>
            <div className="p-3 bg-cyber-card rounded-lg border border-cyber-border">
              <p className="text-gray-400 mb-1">Modified</p>
              <p className="text-cyber-text">{formatDate(data.modified || cve.modified)}</p>
            </div>
            <div className="p-3 bg-cyber-card rounded-lg border border-cyber-border">
              <p className="text-gray-400 mb-1">Severity</p>
              <CustomTooltip content="Vulnerability severity based on CVSS score">
                <p className={`font-semibold cursor-help ${getSeverityIconClass(cve.severity)}`}>
                  {cve.severity.toUpperCase()}
                </p>
              </CustomTooltip>
            </div>
            <div className="p-3 bg-cyber-card rounded-lg border border-cyber-border">
              <p className="text-gray-400 mb-1">CVSS Score</p>
              <CustomTooltip content="Common Vulnerability Scoring System v3.1">
                <p className={`font-semibold font-mono cursor-help ${getSeverityIconClass(cve.severity)}`}>
                  {(cve.cvss || 0).toFixed(1)}
                </p>
              </CustomTooltip>
            </div>

            {/* EPSS Score - Real-time data from FIRST.org */}
            {(data.epss_score !== undefined && data.epss_score !== null) && (
              <div className="p-3 bg-cyber-card rounded-lg border border-cyan-500/40">
                <p className="text-gray-400 mb-1">EPSS Score</p>
                <CustomTooltip content="Exploit Prediction Scoring System - probability of exploitation in the next 30 days (FIRST.org)">
                  <p className="font-semibold font-mono cursor-help text-cyan-400">
                    {(parseFloat(data.epss_score) * 100).toFixed(2)}%
                  </p>
                </CustomTooltip>
              </div>
            )}

            {/* EPSS Percentile */}
            {(data.epss_percentile !== undefined && data.epss_percentile !== null) && (
              <div className="p-3 bg-cyber-card rounded-lg border border-cyan-500/40">
                <p className="text-gray-400 mb-1">EPSS Percentile</p>
                <CustomTooltip content="Percentile ranking compared to all CVEs (higher = more likely to be exploited)">
                  <p className="font-semibold font-mono cursor-help text-cyan-400">
                    {(parseFloat(data.epss_percentile) * 100).toFixed(1)}%
                  </p>
                </CustomTooltip>
              </div>
            )}

            {/* CISA KEV Status */}
            {(data.cisa_kev !== undefined) && (
              <div className="p-3 bg-cyber-card rounded-lg border border-cyber-border">
                <p className="text-gray-400 mb-1">CISA KEV</p>
                <CustomTooltip content="Known Exploited Vulnerability - actively exploited in the wild">
                  <p className={`font-semibold cursor-help ${data.cisa_kev ? 'text-red-400' : 'text-gray-500'}`}>
                    {data.cisa_kev ? 'YES' : 'NO'}
                  </p>
                </CustomTooltip>
              </div>
            )}
          </div>
        </div>

        {/* Official CVE Source Links */}
        {(data.official_links || cve.official_links || cve.id) && (
          <div className="space-y-2 mt-4 pt-4 border-t border-cyber-border">
            <h4 className="text-sm font-semibold text-cyber-text flex items-center gap-2">
              <ExternalLink size={16} className="text-cyber-primary" />
              Official Sources
            </h4>
            <div className="flex flex-wrap gap-2">
              {/* NVD Link */}
              <a
                href={(data.official_links?.nvd || cve.official_links?.nvd) || `https://nvd.nist.gov/vuln/detail/${cve.id}`}
                target="_blank"
                rel="noopener noreferrer"
                className="px-3 py-1.5 bg-blue-500/10 text-blue-400 border border-blue-500/40 rounded-lg hover:bg-blue-500/20 text-xs font-semibold flex items-center gap-1.5 transition-all"
              >
                <Database size={12} />
                NVD Database
                <ExternalLink size={12} />
              </a>

              {/* MITRE Link */}
              <a
                href={(data.official_links?.mitre || cve.official_links?.mitre) || `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cve.id}`}
                target="_blank"
                rel="noopener noreferrer"
                className="px-3 py-1.5 bg-green-500/10 text-green-400 border border-green-500/40 rounded-lg hover:bg-green-500/20 text-xs font-semibold flex items-center gap-1.5 transition-all"
              >
                <Shield size={12} />
                MITRE CVE
                <ExternalLink size={12} />
              </a>

              {/* CVE.org Link */}
              <a
                href={(data.official_links?.cve_org || cve.official_links?.cve_org) || `https://www.cve.org/CVERecord?id=${cve.id}`}
                target="_blank"
                rel="noopener noreferrer"
                className="px-3 py-1.5 bg-purple-500/10 text-purple-400 border border-purple-500/40 rounded-lg hover:bg-purple-500/20 text-xs font-semibold flex items-center gap-1.5 transition-all"
              >
                <Globe size={12} />
                CVE.org
                <ExternalLink size={12} />
              </a>

              {/* OpenCTI Link (if available) */}
              {(data.opencti_url || cve.opencti_url) && (
                <a
                  href={data.opencti_url || cve.opencti_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="px-3 py-1.5 bg-orange-500/10 text-orange-400 border border-orange-500/40 rounded-lg hover:bg-orange-500/20 text-xs font-semibold flex items-center gap-1.5 transition-all"
                >
                  <Target size={12} />
                  OpenCTI Platform
                  <ExternalLink size={12} />
                </a>
              )}
            </div>
          </div>
        )}

        {/* Affected Products */}
        {data.vulnerable_products && data.vulnerable_products.length > 0 && (
          <div className="space-y-2">
            <h4 className="text-sm font-semibold text-cyber-text">Affected Products</h4>
            <div className="grid grid-cols-1 gap-2 max-h-48 overflow-y-auto pr-2">
              {data.vulnerable_products.map((product, idx) => (
                <div
                  key={idx}
                  className="px-3 py-2 bg-black/40 border border-cyber-border rounded text-xs text-gray-300"
                >
                  {product}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* References */}
        {references.length > 0 && (
          <div className="space-y-2">
            <h4 className="text-sm font-semibold text-cyber-text flex items-center gap-2">
              <ExternalLink size={16} />
              References
            </h4>
            <ul className="space-y-1 text-xs text-cyber-primary max-h-32 overflow-y-auto pr-2">
              {references.slice(0, 10).map((reference, idx) => {
                const url = typeof reference === 'string' ? reference : reference?.url || '';
                const label = typeof reference === 'string' ? reference : reference?.type || reference?.url || 'Reference';
                return (
                  <li key={idx}>
                    <a href={url} target="_blank" rel="noopener noreferrer" className="hover:underline break-words flex items-center gap-1">
                      <ExternalLink size={10} />
                      {label}
                    </a>
                  </li>
                );
              })}
            </ul>
          </div>
        )}
      </div>
    </div>
  );
});

CVEDetailPanel.displayName = 'CVEDetailPanel';

export default CVEDetailPanel;
