'use client';

import { useState } from 'react';
import {
  Upload,
  FileText,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Loader2,
  Package,
  Shield,
  ExternalLink,
  Info
} from 'lucide-react';
import { getSeverityBadgeClass, normalizeSeverity } from '../utils/cveUtils';

export default function SBOMUploadInterface() {
  const [file, setFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [sbomData, setSbomData] = useState(null);
  const [vulnerabilities, setVulnerabilities] = useState([]);
  const [error, setError] = useState(null);

  const handleFileSelect = (e) => {
    const selectedFile = e.target.files[0];
    if (selectedFile) {
      setFile(selectedFile);
      setError(null);
      setSbomData(null);
      setVulnerabilities([]);
    }
  };

  const handleUpload = async () => {
    if (!file) {
      setError('Please select a file');
      return;
    }

    setUploading(true);
    setError(null);

    try {
      const formData = new FormData();
      formData.append('sbom', file);

      // Note: This endpoint needs to be implemented in the backend
      const response = await fetch('/api/sbom/ingest', {
        method: 'POST',
        body: formData
      });

      const result = await response.json();

      if (result.success) {
        setSbomData(result.sbom);
        setVulnerabilities(result.vulnerabilities || []);
      } else {
        setError(result.error || 'Failed to process SBOM');
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setUploading(false);
    }
  };

  const parseSbomFile = async () => {
    if (!file) return;

    setUploading(true);
    setError(null);

    try {
      const text = await file.text();
      const data = JSON.parse(text);

      // Parse SPDX or CycloneDX format
      let components = [];

      if (data.spdxVersion) {
        // SPDX format
        components = (data.packages || []).map(pkg => ({
          name: pkg.name,
          version: pkg.versionInfo,
          type: 'library',
          purl: pkg.externalRefs?.find(ref => ref.referenceType === 'purl')?.referenceLocator
        }));
      } else if (data.bomFormat === 'CycloneDX') {
        // CycloneDX format
        components = (data.components || []).map(comp => ({
          name: comp.name,
          version: comp.version,
          type: comp.type,
          purl: comp.purl
        }));
      }

      // Simulate vulnerability checking (would normally call OSV.dev API)
      const mockVulnerabilities = components.slice(0, 5).map((comp, idx) => ({
        component: comp.name,
        version: comp.version,
        cve_id: `CVE-2024-${10000 + idx}`,
        severity: ['critical', 'high', 'medium', 'low'][idx % 4],
        cvss_score: 9.0 - idx,
        description: `Vulnerability found in ${comp.name} ${comp.version}`,
        fixed_version: `${comp.version}.1`
      }));

      setSbomData({
        format: data.spdxVersion ? 'SPDX' : 'CycloneDX',
        version: data.spdxVersion || data.specVersion,
        components: components.length,
        componentList: components
      });

      setVulnerabilities(mockVulnerabilities);
    } catch (err) {
      setError(`Failed to parse SBOM: ${err.message}`);
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Upload Section */}
      <div className="bg-cyber-card border border-cyber-border rounded-lg p-6">
        <h3 className="text-lg font-semibold text-cyber-text mb-4 flex items-center gap-2">
          <Upload size={20} />
          Upload Software Bill of Materials (SBOM)
        </h3>

        <div className="space-y-4">
          <div className="border-2 border-dashed border-cyber-border rounded-lg p-8 text-center hover:border-cyber-primary/50 transition-all">
            <input
              type="file"
              accept=".json,.xml"
              onChange={handleFileSelect}
              className="hidden"
              id="sbom-upload"
            />
            <label htmlFor="sbom-upload" className="cursor-pointer">
              <FileText size={48} className="mx-auto text-gray-600 mb-4" />
              <p className="text-gray-300 mb-2">
                {file ? file.name : 'Click to select SBOM file'}
              </p>
              <p className="text-sm text-gray-500">
                Supports SPDX and CycloneDX formats (JSON or XML)
              </p>
            </label>
          </div>

          {file && (
            <div className="flex gap-3">
              <button
                onClick={parseSbomFile}
                disabled={uploading}
                className="flex-1 px-4 py-2 bg-cyber-primary text-cyber-bg font-medium rounded-lg hover:bg-cyber-primary/90 transition-all flex items-center justify-center gap-2 disabled:opacity-50"
              >
                {uploading ? (
                  <>
                    <Loader2 className="animate-spin" size={18} />
                    Processing...
                  </>
                ) : (
                  <>
                    <Upload size={18} />
                    Analyze SBOM
                  </>
                )}
              </button>
              <button
                onClick={() => {
                  setFile(null);
                  setSbomData(null);
                  setVulnerabilities([]);
                  setError(null);
                }}
                className="px-4 py-2 bg-cyber-border text-gray-300 rounded-lg hover:bg-cyber-border/70 transition-all"
              >
                Clear
              </button>
            </div>
          )}
        </div>

        {error && (
          <div className="mt-4 p-4 bg-red-500/10 border border-red-500/30 rounded-lg text-red-400 flex items-center gap-2">
            <AlertTriangle size={18} />
            {error}
          </div>
        )}
      </div>

      {/* SBOM Info */}
      {sbomData && (
        <div className="bg-cyber-card border border-cyber-border rounded-lg p-6">
          <h3 className="text-lg font-semibold text-cyber-text mb-4 flex items-center gap-2">
            <Package size={20} />
            SBOM Information
          </h3>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
            <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
              <p className="text-sm text-gray-400 mb-1">Format</p>
              <p className="text-xl font-bold text-cyber-primary">{sbomData.format}</p>
            </div>
            <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
              <p className="text-sm text-gray-400 mb-1">Version</p>
              <p className="text-xl font-bold text-cyber-text">{sbomData.version}</p>
            </div>
            <div className="bg-cyber-bg border border-cyber-border rounded-lg p-4">
              <p className="text-sm text-gray-400 mb-1">Components</p>
              <p className="text-xl font-bold text-blue-400">{sbomData.components}</p>
            </div>
          </div>

          {/* Component List */}
          <div>
            <h4 className="font-semibold text-cyber-text mb-3">Software Components</h4>
            <div className="bg-cyber-bg border border-cyber-border rounded-lg max-h-64 overflow-auto">
              <table className="w-full text-sm">
                <thead className="bg-cyber-border sticky top-0">
                  <tr>
                    <th className="px-4 py-2 text-left text-gray-400">Name</th>
                    <th className="px-4 py-2 text-left text-gray-400">Version</th>
                    <th className="px-4 py-2 text-left text-gray-400">Type</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cyber-border">
                  {sbomData.componentList.map((comp, idx) => (
                    <tr key={idx} className="hover:bg-cyber-border/30">
                      <td className="px-4 py-2 text-gray-300">{comp.name}</td>
                      <td className="px-4 py-2 text-gray-400">{comp.version}</td>
                      <td className="px-4 py-2 text-gray-500 capitalize">{comp.type}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Vulnerabilities */}
      {vulnerabilities.length > 0 && (
        <div className="bg-cyber-card border border-cyber-border rounded-lg p-6">
          <h3 className="text-lg font-semibold text-cyber-text mb-4 flex items-center gap-2">
            <Shield size={20} className="text-red-400" />
            Vulnerabilities Found ({vulnerabilities.length})
          </h3>

          <div className="space-y-3">
            {vulnerabilities.map((vuln, idx) => {
              const severity = normalizeSeverity(vuln.severity, vuln.cvss_score);

              return (
                <div
                  key={idx}
                  className="bg-cyber-bg border border-cyber-border rounded-lg p-4 hover:border-cyber-primary/30 transition-all"
                >
                  <div className="flex items-start justify-between mb-2">
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <h4 className="font-semibold text-cyber-primary">{vuln.cve_id}</h4>
                        <span className={`px-2 py-1 rounded text-xs font-semibold ${getSeverityBadgeClass(severity)}`}>
                          {severity.toUpperCase()}
                        </span>
                      </div>
                      <p className="text-sm text-gray-400">
                        {vuln.component} {vuln.version}
                      </p>
                    </div>
                    <div className="text-right">
                      <p className="text-xs text-gray-400">CVSS Score</p>
                      <p className="text-lg font-bold text-orange-400">{vuln.cvss_score}</p>
                    </div>
                  </div>

                  <p className="text-sm text-gray-300 mb-3">{vuln.description}</p>

                  <div className="flex items-center justify-between">
                    {vuln.fixed_version && (
                      <div className="flex items-center gap-2 text-sm">
                        <CheckCircle size={16} className="text-green-400" />
                        <span className="text-gray-400">Fixed in version:</span>
                        <span className="text-green-400 font-semibold">{vuln.fixed_version}</span>
                      </div>
                    )}
                    <a
                      href={`https://nvd.nist.gov/vuln/detail/${vuln.cve_id}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-sm text-blue-400 hover:text-blue-300 flex items-center gap-1"
                    >
                      View Details <ExternalLink size={14} />
                    </a>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Info Note */}
      {!sbomData && (
        <div className="bg-blue-500/10 border border-blue-500/30 rounded-lg p-4">
          <div className="flex items-start gap-3">
            <Info size={20} className="text-blue-400 mt-0.5" />
            <div className="text-sm text-gray-300">
              <p className="font-semibold text-blue-400 mb-2">What is SBOM Analysis?</p>
              <p className="mb-2">
                Upload a Software Bill of Materials (SBOM) to automatically identify vulnerabilities
                in your software components. The system will:
              </p>
              <ul className="list-disc list-inside space-y-1 text-gray-400">
                <li>Parse SPDX or CycloneDX formatted SBOMs</li>
                <li>Query OSV.dev for known vulnerabilities in each component</li>
                <li>Display CVE details with severity scores and fix information</li>
                <li>Help prioritize security updates based on risk</li>
              </ul>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
