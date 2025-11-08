'use client';

import { useState } from 'react';
import PropTypes from 'prop-types';
import { Download, FileText, FileJson, FileSpreadsheet, Loader2 } from 'lucide-react';

/**
 * ExportButtons - Data Export Controls
 *
 * Provides export functionality for:
 * - Threats (CSV, JSON)
 * - Alerts (CSV, JSON)
 * - Custom filtered data
 *
 * NO MOCK DATA - All exports use real backend data
 */
export default function ExportButtons({
  type = 'threats', // 'threats' or 'alerts'
  filters = {},
  className = ''
}) {
  const [exporting, setExporting] = useState(null);

  const handleExport = async (format) => {
    setExporting(format);

    try {
      // Build query params from filters
      const params = new URLSearchParams({
        format,
        ...filters
      });

      const endpoint = type === 'threats'
        ? `/api/ncscc/export/threats`
        : `/api/ncscc/export/alerts`;

      const response = await fetch(
        `${process.env.NEXT_PUBLIC_API_URL}${endpoint}?${params}`
      );

      if (!response.ok) {
        throw new Error('Export failed');
      }

      // Get filename from Content-Disposition header or generate one
      const contentDisposition = response.headers.get('Content-Disposition');
      let filename = `${type}-${new Date().toISOString().split('T')[0]}.${format}`;

      if (contentDisposition) {
        const filenameMatch = contentDisposition.match(/filename="?([^"]+)"?/);
        if (filenameMatch) {
          filename = filenameMatch[1];
        }
      }

      // Download file
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);

    } catch (error) {
      console.error('Export error:', error);
      alert(`Failed to export ${type}. Please try again.`);
    } finally {
      setExporting(null);
    }
  };

  return (
    <div className={`flex items-center gap-2 ${className}`}>
      {/* CSV Export */}
      <button
        onClick={() => handleExport('csv')}
        disabled={exporting !== null}
        className="px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm font-medium text-cyber-text hover:bg-cyber-border hover:border-cyber-primary transition-all flex items-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
        title={`Export ${type} as CSV`}
      >
        {exporting === 'csv' ? (
          <>
            <Loader2 className="w-4 h-4 animate-spin" />
            <span>Exporting...</span>
          </>
        ) : (
          <>
            <FileSpreadsheet className="w-4 h-4" />
            <span>CSV</span>
          </>
        )}
      </button>

      {/* JSON Export */}
      <button
        onClick={() => handleExport('json')}
        disabled={exporting !== null}
        className="px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm font-medium text-cyber-text hover:bg-cyber-border hover:border-cyber-primary transition-all flex items-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
        title={`Export ${type} as JSON`}
      >
        {exporting === 'json' ? (
          <>
            <Loader2 className="w-4 h-4 animate-spin" />
            <span>Exporting...</span>
          </>
        ) : (
          <>
            <FileJson className="w-4 h-4" />
            <span>JSON</span>
          </>
        )}
      </button>

      {/* Export All (Full Dataset) */}
      <button
        onClick={() => handleExport('json')}
        disabled={exporting !== null}
        className="px-4 py-2 bg-cyber-primary/20 border border-cyber-primary/30 rounded-lg text-sm font-medium text-cyber-primary hover:bg-cyber-primary/30 transition-all flex items-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
        title="Export full dataset"
      >
        <Download className="w-4 h-4" />
        <span>Export All</span>
      </button>
    </div>
  );
}

ExportButtons.propTypes = {
  type: PropTypes.oneOf(['threats', 'alerts']),
  filters: PropTypes.object,
  className: PropTypes.string
};

/**
 * ExportDropdown - Dropdown version with more options
 */
export function ExportDropdown({ type = 'threats', filters = {} }) {
  const [isOpen, setIsOpen] = useState(false);
  const [exporting, setExporting] = useState(null);

  const handleExport = async (format, includeMetadata = false) => {
    setExporting(format);
    setIsOpen(false);

    try {
      const params = new URLSearchParams({
        format,
        ...filters,
        ...(includeMetadata && { metadata: 'true' })
      });

      const endpoint = type === 'threats'
        ? `/api/ncscc/export/threats`
        : `/api/ncscc/export/alerts`;

      const response = await fetch(
        `${process.env.NEXT_PUBLIC_API_URL}${endpoint}?${params}`
      );

      if (!response.ok) throw new Error('Export failed');

      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${type}-${new Date().toISOString().split('T')[0]}.${format}`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (error) {
      console.error('Export error:', error);
      alert(`Failed to export ${type}`);
    } finally {
      setExporting(null);
    }
  };

  return (
    <div className="relative">
      <button
        onClick={() => setIsOpen(!isOpen)}
        disabled={exporting !== null}
        className="px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-sm font-medium text-cyber-text hover:bg-cyber-border hover:border-cyber-primary transition-all flex items-center gap-2 disabled:opacity-50"
      >
        {exporting ? (
          <>
            <Loader2 className="w-4 h-4 animate-spin" />
            <span>Exporting...</span>
          </>
        ) : (
          <>
            <Download className="w-4 h-4" />
            <span>Export</span>
          </>
        )}
      </button>

      {isOpen && (
        <>
          <div
            className="fixed inset-0 z-40"
            onClick={() => setIsOpen(false)}
          />
          <div className="absolute right-0 top-full mt-2 w-56 bg-cyber-card border border-cyber-border rounded-lg shadow-xl z-50 overflow-hidden">
            <div className="p-2 border-b border-cyber-border">
              <p className="text-xs font-semibold text-gray-400 uppercase px-2">
                Export Format
              </p>
            </div>

            <button
              onClick={() => handleExport('csv', false)}
              className="w-full px-4 py-2 text-left text-sm text-cyber-text hover:bg-cyber-border transition-colors flex items-center gap-3"
            >
              <FileSpreadsheet className="w-4 h-4 text-green-400" />
              <div>
                <p className="font-medium">CSV</p>
                <p className="text-xs text-gray-400">Spreadsheet format</p>
              </div>
            </button>

            <button
              onClick={() => handleExport('json', false)}
              className="w-full px-4 py-2 text-left text-sm text-cyber-text hover:bg-cyber-border transition-colors flex items-center gap-3"
            >
              <FileJson className="w-4 h-4 text-blue-400" />
              <div>
                <p className="font-medium">JSON</p>
                <p className="text-xs text-gray-400">Machine-readable format</p>
              </div>
            </button>

            <button
              onClick={() => handleExport('json', true)}
              className="w-full px-4 py-2 text-left text-sm text-cyber-text hover:bg-cyber-border transition-colors flex items-center gap-3"
            >
              <FileText className="w-4 h-4 text-purple-400" />
              <div>
                <p className="font-medium">JSON (with metadata)</p>
                <p className="text-xs text-gray-400">Includes full details</p>
              </div>
            </button>

            <div className="p-2 border-t border-cyber-border bg-cyber-bg/50">
              <p className="text-xs text-gray-400 px-2">
                Export includes all filtered results
              </p>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

ExportDropdown.propTypes = {
  type: PropTypes.oneOf(['threats', 'alerts']),
  filters: PropTypes.object
};
