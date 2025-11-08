'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import { CheckCircle, Circle } from 'lucide-react';

const VENDOR_OPTIONS = [
  {
    key: 'paloalto',
    label: 'Palo Alto Networks',
    icon: '🛡️',
    description: 'PAN-OS, Panorama, GlobalProtect'
  },
  {
    key: 'f5',
    label: 'F5 BIG-IP',
    icon: '🔥',
    description: 'BIG-IP, BIG-IQ, APM, ASM, LTM'
  },
  {
    key: 'splunk',
    label: 'Splunk',
    icon: '📊',
    description: 'Splunk Enterprise, Cloud'
  },
  {
    key: 'microsoft_exchange',
    label: 'Microsoft Exchange',
    icon: '📧',
    description: 'Exchange Server'
  }
];

export default function VendorFilter({ selected = [], onChange, disabled = false }) {
  const [isOpen, setIsOpen] = useState(false);
  const [vendorStatus, setVendorStatus] = useState({});

  useEffect(() => {
    // Load vendor status to show which are operational
    const loadStatus = async () => {
      try {
        const response = await fetch('http://localhost:3001/api/vendor/status');
        const data = await response.json();
        if (data.success) {
          setVendorStatus(data.vendors || {});
        }
      } catch (error) {
        console.error('Failed to load vendor status:', error);
      }
    };
    loadStatus();
  }, []);

  const toggleVendor = (vendorKey) => {
    if (disabled) return;

    if (selected.includes(vendorKey)) {
      onChange(selected.filter(v => v !== vendorKey));
    } else {
      onChange([...selected, vendorKey]);
    }
  };

  const selectAll = () => {
    if (disabled) return;
    const operational = VENDOR_OPTIONS
      .filter(v => vendorStatus[v.key]?.status === 'operational' || vendorStatus[v.key]?.configured)
      .map(v => v.key);
    onChange(operational);
  };

  const clearAll = () => {
    if (disabled) return;
    onChange([]);
  };

  const getVendorStatusIcon = (vendorKey) => {
    const status = vendorStatus[vendorKey];
    if (!status) return '⚪';
    if (status.status === 'operational') return '🟢';
    if (status.configured === false) return '🟡';
    return '⚪';
  };

  return (
    <div className="relative">
      <button
        onClick={() => !disabled && setIsOpen(!isOpen)}
        disabled={disabled}
        className={`
          flex items-center gap-2 px-4 py-2
          bg-cyber-card border border-cyber-border rounded-lg
          hover:border-cyber-primary transition-all
          ${disabled ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'}
        `}
      >
        <span className="text-lg">🏢</span>
        <span className="text-sm font-medium text-cyber-text">
          Vendor Sources
        </span>
        {selected.length > 0 && (
          <span className="ml-1 px-2 py-0.5 bg-cyber-primary/20 text-cyber-primary text-xs rounded-full">
            {selected.length}
          </span>
        )}
      </button>

      {isOpen && (
        <>
          {/* Backdrop */}
          <div
            className="fixed inset-0 z-40"
            onClick={() => setIsOpen(false)}
          />

          {/* Dropdown */}
          <div className="absolute top-full left-0 mt-2 w-80 bg-cyber-card border border-cyber-border rounded-lg shadow-2xl z-50">
            {/* Header */}
            <div className="p-3 border-b border-cyber-border">
              <div className="flex justify-between items-center">
                <span className="font-semibold text-sm text-cyber-text">
                  Filter by Vendor Source
                </span>
                <div className="flex gap-2">
                  {selected.length > 0 && (
                    <button
                      onClick={clearAll}
                      className="text-xs text-cyber-primary hover:underline"
                    >
                      Clear All
                    </button>
                  )}
                  <button
                    onClick={selectAll}
                    className="text-xs text-cyber-primary hover:underline"
                  >
                    Select All Operational
                  </button>
                </div>
              </div>
            </div>

            {/* Vendor List */}
            <div className="p-2 max-h-96 overflow-y-auto">
              {VENDOR_OPTIONS.map(vendor => {
                const isSelected = selected.includes(vendor.key);
                const status = vendorStatus[vendor.key];
                const isOperational = status?.status === 'operational';
                const isConfigured = status?.configured !== false;

                return (
                  <label
                    key={vendor.key}
                    className={`
                      flex items-start gap-3 p-3 rounded-lg cursor-pointer
                      transition-all hover:bg-cyber-border/20
                      ${isSelected ? 'bg-cyber-primary/10' : ''}
                    `}
                  >
                    <div className="flex-shrink-0 mt-0.5">
                      {isSelected ? (
                        <CheckCircle size={18} className="text-cyber-primary" />
                      ) : (
                        <Circle size={18} className="text-gray-500" />
                      )}
                    </div>

                    <input
                      type="checkbox"
                      checked={isSelected}
                      onChange={() => toggleVendor(vendor.key)}
                      className="sr-only"
                    />

                    <div className="flex-1">
                      <div className="flex items-center gap-2">
                        <span className="text-lg">{vendor.icon}</span>
                        <span className="text-sm font-medium text-cyber-text">
                          {vendor.label}
                        </span>
                        <span className="text-xs">{getVendorStatusIcon(vendor.key)}</span>
                      </div>
                      <p className="text-xs text-gray-400 mt-0.5">
                        {vendor.description}
                      </p>
                      {status && (
                        <div className="flex items-center gap-2 mt-1">
                          {isOperational ? (
                            <span className="text-xs text-green-400">Operational</span>
                          ) : !isConfigured ? (
                            <span className="text-xs text-yellow-400">Not Configured</span>
                          ) : (
                            <span className="text-xs text-gray-400">Unknown</span>
                          )}
                          {status.rateLimit && (
                            <span className="text-xs text-gray-500">
                              • {status.rateLimit.requestsPerMinute || 5}/min
                            </span>
                          )}
                        </div>
                      )}
                    </div>
                  </label>
                );
              })}
            </div>

            {/* Footer with info */}
            <div className="p-3 border-t border-cyber-border bg-cyber-border/10">
              <p className="text-xs text-gray-400">
                <span className="font-medium">Status:</span>
                {' '}🟢 Operational • 🟡 Needs Config • ⚪ Loading
              </p>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

VendorFilter.propTypes = {
  selected: PropTypes.arrayOf(PropTypes.string),
  onChange: PropTypes.func.isRequired,
  disabled: PropTypes.bool
};
