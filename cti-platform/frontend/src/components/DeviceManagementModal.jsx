'use client';

import { useState } from 'react';
import PropTypes from 'prop-types';
import { X, Plus, AlertCircle, CheckCircle } from 'lucide-react';
import { addDevice } from '../services/api';

const VENDORS = [
  { value: 'cisco', label: 'Cisco' },
  { value: 'paloalto', label: 'Palo Alto Networks' },
  { value: 'microsoft', label: 'Microsoft' },
  { value: 'linux', label: 'Linux' },
  { value: 'fortinet', label: 'Fortinet' },
  { value: 'juniper', label: 'Juniper Networks' },
  { value: 'checkpoint', label: 'Check Point' },
  { value: 'vmware', label: 'VMware' },
  { value: 'dell', label: 'Dell' },
  { value: 'hp', label: 'HP Enterprise' },
  { value: 'oracle', label: 'Oracle' },
  { value: 'ibm', label: 'IBM' }
];

const DEVICE_TYPES = [
  { value: 'firewall', label: '🛡️ Firewall' },
  { value: 'router', label: '📡 Router' },
  { value: 'switch', label: '🔌 Switch' },
  { value: 'server', label: '🖥️ Server' },
  { value: 'storage', label: '💾 Storage' },
  { value: 'database', label: '🗄️ Database' },
  { value: 'endpoint', label: '📱 Endpoint' },
  { value: 'iot', label: '🔗 IoT Device' }
];

export default function DeviceManagementModal({ isOpen, onClose, onDeviceAdded }) {
  const [formData, setFormData] = useState({
    vendor: '',
    product: '',
    display_name: '',
    device_type: '',
    priority: 'medium',
    cpe_pattern: ''
  });

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const result = await addDevice({
        ...formData,
        category: formData.device_type,
        tags: [formData.device_type, formData.vendor],
        active: true
      });

      if (result.success) {
        setSuccess(true);
        setTimeout(() => {
          onDeviceAdded();
          onClose();
          resetForm();
        }, 1500);
      } else {
        setError(result.error || 'Failed to add device');
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const resetForm = () => {
    setFormData({
      vendor: '',
      product: '',
      display_name: '',
      device_type: '',
      priority: 'medium',
      cpe_pattern: ''
    });
    setError(null);
    setSuccess(false);
  };

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-sm">
      <div className="glass border border-cyber-border rounded-lg w-full max-w-2xl max-h-[90vh] overflow-y-auto">
        {/* Header */}
        <div className="flex items-center justify-between p-6 border-b border-cyber-border">
          <h2 className="text-xl font-bold text-cyber-text">Add New Device</h2>
          <button
            onClick={onClose}
            className="text-gray-400 hover:text-cyber-text transition-colors"
          >
            <X size={24} />
          </button>
        </div>

        {/* Form */}
        <form onSubmit={handleSubmit} className="p-6 space-y-6">
          {/* Vendor */}
          <div>
            <label className="block text-sm font-semibold text-cyber-text mb-2">
              Vendor <span className="text-red-500">*</span>
            </label>
            <select
              required
              value={formData.vendor}
              onChange={(e) => setFormData({ ...formData, vendor: e.target.value })}
              className="w-full px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
            >
              <option value="">Select vendor</option>
              {VENDORS.map(v => (
                <option key={v.value} value={v.value}>{v.label}</option>
              ))}
            </select>
          </div>

          {/* Product */}
          <div>
            <label className="block text-sm font-semibold text-cyber-text mb-2">
              Product <span className="text-red-500">*</span>
            </label>
            <input
              type="text"
              required
              value={formData.product}
              onChange={(e) => setFormData({ ...formData, product: e.target.value })}
              placeholder="e.g., ASA, IOS, Windows Server"
              className="w-full px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
            />
          </div>

          {/* Display Name */}
          <div>
            <label className="block text-sm font-semibold text-cyber-text mb-2">
              Display Name <span className="text-red-500">*</span>
            </label>
            <input
              type="text"
              required
              value={formData.display_name}
              onChange={(e) => setFormData({ ...formData, display_name: e.target.value })}
              placeholder="e.g., HQ Firewall - Cisco ASA 5500"
              className="w-full px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
            />
          </div>

          {/* Device Type */}
          <div>
            <label className="block text-sm font-semibold text-cyber-text mb-2">
              Device Type
            </label>
            <select
              value={formData.device_type}
              onChange={(e) => setFormData({ ...formData, device_type: e.target.value })}
              className="w-full px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
            >
              <option value="">Select type</option>
              {DEVICE_TYPES.map(t => (
                <option key={t.value} value={t.value}>{t.label}</option>
              ))}
            </select>
          </div>

          {/* Priority */}
          <div>
            <label className="block text-sm font-semibold text-cyber-text mb-2">
              Priority
            </label>
            <div className="flex items-center gap-4">
              <input
                type="range"
                min="0"
                max="2"
                value={formData.priority === 'low' ? 0 : formData.priority === 'medium' ? 1 : 2}
                onChange={(e) => {
                  const val = parseInt(e.target.value);
                  const priority = val === 0 ? 'low' : val === 1 ? 'medium' : 'high';
                  setFormData({ ...formData, priority });
                }}
                className="flex-1"
              />
              <span className={`text-sm font-semibold px-3 py-1 rounded ${
                formData.priority === 'high' ? 'bg-red-500/20 text-red-400' :
                formData.priority === 'medium' ? 'bg-yellow-500/20 text-yellow-400' :
                'bg-green-500/20 text-green-400'
              }`}>
                {formData.priority.toUpperCase()}
              </span>
            </div>
          </div>

          {/* CPE Pattern (Advanced) */}
          <details className="glass p-4 rounded-lg">
            <summary className="text-sm font-semibold text-cyber-text cursor-pointer">
              ⚙️ Advanced: CPE Pattern (optional)
            </summary>
            <div className="mt-3">
              <input
                type="text"
                value={formData.cpe_pattern}
                onChange={(e) => setFormData({ ...formData, cpe_pattern: e.target.value })}
                placeholder="cpe:2.3:o:cisco:adaptive_security_appliance_software:*"
                className="w-full px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text text-xs font-mono focus:outline-none focus:ring-2 focus:ring-cyber-primary"
              />
              <p className="text-xs text-gray-400 mt-1">
                CPE 2.3 format for precise matching. Leave empty for automatic matching.
              </p>
            </div>
          </details>

          {/* Error/Success Messages */}
          {error && (
            <div className="flex items-center gap-2 p-3 bg-red-500/10 border border-red-500/30 rounded-lg">
              <AlertCircle size={20} className="text-red-500" />
              <span className="text-sm text-red-400">{error}</span>
            </div>
          )}

          {success && (
            <div className="flex items-center gap-2 p-3 bg-green-500/10 border border-green-500/30 rounded-lg">
              <CheckCircle size={20} className="text-green-500" />
              <span className="text-sm text-green-400">Device added successfully!</span>
            </div>
          )}

          {/* Actions */}
          <div className="flex items-center justify-end gap-3 pt-4 border-t border-cyber-border">
            <button
              type="button"
              onClick={onClose}
              className="px-6 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text hover:border-cyber-primary transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={loading || success}
              className="px-6 py-2 bg-cyber-primary hover:bg-cyber-primary/80 rounded-lg text-cyber-bg font-semibold transition-colors disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-2"
            >
              {loading ? (
                <>
                  <div className="w-4 h-4 border-2 border-cyber-bg border-t-transparent rounded-full animate-spin" />
                  Adding...
                </>
              ) : (
                <>
                  <Plus size={18} />
                  Add Device
                </>
              )}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

DeviceManagementModal.propTypes = {
  isOpen: PropTypes.bool.isRequired,
  onClose: PropTypes.func.isRequired,
  onDeviceAdded: PropTypes.func
};
