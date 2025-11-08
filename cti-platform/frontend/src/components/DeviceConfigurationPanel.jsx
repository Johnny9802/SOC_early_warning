'use client';

import { useState, useEffect } from 'react';
import {
  Plus,
  Edit2,
  Trash2,
  Save,
  X,
  Shield,
  CheckCircle,
  XCircle,
  AlertTriangle,
  Loader2,
  Server,
  Monitor,
  HardDrive
} from 'lucide-react';
import {
  getConfiguredDevices,
  addDevice,
  updateDevice,
  removeDevice
} from '../services/api';
import { getSeverityBadgeClass } from '../utils/cveUtils';

const CATEGORIES = [
  { id: 'firewall', label: 'Firewall', icon: Shield },
  { id: 'server', label: 'Server', icon: Server },
  { id: 'workstation', label: 'Workstation', icon: Monitor },
  { id: 'storage', label: 'Storage', icon: HardDrive },
  { id: 'other', label: 'Other', icon: Shield }
];

const PRIORITY_LEVELS = [
  { value: 95, label: 'Critical', color: 'text-red-400' },
  { value: 85, label: 'High', color: 'text-orange-400' },
  { value: 70, label: 'Medium', color: 'text-yellow-400' },
  { value: 50, label: 'Low', color: 'text-green-400' }
];

export default function DeviceConfigurationPanel() {
  const [devices, setDevices] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [showAddForm, setShowAddForm] = useState(false);
  const [editingDevice, setEditingDevice] = useState(null);
  const [formData, setFormData] = useState({
    vendor: '',
    product: '',
    version: '',
    display_name: '',
    category: 'other',
    priority: 70,
    cpe_pattern: '',
    tags: '',
    active: true
  });
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    loadDevices();
  }, []);

  const loadDevices = async () => {
    setLoading(true);
    setError(null);

    try {
      const response = await getConfiguredDevices();
      if (response.success) {
        setDevices(response.devices || []);
      } else {
        setError(response.error || 'Failed to load devices');
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleAddDevice = () => {
    setShowAddForm(true);
    setEditingDevice(null);
    setFormData({
      vendor: '',
      product: '',
      version: '',
      display_name: '',
      category: 'other',
      priority: 70,
      cpe_pattern: '',
      tags: '',
      active: true
    });
  };

  const handleEditDevice = (device) => {
    setEditingDevice(device);
    setShowAddForm(true);
    setFormData({
      vendor: device.vendor || '',
      product: device.product || '',
      version: device.version || '',
      display_name: device.display_name || '',
      category: device.category || 'other',
      priority: device.priority || 70,
      cpe_pattern: device.cpe_pattern || '',
      tags: Array.isArray(device.tags) ? device.tags.join(', ') : (device.tags || ''),
      active: device.active !== false
    });
  };

  const handleSaveDevice = async () => {
    if (!formData.vendor || !formData.product || !formData.display_name) {
      alert('Please fill in vendor, product, and display name');
      return;
    }

    setSaving(true);

    try {
      const deviceData = {
        ...formData,
        tags: formData.tags ? formData.tags.split(',').map(t => t.trim()).filter(t => t) : []
      };

      let response;
      if (editingDevice) {
        response = await updateDevice(editingDevice.id, deviceData);
      } else {
        response = await addDevice(deviceData);
      }

      if (response.success) {
        setShowAddForm(false);
        setEditingDevice(null);
        loadDevices();
      } else {
        alert(response.error || 'Failed to save device');
      }
    } catch (err) {
      alert(err.message);
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteDevice = async (deviceId) => {
    if (!confirm('Are you sure you want to delete this device configuration?')) {
      return;
    }

    try {
      const response = await removeDevice(deviceId);
      if (response.success) {
        loadDevices();
      } else {
        alert(response.error || 'Failed to delete device');
      }
    } catch (err) {
      alert(err.message);
    }
  };

  const getPriorityColor = (priority) => {
    if (priority >= 90) return 'text-red-400';
    if (priority >= 80) return 'text-orange-400';
    if (priority >= 60) return 'text-yellow-400';
    return 'text-green-400';
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <Loader2 className="animate-spin text-cyber-primary" size={32} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold text-cyber-text">Device Configurations</h2>
          <p className="text-sm text-gray-400 mt-1">
            Manage vendor/product patterns for automated CVE filtering
          </p>
        </div>
        <button
          onClick={handleAddDevice}
          className="px-4 py-2 bg-cyber-primary text-cyber-bg font-medium rounded-lg hover:bg-cyber-primary/90 transition-all flex items-center gap-2"
        >
          <Plus size={18} />
          Add Device
        </button>
      </div>

      {error && (
        <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-lg text-red-400 flex items-center gap-2">
          <AlertTriangle size={18} />
          {error}
        </div>
      )}

      {/* Add/Edit Form */}
      {showAddForm && (
        <div className="bg-cyber-card border border-cyber-primary/30 rounded-lg p-6">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-lg font-semibold text-cyber-primary">
              {editingDevice ? 'Edit Device' : 'Add New Device'}
            </h3>
            <button
              onClick={() => {
                setShowAddForm(false);
                setEditingDevice(null);
              }}
              className="text-gray-400 hover:text-gray-300"
            >
              <X size={20} />
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">
                Vendor <span className="text-red-400">*</span>
              </label>
              <input
                type="text"
                value={formData.vendor}
                onChange={(e) => setFormData({ ...formData, vendor: e.target.value })}
                className="w-full px-3 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text focus:border-cyber-primary focus:outline-none"
                placeholder="e.g., cisco, microsoft, paloalto"
              />
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">
                Product <span className="text-red-400">*</span>
              </label>
              <input
                type="text"
                value={formData.product}
                onChange={(e) => setFormData({ ...formData, product: e.target.value })}
                className="w-full px-3 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text focus:border-cyber-primary focus:outline-none"
                placeholder="e.g., asa, windows, firewall"
              />
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">
                Display Name <span className="text-red-400">*</span>
              </label>
              <input
                type="text"
                value={formData.display_name}
                onChange={(e) => setFormData({ ...formData, display_name: e.target.value })}
                className="w-full px-3 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text focus:border-cyber-primary focus:outline-none"
                placeholder="e.g., Cisco ASA Firewalls"
              />
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">Version (Optional)</label>
              <input
                type="text"
                value={formData.version}
                onChange={(e) => setFormData({ ...formData, version: e.target.value })}
                className="w-full px-3 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text focus:border-cyber-primary focus:outline-none"
                placeholder="e.g., 9.x, 10.*, leave empty for all"
              />
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">Category</label>
              <select
                value={formData.category}
                onChange={(e) => setFormData({ ...formData, category: e.target.value })}
                className="w-full px-3 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text focus:border-cyber-primary focus:outline-none"
              >
                {CATEGORIES.map(cat => (
                  <option key={cat.id} value={cat.id}>{cat.label}</option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">Priority</label>
              <select
                value={formData.priority}
                onChange={(e) => setFormData({ ...formData, priority: parseInt(e.target.value) })}
                className="w-full px-3 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text focus:border-cyber-primary focus:outline-none"
              >
                {PRIORITY_LEVELS.map(level => (
                  <option key={level.value} value={level.value}>{level.label} ({level.value})</option>
                ))}
              </select>
            </div>

            <div className="md:col-span-2">
              <label className="block text-sm font-medium text-gray-300 mb-2">
                CPE Pattern (Optional)
              </label>
              <input
                type="text"
                value={formData.cpe_pattern}
                onChange={(e) => setFormData({ ...formData, cpe_pattern: e.target.value })}
                className="w-full px-3 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text focus:border-cyber-primary focus:outline-none font-mono text-sm"
                placeholder="cpe:2.3:o:cisco:adaptive_security_appliance_software:*"
              />
            </div>

            <div className="md:col-span-2">
              <label className="block text-sm font-medium text-gray-300 mb-2">
                Tags (comma-separated)
              </label>
              <input
                type="text"
                value={formData.tags}
                onChange={(e) => setFormData({ ...formData, tags: e.target.value })}
                className="w-full px-3 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text focus:border-cyber-primary focus:outline-none"
                placeholder="network, firewall, critical-infrastructure"
              />
            </div>

            <div className="md:col-span-2">
              <label className="flex items-center gap-2 text-sm font-medium text-gray-300">
                <input
                  type="checkbox"
                  checked={formData.active}
                  onChange={(e) => setFormData({ ...formData, active: e.target.checked })}
                  className="w-4 h-4"
                />
                Active (Monitor for CVEs)
              </label>
            </div>
          </div>

          <div className="mt-6 flex gap-3">
            <button
              onClick={handleSaveDevice}
              disabled={saving}
              className="px-4 py-2 bg-cyber-primary text-cyber-bg font-medium rounded-lg hover:bg-cyber-primary/90 transition-all flex items-center gap-2 disabled:opacity-50"
            >
              {saving ? <Loader2 className="animate-spin" size={18} /> : <Save size={18} />}
              {saving ? 'Saving...' : 'Save Device'}
            </button>
            <button
              onClick={() => {
                setShowAddForm(false);
                setEditingDevice(null);
              }}
              className="px-4 py-2 bg-cyber-border text-gray-300 font-medium rounded-lg hover:bg-cyber-border/70 transition-all"
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* Device List */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {devices.length === 0 ? (
          <div className="lg:col-span-2 text-center py-12 bg-cyber-card border border-cyber-border rounded-lg">
            <Shield size={48} className="mx-auto text-gray-600 mb-4" />
            <p className="text-gray-400">No devices configured</p>
            <p className="text-sm text-gray-500 mt-2">
              Add your first device to start monitoring CVEs
            </p>
          </div>
        ) : (
          devices.map(device => {
            const CategoryIcon = CATEGORIES.find(c => c.id === device.category)?.icon || Shield;

            return (
              <div
                key={device.id}
                className="bg-cyber-card border border-cyber-border rounded-lg p-5 hover:border-cyber-primary/30 transition-all"
              >
                <div className="flex items-start justify-between mb-3">
                  <div className="flex items-center gap-3">
                    <div className="p-2 bg-cyber-primary/10 rounded-lg">
                      <CategoryIcon size={24} className="text-cyber-primary" />
                    </div>
                    <div>
                      <h3 className="font-semibold text-cyber-text">{device.display_name}</h3>
                      <p className="text-sm text-gray-400">
                        {device.vendor} / {device.product}
                        {device.version && ` (${device.version})`}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {device.active ? (
                      <CheckCircle size={18} className="text-green-400" title="Active" />
                    ) : (
                      <XCircle size={18} className="text-gray-600" title="Inactive" />
                    )}
                  </div>
                </div>

                <div className="space-y-2 mb-4">
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-gray-400">Category:</span>
                    <span className="text-gray-300 capitalize">{device.category}</span>
                  </div>
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-gray-400">Priority:</span>
                    <span className={`font-semibold ${getPriorityColor(device.priority)}`}>
                      {device.priority}
                    </span>
                  </div>
                  {device.cpe_pattern && (
                    <div className="text-xs">
                      <span className="text-gray-400">CPE:</span>
                      <span className="text-gray-500 font-mono ml-2 break-all">
                        {device.cpe_pattern}
                      </span>
                    </div>
                  )}
                  {device.tags && device.tags.length > 0 && (
                    <div className="flex flex-wrap gap-1 mt-2">
                      {device.tags.map((tag, idx) => (
                        <span
                          key={idx}
                          className="px-2 py-1 bg-cyber-primary/10 text-cyber-primary text-xs rounded-full"
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="flex gap-2">
                  <button
                    onClick={() => handleEditDevice(device)}
                    className="flex-1 px-3 py-2 bg-cyber-border hover:bg-cyber-border/70 text-gray-300 rounded-lg transition-all flex items-center justify-center gap-2 text-sm font-medium"
                  >
                    <Edit2 size={16} />
                    Edit
                  </button>
                  <button
                    onClick={() => handleDeleteDevice(device.id)}
                    className="flex-1 px-3 py-2 bg-red-500/10 hover:bg-red-500/20 text-red-400 border border-red-500/30 rounded-lg transition-all flex items-center justify-center gap-2 text-sm font-medium"
                  >
                    <Trash2 size={16} />
                    Delete
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
