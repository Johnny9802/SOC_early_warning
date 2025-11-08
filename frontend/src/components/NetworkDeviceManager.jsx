'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import {
  Plus,
  Edit2,
  Trash2,
  Save,
  X,
  Server,
  Shield,
  Monitor,
  Router,
  Loader2,
  AlertCircle,
  Download,
  Upload,
  Search
} from 'lucide-react';

const DEVICE_TYPES = [
  { value: 'Server', icon: Server, label: 'Server' },
  { value: 'Firewall', icon: Shield, label: 'Firewall' },
  { value: 'PC', icon: Monitor, label: 'PC/Workstation' },
  { value: 'Router', icon: Router, label: 'Router' },
  { value: 'Switch', icon: Router, label: 'Switch' },
  { value: 'Proxy', icon: Shield, label: 'Proxy' },
  { value: 'Load Balancer', icon: Router, label: 'Load Balancer' },
  { value: 'Other', icon: Server, label: 'Other' }
];

const EXPOSURE_LEVELS = [
  { value: 'external', label: 'External', color: 'text-red-400', description: 'Directly exposed to internet' },
  { value: 'dmz', label: 'DMZ', color: 'text-orange-400', description: 'In demilitarized zone' },
  { value: 'critical', label: 'Critical', color: 'text-purple-400', description: 'Critical infrastructure' },
  { value: 'internal', label: 'Internal', color: 'text-blue-400', description: 'Internal network' },
  { value: 'isolated', label: 'Isolated', color: 'text-green-400', description: 'Isolated/air-gapped' }
];

export default function NetworkDeviceManager({ onDevicesChange }) {
  const [devices, setDevices] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [showForm, setShowForm] = useState(false);
  const [editingDevice, setEditingDevice] = useState(null);
  const [searchTerm, setSearchTerm] = useState('');

  // Form state
  const [formData, setFormData] = useState({
    name: '',
    deviceType: 'Server',
    vendor: '',
    product: '',
    version: '',
    osName: '',
    osVersion: '',
    ipAddress: '',
    macAddress: '',
    exposureLevel: 'internal',
    criticalityScore: 50,
    location: '',
    notes: ''
  });

  useEffect(() => {
    loadDevices();
  }, []);

  const loadDevices = async () => {
    try {
      setLoading(true);
      const response = await fetch('http://localhost:3001/api/cvemaps/devices');
      const data = await response.json();

      if (data.success) {
        setDevices(data.devices || []);
        if (onDevicesChange) {
          onDevicesChange(data.devices || []);
        }
      } else {
        setError(data.error);
      }
    } catch (err) {
      setError('Failed to load devices');
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();

    try {
      const url = editingDevice
        ? `http://localhost:3001/api/cvemaps/devices/${editingDevice.id}`
        : 'http://localhost:3001/api/cvemaps/devices';

      const method = editingDevice ? 'PUT' : 'POST';

      const response = await fetch(url, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(formData)
      });

      const data = await response.json();

      if (data.success) {
        setShowForm(false);
        setEditingDevice(null);
        resetForm();
        loadDevices();
      } else {
        setError(data.error);
      }
    } catch (err) {
      setError('Failed to save device');
      console.error(err);
    }
  };

  const handleEdit = (device) => {
    setEditingDevice(device);
    setFormData({
      name: device.name || '',
      deviceType: device.device_type || 'Server',
      vendor: device.vendor || '',
      product: device.product || '',
      version: device.version || '',
      osName: device.os_name || '',
      osVersion: device.os_version || '',
      ipAddress: device.ip_address || '',
      macAddress: device.mac_address || '',
      exposureLevel: device.exposure_level || 'internal',
      criticalityScore: device.criticality_score || 50,
      location: device.location || '',
      notes: device.notes || ''
    });
    setShowForm(true);
  };

  const handleDelete = async (deviceId) => {
    if (!confirm('Are you sure you want to delete this device?')) {
      return;
    }

    try {
      const response = await fetch(`http://localhost:3001/api/cvemaps/devices/${deviceId}`, {
        method: 'DELETE'
      });

      const data = await response.json();

      if (data.success) {
        loadDevices();
      } else {
        setError(data.error);
      }
    } catch (err) {
      setError('Failed to delete device');
      console.error(err);
    }
  };

  const resetForm = () => {
    setFormData({
      name: '',
      deviceType: 'Server',
      vendor: '',
      product: '',
      version: '',
      osName: '',
      osVersion: '',
      ipAddress: '',
      macAddress: '',
      exposureLevel: 'internal',
      criticalityScore: 50,
      location: '',
      notes: ''
    });
  };

  const exportDevices = () => {
    const dataStr = JSON.stringify(devices, null, 2);
    const dataBlob = new Blob([dataStr], { type: 'application/json' });
    const url = URL.createObjectURL(dataBlob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `network-devices-${new Date().toISOString().split('T')[0]}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const filteredDevices = devices.filter(device => {
    const term = searchTerm.toLowerCase();
    return (
      device.name?.toLowerCase().includes(term) ||
      device.vendor?.toLowerCase().includes(term) ||
      device.product?.toLowerCase().includes(term) ||
      device.ip_address?.toLowerCase().includes(term)
    );
  });

  if (loading) {
    return (
      <div className="flex items-center justify-center p-12">
        <Loader2 className="animate-spin text-cyber-primary" size={32} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-cyber-text">Network Devices</h2>
          <p className="text-sm text-gray-400 mt-1">
            Manage your network infrastructure inventory
          </p>
        </div>
        <div className="flex gap-3">
          <button
            onClick={exportDevices}
            className="px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-gray-300 hover:text-cyber-text flex items-center gap-2 transition-all"
          >
            <Download size={16} />
            Export
          </button>
          <button
            onClick={() => {
              setShowForm(true);
              setEditingDevice(null);
              resetForm();
            }}
            className="px-4 py-2 bg-cyber-primary text-cyber-bg rounded-lg font-semibold flex items-center gap-2 hover:bg-cyber-primary/90 transition-all"
          >
            <Plus size={16} />
            Add Device
          </button>
        </div>
      </div>

      {/* Error Alert */}
      {error && (
        <div className="p-4 bg-red-500/10 border border-red-500/40 rounded-lg flex items-center gap-3">
          <AlertCircle className="text-red-400" size={20} />
          <span className="text-red-400">{error}</span>
          <button onClick={() => setError(null)} className="ml-auto">
            <X size={16} className="text-red-400" />
          </button>
        </div>
      )}

      {/* Search */}
      <div className="flex items-center gap-3 bg-cyber-card border border-cyber-border rounded-lg px-4 py-2">
        <Search className="text-gray-400" size={20} />
        <input
          type="text"
          value={searchTerm}
          onChange={(e) => setSearchTerm(e.target.value)}
          placeholder="Search devices by name, vendor, product, or IP..."
          className="flex-1 bg-transparent text-cyber-text focus:outline-none"
        />
      </div>

      {/* Device Form Modal */}
      {showForm && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
          <div className="bg-cyber-bg border-2 border-cyber-primary rounded-lg max-w-2xl w-full max-h-[90vh] overflow-hidden">
            <div className="flex items-center justify-between p-6 border-b border-cyber-border">
              <h3 className="text-xl font-bold text-cyber-text">
                {editingDevice ? 'Edit Device' : 'Add New Device'}
              </h3>
              <button
                onClick={() => {
                  setShowForm(false);
                  setEditingDevice(null);
                  resetForm();
                }}
                className="p-2 hover:bg-cyber-border rounded-lg transition-colors"
              >
                <X size={20} className="text-gray-400" />
              </button>
            </div>

            <form onSubmit={handleSubmit} className="p-6 overflow-y-auto max-h-[calc(90vh-140px)]">
              <div className="grid grid-cols-2 gap-4">
                {/* Name */}
                <div className="col-span-2">
                  <label className="block text-sm font-semibold text-gray-300 mb-2">
                    Device Name *
                  </label>
                  <input
                    type="text"
                    required
                    value={formData.name}
                    onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                    className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                    placeholder="e.g., DC-Server-01"
                  />
                </div>

                {/* Device Type */}
                <div>
                  <label className="block text-sm font-semibold text-gray-300 mb-2">
                    Device Type *
                  </label>
                  <select
                    required
                    value={formData.deviceType}
                    onChange={(e) => setFormData({ ...formData, deviceType: e.target.value })}
                    className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                  >
                    {DEVICE_TYPES.map(type => (
                      <option key={type.value} value={type.value}>{type.label}</option>
                    ))}
                  </select>
                </div>

                {/* Exposure Level */}
                <div>
                  <label className="block text-sm font-semibold text-gray-300 mb-2">
                    Exposure Level *
                  </label>
                  <select
                    required
                    value={formData.exposureLevel}
                    onChange={(e) => setFormData({ ...formData, exposureLevel: e.target.value })}
                    className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                  >
                    {EXPOSURE_LEVELS.map(level => (
                      <option key={level.value} value={level.value}>{level.label}</option>
                    ))}
                  </select>
                </div>

                {/* Vendor */}
                <div>
                  <label className="block text-sm font-semibold text-gray-300 mb-2">
                    Vendor
                  </label>
                  <input
                    type="text"
                    value={formData.vendor}
                    onChange={(e) => setFormData({ ...formData, vendor: e.target.value })}
                    className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                    placeholder="e.g., Microsoft"
                  />
                </div>

                {/* Product */}
                <div>
                  <label className="block text-sm font-semibold text-gray-300 mb-2">
                    Product
                  </label>
                  <input
                    type="text"
                    value={formData.product}
                    onChange={(e) => setFormData({ ...formData, product: e.target.value })}
                    className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                    placeholder="e.g., Windows Server"
                  />
                </div>

                {/* Version */}
                <div>
                  <label className="block text-sm font-semibold text-gray-300 mb-2">
                    Version
                  </label>
                  <input
                    type="text"
                    value={formData.version}
                    onChange={(e) => setFormData({ ...formData, version: e.target.value })}
                    className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                    placeholder="e.g., 2019"
                  />
                </div>

                {/* OS Name */}
                <div>
                  <label className="block text-sm font-semibold text-gray-300 mb-2">
                    OS Name
                  </label>
                  <input
                    type="text"
                    value={formData.osName}
                    onChange={(e) => setFormData({ ...formData, osName: e.target.value })}
                    className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                    placeholder="e.g., Windows Server"
                  />
                </div>

                {/* OS Version */}
                <div>
                  <label className="block text-sm font-semibold text-gray-300 mb-2">
                    OS Version
                  </label>
                  <input
                    type="text"
                    value={formData.osVersion}
                    onChange={(e) => setFormData({ ...formData, osVersion: e.target.value })}
                    className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                    placeholder="e.g., 2019"
                  />
                </div>

                {/* IP Address */}
                <div>
                  <label className="block text-sm font-semibold text-gray-300 mb-2">
                    IP Address
                  </label>
                  <input
                    type="text"
                    value={formData.ipAddress}
                    onChange={(e) => setFormData({ ...formData, ipAddress: e.target.value })}
                    className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                    placeholder="e.g., 192.168.1.10"
                  />
                </div>

                {/* MAC Address */}
                <div>
                  <label className="block text-sm font-semibold text-gray-300 mb-2">
                    MAC Address
                  </label>
                  <input
                    type="text"
                    value={formData.macAddress}
                    onChange={(e) => setFormData({ ...formData, macAddress: e.target.value })}
                    className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                    placeholder="e.g., 00:1A:2B:3C:4D:5E"
                  />
                </div>

                {/* Criticality Score */}
                <div>
                  <label className="block text-sm font-semibold text-gray-300 mb-2">
                    Criticality Score: {formData.criticalityScore}
                  </label>
                  <input
                    type="range"
                    min="0"
                    max="100"
                    value={formData.criticalityScore}
                    onChange={(e) => setFormData({ ...formData, criticalityScore: parseInt(e.target.value) })}
                    className="w-full"
                  />
                  <div className="flex justify-between text-xs text-gray-400 mt-1">
                    <span>Low</span>
                    <span>Critical</span>
                  </div>
                </div>

                {/* Location */}
                <div>
                  <label className="block text-sm font-semibold text-gray-300 mb-2">
                    Location
                  </label>
                  <input
                    type="text"
                    value={formData.location}
                    onChange={(e) => setFormData({ ...formData, location: e.target.value })}
                    className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
                    placeholder="e.g., Data Center 1"
                  />
                </div>

                {/* Notes */}
                <div className="col-span-2">
                  <label className="block text-sm font-semibold text-gray-300 mb-2">
                    Notes
                  </label>
                  <textarea
                    value={formData.notes}
                    onChange={(e) => setFormData({ ...formData, notes: e.target.value })}
                    rows={3}
                    className="w-full px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary resize-none"
                    placeholder="Additional notes..."
                  />
                </div>
              </div>

              {/* Form Actions */}
              <div className="flex justify-end gap-3 mt-6 pt-6 border-t border-cyber-border">
                <button
                  type="button"
                  onClick={() => {
                    setShowForm(false);
                    setEditingDevice(null);
                    resetForm();
                  }}
                  className="px-6 py-2 bg-cyber-card border border-cyber-border rounded-lg text-gray-300 hover:text-cyber-text transition-all"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-6 py-2 bg-cyber-primary text-cyber-bg rounded-lg font-semibold hover:bg-cyber-primary/90 transition-all flex items-center gap-2"
                >
                  <Save size={16} />
                  {editingDevice ? 'Update Device' : 'Add Device'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Devices List */}
      <div className="space-y-3">
        {filteredDevices.length === 0 ? (
          <div className="text-center py-12 text-gray-400">
            <Server size={48} className="mx-auto mb-4 opacity-50" />
            <p>No devices found. Add your first device to get started.</p>
          </div>
        ) : (
          filteredDevices.map(device => {
            const DeviceIcon = DEVICE_TYPES.find(t => t.value === device.device_type)?.icon || Server;
            const exposureInfo = EXPOSURE_LEVELS.find(l => l.value === device.exposure_level);

            return (
              <div
                key={device.id}
                className="glass p-4 rounded-lg border border-cyber-border hover:border-cyber-primary/60 transition-all"
              >
                <div className="flex items-start justify-between">
                  <div className="flex items-start gap-4 flex-1">
                    <div className="p-3 bg-cyber-primary/10 rounded-lg border border-cyber-primary/40">
                      <DeviceIcon className="text-cyber-primary" size={24} />
                    </div>

                    <div className="flex-1">
                      <div className="flex items-center gap-3 mb-2">
                        <h3 className="text-lg font-semibold text-cyber-text">{device.name}</h3>
                        <span className="px-2 py-0.5 bg-cyber-card border border-cyber-border rounded text-xs text-gray-300">
                          {device.device_type}
                        </span>
                        <span className={`px-2 py-0.5 bg-black/40 border border-cyber-border rounded text-xs font-semibold ${exposureInfo?.color}`}>
                          {exposureInfo?.label}
                        </span>
                      </div>

                      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-sm">
                        {device.vendor && (
                          <div>
                            <p className="text-gray-400">Vendor</p>
                            <p className="text-cyber-text">{device.vendor}</p>
                          </div>
                        )}
                        {device.product && (
                          <div>
                            <p className="text-gray-400">Product</p>
                            <p className="text-cyber-text">{device.product}</p>
                          </div>
                        )}
                        {device.version && (
                          <div>
                            <p className="text-gray-400">Version</p>
                            <p className="text-cyber-text">{device.version}</p>
                          </div>
                        )}
                        {device.ip_address && (
                          <div>
                            <p className="text-gray-400">IP Address</p>
                            <p className="text-cyber-text font-mono">{device.ip_address}</p>
                          </div>
                        )}
                      </div>

                      {/* CVE Stats */}
                      <div className="flex items-center gap-4 mt-3 pt-3 border-t border-cyber-border/50">
                        <div className="text-xs">
                          <span className="text-gray-400">Total CVEs:</span>
                          <span className="ml-2 text-cyber-primary font-semibold">{device.total_cves || 0}</span>
                        </div>
                        {device.critical_cves > 0 && (
                          <div className="text-xs">
                            <span className="text-gray-400">Critical:</span>
                            <span className="ml-2 text-red-400 font-semibold">{device.critical_cves}</span>
                          </div>
                        )}
                        {device.kev_cves > 0 && (
                          <div className="text-xs">
                            <span className="text-gray-400">KEV:</span>
                            <span className="ml-2 text-purple-400 font-semibold">{device.kev_cves}</span>
                          </div>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handleEdit(device)}
                      className="p-2 bg-cyber-card border border-cyber-border rounded-lg text-gray-400 hover:text-cyber-primary hover:border-cyber-primary/60 transition-all"
                    >
                      <Edit2 size={16} />
                    </button>
                    <button
                      onClick={() => handleDelete(device.id)}
                      className="p-2 bg-cyber-card border border-cyber-border rounded-lg text-gray-400 hover:text-red-400 hover:border-red-500/60 transition-all"
                    >
                      <Trash2 size={16} />
                    </button>
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}

NetworkDeviceManager.propTypes = {
  onDevicesChange: PropTypes.func
};
