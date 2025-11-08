'use client';

import { useState } from 'react';
import PropTypes from 'prop-types';
import {
  Settings,
  Bell,
  Eye,
  Lock,
  Palette,
  Database,
  Zap,
  Globe,
  User,
  Shield,
  Save,
  RefreshCcw
} from 'lucide-react';

export default function SettingsTab() {
  const [settings, setSettings] = useState({
    // Notifications
    enableNotifications: true,
    emailAlerts: true,
    kevAlerts: true,
    newThreatActorAlerts: false,

    // Display
    theme: 'dark',
    compactMode: false,
    showBadges: true,
    animationsEnabled: true,

    // Security
    autoLogout: 30,
    requireMFA: false,
    apiKeyVisible: false,

    // Data Sources
    autoRefreshInterval: 300,
    cacheEnabled: true,

    // Advanced
    debugMode: false,
    experimentalFeatures: false
  });

  const [saveStatus, setSaveStatus] = useState(null);

  const handleChange = (key, value) => {
    setSettings(prev => ({ ...prev, [key]: value }));
  };

  const handleSave = () => {
    localStorage.setItem('cti_platform_settings', JSON.stringify(settings));
    setSaveStatus('success');
    setTimeout(() => setSaveStatus(null), 3000);
  };

  const handleReset = () => {
    const confirmed = window.confirm('Are you sure you want to reset all settings to defaults?');
    if (confirmed) {
      localStorage.removeItem('cti_platform_settings');
      window.location.reload();
    }
  };

  const SettingSection = ({ icon: Icon, title, children }) => (
    <div className="bg-cyber-card border border-cyber-border rounded-lg p-6">
      <div className="flex items-center gap-3 mb-6">
        <div className="p-2 bg-cyber-primary/10 rounded-lg">
          <Icon size={24} className="text-cyber-primary" />
        </div>
        <h2 className="text-xl font-bold text-cyber-text">{title}</h2>
      </div>
      <div className="space-y-4">
        {children}
      </div>
    </div>
  );

  const ToggleSetting = ({ label, description, value, onChange }) => (
    <div className="flex items-center justify-between py-3 border-b border-cyber-border last:border-b-0">
      <div className="flex-1">
        <p className="text-sm font-medium text-cyber-text">{label}</p>
        {description && <p className="text-xs text-gray-400 mt-1">{description}</p>}
      </div>
      <button
        onClick={() => onChange(!value)}
        className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors ${
          value ? 'bg-cyber-primary' : 'bg-gray-600'
        }`}
      >
        <span
          className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
            value ? 'translate-x-6' : 'translate-x-1'
          }`}
        />
      </button>
    </div>
  );

  const SelectSetting = ({ label, description, value, options, onChange }) => (
    <div className="py-3 border-b border-cyber-border last:border-b-0">
      <label className="block">
        <p className="text-sm font-medium text-cyber-text mb-2">{label}</p>
        {description && <p className="text-xs text-gray-400 mb-3">{description}</p>}
        <select
          value={value}
          onChange={(e) => onChange(e.target.value)}
          className="w-full px-4 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
        >
          {options.map(opt => (
            <option key={opt.value} value={opt.value}>{opt.label}</option>
          ))}
        </select>
      </label>
    </div>
  );

  const NumberSetting = ({ label, description, value, min, max, unit, onChange }) => (
    <div className="py-3 border-b border-cyber-border last:border-b-0">
      <label className="block">
        <p className="text-sm font-medium text-cyber-text mb-2">{label}</p>
        {description && <p className="text-xs text-gray-400 mb-3">{description}</p>}
        <div className="flex items-center gap-3">
          <input
            type="number"
            value={value}
            onChange={(e) => onChange(parseInt(e.target.value) || 0)}
            min={min}
            max={max}
            className="flex-1 px-4 py-2 bg-cyber-bg border border-cyber-border rounded-lg text-cyber-text focus:outline-none focus:ring-2 focus:ring-cyber-primary"
          />
          {unit && <span className="text-sm text-gray-400">{unit}</span>}
        </div>
      </label>
    </div>
  );

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold text-cyber-primary glow-text flex items-center gap-3">
            <Settings size={32} />
            Platform Settings
          </h1>
          <p className="text-sm text-gray-400 mt-2">
            Configure your CTI Platform preferences and integrations
          </p>
        </div>
        <div className="flex gap-3">
          <button
            onClick={handleReset}
            className="px-4 py-2 bg-cyber-border hover:bg-cyber-border/70 border border-cyber-border rounded-lg text-gray-300 font-medium transition-all flex items-center gap-2"
          >
            <RefreshCcw size={16} />
            Reset to Defaults
          </button>
          <button
            onClick={handleSave}
            className="px-6 py-2 bg-cyber-primary hover:bg-cyber-primary/90 text-cyber-bg rounded-lg font-medium transition-all flex items-center gap-2"
          >
            <Save size={16} />
            Save Changes
          </button>
        </div>
      </div>

      {/* Save Status */}
      {saveStatus === 'success' && (
        <div className="bg-green-500/10 border border-green-500/30 rounded-lg p-4 flex items-center gap-3">
          <div className="w-2 h-2 bg-green-500 rounded-full animate-pulse" />
          <p className="text-sm text-green-400">Settings saved successfully!</p>
        </div>
      )}

      {/* Settings Sections */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Notifications */}
        <SettingSection icon={Bell} title="Notifications">
          <ToggleSetting
            label="Enable Notifications"
            description="Receive real-time alerts for threats and updates"
            value={settings.enableNotifications}
            onChange={(val) => handleChange('enableNotifications', val)}
          />
          <ToggleSetting
            label="Email Alerts"
            description="Send critical alerts to your email"
            value={settings.emailAlerts}
            onChange={(val) => handleChange('emailAlerts', val)}
          />
          <ToggleSetting
            label="KEV Alerts"
            description="Notify on new CISA Known Exploited Vulnerabilities"
            value={settings.kevAlerts}
            onChange={(val) => handleChange('kevAlerts', val)}
          />
          <ToggleSetting
            label="New Threat Actor Alerts"
            description="Alert when new threat actors are identified"
            value={settings.newThreatActorAlerts}
            onChange={(val) => handleChange('newThreatActorAlerts', val)}
          />
        </SettingSection>

        {/* Display Preferences */}
        <SettingSection icon={Palette} title="Display">
          <SelectSetting
            label="Theme"
            description="Choose your preferred color scheme"
            value={settings.theme}
            options={[
              { value: 'dark', label: 'Dark (Default)' },
              { value: 'light', label: 'Light' },
              { value: 'auto', label: 'Auto (System)' }
            ]}
            onChange={(val) => handleChange('theme', val)}
          />
          <ToggleSetting
            label="Compact Mode"
            description="Reduce spacing for more information density"
            value={settings.compactMode}
            onChange={(val) => handleChange('compactMode', val)}
          />
          <ToggleSetting
            label="Show Badges"
            description="Display NEW, LIVE, PRIMARY badges in navigation"
            value={settings.showBadges}
            onChange={(val) => handleChange('showBadges', val)}
          />
          <ToggleSetting
            label="Enable Animations"
            description="Smooth transitions and visual effects"
            value={settings.animationsEnabled}
            onChange={(val) => handleChange('animationsEnabled', val)}
          />
        </SettingSection>

        {/* Security */}
        <SettingSection icon={Lock} title="Security">
          <NumberSetting
            label="Auto Logout"
            description="Automatically log out after inactivity"
            value={settings.autoLogout}
            min={5}
            max={120}
            unit="minutes"
            onChange={(val) => handleChange('autoLogout', val)}
          />
          <ToggleSetting
            label="Require Multi-Factor Authentication"
            description="Add extra security layer to your account"
            value={settings.requireMFA}
            onChange={(val) => handleChange('requireMFA', val)}
          />
          <ToggleSetting
            label="Show API Keys"
            description="Display API keys in connector configuration"
            value={settings.apiKeyVisible}
            onChange={(val) => handleChange('apiKeyVisible', val)}
          />
        </SettingSection>

        {/* Data Sources */}
        <SettingSection icon={Database} title="Data Sources">
          <NumberSetting
            label="Auto-Refresh Interval"
            description="How often to refresh threat data"
            value={settings.autoRefreshInterval}
            min={60}
            max={3600}
            unit="seconds"
            onChange={(val) => handleChange('autoRefreshInterval', val)}
          />
          <ToggleSetting
            label="Enable Caching"
            description="Cache API responses for faster loading"
            value={settings.cacheEnabled}
            onChange={(val) => handleChange('cacheEnabled', val)}
          />
        </SettingSection>
      </div>

      {/* Advanced Settings */}
      <SettingSection icon={Zap} title="Advanced">
        <ToggleSetting
          label="Debug Mode"
          description="Show detailed logs in browser console (for developers)"
          value={settings.debugMode}
          onChange={(val) => handleChange('debugMode', val)}
        />
        <ToggleSetting
          label="Experimental Features"
          description="Enable beta features (may be unstable)"
          value={settings.experimentalFeatures}
          onChange={(val) => handleChange('experimentalFeatures', val)}
        />
      </SettingSection>

      {/* Info Panel */}
      <div className="bg-cyber-card border border-cyber-border rounded-lg p-6">
        <h3 className="text-lg font-bold text-cyber-text mb-4 flex items-center gap-2">
          <Shield size={20} className="text-cyber-primary" />
          Platform Information
        </h3>
        <div className="grid grid-cols-2 gap-4 text-sm">
          <div>
            <p className="text-gray-400">Version</p>
            <p className="text-cyber-text font-medium">v2.0.1</p>
          </div>
          <div>
            <p className="text-gray-400">Build</p>
            <p className="text-cyber-text font-medium">2024-10-26</p>
          </div>
          <div>
            <p className="text-gray-400">API Status</p>
            <p className="text-green-400 font-medium">● Online</p>
          </div>
          <div>
            <p className="text-gray-400">Data Sources</p>
            <p className="text-cyber-text font-medium">12 Active</p>
          </div>
        </div>
      </div>
    </div>
  );
}

// SettingsTab doesn't receive any props - it's a standalone component
