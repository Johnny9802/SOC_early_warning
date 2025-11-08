import {
  Shield, Activity, AlertTriangle, TrendingUp, TrendingDown,
  Users, Target, Calendar, Globe, ChevronDown,
  FileWarning, Zap, Building2, Radio, Wifi, ExternalLink,
  Database, CheckCircle, AlertCircle, BarChart3, PieChart, TrendingUpIcon,
  Archive, Layers, RefreshCw, Clock, Filter, FileText, Bug, Lock, Map, List
} from 'lucide-react';

// Time period options
export const TIME_PERIODS = [
  { id: '24h', label: 'Last 24 Hours', value: '24h' },
  { id: '7d', label: 'Last Week', value: '7d' },
  { id: '30d', label: 'Last Month', value: '30d' },
  { id: '1y', label: 'Last Year', value: '1y' }
];

// Refresh interval options
export const REFRESH_INTERVALS = [
  { id: 'manual', label: 'Manual', value: 0 },
  { id: '30s', label: '30 sec', value: 30000 },
  { id: '1m', label: '1 min', value: 60000 },
  { id: '5m', label: '5 min', value: 300000 },
  { id: '15m', label: '15 min', value: 900000 },
  { id: '30m', label: '30 min', value: 1800000 }
];

// Country options
export const COUNTRIES = [
  { code: 'IT', name: 'Italy', flag: '🇮🇹' },
  { code: 'US', name: 'United States', flag: '🇺🇸' },
  { code: 'UK', name: 'United Kingdom', flag: '🇬🇧' },
  { code: 'DE', name: 'Germany', flag: '🇩🇪' },
  { code: 'FR', name: 'France', flag: '🇫🇷' }
];

// Sector options
export const SECTORS = [
  { id: 'government-national', label: 'National Government' },
  { id: 'government-regional', label: 'Regional Government' },
  { id: 'defense', label: 'Defense & Military' },
  { id: 'emergency-services', label: 'Emergency Services' }
];

// Severity options for filter - UPDATED WITH ITALIAN FLAG COLORS
export const SEVERITY_OPTIONS = [
  { id: 'all', label: 'All Severities', icon: Layers, color: 'text-gray-400', bgColor: 'bg-gray-500/20', ledColor: 'bg-gray-400' },
  { id: 'critical', label: 'Critical', icon: AlertTriangle, color: 'text-red-400', bgColor: 'bg-red-500/20', emoji: '🔴', ledColor: 'bg-red-600' },
  { id: 'high', label: 'High', icon: AlertCircle, color: 'text-orange-400', bgColor: 'bg-orange-500/20', emoji: '🟠', ledColor: 'bg-white' },
  { id: 'medium', label: 'Medium', icon: FileWarning, color: 'text-yellow-400', bgColor: 'bg-yellow-500/20', emoji: '🟡', ledColor: 'bg-green-500' },
  { id: 'low', label: 'Low', icon: CheckCircle, color: 'text-green-400', bgColor: 'bg-green-500/20', emoji: '🟢', ledColor: 'bg-green-600' }
];

// Attack type tabs
export const ATTACK_TYPE_TABS = [
  { id: 'all', label: 'All Attacks', icon: Layers, description: 'All cyber attacks' },
  { id: 'apt', label: 'APT Campaigns', icon: Target, description: 'Targeted attacks by APT groups' },
  { id: 'general', label: 'General Attacks', icon: Zap, description: 'DDoS, Ransomware, Phishing, etc.' }
];

// Attack type display mapping
export const ATTACK_TYPE_DISPLAY = {
  'apt_campaign': 'APT Campaign',
  'ddos': 'DDoS Attack',
  'ransomware': 'Ransomware',
  'phishing': 'Phishing',
  'malware': 'Malware',
  'intrusion': 'Intrusion',
  'vulnerability_exploitation': 'Vulnerability Exploit',
  'reconnaissance': 'Reconnaissance'
};

// Threat level colors - UPDATED WITH ITALIAN FLAG COLORS
export const THREAT_LEVEL_COLORS = {
  low: 'text-green-400 border-green-500 bg-green-500/10',
  guarded: 'text-white border-gray-300 bg-gray-300/10',
  elevated: 'text-yellow-400 border-yellow-500 bg-yellow-500/10',
  high: 'text-white border-white bg-white/10',
  severe: 'text-red-400 border-red-500 bg-red-500/10',
  critical: 'text-red-400 border-red-500 bg-red-500/10'
};

// Severity colors
export const SEVERITY_COLORS = {
  low: 'border-l-green-500 bg-green-500/5',
  medium: 'border-l-yellow-500 bg-yellow-500/5',
  high: 'border-l-orange-500 bg-orange-500/5',
  critical: 'border-l-red-500 bg-red-500/5 animate-pulse-subtle'
};

// Chart colors (cyber theme)
export const CHART_COLORS = {
  primary: '#00d9ff',
  success: '#10b981',
  warning: '#f59e0b',
  danger: '#ef4444',
  purple: '#7c3aed',
  pink: '#ec4899',
  indigo: '#6366f1',
  teal: '#14b8a6'
};

export const SEVERITY_CHART_COLORS = {
  critical: '#ef4444',
  high: '#f59e0b',
  medium: '#eab308',
  low: '#10b981'
};

// Attack status filter options
export const ATTACK_STATUS_OPTIONS = [
  {
    id: 'active',
    label: 'Active',
    icon: Zap,
    description: 'Ongoing attacks',
    indicatorClass: 'bg-red-500',
    activeClass: 'bg-red-500/20 border-red-500 text-red-400',
    inactiveClass: 'bg-cyber-border border-cyber-border text-gray-400 hover:border-red-500/50'
  },
  {
    id: 'historical',
    label: 'Historical',
    icon: Archive,
    description: 'Past attacks',
    indicatorClass: 'bg-blue-500',
    activeClass: 'bg-blue-500/20 border-blue-500 text-blue-400',
    inactiveClass: 'bg-cyber-border border-cyber-border text-gray-400 hover:border-blue-500/50'
  },
  {
    id: 'all',
    label: 'All',
    icon: Layers,
    description: 'All attacks',
    indicatorClass: 'bg-cyber-primary',
    activeClass: 'bg-cyber-primary/20 border-cyber-primary text-cyber-primary',
    inactiveClass: 'bg-cyber-border border-cyber-border text-gray-400 hover:border-cyber-primary/50'
  }
];
