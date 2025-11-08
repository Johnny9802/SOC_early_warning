'use client';

import { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import PropTypes from 'prop-types';
import {
  Shield, Activity, Globe, FileWarning, Users, TrendingUp, Network,
  Bug, Database, ChevronDown, ChevronRight, Menu, X, Home,
  Radar, AlertTriangle, Wifi, WifiOff, Search, Zap, Settings,
  Briefcase, FileText, Upload, Server, BookOpen, Target, LayoutDashboard,
  Activity as Pulse, Crosshair, Lock, FileSearch, Package, Cloud,
  Map, Building2, Layers, MessageSquare, Brain, Link2, Clock, ArrowRight,
  MapPin, MoreVertical
} from 'lucide-react';

// REORGANIZED NAVIGATION STRUCTURE - Logical and Functional Grouping
// Moved outside component to prevent recreation on every render
const menuSections = [
  {
    id: 'dashboards',
    label: 'Dashboards & Overview',
    icon: LayoutDashboard,
    collapsible: true,
    items: [
      {
        id: 'overview',
        label: 'Main Dashboard',
        icon: Home,
        description: 'Real-time threat analytics & metrics',
        badge: 'PRIMARY'
      },
      {
        id: 'national-security',
        label: 'National Security',
        icon: Building2,
        description: 'APT threats & critical infrastructure',
        badge: 'CERT'
      },
      {
        id: 'ioc-intelligence',
        label: 'IOC Intelligence',
        icon: Target,
        description: 'APT IOCs targeting Italy - Export YARA/Sigma/STIX',
        badge: 'NEW'
      }
    ]
  },
  {
    id: 'threat-intelligence',
    label: 'Threat Intelligence',
    icon: Radar,
    collapsible: true,
    items: [
      {
        id: 'detection',
        label: 'IOC Scanner',
        icon: Search,
        description: 'Scan IPs, domains, file hashes',
        tooltip: 'Multi-source IOC analysis'
      },
      {
        id: 'intel-graph',
        label: 'Intelligence Graph',
        icon: Network,
        description: 'Visual threat relationships & connections'
      },
      {
        id: 'threat-actors',
        label: 'Threat Actors',
        icon: Users,
        description: 'Known threat groups & attribution'
      },
      {
        id: 'malware',
        label: 'Malware Analysis',
        icon: Bug,
        description: 'Malware families & IOC catalog'
      },
      {
        id: 'trends',
        label: 'Threat Trends',
        icon: TrendingUp,
        description: 'Emerging threats & attack patterns'
      }
    ]
  },
  {
    id: 'vulnerability-mgmt',
    label: 'Vulnerability Management',
    icon: Shield,
    collapsible: true,
    items: [
      {
        id: 'vulnerability-management',
        label: 'Vulnerability Dashboard',
        icon: Layers,
        description: 'FleetDM/NVD/OSV integration & SBOM'
      },
      {
        id: 'cve',
        label: 'CVE Database',
        icon: FileWarning,
        description: 'CVE tracking & prioritization'
      },
      {
        id: 'cve-prediction',
        label: 'CVE Prediction',
        icon: Target,
        description: 'EPSS-Plus scoring with Actor Intelligence',
        badge: 'NEW'
      },
      {
        id: 'real-time-threat',
        label: 'Active Exploits (KEV)',
        icon: Zap,
        description: 'CISA KEV catalog & 0-days',
        badge: 'LIVE'
      },
      {
        id: 'cve-maps',
        label: 'CVE Maps',
        icon: MapPin,
        description: 'Network topology & risk prioritization',
        badge: 'NEW'
      },
      {
        id: 'osv-search',
        label: 'OSV Package Search',
        icon: Package,
        description: 'Search open-source package vulnerabilities',
        badge: 'NEW'
      }
    ]
  },
  {
    id: 'geospatial-intel',
    label: 'Geospatial & Attribution',
    icon: Map,
    collapsible: true,
    items: [
      {
        id: 'geographic',
        label: 'Global Threat Map',
        icon: Globe,
        description: 'Geographic threat distribution & hotspots'
      }
    ]
  },
  {
    id: 'tools-integrations',
    label: 'Tools & Integrations',
    icon: Link2,
    collapsible: true,
    items: [
      {
        id: 'connector-status',
        label: 'Connector Status',
        icon: Wifi,
        description: 'Integration health monitoring'
      },
      {
        id: 'settings',
        label: 'Settings',
        icon: Settings,
        description: 'Platform configuration & preferences'
      }
    ]
  }
];

// SearchBar Component with fuzzy search and keyboard navigation
function SearchBar({ collapsed, onNavigate }) {
  const [searchQuery, setSearchQuery] = useState('');
  const [isSearchFocused, setIsSearchFocused] = useState(false);
  const [searchResults, setSearchResults] = useState([]);
  const [selectedIndex, setSelectedIndex] = useState(0);
  const searchInputRef = useRef(null);
  const resultsRef = useRef(null);

  // Flatten all menu items for searching - memoized to avoid recalculation
  const allItems = useMemo(() =>
    menuSections.flatMap(section =>
      section.items.map(item => ({
        ...item,
        section: section.label,
        sectionId: section.id
      }))
    ),
    [] // menuSections is static, so empty dependency array
  );

  // Simple fuzzy search implementation - memoized to avoid recreation
  const fuzzySearch = useCallback((query, items) => {
    if (!query.trim()) return [];

    const lowerQuery = query.toLowerCase();
    const results = items
      .map(item => {
        const labelMatch = item.label.toLowerCase().includes(lowerQuery);
        const descMatch = item.description?.toLowerCase().includes(lowerQuery) || false;
        const sectionMatch = item.section.toLowerCase().includes(lowerQuery);

        // Calculate relevance score
        let score = 0;
        if (item.label.toLowerCase().startsWith(lowerQuery)) score += 10;
        if (labelMatch) score += 5;
        if (descMatch) score += 3;
        if (sectionMatch) score += 2;

        return { ...item, score };
      })
      .filter(item => item.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, 5);

    return results;
  }, []);

  // Update search results when query changes
  useEffect(() => {
    const results = fuzzySearch(searchQuery, allItems);
    setSearchResults(results);
    setSelectedIndex(0);
  }, [searchQuery]);

  // Keyboard shortcut handler for Ctrl+/
  useEffect(() => {
    const handleKeyPress = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === '/') {
        e.preventDefault();
        searchInputRef.current?.focus();
      }

      // Escape to close search results
      if (e.key === 'Escape' && isSearchFocused) {
        setIsSearchFocused(false);
        setSearchQuery('');
        searchInputRef.current?.blur();
      }
    };

    window.addEventListener('keydown', handleKeyPress);
    return () => window.removeEventListener('keydown', handleKeyPress);
  }, [isSearchFocused]);

  // Handle keyboard navigation in search results
  const handleKeyDown = (e) => {
    if (!searchResults.length) return;

    switch (e.key) {
      case 'ArrowDown':
        e.preventDefault();
        setSelectedIndex(prev => (prev + 1) % searchResults.length);
        break;
      case 'ArrowUp':
        e.preventDefault();
        setSelectedIndex(prev => (prev - 1 + searchResults.length) % searchResults.length);
        break;
      case 'Enter':
        e.preventDefault();
        if (searchResults[selectedIndex]) {
          handleSelectItem(searchResults[selectedIndex]);
        }
        break;
    }
  };

  const handleSelectItem = useCallback((item) => {
    onNavigate(item.id);
    setSearchQuery('');
    setIsSearchFocused(false);
    searchInputRef.current?.blur();
  }, [onNavigate]);

  if (collapsed) return null;

  return (
    <div className="relative">
      <div className="relative">
        <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" />
        <input
          ref={searchInputRef}
          type="text"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          onFocus={() => setIsSearchFocused(true)}
          onBlur={() => setTimeout(() => setIsSearchFocused(false), 200)}
          onKeyDown={handleKeyDown}
          placeholder="Search navigation... (Ctrl+/)"
          className="w-full pl-10 pr-4 py-2.5 bg-cyber-bg border border-cyber-border rounded-lg text-sm text-cyber-text placeholder-gray-400 focus:outline-none focus:border-cyber-primary focus:ring-1 focus:ring-cyber-primary transition-all"
        />
      </div>

      {/* Search Results Dropdown */}
      {isSearchFocused && searchResults.length > 0 && (
        <div
          ref={resultsRef}
          className="absolute top-full left-0 right-0 mt-2 bg-cyber-card border border-cyber-border rounded-lg shadow-xl z-50 max-h-80 overflow-y-auto animate-fade-in"
        >
          {searchResults.map((item, index) => {
            const ItemIcon = item.icon;
            return (
              <button
                key={item.id}
                onClick={() => handleSelectItem(item)}
                className={`w-full flex items-start gap-3 px-4 py-3 text-left transition-colors ${
                  index === selectedIndex
                    ? 'bg-cyber-primary/10 border-l-2 border-cyber-primary'
                    : 'hover:bg-cyber-border/50 border-l-2 border-transparent'
                }`}
              >
                <ItemIcon size={18} className={index === selectedIndex ? 'text-cyber-primary' : 'text-gray-400'} />
                <div className="flex-1 min-w-0">
                  <p className={`font-medium text-sm ${index === selectedIndex ? 'text-cyber-primary' : 'text-cyber-text'}`}>
                    {item.label}
                  </p>
                  <p className="text-xs text-gray-400 mt-0.5 truncate">{item.description}</p>
                  <p className="text-[10px] text-gray-500 mt-1">{item.section}</p>
                </div>
                {index === selectedIndex && (
                  <ArrowRight size={16} className="text-cyber-primary flex-shrink-0 mt-1" />
                )}
              </button>
            );
          })}
        </div>
      )}

      {/* No results message */}
      {isSearchFocused && searchQuery && searchResults.length === 0 && (
        <div className="absolute top-full left-0 right-0 mt-2 bg-cyber-card border border-cyber-border rounded-lg shadow-xl z-50 px-4 py-6 text-center">
          <Search size={24} className="text-gray-500 mx-auto mb-2" />
          <p className="text-sm text-gray-400">No results found for "{searchQuery}"</p>
        </div>
      )}
    </div>
  );
}

// Recent Activity Component - REMOVED
// Now a floating panel (see ActivityPanel.jsx)
// This frees up valuable sidebar space for navigation

// Section Header Component - With smooth animations
function SectionHeader({ section, isCollapsed, onToggle, collapsed }) {
  if (!section.label) return null;

  const SectionIcon = section.icon;

  return (
    <button
      onClick={onToggle}
      className="w-full flex items-center justify-between px-2 py-1.5 text-[10px] font-semibold text-gray-400 hover:text-cyber-primary transition-all duration-200 uppercase tracking-wider group rounded-lg hover:bg-cyber-border/30"
      aria-label={`${isCollapsed ? 'Expand' : 'Collapse'} ${section.label} section`}
    >
      <div className="flex items-center gap-1.5">
        {SectionIcon && <SectionIcon size={12} className="group-hover:text-cyber-primary transition-colors" />}
        {!collapsed && <span>{section.label}</span>}
      </div>
      {!collapsed && (
        <div className={`transition-transform duration-300 ${isCollapsed ? '' : 'rotate-0'}`}>
          {isCollapsed ?
            <ChevronRight size={12} className="group-hover:text-cyber-primary transition-colors" /> :
            <ChevronDown size={12} className="group-hover:text-cyber-primary transition-colors" />
          }
        </div>
      )}
    </button>
  );
}

// Navigation Item Component
function NavItem({ item, isActive, onClick, collapsed, showTooltip = true }) {
  const Icon = item.icon;

  return (
    <button
      onClick={onClick}
      className={`w-full flex items-center gap-2 px-3 py-2 rounded-lg transition-all relative group ${
        isActive
          ? 'bg-cyber-primary/10 text-cyber-primary border border-cyber-primary/30 shadow-lg shadow-cyber-primary/10'
          : 'text-gray-400 hover:bg-cyber-border hover:text-cyber-text border border-transparent'
      }`}
      title={collapsed ? item.label : item.tooltip || ''}
      aria-label={item.label}
      aria-current={isActive ? 'page' : undefined}
    >
      <Icon size={16} className={isActive ? 'text-cyber-primary' : ''} />

      {!collapsed && (
        <>
          <div className="flex-1 text-left">
            <span className="text-xs font-medium block">{item.label}</span>
            {item.description && !isActive && (
              <span className="text-[9px] text-gray-400 block mt-0.5">{item.description}</span>
            )}
          </div>
          {item.badge && (
            <span className={`px-1.5 py-0.5 text-[8px] font-bold rounded uppercase ${
              item.badge === 'PRIMARY'
                ? 'bg-cyber-primary text-cyber-bg animate-pulse'
                : item.badge === 'LIVE'
                  ? 'bg-red-500 text-white animate-pulse'
                  : item.badge === 'CERT'
                    ? 'bg-yellow-500/80 text-black font-extrabold'
                    : 'bg-cyber-primary/20 text-cyber-primary'
            }`}>
              {item.badge}
            </span>
          )}
        </>
      )}

      {/* Active indicator */}
      {isActive && (
        <div className="absolute left-0 top-1/2 -translate-y-1/2 w-1 h-6 bg-cyber-primary rounded-r" />
      )}

      {/* Tooltip for collapsed state */}
      {collapsed && showTooltip && (
        <div className="absolute left-full ml-2 px-3 py-2 bg-cyber-card border border-cyber-border rounded-lg shadow-xl opacity-0 invisible group-hover:opacity-100 group-hover:visible transition-all z-50 whitespace-nowrap">
          <p className="text-sm font-semibold text-cyber-text">{item.label}</p>
          {item.description && (
            <p className="text-xs text-gray-400 mt-0.5">{item.description}</p>
          )}
        </div>
      )}
    </button>
  );
}

// Quick Actions Component - Compact dropdown menu
function QuickActions({ activeTab, setActiveTab, collapsed }) {
  const [isOpen, setIsOpen] = useState(false);
  const dropdownRef = useRef(null);

  const quickActionItems = [
    { id: 'detection', label: 'Quick Scan', icon: Search, description: 'Scan IOCs' },
    { id: 'real-time-threat', label: 'KEV Alerts', icon: Zap, description: 'Active threats' },
    { id: 'geographic', label: 'Threat Map', icon: Globe, description: 'Global view' },
    { id: 'chat', label: 'AI Chat', icon: MessageSquare, description: 'AI assistant' }
  ];

  // Close dropdown when clicking outside
  useEffect(() => {
    const handleClickOutside = (event) => {
      if (dropdownRef.current && !dropdownRef.current.contains(event.target)) {
        setIsOpen(false);
      }
    };

    if (isOpen) {
      document.addEventListener('mousedown', handleClickOutside);
    }
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, [isOpen]);

  if (collapsed) {
    return null;
  }

  const handleActionClick = (itemId) => {
    setActiveTab(itemId);
    setIsOpen(false);
  };

  return (
    <div className="relative" ref={dropdownRef}>
      {/* Compact Button with 3 dots */}
      <button
        onClick={() => setIsOpen(!isOpen)}
        className="w-full flex items-center justify-between px-3 py-2 bg-cyber-border/20 hover:bg-cyber-border/30 rounded-lg transition-all group"
        aria-label="Quick Actions"
      >
        <div className="flex items-center gap-2">
          <Target size={14} className="text-cyber-primary" />
          <span className="text-xs font-medium text-gray-300">Quick Actions</span>
        </div>
        <MoreVertical size={16} className={`text-gray-400 transition-transform ${isOpen ? 'rotate-90' : ''}`} />
      </button>

      {/* Dropdown Menu */}
      {isOpen && (
        <div className="absolute top-full left-0 right-0 mt-1 bg-cyber-card border border-cyber-border rounded-lg shadow-xl z-50 overflow-hidden animate-fade-in">
          {quickActionItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                onClick={() => handleActionClick(item.id)}
                className="w-full flex items-center gap-3 px-3 py-2.5 hover:bg-cyber-primary/10 transition-colors group border-b border-cyber-border last:border-b-0"
                title={item.description}
              >
                <Icon size={16} className="text-cyber-primary group-hover:scale-110 transition-transform" />
                <div className="flex-1 text-left">
                  <p className="text-sm font-medium text-cyber-text group-hover:text-cyber-primary transition-colors">
                    {item.label}
                  </p>
                  <p className="text-[10px] text-gray-500">{item.description}</p>
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

export default function Sidebar({ activeTab, setActiveTab }) {
  const [collapsed, setCollapsed] = useState(false);
  const [collapsedSections, setCollapsedSections] = useState({
    'dashboards': false,
    'threat-intelligence': false,
    'vulnerability-mgmt': false,
    'ai-automation': false,
    'geospatial-intel': false,
    'tools-integrations': false
  });
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);

  // Keyboard shortcut handler
  useEffect(() => {
    const handleKeyPress = (e) => {
      // Ctrl/Cmd + B to toggle sidebar
      if ((e.ctrlKey || e.metaKey) && e.key === 'b') {
        e.preventDefault();
        setCollapsed(prev => !prev);
      }
      // Ctrl/Cmd + K for quick scan
      if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault();
        setActiveTab('detection');
      }
    };

    window.addEventListener('keydown', handleKeyPress);
    return () => window.removeEventListener('keydown', handleKeyPress);
  }, [setActiveTab]);

  const toggleSection = useCallback((sectionId) => {
    setCollapsedSections(prev => ({
      ...prev,
      [sectionId]: !prev[sectionId]
    }));
  }, []);

  const handleNavigation = useCallback((itemId) => {
    setActiveTab(itemId);
    setIsMobileMenuOpen(false);
  }, [setActiveTab]);

  const sidebarContent = (
    <>
      {/* Header - Compact */}
      <div className={`border-b border-cyber-border transition-all ${collapsed ? 'p-3' : 'p-4'}`}>
        <div className="flex items-center justify-between gap-2">
          {!collapsed && (
            <div className="flex-1 min-w-0">
              <h1 className="text-lg font-bold text-cyber-primary glow-text truncate">Soc Early Warnings Deck</h1>
              <p className="text-[10px] text-gray-400 mt-0.5">Threat Intelligence Hub</p>
            </div>
          )}
          <button
            onClick={() => setCollapsed(!collapsed)}
            className="p-1.5 hover:bg-cyber-border rounded-lg transition-colors text-gray-400 hover:text-cyber-text flex-shrink-0"
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            title={collapsed ? 'Expand sidebar (Ctrl+B)' : 'Collapse sidebar (Ctrl+B)'}
          >
            {collapsed ? <ChevronRight size={16} /> : <ChevronDown size={16} />}
          </button>
        </div>
      </div>

      {/* SearchBar - Only show when expanded */}
      {!collapsed && (
        <div className="p-3 border-b border-cyber-border">
          <SearchBar collapsed={collapsed} onNavigate={handleNavigation} />
        </div>
      )}

      {/* Quick Actions - Only show when expanded */}
      {!collapsed && (
        <div className="p-3 border-b border-cyber-border">
          <QuickActions activeTab={activeTab} setActiveTab={setActiveTab} collapsed={collapsed} />
        </div>
      )}

      {/* Navigation */}
      <nav className="flex-1 p-3 space-y-3 overflow-y-auto scrollbar-hide">
        {menuSections.map((section) => {
          const isSectionCollapsed = collapsedSections[section.id];

          return (
            <div key={section.id} className="space-y-2">
              <SectionHeader
                section={section}
                isCollapsed={isSectionCollapsed}
                onToggle={() => toggleSection(section.id)}
                collapsed={collapsed}
              />

              {!isSectionCollapsed && (
                <div className="space-y-1 pl-1 overflow-hidden transition-all duration-300 ease-in-out">
                  {section.items.map((item, index) => (
                    <div
                      key={item.id}
                      className="animate-fade-in"
                      style={{ animationDelay: `${index * 30}ms` }}
                    >
                      <NavItem
                        item={item}
                        isActive={activeTab === item.id}
                        onClick={() => handleNavigation(item.id)}
                        collapsed={collapsed}
                      />
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </nav>

      {/* Recent Activity - REMOVED from sidebar */}
      {/* Now available as floating panel via bell icon button */}

      {/* Footer - Compact */}
      <div className={`p-3 border-t border-cyber-border ${collapsed ? 'text-center' : ''}`}>
        {collapsed ? (
          <div className="text-[10px] text-gray-400">v2.1</div>
        ) : (
          <div className="text-[10px] text-gray-400 space-y-1.5">
            <div>
              <p className="font-semibold text-cyber-primary text-xs">v2.1.0 - Compact UX</p>
              <p className="mt-0.5">© 2024 Soc Early Warnings Deck</p>
            </div>
            <div className="pt-1.5 border-t border-cyber-border/50">
              <p className="font-semibold mb-0.5 text-gray-300 text-[9px]">Shortcuts:</p>
              <p className="text-[9px]">Ctrl+B - Toggle | Ctrl+K - Scan</p>
            </div>
          </div>
        )}
      </div>
    </>
  );

  return (
    <>
      {/* Desktop Sidebar */}
      <aside
        className={`hidden md:flex flex-col bg-cyber-card border-r border-cyber-border transition-all duration-300 ${
          collapsed ? 'w-20' : 'w-80'
        }`}
      >
        {sidebarContent}
      </aside>

      {/* Mobile Menu Button */}
      <button
        onClick={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
        className="md:hidden fixed top-4 left-4 z-50 p-3 bg-cyber-card border border-cyber-border rounded-lg shadow-lg text-cyber-primary hover:bg-cyber-border transition-colors"
        aria-label="Toggle menu"
      >
        {isMobileMenuOpen ? <X size={24} /> : <Menu size={24} />}
      </button>

      {/* Mobile Sidebar */}
      {isMobileMenuOpen && (
        <>
          {/* Overlay */}
          <div
            className="md:hidden fixed inset-0 bg-black/50 z-40 backdrop-blur-sm"
            onClick={() => setIsMobileMenuOpen(false)}
          />

          {/* Mobile Menu */}
          <aside className="md:hidden fixed left-0 top-0 bottom-0 w-80 bg-cyber-card border-r border-cyber-border z-50 flex flex-col animate-slide-in">
            {sidebarContent}
          </aside>
        </>
      )}
    </>
  );
}

Sidebar.propTypes = {
  activeTab: PropTypes.string.isRequired,
  setActiveTab: PropTypes.func.isRequired
};

SearchBar.propTypes = {
  collapsed: PropTypes.bool.isRequired,
  onNavigate: PropTypes.func.isRequired
};

SectionHeader.propTypes = {
  section: PropTypes.shape({
    id: PropTypes.string.isRequired,
    label: PropTypes.string.isRequired,
    icon: PropTypes.elementType,
    collapsible: PropTypes.bool,
    items: PropTypes.array
  }).isRequired,
  isCollapsed: PropTypes.bool.isRequired,
  onToggle: PropTypes.func.isRequired,
  collapsed: PropTypes.bool.isRequired
};

NavItem.propTypes = {
  item: PropTypes.shape({
    id: PropTypes.string.isRequired,
    label: PropTypes.string.isRequired,
    icon: PropTypes.elementType.isRequired,
    description: PropTypes.string,
    badge: PropTypes.string,
    tooltip: PropTypes.string
  }).isRequired,
  isActive: PropTypes.bool.isRequired,
  onClick: PropTypes.func.isRequired,
  collapsed: PropTypes.bool.isRequired,
  showTooltip: PropTypes.bool
};

QuickActions.propTypes = {
  activeTab: PropTypes.string.isRequired,
  setActiveTab: PropTypes.func.isRequired,
  collapsed: PropTypes.bool.isRequired
};
