'use client';

import { useState, useEffect, Suspense } from 'react';
import dynamic from 'next/dynamic';
import axios from 'axios';
import Sidebar from '../components/Sidebar';
import LoadingSkeleton from '../components/LoadingSkeleton';

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3001';

// Dynamic imports with lazy loading for all tab components
// Using ssr: false for client-side only rendering to reduce initial bundle
const OverviewTab = dynamic(() => import('../components/OverviewTab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const DetectionTab = dynamic(() => import('../components/DetectionTab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const GeographicTab = dynamic(() => import('../components/GeographicTab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const CVETab = dynamic(() => import('../components/CVETab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const CVEPredictionTab = dynamic(() => import('../components/CVEPredictionTab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const IntelligenceGraphTab = dynamic(() => import('../components/IntelligenceGraphTab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const ThreatActorsTab = dynamic(() => import('../components/ThreatActorsTab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const MalwareTab = dynamic(() => import('../components/MalwareTab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const TrendsTab = dynamic(() => import('../components/TrendsTab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const NationalSecurityTab = dynamic(() => import('../components/NationalSecurityTab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const EnhancedNCSCCDashboard = dynamic(() => import('../components/EnhancedNCSCCDashboard'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const IOCIntelligenceTab = dynamic(() => import('../components/IOCIntelligenceTab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const RealTimeThreatTab = dynamic(() => import('../components/RealTimeThreatTab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const VulnerabilityDashboard = dynamic(() => import('../components/VulnerabilityDashboard'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const CVEMapsTab = dynamic(() => import('../components/CVEMapsTab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

// NEW: Missing route components
const SettingsTab = dynamic(() => import('../components/SettingsTab'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const ConnectorStatusPage = dynamic(() => import('../components/ConnectorStatusPage'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

const OSVPackageSearch = dynamic(() => import('../components/OSVPackageSearch'), {
  loading: () => <LoadingSkeleton type="dashboard" />,
  ssr: false
});

// Dynamic imports for modal components (only loaded when needed)
const ChatBot = dynamic(() => import('../components/ChatBot'), {
  loading: () => <LoadingSkeleton type="minimal" />,
  ssr: false
});

const ActivityPanel = dynamic(() => import('../components/ActivityPanel'), {
  loading: () => <LoadingSkeleton type="minimal" />,
  ssr: false
});

const WelcomeModal = dynamic(() => import('../components/WelcomeModal'), {
  loading: () => <LoadingSkeleton type="minimal" />,
  ssr: false
});

export default function Home() {
  const [activeTab, setActiveTab] = useState('overview');
  const [isChatOpen, setIsChatOpen] = useState(false);
  const [isActivityOpen, setIsActivityOpen] = useState(false);
  const [showWelcome, setShowWelcome] = useState(false);
  const [unreadCount, setUnreadCount] = useState(0);

  // Check if welcome modal should be shown on first load
  useEffect(() => {
    const hasSeenWelcome = localStorage.getItem('cti_welcome_dismissed');
    if (!hasSeenWelcome) {
      // Small delay for better UX
      setTimeout(() => {
        setShowWelcome(true);
      }, 500);
    }
  }, []);

  // Fetch unread activity count
  useEffect(() => {
    const fetchUnreadCount = async () => {
      try {
        const response = await axios.get(`${API_BASE}/api/activities/recent?unreadOnly=true`);
        if (response.data.success) {
          setUnreadCount(response.data.unreadCount || 0);
        }
      } catch (error) {
        console.error('Error fetching unread count:', error);
      }
    };

    // Initial fetch
    fetchUnreadCount();

    // Poll every 30 seconds for updates
    const interval = setInterval(fetchUnreadCount, 30000);
    return () => clearInterval(interval);
  }, []);

  // Callback when activities are read
  const handleActivitiesRead = () => {
    setUnreadCount(0);
  };

  // Function to manually show welcome modal (can be called from help button)
  const openWelcomeModal = () => {
    setShowWelcome(true);
  };

  // Handle navigation from welcome modal
  const handleWelcomeNavigate = (sectionId) => {
    setActiveTab(sectionId);
  };

  const renderContent = () => {
    // Wrap each tab component in Suspense for graceful loading
    switch (activeTab) {
      case 'overview':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <OverviewTab />
          </Suspense>
        );
      case 'national-security':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <EnhancedNCSCCDashboard />
          </Suspense>
        );
      case 'ioc-intelligence':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <IOCIntelligenceTab />
          </Suspense>
        );
      case 'detection':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <DetectionTab />
          </Suspense>
        );
      case 'geographic':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <GeographicTab />
          </Suspense>
        );
      case 'cve':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <CVETab />
          </Suspense>
        );
      case 'cve-prediction':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <CVEPredictionTab />
          </Suspense>
        );
      case 'real-time-threat':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <RealTimeThreatTab />
          </Suspense>
        );
      case 'vulnerability-management':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <VulnerabilityDashboard />
          </Suspense>
        );
      case 'cve-maps':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <CVEMapsTab />
          </Suspense>
        );
      case 'threat-actors':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <ThreatActorsTab />
          </Suspense>
        );
      case 'malware':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <MalwareTab />
          </Suspense>
        );
      case 'intel-graph':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <IntelligenceGraphTab />
          </Suspense>
        );
      case 'trends':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <TrendsTab />
          </Suspense>
        );
      // NEW: Fixed broken routes
      case 'connector-status':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <ConnectorStatusPage />
          </Suspense>
        );
      case 'settings':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <SettingsTab />
          </Suspense>
        );
      case 'osv-search':
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <OSVPackageSearch />
          </Suspense>
        );
      // AI Chat - trigger floating ChatBot instead of inline content
      case 'chat':
        setIsChatOpen(true);
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <OverviewTab />
          </Suspense>
        );
      default:
        return (
          <Suspense fallback={<LoadingSkeleton type="dashboard" />}>
            <OverviewTab />
          </Suspense>
        );
    }
  };

  return (
    <div className="flex h-screen bg-cyber-bg overflow-hidden">
      {/* QUICK WIN 5: Skip Navigation Link for Accessibility */}
      <a href="#main-content" className="skip-navigation">
        Skip to main content
      </a>

      <Sidebar activeTab={activeTab} setActiveTab={setActiveTab} />

      <main id="main-content" className="flex-1 overflow-auto">
        <div className="p-6 md:p-8 max-w-7xl mx-auto">
          {renderContent()}
        </div>
      </main>

      {/* Activity Panel toggle button */}
      <button
        onClick={() => setIsActivityOpen(!isActivityOpen)}
        className="fixed right-6 w-14 h-14 bg-cyber-card border border-cyber-border text-gray-400 hover:text-yellow-400 hover:border-yellow-400 rounded-full shadow-lg hover:shadow-yellow-400/30 transition-all z-40 flex items-center justify-center hover:scale-110"
        style={{ bottom: '168px' }}
        aria-label="Toggle activity panel"
        title="Recent Activity"
      >
        <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9" />
        </svg>
        {/* Notification Badge - Dynamic based on API */}
        {!isActivityOpen && unreadCount > 0 && (
          <span className="absolute -top-1 -right-1 w-5 h-5 bg-yellow-500 text-black text-xs font-bold rounded-full flex items-center justify-center animate-pulse">
            {unreadCount > 9 ? '9+' : unreadCount}
          </span>
        )}
      </button>

      {/* Help button to reopen welcome modal */}
      <button
        onClick={openWelcomeModal}
        className="fixed bottom-24 right-6 w-14 h-14 bg-cyber-card border border-cyber-border text-gray-400 hover:text-cyber-primary hover:border-cyber-primary rounded-full shadow-lg hover:shadow-cyber-primary/30 transition-all z-40 flex items-center justify-center hover:scale-110"
        aria-label="Show platform guide"
        title="Show platform guide"
      >
        <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
        </svg>
      </button>

      {/* Chat toggle button */}
      <button
        onClick={() => setIsChatOpen(!isChatOpen)}
        className="fixed bottom-6 right-6 w-14 h-14 bg-cyber-primary text-cyber-bg rounded-full shadow-lg hover:shadow-cyber-primary/50 transition-all z-40 flex items-center justify-center hover:scale-110"
        aria-label="Toggle chat"
      >
        <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M8 10h.01M12 10h.01M16 10h.01M9 16H5a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v8a2 2 0 01-2 2h-5l-5 5v-5z" />
        </svg>
      </button>

      {/* Activity Panel - Lazy loaded only when opened */}
      {isActivityOpen && (
        <Suspense fallback={<LoadingSkeleton type="minimal" />}>
          <ActivityPanel
            onClose={() => setIsActivityOpen(false)}
            onActivitiesRead={handleActivitiesRead}
          />
        </Suspense>
      )}

      {/* ChatBot - Lazy loaded only when opened */}
      {isChatOpen && (
        <Suspense fallback={<LoadingSkeleton type="minimal" />}>
          <ChatBot onClose={() => setIsChatOpen(false)} />
        </Suspense>
      )}

      {/* Welcome Modal - Lazy loaded only when shown */}
      {showWelcome && (
        <Suspense fallback={<LoadingSkeleton type="minimal" />}>
          <WelcomeModal
            onClose={() => setShowWelcome(false)}
            onNavigate={handleWelcomeNavigate}
          />
        </Suspense>
      )}
    </div>
  );
}
