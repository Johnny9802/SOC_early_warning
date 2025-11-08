'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import {
  X, Shield, Home, Network, Users, Bug, Globe, FileWarning,
  Radar, TrendingUp, ChevronRight, Info, BookOpen, CheckCircle
} from 'lucide-react';

const platformSections = [
  {
    id: 'overview',
    icon: Home,
    title: 'Overview Dashboard',
    description: 'Real-time threat intelligence analytics with comprehensive metrics on active threats, vulnerabilities, and security operations. Monitor key performance indicators and system health at a glance.',
    features: ['Live threat metrics', 'Security analytics', 'System health monitoring'],
    color: 'text-cyan-400'
  },
  {
    id: 'national-security',
    icon: Shield,
    title: 'National Cyber Security Command Center',
    description: 'Advanced analysis of APT (Advanced Persistent Threat) campaigns targeting government institutions and critical infrastructure. Track nation-state actors and their tactics.',
    features: ['APT campaign tracking', 'Government threat analysis', 'Critical infrastructure monitoring'],
    color: 'text-red-400',
    badge: 'PRIORITY'
  },
  {
    id: 'threat-actors',
    icon: Users,
    title: 'Threat Actors',
    description: 'Comprehensive database of known threat groups, their methodologies, targeting patterns, and attribution information from global threat intelligence sources.',
    features: ['Group profiles', 'Attribution data', 'Activity timelines'],
    color: 'text-purple-400'
  },
  {
    id: 'malware',
    icon: Bug,
    title: 'Malware Families',
    description: 'Detailed catalog of malware families, variants, and tools used by threat actors. Includes technical analysis, indicators of compromise, and detection signatures.',
    features: ['Malware analysis', 'IOC extraction', 'Family relationships'],
    color: 'text-orange-400'
  },
  {
    id: 'geographic',
    icon: Globe,
    title: 'Geographic Threat Map',
    description: 'Interactive visualization of global threat distribution, attack origins, and targeted regions. Identify geographical patterns in cyber threat activity.',
    features: ['Global threat visualization', 'Attack origin tracking', 'Regional threat patterns'],
    color: 'text-green-400'
  },
  {
    id: 'cve',
    icon: FileWarning,
    title: 'CVE Intelligence',
    description: 'Track Common Vulnerabilities and Exposures with real-time updates, severity assessments, and exploitation intelligence. Filter by year, severity, and affected products.',
    features: ['CVE database', 'Severity scoring', 'Exploitation tracking'],
    color: 'text-yellow-400'
  },
  {
    id: 'detection',
    icon: Radar,
    title: 'Detection Engineering',
    description: 'Detection rules, SIEM integration patterns, and security operations workflows. Transform threat intelligence into actionable detection logic.',
    features: ['Detection rules', 'SIEM integration', 'Alert management'],
    color: 'text-blue-400'
  },
  {
    id: 'intel-graph',
    icon: Network,
    title: 'Intelligence Graph',
    description: 'Visual relationship mapping between threat actors, malware, vulnerabilities, and infrastructure. Discover hidden connections in threat intelligence data.',
    features: ['Entity relationships', 'Visual analytics', 'Connection discovery'],
    color: 'text-pink-400'
  },
  {
    id: 'trends',
    icon: TrendingUp,
    title: 'Trends Analysis',
    description: 'Identify emerging threat patterns, trending attack techniques, and evolving threat landscapes. Predictive analytics for proactive defense.',
    features: ['Trend identification', 'Predictive analytics', 'Threat evolution tracking'],
    color: 'text-indigo-400'
  }
];

export default function WelcomeModal({ onClose, onNavigate }) {
  const [currentSlide, setCurrentSlide] = useState(0);
  const [dontShowAgain, setDontShowAgain] = useState(false);
  const [isClosing, setIsClosing] = useState(false);

  // Prevent body scroll when modal is open
  useEffect(() => {
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = 'unset';
    };
  }, []);

  // Keyboard navigation
  useEffect(() => {
    const handleKeyPress = (e) => {
      if (e.key === 'Escape') {
        handleClose();
      } else if (e.key === 'ArrowRight' && currentSlide < platformSections.length) {
        setCurrentSlide(prev => Math.min(prev + 1, platformSections.length));
      } else if (e.key === 'ArrowLeft' && currentSlide > 0) {
        setCurrentSlide(prev => Math.max(prev - 1, 0));
      }
    };

    window.addEventListener('keydown', handleKeyPress);
    return () => window.removeEventListener('keydown', handleKeyPress);
  }, [currentSlide]);

  const handleClose = () => {
    if (dontShowAgain) {
      localStorage.setItem('cti_welcome_dismissed', 'true');
    }
    setIsClosing(true);
    setTimeout(() => {
      onClose();
    }, 300);
  };

  const handleNavigateToSection = (sectionId) => {
    if (dontShowAgain) {
      localStorage.setItem('cti_welcome_dismissed', 'true');
    }
    onNavigate(sectionId);
    onClose();
  };

  const isIntroSlide = currentSlide === 0;
  const currentSection = platformSections[currentSlide - 1];

  return (
    <div
      className={`fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm transition-opacity duration-300 ${
        isClosing ? 'opacity-0' : 'opacity-100'
      }`}
      onClick={(e) => {
        if (e.target === e.currentTarget) handleClose();
      }}
    >
      <div
        className={`relative bg-cyber-card border border-cyber-border rounded-2xl shadow-2xl max-w-4xl w-full max-h-[90vh] overflow-hidden transition-all duration-300 ${
          isClosing ? 'scale-95 opacity-0' : 'scale-100 opacity-100'
        }`}
        role="dialog"
        aria-modal="true"
        aria-labelledby="welcome-modal-title"
      >
        {/* Close button */}
        <button
          onClick={handleClose}
          className="absolute top-4 right-4 z-10 p-2 rounded-lg bg-cyber-border/50 hover:bg-cyber-border text-gray-400 hover:text-cyber-text transition-all hover:rotate-90"
          aria-label="Close welcome modal"
        >
          <X size={20} />
        </button>

        {/* Progress indicator */}
        <div className="absolute top-0 left-0 right-0 h-1 bg-cyber-border">
          <div
            className="h-full bg-gradient-to-r from-cyber-primary to-cyber-secondary transition-all duration-300"
            style={{ width: `${(currentSlide / platformSections.length) * 100}%` }}
          />
        </div>

        {/* Content */}
        <div className="p-8 overflow-y-auto max-h-[calc(90vh-120px)] custom-scrollbar">
          {isIntroSlide ? (
            // Introduction Slide
            <div className="text-center space-y-6 py-8">
              <div className="flex justify-center">
                <div className="p-6 bg-gradient-to-br from-cyber-primary/20 to-cyber-secondary/20 rounded-full">
                  <Shield size={64} className="text-cyber-primary animate-pulse-slow" />
                </div>
              </div>

              <div>
                <h1 id="welcome-modal-title" className="text-4xl font-bold text-cyber-primary glow-text mb-2">
                  Welcome to CTI Platform
                </h1>
                <p className="text-xl text-cyber-text">Cyber Threat Intelligence Platform</p>
              </div>

              <div className="max-w-2xl mx-auto space-y-4 text-left">
                <div className="p-4 bg-cyber-bg/50 rounded-lg border border-cyber-border/50">
                  <div className="flex items-start gap-3">
                    <Info className="text-cyber-primary mt-1 flex-shrink-0" size={20} />
                    <div>
                      <h3 className="font-semibold text-cyber-text mb-1">What is CTI Platform?</h3>
                      <p className="text-sm text-gray-400">
                        A comprehensive threat intelligence platform aggregating data from multiple sources including
                        OpenCTI, CVE databases, VirusTotal, and custom threat feeds. Designed for security analysts,
                        researchers, and incident responders.
                      </p>
                    </div>
                  </div>
                </div>

                <div className="p-4 bg-cyber-bg/50 rounded-lg border border-cyber-border/50">
                  <div className="flex items-start gap-3">
                    <BookOpen className="text-cyber-secondary mt-1 flex-shrink-0" size={20} />
                    <div>
                      <h3 className="font-semibold text-cyber-text mb-1">Key Capabilities</h3>
                      <ul className="text-sm text-gray-400 space-y-1">
                        <li className="flex items-center gap-2">
                          <CheckCircle size={14} className="text-cyber-success" />
                          Real-time threat intelligence aggregation
                        </li>
                        <li className="flex items-center gap-2">
                          <CheckCircle size={14} className="text-cyber-success" />
                          APT and nation-state threat tracking
                        </li>
                        <li className="flex items-center gap-2">
                          <CheckCircle size={14} className="text-cyber-success" />
                          Vulnerability intelligence and CVE monitoring
                        </li>
                        <li className="flex items-center gap-2">
                          <CheckCircle size={14} className="text-cyber-success" />
                          Geographic threat visualization
                        </li>
                        <li className="flex items-center gap-2">
                          <CheckCircle size={14} className="text-cyber-success" />
                          Detection engineering and SIEM integration
                        </li>
                      </ul>
                    </div>
                  </div>
                </div>
              </div>

              <p className="text-gray-400 text-sm">
                Let&apos;s take a quick tour of the platform&apos;s main sections
              </p>

              <button
                onClick={() => setCurrentSlide(1)}
                className="inline-flex items-center gap-2 px-8 py-3 bg-gradient-to-r from-cyber-primary to-cyber-secondary text-cyber-bg font-semibold rounded-lg hover:shadow-lg hover:shadow-cyber-primary/50 transition-all"
              >
                Start Tour
                <ChevronRight size={20} />
              </button>
            </div>
          ) : (
            // Section Detail Slide
            <div className="space-y-6">
              <div className="flex items-start gap-4">
                <div className={`p-4 bg-cyber-bg rounded-xl ${currentSection.color}`}>
                  <currentSection.icon size={32} />
                </div>
                <div className="flex-1">
                  <div className="flex items-center gap-3 mb-2">
                    <h2 className="text-2xl font-bold text-cyber-text">
                      {currentSection.title}
                    </h2>
                    {currentSection.badge && (
                      <span className="px-2 py-1 bg-red-500/20 text-red-400 text-xs font-bold rounded uppercase border border-red-500/30">
                        {currentSection.badge}
                      </span>
                    )}
                  </div>
                  <p className="text-gray-400">
                    {currentSection.description}
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3">
                <div className="p-4 bg-cyber-bg/50 rounded-lg border border-cyber-border/50">
                  <h3 className="text-sm font-semibold text-cyber-text mb-3 flex items-center gap-2">
                    <CheckCircle size={16} className="text-cyber-success" />
                    Key Features
                  </h3>
                  <ul className="space-y-2">
                    {currentSection.features.map((feature, idx) => (
                      <li key={idx} className="text-sm text-gray-400 flex items-center gap-2">
                        <div className="w-1.5 h-1.5 rounded-full bg-cyber-primary" />
                        {feature}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              <button
                onClick={() => handleNavigateToSection(currentSection.id)}
                className="w-full flex items-center justify-center gap-2 px-6 py-3 bg-cyber-primary/10 text-cyber-primary border border-cyber-primary/30 rounded-lg hover:bg-cyber-primary/20 transition-all group"
              >
                Open {currentSection.title}
                <ChevronRight size={18} className="group-hover:translate-x-1 transition-transform" />
              </button>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="p-6 border-t border-cyber-border bg-cyber-bg/30">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-2">
              <input
                type="checkbox"
                id="dont-show-again"
                checked={dontShowAgain}
                onChange={(e) => setDontShowAgain(e.target.checked)}
                className="w-4 h-4 rounded border-cyber-border bg-cyber-card text-cyber-primary focus:ring-2 focus:ring-cyber-primary/50"
              />
              <label htmlFor="dont-show-again" className="text-sm text-gray-400 cursor-pointer">
                Don&apos;t show this again
              </label>
            </div>

            <div className="flex items-center gap-3">
              {/* Slide indicators */}
              <div className="hidden sm:flex items-center gap-1.5">
                {[...Array(platformSections.length + 1)].map((_, idx) => (
                  <button
                    key={idx}
                    onClick={() => setCurrentSlide(idx)}
                    className={`h-2 rounded-full transition-all ${
                      currentSlide === idx
                        ? 'w-8 bg-cyber-primary'
                        : 'w-2 bg-cyber-border hover:bg-cyber-border/70'
                    }`}
                    aria-label={`Go to slide ${idx + 1}`}
                  />
                ))}
              </div>

              {/* Navigation buttons */}
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setCurrentSlide(prev => Math.max(0, prev - 1))}
                  disabled={currentSlide === 0}
                  className="px-4 py-2 text-sm text-gray-400 hover:text-cyber-text disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
                >
                  Previous
                </button>

                {currentSlide < platformSections.length ? (
                  <button
                    onClick={() => setCurrentSlide(prev => prev + 1)}
                    className="px-4 py-2 text-sm bg-cyber-primary text-cyber-bg rounded-lg hover:shadow-lg hover:shadow-cyber-primary/30 transition-all flex items-center gap-1"
                  >
                    Next
                    <ChevronRight size={16} />
                  </button>
                ) : (
                  <button
                    onClick={handleClose}
                    className="px-4 py-2 text-sm bg-cyber-success text-white rounded-lg hover:shadow-lg hover:shadow-cyber-success/30 transition-all"
                  >
                    Get Started
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Keyboard hints */}
          <div className="mt-4 pt-4 border-t border-cyber-border/50 flex items-center justify-center gap-4 text-xs text-gray-400">
            <span className="flex items-center gap-1">
              <kbd className="px-2 py-1 bg-cyber-card border border-cyber-border rounded text-[10px]">←</kbd>
              <kbd className="px-2 py-1 bg-cyber-card border border-cyber-border rounded text-[10px]">→</kbd>
              Navigate
            </span>
            <span className="flex items-center gap-1">
              <kbd className="px-2 py-1 bg-cyber-card border border-cyber-border rounded text-[10px]">ESC</kbd>
              Close
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

WelcomeModal.propTypes = {
  onClose: PropTypes.func.isRequired,
  onNavigate: PropTypes.func.isRequired
};
