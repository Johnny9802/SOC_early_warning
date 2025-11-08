'use client';

import { useState } from 'react';
import PropTypes from 'prop-types';
import { ChevronDown, ChevronUp, Info, ExternalLink, X } from 'lucide-react';

export default function InfoPanel({
  icon: Icon = Info,
  title,
  children,
  variant = 'default',
  collapsible = true,
  defaultOpen = false,
  dismissible = false,
  persistKey = null,
  learnMoreLink = null,
  className = ''
}) {
  const [isOpen, setIsOpen] = useState(() => {
    if (!collapsible) return true;
    if (persistKey) {
      const stored = localStorage.getItem(`info-panel-${persistKey}`);
      if (stored !== null) return stored === 'true';
    }
    return defaultOpen;
  });

  const [isDismissed, setIsDismissed] = useState(() => {
    if (dismissible && persistKey) {
      return localStorage.getItem(`info-panel-dismissed-${persistKey}`) === 'true';
    }
    return false;
  });

  const handleToggle = () => {
    const newState = !isOpen;
    setIsOpen(newState);
    if (persistKey) {
      localStorage.setItem(`info-panel-${persistKey}`, String(newState));
    }
  };

  const handleDismiss = () => {
    setIsDismissed(true);
    if (persistKey) {
      localStorage.setItem(`info-panel-dismissed-${persistKey}`, 'true');
    }
  };

  if (isDismissed) return null;

  const variantStyles = {
    default: 'bg-cyber-primary/5 border-cyber-primary/30',
    info: 'bg-blue-500/5 border-blue-500/30',
    success: 'bg-green-500/5 border-green-500/30',
    warning: 'bg-yellow-500/5 border-yellow-500/30',
    important: 'bg-purple-500/10 border-purple-500/40',
    highlight: 'bg-gradient-to-r from-cyber-primary/10 to-purple-500/10 border-cyber-primary/40'
  };

  const iconColors = {
    default: 'text-cyber-primary',
    info: 'text-blue-400',
    success: 'text-green-400',
    warning: 'text-yellow-400',
    important: 'text-purple-400',
    highlight: 'text-cyber-primary'
  };

  return (
    <div className={`glass rounded-lg border ${variantStyles[variant]} ${className}`}>
      {/* Header */}
      <div
        className={`flex items-center justify-between p-4 ${
          collapsible ? 'cursor-pointer' : ''
        }`}
        onClick={collapsible ? handleToggle : undefined}
      >
        <div className="flex items-center gap-3">
          <div className={`flex-shrink-0 ${iconColors[variant]}`}>
            <Icon size={20} />
          </div>
          <h3 className="text-sm font-semibold text-cyber-text">{title}</h3>
        </div>

        <div className="flex items-center gap-2">
          {dismissible && (
            <button
              onClick={(e) => {
                e.stopPropagation();
                handleDismiss();
              }}
              className="p-1 hover:bg-white/10 rounded transition-colors text-gray-400 hover:text-cyber-text"
              aria-label="Dismiss"
            >
              <X size={16} />
            </button>
          )}
          {collapsible && (
            <div className={`${iconColors[variant]}`}>
              {isOpen ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
            </div>
          )}
        </div>
      </div>

      {/* Content */}
      {isOpen && (
        <div className="px-4 pb-4 space-y-3">
          <div className="text-sm text-gray-300">
            {children}
          </div>

          {learnMoreLink && (
            <a
              href={learnMoreLink}
              target="_blank"
              rel="noopener noreferrer"
              className={`inline-flex items-center gap-1 text-sm ${iconColors[variant]} hover:underline`}
            >
              Learn more
              <ExternalLink size={14} />
            </a>
          )}
        </div>
      )}
    </div>
  );
}

InfoPanel.propTypes = {
  icon: PropTypes.elementType,
  title: PropTypes.string.isRequired,
  children: PropTypes.node.isRequired,
  variant: PropTypes.oneOf(['default', 'info', 'success', 'warning', 'important', 'highlight']),
  collapsible: PropTypes.bool,
  defaultOpen: PropTypes.bool,
  dismissible: PropTypes.bool,
  persistKey: PropTypes.string,
  learnMoreLink: PropTypes.string,
  className: PropTypes.string
};

// Specialized variants for quick use
export function FeatureExplainer({ title, description, features, tips, children }) {
  return (
    <InfoPanel title={title} variant="default" defaultOpen={false} collapsible dismissible>
      {description && <p className="mb-3">{description}</p>}

      {features && features.length > 0 && (
        <ul className="space-y-2 mb-3">
          {features.map((feature, idx) => (
            <li key={idx} className="flex items-start gap-2">
              <span className="text-green-400 flex-shrink-0 mt-0.5">✓</span>
              <div>
                <strong className="text-cyber-text">{feature.title}:</strong>{' '}
                <span className="text-gray-300">{feature.description}</span>
              </div>
            </li>
          ))}
        </ul>
      )}

      {tips && tips.length > 0 && (
        <div className="p-3 bg-cyan-500/10 border border-cyan-500/30 rounded-lg">
          {tips.map((tip, idx) => (
            <p key={idx} className="text-xs text-cyan-300">
              💡 <strong>Pro Tip:</strong> {tip}
            </p>
          ))}
        </div>
      )}

      {children}
    </InfoPanel>
  );
}

FeatureExplainer.propTypes = {
  title: PropTypes.string.isRequired,
  description: PropTypes.string,
  features: PropTypes.arrayOf(
    PropTypes.shape({
      title: PropTypes.string.isRequired,
      description: PropTypes.string.isRequired
    })
  ),
  tips: PropTypes.arrayOf(PropTypes.string),
  children: PropTypes.node
};

export function ProviderExplainer({ name, badge, description, updateFreq, icon: Icon }) {
  return (
    <div className="flex items-start gap-3 p-3 bg-cyber-card rounded border border-cyber-border">
      {Icon && (
        <div className="flex-shrink-0 text-cyber-primary">
          <Icon size={18} />
        </div>
      )}
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2 mb-1">
          <span className="text-sm font-semibold text-cyber-text">{name}</span>
          {badge && (
            <span className="px-2 py-0.5 bg-cyber-primary/20 text-cyber-primary text-xs rounded border border-cyber-primary/40">
              {badge}
            </span>
          )}
        </div>
        <p className="text-xs text-gray-400 mb-1">{description}</p>
        {updateFreq && (
          <p className="text-xs text-gray-500">
            Updates: <span className="text-cyber-primary">{updateFreq}</span>
          </p>
        )}
      </div>
    </div>
  );
}

ProviderExplainer.propTypes = {
  name: PropTypes.string.isRequired,
  badge: PropTypes.string,
  description: PropTypes.string.isRequired,
  updateFreq: PropTypes.string,
  icon: PropTypes.elementType
};
