'use client';

import PropTypes from 'prop-types';

export default function EmptyState({
  icon: Icon,
  title,
  description,
  actions = [],
  className = ''
}) {
  return (
    <div className={`glass p-12 rounded-lg text-center border border-cyber-border ${className}`}>
      {Icon && (
        <div className="flex justify-center mb-4">
          <div className="w-16 h-16 rounded-full bg-cyber-primary/10 flex items-center justify-center">
            <Icon className="text-cyber-primary" size={24} />
          </div>
        </div>
      )}

      <h3 className="text-xl font-semibold text-gray-300 mb-2">{title}</h3>

      {description && (
        <p className="text-sm text-gray-400 mb-6 max-w-md mx-auto">{description}</p>
      )}

      {actions.length > 0 && (
        <div className="flex flex-wrap items-center justify-center gap-3">
          {actions.map((action, idx) => (
            action.href ? (
              <a
                key={idx}
                href={action.href}
                target={action.external ? "_blank" : undefined}
                rel={action.external ? "noopener noreferrer" : undefined}
                className={`px-4 py-2 rounded-lg font-medium text-sm transition-all ${
                  action.primary
                    ? 'bg-cyber-primary text-cyber-bg hover:bg-cyber-primary/90'
                    : 'bg-cyber-card text-gray-400 border border-cyber-border hover:text-cyber-text hover:border-cyber-primary/40'
                }`}
              >
                {action.label}
              </a>
            ) : (
              <button
                key={idx}
                onClick={action.onClick}
                className={`px-4 py-2 rounded-lg font-medium text-sm transition-all ${
                  action.primary
                    ? 'bg-cyber-primary text-cyber-bg hover:bg-cyber-primary/90'
                    : 'bg-cyber-card text-gray-400 border border-cyber-border hover:text-cyber-text hover:border-cyber-primary/40'
                }`}
              >
                {action.label}
              </button>
            )
          ))}
        </div>
      )}
    </div>
  );
}

EmptyState.propTypes = {
  icon: PropTypes.elementType,
  title: PropTypes.string.isRequired,
  description: PropTypes.string,
  actions: PropTypes.arrayOf(
    PropTypes.shape({
      label: PropTypes.string.isRequired,
      onClick: PropTypes.func,
      href: PropTypes.string,
      external: PropTypes.bool,
      primary: PropTypes.bool
    })
  ),
  className: PropTypes.string
};
