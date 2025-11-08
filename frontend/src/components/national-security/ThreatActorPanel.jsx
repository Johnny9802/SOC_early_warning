'use client';

import React, { memo } from 'react';
import PropTypes from 'prop-types';
import { Users, ExternalLink } from 'lucide-react';

/**
 * Source Badge Component (minimal version for actor sources)
 */
const SourceBadge = memo(({ source, compact = false }) => {
  if (!source || !source.url) return null;

  return (
    <a
      href={source.url}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex items-center gap-1 px-2 py-0.5 bg-cyber-border hover:bg-cyber-primary/20 rounded text-xs text-cyber-primary transition-colors group"
      title={`${source.name} - Click to view source`}
    >
      <ExternalLink size={12} className="group-hover:scale-110 transition-transform" />
      {!compact && <span className="text-[10px]">{source.name}</span>}
      {source.confidence && <span className="opacity-60 text-[10px]">({source.confidence}%)</span>}
    </a>
  );
});

SourceBadge.displayName = 'SourceBadge';

SourceBadge.propTypes = {
  source: PropTypes.shape({
    url: PropTypes.string,
    name: PropTypes.string,
    confidence: PropTypes.number
  }),
  compact: PropTypes.bool
};

/**
 * Threat Actor Card Component
 * Displays individual threat actor information
 */
const ThreatActorCard = memo(({ actor }) => {
  const sophisticationStars = '★'.repeat(Math.min(actor.sophistication || 3, 5));
  const activityColor = actor.campaigns >= 3 ? 'text-red-400' :
                       actor.campaigns >= 2 ? 'text-orange-400' : 'text-yellow-400';

  return (
    <div className="bg-cyber-card border border-cyber-border rounded-lg p-3 hover:border-cyber-primary/50 transition-all">
      <div className="flex items-start justify-between mb-2">
        <div>
          <h3 className="font-semibold text-cyber-text text-sm mb-0.5">{actor.name}</h3>
          {actor.aliases && actor.aliases.length > 0 && (
            <p className="text-[10px] text-gray-400">
              aka {actor.aliases.slice(0, 2).join(', ')}
            </p>
          )}
        </div>
        <div className="flex items-center gap-1">
          <Users size={14} className="text-cyber-primary" />
        </div>
      </div>

      <div className="space-y-1.5 text-xs mb-2">
        <div className="flex items-center justify-between">
          <span className="text-gray-400 text-[11px]">Sophistication</span>
          <span className="text-yellow-400 text-xs">{sophisticationStars}</span>
        </div>

        <div className="flex items-center justify-between">
          <span className="text-gray-400 text-[11px]">Active Campaigns</span>
          <span className={`font-semibold ${activityColor}`}>{actor.campaigns}</span>
        </div>

        {actor.motivation && (
          <div className="flex items-center justify-between">
            <span className="text-gray-400 text-[11px]">Motivation</span>
            <span className="text-gray-300 text-[10px] capitalize">{actor.motivation}</span>
          </div>
        )}

        {actor.lastSeen && (
          <div className="pt-1.5 border-t border-cyber-border text-[10px] text-gray-400">
            Last seen: {new Date(actor.lastSeen).toLocaleDateString()}
          </div>
        )}
      </div>

      {/* Actor Sources */}
      {actor.sources && actor.sources.length > 0 && (
        <div className="border-t border-cyber-border pt-2">
          <div className="flex items-center gap-1.5 flex-wrap">
            <span className="text-[10px] text-gray-400">View in:</span>
            {actor.sources.map((source, idx) => (
              <SourceBadge key={idx} source={source} compact />
            ))}
          </div>
        </div>
      )}
    </div>
  );
});

ThreatActorCard.displayName = 'ThreatActorCard';

ThreatActorCard.propTypes = {
  actor: PropTypes.shape({
    name: PropTypes.string.isRequired,
    aliases: PropTypes.arrayOf(PropTypes.string),
    sophistication: PropTypes.number,
    campaigns: PropTypes.number,
    motivation: PropTypes.string,
    lastSeen: PropTypes.string,
    sources: PropTypes.array
  }).isRequired
};

/**
 * Threat Actor Panel Component
 * Displays a list of threat actors
 */
const ThreatActorPanel = memo(({ threatActors }) => {
  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-bold text-cyber-text">Active Threat Actors</h2>
      </div>

      <div className="space-y-2 max-h-[600px] overflow-y-auto scrollbar-thin scrollbar-thumb-cyber-border scrollbar-track-transparent">
        {threatActors.length > 0 ? (
          threatActors.map(actor => (
            <ThreatActorCard key={actor.id || actor.name} actor={actor} />
          ))
        ) : (
          <div className="bg-cyber-card border border-cyber-border rounded-lg p-6 text-center">
            <Users className="mx-auto mb-2 text-gray-300" size={32} />
            <p className="text-xs text-gray-400">No threat actors detected</p>
          </div>
        )}
      </div>
    </div>
  );
});

ThreatActorPanel.displayName = 'ThreatActorPanel';

ThreatActorPanel.propTypes = {
  threatActors: PropTypes.array.isRequired
};

export default ThreatActorPanel;
