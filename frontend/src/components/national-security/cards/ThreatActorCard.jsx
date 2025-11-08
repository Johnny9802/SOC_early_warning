import PropTypes from 'prop-types';
import { Users } from 'lucide-react';
import SourceBadge from './SourceBadge';

/**
 * Threat Actor Card Component
 * Displays information about a threat actor or APT group
 */
export default function ThreatActorCard({ actor }) {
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
}

ThreatActorCard.propTypes = {
  actor: PropTypes.shape({
    name: PropTypes.string.isRequired,
    aliases: PropTypes.array,
    sophistication: PropTypes.number,
    campaigns: PropTypes.number,
    motivation: PropTypes.string,
    lastSeen: PropTypes.string,
    sources: PropTypes.array
  }).isRequired
};
