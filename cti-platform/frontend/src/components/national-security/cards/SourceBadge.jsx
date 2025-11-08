import PropTypes from 'prop-types';
import { ExternalLink } from 'lucide-react';

/**
 * Source Badge Component
 * Displays a clickable badge for external sources
 */
export default function SourceBadge({ source, compact = false }) {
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
}

SourceBadge.propTypes = {
  source: PropTypes.shape({
    url: PropTypes.string,
    name: PropTypes.string,
    confidence: PropTypes.number
  }),
  compact: PropTypes.bool
};
