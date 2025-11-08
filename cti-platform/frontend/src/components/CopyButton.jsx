'use client';

import { useState } from 'react';
import PropTypes from 'prop-types';
import { Copy, CheckCircle } from 'lucide-react';

export default function CopyButton({ text, label = 'Copy', className = '', size = 16 }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch (err) {
      console.error('Failed to copy:', err);
    }
  };

  return (
    <button
      onClick={handleCopy}
      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-all ${
        copied
          ? 'bg-green-500/10 text-green-400 border border-green-500/40'
          : 'bg-cyber-card text-gray-400 border border-cyber-border hover:text-cyber-text hover:border-cyber-primary/40'
      } ${className}`}
      disabled={copied}
    >
      {copied ? (
        <>
          <CheckCircle size={size} />
          Copied!
        </>
      ) : (
        <>
          <Copy size={size} />
          {label}
        </>
      )}
    </button>
  );
}

CopyButton.propTypes = {
  text: PropTypes.string.isRequired,
  label: PropTypes.string,
  className: PropTypes.string,
  size: PropTypes.number
};
