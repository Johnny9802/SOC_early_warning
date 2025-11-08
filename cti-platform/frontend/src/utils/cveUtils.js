/**
 * CVE Utilities - Centralized helper functions for CVE data normalization
 * ✅ FIXED: Standardized date formatting and severity normalization
 */

/**
 * Format date to ISO 8601 format (YYYY-MM-DD HH:MM:SS)
 * Consistent across all browsers and locales
 * @param {string|Date} value - Date value to format
 * @returns {string} Formatted date or 'Unknown'
 */
export const formatDate = (value) => {
  if (!value) return 'Unknown';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'Unknown';

  // Format: YYYY-MM-DD HH:MM:SS (ISO 8601 without timezone)
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  const hours = String(date.getHours()).padStart(2, '0');
  const minutes = String(date.getMinutes()).padStart(2, '0');
  const seconds = String(date.getSeconds()).padStart(2, '0');

  return `${year}-${month}-${day} ${hours}:${minutes}:${seconds}`;
};

/**
 * Format date to short format (YYYY-MM-DD)
 * @param {string|Date} value - Date value to format
 * @returns {string} Formatted date or 'Unknown'
 */
export const formatDateShort = (value) => {
  if (!value) return 'Unknown';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'Unknown';
  return date.toISOString().split('T')[0]; // YYYY-MM-DD
};

/**
 * Get relative time (e.g., "2 days ago")
 * @param {string|Date} value - Date value
 * @returns {string} Relative time or 'Unknown'
 */
export const formatRelativeTime = (value) => {
  if (!value) return 'Unknown';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'Unknown';

  const now = Date.now();
  const diff = now - date.getTime();
  const seconds = Math.floor(diff / 1000);
  const minutes = Math.floor(seconds / 60);
  const hours = Math.floor(minutes / 60);
  const days = Math.floor(hours / 24);
  const weeks = Math.floor(days / 7);
  const months = Math.floor(days / 30);
  const years = Math.floor(days / 365);

  if (years > 0) return `${years} year${years > 1 ? 's' : ''} ago`;
  if (months > 0) return `${months} month${months > 1 ? 's' : ''} ago`;
  if (weeks > 0) return `${weeks} week${weeks > 1 ? 's' : ''} ago`;
  if (days > 0) return `${days} day${days > 1 ? 's' : ''} ago`;
  if (hours > 0) return `${hours} hour${hours > 1 ? 's' : ''} ago`;
  if (minutes > 0) return `${minutes} minute${minutes > 1 ? 's' : ''} ago`;
  return 'Just now';
};

/**
 * ✅ FIXED: Unified severity normalization
 * Single source of truth for severity calculation
 * @param {string|null} severity - Severity string from API
 * @param {number|string} cvssScore - CVSS score (0-10)
 * @returns {string} Normalized severity: 'critical', 'high', 'medium', 'low', or 'unknown'
 */
export const normalizeSeverity = (severity, cvssScore) => {
  // Priority 1: Use provided severity if it's valid
  if (severity) {
    const normalized = severity.toString().toLowerCase();
    if (['critical', 'high', 'medium', 'low'].includes(normalized)) {
      return normalized;
    }
    // Map alternative severity names
    if (normalized === 'none' || normalized === 'informational' || normalized === 'info') {
      return 'low';
    }
  }

  // Priority 2: Calculate from CVSS score
  const score = parseFloat(cvssScore);
  if (!Number.isFinite(score)) return 'unknown';

  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score > 0) return 'low';
  return 'unknown';
};

/**
 * Get severity color (for KEV escalation badges)
 * @param {string} severity - Severity level
 * @returns {string} Tailwind CSS classes for background and text
 */
export const getSeverityColor = (severity) => {
  switch (severity?.toLowerCase()) {
    case 'gravissimo':
      return 'bg-red-900 text-white animate-pulse border-2 border-red-500';
    case 'critical':
      return 'bg-red-700 text-white border border-red-500';
    case 'high':
      return 'bg-orange-600 text-white border border-orange-400';
    case 'medium':
      return 'bg-yellow-600 text-white border border-yellow-400';
    case 'low':
      return 'bg-green-600 text-white border border-green-400';
    default:
      return 'bg-gray-600 text-white border border-gray-400';
  }
};

/**
 * Get severity label with escalation indicator
 * @param {string} severity - Current severity level
 * @param {boolean} isEscalated - Whether severity was escalated
 * @param {string} originalSeverity - Original severity before escalation
 * @returns {string} Display label
 */
export const getSeverityLabel = (severity, isEscalated = false, originalSeverity = null) => {
  const severityUpper = severity?.toUpperCase() || 'UNKNOWN';

  if (isEscalated && originalSeverity) {
    return `${severityUpper} (was ${originalSeverity.toUpperCase()})`;
  }

  return severityUpper;
};

/**
 * Get severity badge CSS classes
 * @param {string} severity - Severity level
 * @returns {string} Tailwind CSS classes
 */
export const getSeverityBadgeClass = (severity) => {
  switch (severity?.toLowerCase()) {
    case 'gravissimo':
      return 'bg-gradient-to-r from-red-600 to-red-900 text-white border-2 border-red-500 animate-pulse font-bold shadow-lg shadow-red-500/50';
    case 'critical':
      return 'bg-red-500/20 text-red-400 border border-red-500/40';
    case 'high':
      return 'bg-orange-500/20 text-orange-300 border border-orange-500/40';
    case 'medium':
      return 'bg-yellow-500/20 text-yellow-300 border border-yellow-500/40';
    case 'low':
      return 'bg-green-500/20 text-green-300 border border-green-500/40';
    default:
      return 'bg-gray-500/20 text-gray-300 border border-gray-600/40';
  }
};

/**
 * Get severity icon CSS classes
 * @param {string} severity - Severity level
 * @returns {string} Tailwind CSS classes for icon color
 */
export const getSeverityIconClass = (severity) => {
  switch (severity?.toLowerCase()) {
    case 'critical':
      return 'text-red-400';
    case 'high':
      return 'text-orange-300';
    case 'medium':
      return 'text-yellow-300';
    case 'low':
      return 'text-green-300';
    default:
      return 'text-gray-400';
  }
};

/**
 * Get severity sorting value (higher = more severe)
 * @param {string} severity - Severity level
 * @returns {number} Numeric value for sorting
 */
export const getSeveritySortValue = (severity) => {
  const severityOrder = {
    gravissimo: 5,
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
    unknown: 0
  };
  return severityOrder[severity?.toLowerCase()] || 0;
};

/**
 * Build sort comparator function
 * @param {string} sortBy - Field to sort by ('date', 'severity', 'cvss', 'cveId')
 * @param {string} sortDirection - 'asc' or 'desc'
 * @returns {Function} Comparator function for Array.sort()
 */
export const getSortComparator = (sortBy, sortDirection) => {
  return (a, b) => {
    let comparison = 0;

    switch (sortBy) {
      case 'date':
        comparison = new Date(b.published || 0) - new Date(a.published || 0);
        break;
      case 'severity':
        const aSev = getSeveritySortValue(a.severity);
        const bSev = getSeveritySortValue(b.severity);
        comparison = bSev - aSev;
        break;
      case 'cvss':
        comparison = (b.cvss_score || b.cvss || 0) - (a.cvss_score || a.cvss || 0);
        break;
      case 'cveId':
        comparison = (a.id || a.cve_id || '').localeCompare(b.id || b.cve_id || '');
        break;
      default:
        comparison = new Date(b.published || 0) - new Date(a.published || 0);
    }

    return sortDirection === 'asc' ? -comparison : comparison;
  };
};

/**
 * Check if text matches search term
 * @param {Object} cve - CVE object
 * @param {string} searchTerm - Search term (lowercase)
 * @returns {boolean} True if matches
 */
export const matchesSearchTerm = (cve, searchTerm) => {
  if (!searchTerm) return true;

  const term = searchTerm.toLowerCase();

  // Search in CVE ID
  if (cve.id?.toLowerCase().includes(term)) return true;
  if (cve.cve_id?.toLowerCase().includes(term)) return true;

  // Search in summary/description
  if (cve.summary?.toLowerCase().includes(term)) return true;
  if (cve.description?.toLowerCase().includes(term)) return true;

  // Search in vulnerable products
  if (cve.vulnerable_products?.some(product =>
    product?.toLowerCase().includes(term)
  )) return true;

  return false;
};

/**
 * Get provider label
 * @param {string} providerId - Provider identifier
 * @returns {string} Human-readable label
 */
export const getProviderLabel = (providerId) => {
  const providers = {
    database: 'Local Database',
    vendor: 'Vendor Sources',
    nvd: 'NVD',
    cve_org: 'CVE.org',
    circl: 'CIRCL',
    opencti: 'OpenCTI'
  };
  return providers[providerId] || providerId.toUpperCase();
};

/**
 * Truncate text to max length
 * @param {string} text - Text to truncate
 * @param {number} maxLength - Maximum length
 * @returns {string} Truncated text
 */
export const truncateText = (text, maxLength = 100) => {
  if (!text || text.length <= maxLength) return text;
  return text.substring(0, maxLength) + '...';
};

/**
 * Parse CVSS vector string
 * @param {string} vectorString - CVSS vector (e.g., CVSS:3.1/AV:N/AC:L/...)
 * @returns {Object} Parsed vector components
 */
export const parseCvssVector = (vectorString) => {
  if (!vectorString) return {};

  const parts = vectorString.split('/');
  const vector = {};

  parts.forEach(part => {
    const [key, value] = part.split(':');
    if (key && value) {
      vector[key] = value;
    }
  });

  return vector;
};
