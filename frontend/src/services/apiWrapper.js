import axios from 'axios';

const API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3001';

const api = axios.create({
  baseURL: `${API_URL}/api`,
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
  withCredentials: true, // Enable sending cookies for CSRF protection
});

// Request interceptor to add CSRF token from cookie
api.interceptors.request.use(
  async (config) => {
    // Get CSRF token from cookie
    let csrfToken = document.cookie
      .split('; ')
      .find(row => row.startsWith('XSRF-TOKEN='))
      ?.split('=')[1];

    // If no token and this is a mutation request, fetch it first
    if (!csrfToken && ['post', 'put', 'patch', 'delete'].includes(config.method?.toLowerCase())) {
      try {
        // Make a simple GET request to get the CSRF token
        await axios.get(`${API_URL}/health`, { withCredentials: true });

        // Try to get the token again
        csrfToken = document.cookie
          .split('; ')
          .find(row => row.startsWith('XSRF-TOKEN='))
          ?.split('=')[1];
      } catch (error) {
        console.warn('Failed to fetch CSRF token:', error);
      }
    }

    // Add CSRF token to request headers
    if (csrfToken) {
      config.headers['X-XSRF-TOKEN'] = csrfToken;
    }

    return config;
  },
  (error) => {
    return Promise.reject(error);
  }
);

/**
 * Enhanced API wrapper with intelligent error handling
 * Provides user-friendly error messages and categorizes errors
 */

export class APIError extends Error {
  constructor(message, originalError, type = 'unknown') {
    super(message);
    this.name = 'APIError';
    this.originalError = originalError;
    this.type = type;
    this.userMessage = message;
  }
}

const ERROR_MESSAGES = {
  NETWORK_ERROR: 'Unable to connect to the server. Please check your internet connection.',
  TIMEOUT_ERROR: 'Request timed out. The server is taking too long to respond.',
  SERVER_ERROR: 'The server encountered an error. Please try again later.',
  NOT_FOUND: 'The requested resource was not found.',
  RATE_LIMIT: 'Too many requests. Please wait a moment before trying again.',
  UNAUTHORIZED: 'You are not authorized to perform this action.',
  INVALID_DATA: 'Invalid data provided. Please check your input.',
  CVE_NOT_FOUND: 'CVE not found in any data source.',
  OPENCTI_OFFLINE: 'OpenCTI is not available. Using sample data.',
  GENERIC: 'An unexpected error occurred. Please try again.'
};

function categorizeError(error) {
  // Network errors
  if (error.code === 'ECONNABORTED' || error.message?.includes('timeout')) {
    return {
      type: 'timeout',
      message: ERROR_MESSAGES.TIMEOUT_ERROR
    };
  }

  if (error.code === 'ERR_NETWORK' || !error.response) {
    return {
      type: 'network',
      message: ERROR_MESSAGES.NETWORK_ERROR
    };
  }

  // HTTP status errors
  const status = error.response?.status;

  if (status === 429) {
    return {
      type: 'rate_limit',
      message: error.response?.data?.error || ERROR_MESSAGES.RATE_LIMIT,
      details: error.response?.data?.details
    };
  }

  if (status === 404) {
    return {
      type: 'not_found',
      message: ERROR_MESSAGES.NOT_FOUND
    };
  }

  if (status === 401 || status === 403) {
    return {
      type: 'unauthorized',
      message: ERROR_MESSAGES.UNAUTHORIZED
    };
  }

  if (status === 400) {
    return {
      type: 'invalid_data',
      message: error.response?.data?.error || ERROR_MESSAGES.INVALID_DATA
    };
  }

  if (status >= 500) {
    const errorMsg = error.response?.data?.error || '';

    // Check for specific backend errors
    if (errorMsg.includes('CVE') && errorMsg.includes('not found')) {
      return {
        type: 'cve_not_found',
        message: ERROR_MESSAGES.CVE_NOT_FOUND,
        details: 'Try searching with a different provider or keyword'
      };
    }

    if (errorMsg.includes('OpenCTI') || errorMsg.includes('not configured')) {
      return {
        type: 'opencti_offline',
        message: ERROR_MESSAGES.OPENCTI_OFFLINE,
        isMockData: true
      };
    }

    return {
      type: 'server',
      message: ERROR_MESSAGES.SERVER_ERROR,
      details: errorMsg
    };
  }

  return {
    type: 'generic',
    message: error.response?.data?.error || ERROR_MESSAGES.GENERIC
  };
}

/**
 * Wrapper for API calls with enhanced error handling
 */
export async function apiCall(fn, errorContext = '') {
  try {
    const response = await fn();
    return response.data;
  } catch (error) {
    const categorized = categorizeError(error);

    const apiError = new APIError(
      categorized.message,
      error,
      categorized.type
    );

    apiError.details = categorized.details;
    apiError.isMockData = categorized.isMockData;

    if (errorContext) {
      apiError.context = errorContext;
    }

    throw apiError;
  }
}

// Re-export the base API instance
export default api;

/**
 * Helper to check if error indicates mockup data is being used
 */
export function isMockDataError(error) {
  return error?.type === 'opencti_offline' || error?.isMockData;
}

/**
 * Helper to check if error is recoverable (user can retry)
 */
export function isRecoverableError(error) {
  const recoverableTypes = ['timeout', 'network', 'server'];
  return error?.type && recoverableTypes.includes(error.type);
}

/**
 * Get user-friendly error title based on type
 */
export function getErrorTitle(error) {
  const titles = {
    timeout: 'Connection Timeout',
    network: 'Connection Error',
    rate_limit: 'Rate Limit Exceeded',
    not_found: 'Not Found',
    unauthorized: 'Unauthorized',
    invalid_data: 'Invalid Request',
    cve_not_found: 'CVE Not Found',
    opencti_offline: 'Sample Data Mode',
    server: 'Server Error',
    generic: 'Error'
  };

  return titles[error?.type] || titles.generic;
}
