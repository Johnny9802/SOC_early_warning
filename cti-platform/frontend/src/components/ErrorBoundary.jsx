'use client';

import { Component } from 'react';
import PropTypes from 'prop-types';

/**
 * ErrorBoundary component to catch React errors and prevent crashes
 * Also suppresses browser extension interference errors
 */
class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error) {
    // Update state so the next render will show the fallback UI
    return { hasError: true, error };
  }

  componentDidCatch(error, errorInfo) {
    // Filter out browser extension errors
    const errorMessage = error?.message || '';
    const isBrowserExtensionError =
      errorMessage.includes('chrome.runtime') ||
      errorMessage.includes('browser.runtime') ||
      errorMessage.includes('extension') ||
      errorMessage.includes('Could not establish connection');

    if (isBrowserExtensionError) {
      // Suppress browser extension errors - they don't affect functionality
      console.debug('Browser extension error suppressed:', error);
      return;
    }

    // Log other errors for debugging
    console.error('Error caught by boundary:', error, errorInfo);
  }

  componentDidMount() {
    // Suppress browser extension console errors globally
    if (typeof window !== 'undefined') {
      const originalError = console.error;
      console.error = (...args) => {
        const errorString = args.join(' ');
        if (
          errorString.includes('chrome.runtime') ||
          errorString.includes('Could not establish connection') ||
          errorString.includes('Extension context invalidated')
        ) {
          // Suppress these specific errors
          return;
        }
        originalError.apply(console, args);
      };
    }
  }

  render() {
    if (this.state.hasError) {
      // Check if it's a browser extension error
      const errorMessage = this.state.error?.message || '';
      const isBrowserExtensionError =
        errorMessage.includes('chrome.runtime') ||
        errorMessage.includes('browser.runtime') ||
        errorMessage.includes('Could not establish connection');

      if (isBrowserExtensionError) {
        // Don't show error UI for browser extension errors
        return this.props.children;
      }

      // Show error UI for actual application errors
      return (
        <div className="min-h-screen bg-cyber-bg flex items-center justify-center p-4">
          <div className="glass max-w-md w-full p-8 rounded-lg">
            <div className="flex items-center gap-3 mb-4">
              <div className="w-12 h-12 rounded-full bg-red-500/10 flex items-center justify-center">
                <svg className="w-6 h-6 text-red-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                </svg>
              </div>
              <div>
                <h2 className="text-xl font-bold text-cyber-text">Something went wrong</h2>
                <p className="text-sm text-gray-400">The application encountered an error</p>
              </div>
            </div>

            <div className="bg-cyber-card border border-cyber-border rounded p-4 mb-4">
              <p className="text-sm text-gray-300 font-mono">
                {this.state.error?.message || 'Unknown error'}
              </p>
            </div>

            <button
              onClick={() => {
                this.setState({ hasError: false, error: null });
                window.location.reload();
              }}
              className="w-full px-4 py-2 bg-cyber-primary text-cyber-bg rounded-lg hover:bg-cyber-primary/90 transition-colors font-medium"
            >
              Reload Application
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}

ErrorBoundary.propTypes = {
  children: PropTypes.node.isRequired
};

export default ErrorBoundary;
