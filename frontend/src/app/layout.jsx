'use client';

import { useEffect } from 'react';
import PropTypes from 'prop-types';
import './globals.css';
import { ToastProvider } from '../components/Toast';
import ErrorBoundary from '../components/ErrorBoundary';

export default function RootLayout({ children }) {
  useEffect(() => {
    // Suppress browser extension and WebSocket errors
    if (typeof window !== 'undefined') {
      // Suppress WebSocket HMR connection errors
      const originalWarn = console.warn;
      console.warn = (...args) => {
        const warnString = args.join(' ');
        if (
          warnString.includes('WebSocket') ||
          warnString.includes('HMR') ||
          warnString.includes('Fast Refresh')
        ) {
          // Suppress these warnings in production/Docker
          return;
        }
        originalWarn.apply(console, args);
      };

      // Suppress runtime.lastError from browser extensions
      const originalError = console.error;
      console.error = (...args) => {
        const errorString = args.join(' ');
        if (
          errorString.includes('runtime.lastError') ||
          errorString.includes('Could not establish connection') ||
          errorString.includes('chrome-extension://') ||
          errorString.includes('Extension context')
        ) {
          // Suppress browser extension errors
          return;
        }
        originalError.apply(console, args);
      };

      // Handle unhandled promise rejections from extensions
      window.addEventListener('unhandledrejection', (event) => {
        const reason = event.reason?.message || event.reason || '';
        if (
          typeof reason === 'string' &&
          (reason.includes('chrome.runtime') ||
            reason.includes('Could not establish connection') ||
            reason.includes('Extension context'))
        ) {
          event.preventDefault();
          return;
        }
      });
    }
  }, []);

  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>Soc Early Warnings Deck - Cyber Threat Intelligence</title>
      </head>
      <body suppressHydrationWarning>
        <ErrorBoundary>
          <ToastProvider>
            {children}
          </ToastProvider>
        </ErrorBoundary>
      </body>
    </html>
  );
}

RootLayout.propTypes = {
  children: PropTypes.node.isRequired
};
