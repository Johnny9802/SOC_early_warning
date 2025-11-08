/** @type {import('next').NextConfig} */

const nextConfig = {
  reactStrictMode: true,

  // Use Turbopack (Next.js 16 default)
  turbopack: {},

  // Disable browser extension interference warnings
  compiler: {
    removeConsole: false,
  },

  webpack: (config, { isServer, dev }) => {
    config.externals.push({
      'utf-8-validate': 'commonjs utf-8-validate',
      'bufferutil': 'commonjs bufferutil',
    })

    // Configure watch options for Docker with optimized polling
    if (dev) {
      config.watchOptions = {
        poll: 3000, // Increased from 1000ms to reduce CPU usage
        aggregateTimeout: 1000, // Batch changes better
        ignored: ['**/node_modules', '**/.next', '**/dist'],
      }

      // Enable filesystem cache for better performance
      config.cache = {
        type: 'filesystem',
        cacheDirectory: '/app/.next/cache/webpack',
        buildDependencies: {
          config: [__filename],
        },
      }
    }

    // Fix potential module resolution issues
    config.resolve.fallback = {
      ...config.resolve.fallback,
      fs: false,
      net: false,
      tls: false,
    }

    return config
  },

  // Improved error handling
  onDemandEntries: {
    maxInactiveAge: 25 * 1000,
    pagesBufferLength: 2,
  },

  // Experimental features for better Docker support
  experimental: {
    optimizeCss: false,
  },
}

// Wrap with bundle analyzer only if ANALYZE is enabled
module.exports = process.env.ANALYZE === 'true'
  ? require('@next/bundle-analyzer')({ enabled: true, openAnalyzer: true })(nextConfig)
  : nextConfig
