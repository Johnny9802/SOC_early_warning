module.exports = {
  testEnvironment: 'node',
  coverageDirectory: 'coverage',
  collectCoverageFrom: [
    // Include tested files for coverage
    'src/services/cisa-kev.service.js',
    'src/services/device-matcher.service.js',
    'src/services/kev-intelligence.service.js',
    'src/utils/filters.js',
    'src/routes/kev.routes.js',
    'src/routes/device.routes.js',
    '!src/**/*.test.js',
    '!src/**/__tests__/**'
  ],
  coverageThreshold: {
    global: {
      statements: 40,
      branches: 35,
      functions: 40,
      lines: 40
    }
  },
  testMatch: [
    '**/__tests__/**/*.test.js',
    '**/*.test.js'
  ],
  verbose: true,
  testTimeout: 10000,
  collectCoverage: false,
  coverageReporters: ['text', 'lcov', 'html', 'json-summary'],
  setupFilesAfterEnv: ['<rootDir>/src/__tests__/setup.js']
};
