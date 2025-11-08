// Jest Configuration for Integration Tests

module.exports = {
  testEnvironment: 'node',
  testMatch: ['**/__tests__/integration/**/*.test.js'],
  coverageDirectory: 'coverage/integration',
  collectCoverageFrom: [
    'src/**/*.js',
    '!src/**/*.test.js',
    '!src/__tests__/**',
    '!node_modules/**'
  ],
  testTimeout: 60000, // 60 seconds for integration tests
  setupFilesAfterEnv: ['<rootDir>/src/__tests__/integration/setup.js'],
  verbose: true,
  maxWorkers: 1, // Run tests serially to avoid database conflicts
  forceExit: true,
  detectOpenHandles: true,
  bail: false // Continue running tests even if some fail
};
