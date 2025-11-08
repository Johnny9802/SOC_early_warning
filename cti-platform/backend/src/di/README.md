# Dependency Injection (DI) System

## Overview

This directory contains the Dependency Injection infrastructure for the CTI Platform backend. The DI system eliminates circular dependencies and improves code maintainability and testability.

## Files

### `container.js`
The DI container manages service lifecycles, registration, and resolution. It provides:
- Service registration with factory functions
- Singleton and transient service support
- Circular dependency detection
- Lazy loading

### `service-factory.js`
Factory functions for creating service instances. Each factory:
- Accepts a dependencies object
- Returns a new service instance
- Handles dependency injection

### `service-locator.js`
Service Locator pattern providing global access to services. Features:
- Auto-registration of all services
- Convenient property accessors
- Statistics and debugging

### `index.js`
Entry point exporting all DI components and convenience functions.

## Quick Start

### Initialize DI System

```javascript
// server.js
const DI = require('./di');

// Initialize at app startup
DI.initialize();
```

### Get a Service

```javascript
const DI = require('./di');

// Using service locator
const nvdService = DI.getService('nvdService');

// Or using container directly
const vulnerabilityService = DI.container.resolve('vulnerabilityService');

// Or using property accessor
const openCTIService = DI.serviceLocator.openCTIService;
```

### Register a New Service

```javascript
const DI = require('./di');

// Create factory function
function createMyService(deps = {}) {
  const MyService = require('../services/my.service');
  return new MyService(deps);
}

// Register
DI.container.register('myService', createMyService, {
  singleton: true,
  dependencies: ['otherService']
});
```

## Available Services

### Core Services
- `openCTIService` - OpenCTI integration
- `nvdService` - NIST NVD API client
- `cveFeedService` - CVE feed aggregator
- `enrichmentService` - CVE enrichment service

### External Services
- `shodanService` - Shodan API client
- `greynoiseService` - GreyNoise API client
- `otxService` - AlienVault OTX client
- `ipinfoService` - IP geolocation service
- `mispService` - MISP integration

### Composite Services
- `vulnerabilityService` - Vulnerability management
- `ncsccService` - National Cyber Security Command Center
- `nationalSecurityService` - National security dashboard

## Testing

### Mocking Dependencies

```javascript
const VulnerabilityServiceDI = require('../services/vulnerability.service.di');

// Create mock
const mockNVDService = {
  searchCVEs: jest.fn().mockResolvedValue([])
};

// Inject mock
const service = new VulnerabilityServiceDI({
  nvdService: mockNVDService
});

// Test
await service.search('apache');
expect(mockNVDService.searchCVEs).toHaveBeenCalled();
```

### Testing Container

```javascript
const container = require('../di/container');

beforeEach(() => {
  container.clearAll(); // Clear cached instances
});

test('service resolution', () => {
  const service = container.resolve('nvdService');
  expect(service).toBeDefined();
});
```

## Debugging

### Get Container Stats

```javascript
const DI = require('./di');

const stats = DI.container.getStats();
console.log(stats);
// {
//   registeredFactories: 20,
//   activeSingletons: 15,
//   currentlyResolving: 0,
//   services: { ... }
// }
```

### Check Service Registration

```javascript
const DI = require('./di');

console.log(DI.container.has('nvdService')); // true
console.log(DI.container.getRegisteredServices()); // ['nvdService', 'openCTIService', ...]
```

## Migration Guide

See `/backend/DI_MIGRATION_GUIDE.md` for detailed migration instructions.

## Architecture

```
┌─────────────────────────────────────────┐
│         Application Layer               │
│  (Routes, Controllers, Middleware)      │
└────────────────┬────────────────────────┘
                 │
                 ↓
┌─────────────────────────────────────────┐
│       Service Locator                   │
│  (Global service access point)          │
└────────────────┬────────────────────────┘
                 │
                 ↓
┌─────────────────────────────────────────┐
│         DI Container                    │
│  (Service registration & resolution)    │
└────────────────┬────────────────────────┘
                 │
                 ↓
┌─────────────────────────────────────────┐
│      Service Factories                  │
│  (Create service instances with deps)   │
└────────────────┬────────────────────────┘
                 │
                 ↓
┌─────────────────────────────────────────┐
│         Service Layer                   │
│  (Business logic services)              │
└─────────────────────────────────────────┘
```

## Best Practices

1. **Always use ServiceLocator for service access**
   ```javascript
   const service = ServiceLocator.get('serviceName');
   ```

2. **Declare dependencies explicitly**
   ```javascript
   constructor(deps = {}) {
     this.dep1 = deps.dep1;
     this.dep2 = deps.dep2;
   }
   ```

3. **Use lazy loading for optional dependencies**
   ```javascript
   getOptionalService() {
     if (!this.optionalService) {
       this.optionalService = new OptionalService();
     }
     return this.optionalService;
   }
   ```

4. **Keep factories simple**
   ```javascript
   function createService(deps) {
     const Service = require('./service');
     return new Service(deps);
   }
   ```

## Troubleshooting

### Circular Dependency Detected

The container returns `null` for circular dependencies. Check the dependency graph and use lazy loading.

### Service Not Registered

Ensure the service is registered in `service-locator.js`:
```javascript
container.register('myService', createMyService, {
  singleton: true,
  dependencies: []
});
```

### Dependency Returns Null

Check if the dependency is optional or if there's a circular dependency. Use lazy loading for optional dependencies.

## Resources

- **Migration Guide**: `/backend/DI_MIGRATION_GUIDE.md`
- **Example Service**: `/src/services/vulnerability.service.di.js`
- **Factory Functions**: `/src/di/service-factory.js`
