/**
 * Integration Test: OpenCTI Service
 * Tests the OpenCTI integration with resilience patterns
 */

const OpenCTIServiceResilient = require('../../services/opencti.service.resilient');
const { threatActorOps, malwareOps } = require('../../database/postgres');

describe('OpenCTI Integration Tests', () => {
  let openctiService;

  beforeAll(async () => {
    openctiService = new OpenCTIServiceResilient();
    // Wait for service initialization
    await new Promise(resolve => setTimeout(resolve, 2000));
  });

  afterAll(async () => {
    // Cleanup
    if (openctiService.client) {
      await openctiService.clearCache();
    }
  });

  describe('Service Configuration', () => {
    it('should initialize with correct configuration', () => {
      expect(openctiService.baseUrl).toBeDefined();
      expect(openctiService.token).toBeDefined();
      expect(openctiService.client).toBeDefined();
      expect(openctiService.cache).toBeDefined();
    });

    it('should check if OpenCTI is configured', () => {
      const configured = openctiService.isConfigured();
      // This depends on environment variables
      expect(typeof configured).toBe('boolean');
    });
  });

  describe('Threat Actor Retrieval', () => {
    it('should fetch threat actors from OpenCTI', async () => {
      if (!openctiService.isConfigured()) {
        // Skip test if OpenCTI not configured
        return;
      }

      const actors = await openctiService.getThreatActors(10);

      if (actors && actors.length > 0) {
        expect(Array.isArray(actors)).toBe(true);
        expect(actors[0]).toHaveProperty('name');
        expect(actors[0]).toHaveProperty('description');
        expect(actors[0]).toHaveProperty('aliases');
      }
    }, 30000);

    it('should cache threat actor data', async () => {
      if (!openctiService.isConfigured()) {
        return;
      }

      // First call - should hit API
      const start1 = Date.now();
      const actors1 = await openctiService.getThreatActors(10);
      const duration1 = Date.now() - start1;

      // Second call - should hit cache
      const start2 = Date.now();
      const actors2 = await openctiService.getThreatActors(10);
      const duration2 = Date.now() - start2;

      // Cached call should be faster
      if (actors1 && actors1.length > 0) {
        expect(duration2).toBeLessThan(duration1);
        expect(actors2).toEqual(actors1);
      }
    }, 60000);

    it('should store threat actors in database', async () => {
      if (!openctiService.isConfigured()) {
        return;
      }

      const actors = await openctiService.getThreatActors(5);

      if (actors && actors.length > 0) {
        const actor = actors[0];

        const stored = await threatActorOps.upsert({
          external_id: actor.id || actor.standard_id,
          name: actor.name,
          aliases: actor.aliases || [],
          description: actor.description || 'No description',
          country: actor.country || null,
          motivation: actor.primary_motivation || 'unknown',
          sophistication: actor.sophistication || 'unknown',
          resource_level: actor.resource_level || 'unknown',
          goals: actor.goals || [],
          primary_targets: [],
          malware_families: [],
          tools: [],
          techniques: [],
          source: 'OpenCTI',
          confidence_score: 0.8,
          first_seen: actor.first_seen || new Date().toISOString(),
          last_seen: actor.last_seen || new Date().toISOString()
        });

        expect(stored).toHaveProperty('external_id');
        expect(stored).toHaveProperty('name', actor.name);
      }
    }, 30000);
  });

  describe('Malware Retrieval', () => {
    it('should fetch malware families from OpenCTI', async () => {
      if (!openctiService.isConfigured()) {
        return;
      }

      const malware = await openctiService.getMalware(10);

      if (malware && malware.length > 0) {
        expect(Array.isArray(malware)).toBe(true);
        expect(malware[0]).toHaveProperty('name');
        expect(malware[0]).toHaveProperty('malware_types');
      }
    }, 30000);

    it('should store malware in database', async () => {
      if (!openctiService.isConfigured()) {
        return;
      }

      const malware = await openctiService.getMalware(5);

      if (malware && malware.length > 0) {
        const malwareItem = malware[0];

        const stored = await malwareOps.upsert({
          external_id: malwareItem.id || malwareItem.standard_id,
          name: malwareItem.name,
          aliases: malwareItem.aliases || [],
          description: malwareItem.description || 'No description',
          malware_types: malwareItem.malware_types || [],
          is_family: malwareItem.is_family || false,
          platforms: [],
          architecture_execution_envs: malwareItem.architecture_execution_envs || [],
          implementation_languages: malwareItem.implementation_languages || [],
          capabilities: malwareItem.capabilities || [],
          threat_actors: [],
          source: 'OpenCTI',
          first_seen: malwareItem.first_seen || new Date().toISOString(),
          last_seen: malwareItem.last_seen || new Date().toISOString()
        });

        expect(stored).toHaveProperty('external_id');
        expect(stored).toHaveProperty('name', malwareItem.name);
      }
    }, 30000);
  });

  describe('Circuit Breaker', () => {
    it('should track circuit breaker status', async () => {
      const status = openctiService.getStatus();

      expect(status).toHaveProperty('configured');
      expect(status).toHaveProperty('baseUrl');
      expect(status).toHaveProperty('cache');
    });

    it('should reset circuit breaker on demand', () => {
      openctiService.resetCircuit();
      // Should complete without error
    });

    it('should handle failures gracefully', async () => {
      if (!openctiService.isConfigured()) {
        return;
      }

      // Try to fetch with invalid GraphQL query
      const result = await openctiService.graphqlQuery('invalid query', {});

      // Should return null instead of throwing
      expect(result).toBeNull();
    }, 30000);
  });

  describe('Cache Management', () => {
    it('should clear cache', async () => {
      openctiService.clearCache();

      const cacheStats = openctiService.cache.stats();
      expect(cacheStats.size).toBe(0);
    });

    it('should return cache statistics', () => {
      const stats = openctiService.cache.stats();

      expect(stats).toHaveProperty('size');
      expect(stats).toHaveProperty('hits');
      expect(stats).toHaveProperty('misses');
    });
  });

  describe('Health Check', () => {
    it('should perform health check', async () => {
      const health = await openctiService.healthCheck();

      expect(health).toHaveProperty('status');
      expect(health).toHaveProperty('configured');

      if (openctiService.isConfigured()) {
        // If configured, status should be healthy or unhealthy
        expect(['healthy', 'unhealthy']).toContain(health.status);
      }
    }, 30000);
  });

  describe('Geographic Data', () => {
    it('should fetch countries with threats', async () => {
      if (!openctiService.isConfigured()) {
        return;
      }

      const countries = await openctiService.getCountriesWithThreats();

      if (countries && countries.length > 0) {
        expect(Array.isArray(countries)).toBe(true);
        expect(countries[0]).toHaveProperty('name');
      }
    }, 30000);
  });

  describe('Error Handling', () => {
    it('should handle network errors gracefully', async () => {
      // Create service with invalid URL
      const invalidService = new OpenCTIServiceResilient();
      invalidService.baseUrl = 'http://invalid-url-that-does-not-exist';

      const result = await invalidService.getThreatActors(5);

      // Should return empty array instead of throwing
      expect(Array.isArray(result)).toBe(true);
      expect(result.length).toBe(0);
    }, 30000);

    it('should handle GraphQL errors', async () => {
      if (!openctiService.isConfigured()) {
        return;
      }

      const result = await openctiService.graphqlQuery(
        'query { nonExistentField }',
        {}
      );

      // Should return null for GraphQL errors
      expect(result).toBeNull();
    }, 30000);
  });
});
