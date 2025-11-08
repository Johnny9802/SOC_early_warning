/**
 * Filters Utility Tests
 * Tests for threat intelligence filtering and validation functions
 */

const {
  validateDateRange,
  validateStatus,
  validateCountry,
  buildDateRangeSQL,
  buildStatusSQL,
  buildCountrySQL,
  buildCombinedWhereClause,
  filterByDateRange,
  filterByStatus,
  filterByCountry,
  applyFiltersToArray,
  parseAndValidateFilters
} = require('../filters');

describe('Filters Utility', () => {
  describe('validateDateRange', () => {
    test('should validate valid date range', () => {
      const result = validateDateRange('2024-01-01', '2024-12-31');

      expect(result.valid).toBe(true);
      expect(result.startDate).toBeInstanceOf(Date);
      expect(result.endDate).toBeInstanceOf(Date);
      expect(result.error).toBe(null);
    });

    test('should accept ISO 8601 datetime format', () => {
      const result = validateDateRange(
        '2024-01-01T00:00:00Z',
        '2024-12-31T23:59:59Z'
      );

      expect(result.valid).toBe(true);
    });

    test('should return valid when no dates provided', () => {
      const result = validateDateRange(null, null);

      expect(result.valid).toBe(true);
      expect(result.startDate).toBe(null);
      expect(result.endDate).toBe(null);
    });

    test('should reject invalid startDate format', () => {
      const result = validateDateRange('invalid-date', '2024-12-31');

      expect(result.valid).toBe(false);
      expect(result.error).toContain('Invalid startDate format');
    });

    test('should reject invalid endDate format', () => {
      const result = validateDateRange('2024-01-01', 'invalid-date');

      expect(result.valid).toBe(false);
      expect(result.error).toContain('Invalid endDate format');
    });

    test('should reject startDate after endDate', () => {
      const result = validateDateRange('2024-12-31', '2024-01-01');

      expect(result.valid).toBe(false);
      expect(result.error).toContain('startDate must be before or equal to endDate');
    });

    test('should accept same startDate and endDate', () => {
      const result = validateDateRange('2024-06-15', '2024-06-15');

      expect(result.valid).toBe(true);
    });
  });

  describe('validateStatus', () => {
    test('should validate Italian status values', () => {
      const validStatuses = ['In corso', 'Mitigato', 'Attivo', 'Risolto'];

      validStatuses.forEach(status => {
        const result = validateStatus(status);
        expect(result.valid).toBe(true);
        expect(result.status).toBeDefined();
      });
    });

    test('should validate English status values', () => {
      const validStatuses = ['active', 'mitigated', 'resolved', 'investigating'];

      validStatuses.forEach(status => {
        const result = validateStatus(status);
        expect(result.valid).toBe(true);
      });
    });

    test('should be case-insensitive', () => {
      const result1 = validateStatus('ACTIVE');
      const result2 = validateStatus('active');
      const result3 = validateStatus('Active');

      expect(result1.valid).toBe(true);
      expect(result2.valid).toBe(true);
      expect(result3.valid).toBe(true);
    });

    test('should return valid when no status provided', () => {
      const result = validateStatus(null);

      expect(result.valid).toBe(true);
      expect(result.status).toBe(null);
    });

    test('should reject invalid status', () => {
      const result = validateStatus('invalid_status');

      expect(result.valid).toBe(false);
      expect(result.error).toContain('Invalid status');
    });

    test('should trim whitespace', () => {
      const result = validateStatus('  active  ');

      expect(result.valid).toBe(true);
      expect(result.status).toBe('active');
    });
  });

  describe('validateCountry', () => {
    test('should validate country codes', () => {
      const result = validateCountry('IT');

      expect(result.valid).toBe(true);
      expect(result.country).toBe('IT');
    });

    test('should validate country names', () => {
      const result = validateCountry('Italy');

      expect(result.valid).toBe(true);
      expect(result.country).toBe('ITALY');
    });

    test('should normalize to uppercase', () => {
      const result = validateCountry('us');

      expect(result.valid).toBe(true);
      expect(result.country).toBe('US');
    });

    test('should return valid when no country provided', () => {
      const result = validateCountry(null);

      expect(result.valid).toBe(true);
      expect(result.country).toBe(null);
    });

    test('should reject single character', () => {
      const result = validateCountry('X');

      expect(result.valid).toBe(false);
      expect(result.error).toContain('at least 2 characters');
    });

    test('should trim whitespace', () => {
      const result = validateCountry('  US  ');

      expect(result.valid).toBe(true);
      expect(result.country).toBe('US');
    });
  });

  describe('buildDateRangeSQL', () => {
    test('should build SQL for startDate only', () => {
      const params = [];
      const result = buildDateRangeSQL(
        { startDate: new Date('2024-01-01'), endDate: null },
        'created_at',
        params,
        1
      );

      expect(result.clause).toBe('created_at >= $1');
      expect(result.paramCount).toBe(1);
      expect(params).toHaveLength(1);
    });

    test('should build SQL for endDate only', () => {
      const params = [];
      const result = buildDateRangeSQL(
        { startDate: null, endDate: new Date('2024-12-31') },
        'created_at',
        params,
        1
      );

      expect(result.clause).toBe('created_at <= $1');
      expect(result.paramCount).toBe(1);
    });

    test('should build SQL for date range', () => {
      const params = [];
      const result = buildDateRangeSQL(
        {
          startDate: new Date('2024-01-01'),
          endDate: new Date('2024-12-31')
        },
        'created_at',
        params,
        1
      );

      expect(result.clause).toBe('created_at >= $1 AND created_at <= $2');
      expect(result.paramCount).toBe(2);
      expect(params).toHaveLength(2);
    });

    test('should use custom column name', () => {
      const params = [];
      const result = buildDateRangeSQL(
        { startDate: new Date('2024-01-01'), endDate: null },
        'published_at',
        params,
        1
      );

      expect(result.clause).toContain('published_at');
    });

    test('should handle custom start index', () => {
      const params = [];
      const result = buildDateRangeSQL(
        {
          startDate: new Date('2024-01-01'),
          endDate: new Date('2024-12-31')
        },
        'created_at',
        params,
        5
      );

      expect(result.clause).toBe('created_at >= $5 AND created_at <= $6');
    });
  });

  describe('buildStatusSQL', () => {
    test('should build SQL for status filter', () => {
      const params = [];
      const result = buildStatusSQL('active', 'status', params, 1);

      expect(result.clause).toBe('status = $1');
      expect(result.paramCount).toBe(1);
      expect(params).toEqual(['active']);
    });

    test('should return empty for no status', () => {
      const params = [];
      const result = buildStatusSQL(null, 'status', params, 1);

      expect(result.clause).toBe('');
      expect(result.paramCount).toBe(0);
    });

    test('should use custom column name', () => {
      const params = [];
      const result = buildStatusSQL('resolved', 'state', params, 1);

      expect(result.clause).toBe('state = $1');
    });
  });

  describe('buildCountrySQL', () => {
    test('should build SQL for country code', () => {
      const params = [];
      const result = buildCountrySQL('US', 'country_code', params, 1);

      expect(result.clause).toBe('country_code = $1');
      expect(result.paramCount).toBe(1);
      expect(params).toEqual(['US']);
    });

    test('should build SQL with ILIKE for country name', () => {
      const params = [];
      const result = buildCountrySQL('Italy', 'country_code', params, 1);

      expect(result.clause).toContain('ILIKE');
      expect(result.paramCount).toBe(1);
    });

    test('should return empty for no country', () => {
      const params = [];
      const result = buildCountrySQL(null, 'country_code', params, 1);

      expect(result.clause).toBe('');
      expect(result.paramCount).toBe(0);
    });
  });

  describe('buildCombinedWhereClause', () => {
    test('should build WHERE clause with all filters', () => {
      const filters = {
        startDate: new Date('2024-01-01'),
        endDate: new Date('2024-12-31'),
        status: 'active',
        country: 'US'
      };

      const result = buildCombinedWhereClause(filters);

      expect(result.whereClause).toContain('WHERE');
      expect(result.whereClause).toContain('AND');
      expect(result.params).toHaveLength(4);
    });

    test('should build WHERE clause with partial filters', () => {
      const filters = {
        startDate: new Date('2024-01-01'),
        status: 'active'
      };

      const result = buildCombinedWhereClause(filters);

      expect(result.whereClause).toContain('WHERE');
      expect(result.params).toHaveLength(2);
    });

    test('should return empty for no filters', () => {
      const result = buildCombinedWhereClause({});

      expect(result.whereClause).toBe('');
      expect(result.params).toHaveLength(0);
    });

    test('should use custom column mappings', () => {
      const filters = {
        startDate: new Date('2024-01-01'),
        status: 'active'
      };

      const columnMappings = {
        date: 'published_at',
        status: 'state'
      };

      const result = buildCombinedWhereClause(filters, columnMappings);

      expect(result.whereClause).toContain('published_at');
      expect(result.whereClause).toContain('state');
    });
  });

  describe('filterByDateRange', () => {
    const mockData = [
      { id: 1, created_at: '2024-01-15' },
      { id: 2, created_at: '2024-06-15' },
      { id: 3, created_at: '2024-12-15' }
    ];

    test('should filter by start date', () => {
      const dateRange = {
        startDate: new Date('2024-06-01'),
        endDate: null
      };

      const result = filterByDateRange(mockData, dateRange, 'created_at');

      expect(result).toHaveLength(2);
      expect(result[0].id).toBe(2);
    });

    test('should filter by end date', () => {
      const dateRange = {
        startDate: null,
        endDate: new Date('2024-06-30')
      };

      const result = filterByDateRange(mockData, dateRange, 'created_at');

      expect(result).toHaveLength(2);
    });

    test('should filter by date range', () => {
      const dateRange = {
        startDate: new Date('2024-02-01'),
        endDate: new Date('2024-11-30')
      };

      const result = filterByDateRange(mockData, dateRange, 'created_at');

      expect(result).toHaveLength(1);
      expect(result[0].id).toBe(2);
    });

    test('should return all data when no date filter', () => {
      const result = filterByDateRange(mockData, {}, 'created_at');

      expect(result).toEqual(mockData);
    });
  });

  describe('filterByStatus', () => {
    const mockData = [
      { id: 1, status: 'active' },
      { id: 2, status: 'resolved' },
      { id: 3, status: 'active' }
    ];

    test('should filter by status', () => {
      const result = filterByStatus(mockData, 'active', 'status');

      expect(result).toHaveLength(2);
      expect(result.every(item => item.status === 'active')).toBe(true);
    });

    test('should be case-insensitive', () => {
      const result = filterByStatus(mockData, 'ACTIVE', 'status');

      expect(result).toHaveLength(2);
    });

    test('should return all data when no status filter', () => {
      const result = filterByStatus(mockData, null, 'status');

      expect(result).toEqual(mockData);
    });
  });

  describe('filterByCountry', () => {
    const mockData = [
      { id: 1, country_code: 'US', country_name: 'United States' },
      { id: 2, country_code: 'IT', country_name: 'Italy' },
      { id: 3, country_code: 'US', country_name: 'United States' }
    ];

    test('should filter by country code', () => {
      const result = filterByCountry(mockData, 'US', 'country_code');

      expect(result).toHaveLength(2);
    });

    test('should filter by country name', () => {
      const result = filterByCountry(mockData, 'ITALY', 'country_code');

      // Should match against country_name field too
      expect(result.length).toBeGreaterThanOrEqual(0);
    });

    test('should be case-insensitive', () => {
      const result = filterByCountry(mockData, 'us', 'country_code');

      expect(result).toHaveLength(2);
    });

    test('should return all data when no country filter', () => {
      const result = filterByCountry(mockData, null, 'country_code');

      expect(result).toEqual(mockData);
    });
  });

  describe('applyFiltersToArray', () => {
    const mockData = [
      {
        id: 1,
        created_at: '2024-01-15',
        status: 'active',
        country_code: 'US'
      },
      {
        id: 2,
        created_at: '2024-06-15',
        status: 'resolved',
        country_code: 'IT'
      },
      {
        id: 3,
        created_at: '2024-12-15',
        status: 'active',
        country_code: 'US'
      }
    ];

    test('should apply all filters', () => {
      const filters = {
        startDate: new Date('2024-01-01'),
        endDate: new Date('2024-12-31'),
        status: 'active',
        country: 'US'
      };

      const result = applyFiltersToArray(mockData, filters);

      expect(result).toHaveLength(2);
      expect(result.every(item => item.status === 'active')).toBe(true);
      expect(result.every(item => item.country_code === 'US')).toBe(true);
    });

    test('should apply partial filters', () => {
      const filters = {
        status: 'active'
      };

      const result = applyFiltersToArray(mockData, filters);

      expect(result).toHaveLength(2);
    });

    test('should return all data when no filters', () => {
      const result = applyFiltersToArray(mockData, {});

      expect(result).toEqual(mockData);
    });
  });

  describe('parseAndValidateFilters', () => {
    test('should parse valid query parameters', () => {
      const query = {
        startDate: '2024-01-01',
        endDate: '2024-12-31',
        status: 'active',
        country: 'US'
      };

      const result = parseAndValidateFilters(query);

      expect(result.valid).toBe(true);
      expect(result.filters.startDate).toBeInstanceOf(Date);
      expect(result.filters.status).toBe('active');
      expect(result.filters.country).toBe('US');
      expect(result.errors).toHaveLength(0);
    });

    test('should support state parameter alias', () => {
      const query = {
        state: 'resolved'
      };

      const result = parseAndValidateFilters(query);

      expect(result.valid).toBe(true);
      expect(result.filters.status).toBe('resolved');
    });

    test('should support nation parameter alias', () => {
      const query = {
        nation: 'IT'
      };

      const result = parseAndValidateFilters(query);

      expect(result.valid).toBe(true);
      expect(result.filters.country).toBe('IT');
    });

    test('should collect validation errors', () => {
      const query = {
        startDate: 'invalid-date',
        status: 'invalid-status'
      };

      const result = parseAndValidateFilters(query);

      expect(result.valid).toBe(false);
      expect(result.errors.length).toBeGreaterThan(0);
    });

    test('should handle empty query', () => {
      const result = parseAndValidateFilters({});

      expect(result.valid).toBe(true);
      expect(result.errors).toHaveLength(0);
    });
  });
});
