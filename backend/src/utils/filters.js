/**
 * Threat Intelligence Filters Utility
 * Provides validation and query building for temporal, status, and geographic filters
 */

/**
 * Validate and parse date filter parameters
 * @param {string} startDate - ISO 8601 date string
 * @param {string} endDate - ISO 8601 date string
 * @returns {Object} { valid, startDate, endDate, error }
 */
function validateDateRange(startDate, endDate) {
  const result = {
    valid: false,
    startDate: null,
    endDate: null,
    error: null
  };

  // If no dates provided, return valid (no filter)
  if (!startDate && !endDate) {
    result.valid = true;
    return result;
  }

  try {
    if (startDate) {
      const start = new Date(startDate);
      if (isNaN(start.getTime())) {
        result.error = 'Invalid startDate format. Use ISO 8601 format (YYYY-MM-DD or YYYY-MM-DDTHH:mm:ssZ)';
        return result;
      }
      result.startDate = start;
    }

    if (endDate) {
      const end = new Date(endDate);
      if (isNaN(end.getTime())) {
        result.error = 'Invalid endDate format. Use ISO 8601 format (YYYY-MM-DD or YYYY-MM-DDTHH:mm:ssZ)';
        return result;
      }
      result.endDate = end;
    }

    // Validate date range logic
    if (result.startDate && result.endDate && result.startDate > result.endDate) {
      result.error = 'startDate must be before or equal to endDate';
      return result;
    }

    result.valid = true;
    return result;
  } catch (error) {
    result.error = `Date parsing error: ${error.message}`;
    return result;
  }
}

/**
 * Validate status/state filter
 * @param {string} status - Status value
 * @returns {Object} { valid, status, error }
 */
function validateStatus(status) {
  const result = {
    valid: false,
    status: null,
    error: null
  };

  // If no status provided, return valid (no filter)
  if (!status) {
    result.valid = true;
    return result;
  }

  const validStatuses = [
    'In corso',
    'Mitigato',
    'Attivo',
    'Risolto',
    'In analisi',
    'Confermato',
    'Sospetto',
    'Falso positivo',
    'active',
    'mitigated',
    'resolved',
    'investigating',
    'confirmed',
    'suspected',
    'false_positive'
  ];

  // Normalize status (case insensitive)
  const normalizedStatus = status.trim();

  // Check if status is valid
  const matchedStatus = validStatuses.find(
    s => s.toLowerCase() === normalizedStatus.toLowerCase()
  );

  if (!matchedStatus && normalizedStatus.length > 0) {
    result.error = `Invalid status. Valid values: ${validStatuses.slice(0, 8).join(', ')}`;
    return result;
  }

  result.valid = true;
  result.status = matchedStatus || normalizedStatus;
  return result;
}

/**
 * Validate country/nation filter
 * @param {string} country - Country code or name
 * @returns {Object} { valid, country, error }
 */
function validateCountry(country) {
  const result = {
    valid: false,
    country: null,
    error: null
  };

  // If no country provided, return valid (no filter)
  if (!country) {
    result.valid = true;
    return result;
  }

  // Normalize country code (uppercase, trimmed)
  const normalizedCountry = country.trim().toUpperCase();

  // Validate country code format (2-3 letter codes or full names)
  if (normalizedCountry.length < 2) {
    result.error = 'Country code or name must be at least 2 characters';
    return result;
  }

  result.valid = true;
  result.country = normalizedCountry;
  return result;
}

/**
 * Build SQL WHERE clause for date range filter
 * @param {Object} dateRange - { startDate, endDate }
 * @param {string} dateColumn - Column name to filter on (default: 'created_at')
 * @param {Array} params - Array to push parameters into
 * @param {number} startIndex - Starting parameter index (e.g., $1)
 * @returns {Object} { clause, paramCount }
 */
function buildDateRangeSQL(dateRange, dateColumn = 'created_at', params = [], startIndex = 1) {
  const conditions = [];
  let paramCount = 0;

  if (dateRange.startDate) {
    conditions.push(`${dateColumn} >= $${startIndex + paramCount}`);
    params.push(dateRange.startDate);
    paramCount++;
  }

  if (dateRange.endDate) {
    conditions.push(`${dateColumn} <= $${startIndex + paramCount}`);
    params.push(dateRange.endDate);
    paramCount++;
  }

  return {
    clause: conditions.join(' AND '),
    paramCount
  };
}

/**
 * Build SQL WHERE clause for status filter
 * @param {string} status - Status value
 * @param {string} statusColumn - Column name to filter on (default: 'status')
 * @param {Array} params - Array to push parameters into
 * @param {number} startIndex - Starting parameter index
 * @returns {Object} { clause, paramCount }
 */
function buildStatusSQL(status, statusColumn = 'status', params = [], startIndex = 1) {
  if (!status) {
    return { clause: '', paramCount: 0 };
  }

  params.push(status);
  return {
    clause: `${statusColumn} = $${startIndex}`,
    paramCount: 1
  };
}

/**
 * Build SQL WHERE clause for country filter
 * @param {string} country - Country code
 * @param {string} countryColumn - Column name to filter on (default: 'country_code')
 * @param {Array} params - Array to push parameters into
 * @param {number} startIndex - Starting parameter index
 * @returns {Object} { clause, paramCount }
 */
function buildCountrySQL(country, countryColumn = 'country_code', params = [], startIndex = 1) {
  if (!country) {
    return { clause: '', paramCount: 0 };
  }

  // Support both exact match and LIKE for country names
  if (country.length > 3) {
    // Likely a country name, use LIKE
    params.push(`%${country}%`);
    return {
      clause: `(${countryColumn} ILIKE $${startIndex} OR country_name ILIKE $${startIndex})`,
      paramCount: 1
    };
  } else {
    // Country code, use exact match
    params.push(country);
    return {
      clause: `${countryColumn} = $${startIndex}`,
      paramCount: 1
    };
  }
}

/**
 * Build complete WHERE clause combining all filters
 * @param {Object} filters - { startDate, endDate, status, country }
 * @param {Object} columnMappings - { date, status, country }
 * @returns {Object} { whereClause, params }
 */
function buildCombinedWhereClause(filters, columnMappings = {}) {
  const {
    startDate,
    endDate,
    status,
    country
  } = filters;

  const {
    date: dateColumn = 'created_at',
    status: statusColumn = 'status',
    country: countryColumn = 'country_code'
  } = columnMappings;

  const params = [];
  const conditions = [];
  let paramIndex = 1;

  // Date range filter
  if (startDate || endDate) {
    const dateFilter = buildDateRangeSQL(
      { startDate, endDate },
      dateColumn,
      params,
      paramIndex
    );
    if (dateFilter.clause) {
      conditions.push(dateFilter.clause);
      paramIndex += dateFilter.paramCount;
    }
  }

  // Status filter
  if (status) {
    const statusFilter = buildStatusSQL(status, statusColumn, params, paramIndex);
    if (statusFilter.clause) {
      conditions.push(statusFilter.clause);
      paramIndex += statusFilter.paramCount;
    }
  }

  // Country filter
  if (country) {
    const countryFilter = buildCountrySQL(country, countryColumn, params, paramIndex);
    if (countryFilter.clause) {
      conditions.push(countryFilter.clause);
      paramIndex += countryFilter.paramCount;
    }
  }

  return {
    whereClause: conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '',
    params
  };
}

/**
 * Filter in-memory array by date range
 * @param {Array} data - Array of objects to filter
 * @param {Object} dateRange - { startDate, endDate }
 * @param {string} dateField - Field name to filter on
 * @returns {Array} Filtered array
 */
function filterByDateRange(data, dateRange, dateField = 'created_at') {
  if (!dateRange.startDate && !dateRange.endDate) {
    return data;
  }

  return data.filter(item => {
    const itemDate = new Date(item[dateField]);
    if (isNaN(itemDate.getTime())) return false;

    if (dateRange.startDate && itemDate < dateRange.startDate) return false;
    if (dateRange.endDate && itemDate > dateRange.endDate) return false;

    return true;
  });
}

/**
 * Filter in-memory array by status
 * @param {Array} data - Array of objects to filter
 * @param {string} status - Status value
 * @param {string} statusField - Field name to filter on
 * @returns {Array} Filtered array
 */
function filterByStatus(data, status, statusField = 'status') {
  if (!status) return data;

  return data.filter(item => {
    const itemStatus = item[statusField];
    if (!itemStatus) return false;

    return itemStatus.toLowerCase() === status.toLowerCase();
  });
}

/**
 * Filter in-memory array by country
 * @param {Array} data - Array of objects to filter
 * @param {string} country - Country code or name
 * @param {string} countryField - Field name to filter on
 * @returns {Array} Filtered array
 */
function filterByCountry(data, country, countryField = 'country_code') {
  if (!country) return data;

  return data.filter(item => {
    const itemCountry = item[countryField] || item.country_name || '';
    if (!itemCountry) return false;

    // Support both code and name matching
    return itemCountry.toUpperCase().includes(country.toUpperCase());
  });
}

/**
 * Apply all filters to in-memory data
 * @param {Array} data - Array of objects to filter
 * @param {Object} filters - { startDate, endDate, status, country }
 * @param {Object} fieldMappings - { date, status, country }
 * @returns {Array} Filtered array
 */
function applyFiltersToArray(data, filters, fieldMappings = {}) {
  const {
    startDate,
    endDate,
    status,
    country
  } = filters;

  const {
    date: dateField = 'created_at',
    status: statusField = 'status',
    country: countryField = 'country_code'
  } = fieldMappings;

  let filtered = data;

  // Apply date range filter
  if (startDate || endDate) {
    filtered = filterByDateRange(filtered, { startDate, endDate }, dateField);
  }

  // Apply status filter
  if (status) {
    filtered = filterByStatus(filtered, status, statusField);
  }

  // Apply country filter
  if (country) {
    filtered = filterByCountry(filtered, country, countryField);
  }

  return filtered;
}

/**
 * Parse and validate all query parameters
 * @param {Object} query - Express req.query object
 * @returns {Object} { valid, filters, errors }
 */
function parseAndValidateFilters(query) {
  const { startDate, endDate, status, state, country, nation } = query;

  const result = {
    valid: true,
    filters: {},
    errors: []
  };

  // Validate date range
  const dateValidation = validateDateRange(startDate, endDate);
  if (!dateValidation.valid) {
    result.valid = false;
    result.errors.push(dateValidation.error);
  } else {
    result.filters.startDate = dateValidation.startDate;
    result.filters.endDate = dateValidation.endDate;
  }

  // Validate status (support both 'status' and 'state' params)
  const statusValue = status || state;
  const statusValidation = validateStatus(statusValue);
  if (!statusValidation.valid) {
    result.valid = false;
    result.errors.push(statusValidation.error);
  } else {
    result.filters.status = statusValidation.status;
  }

  // Validate country (support both 'country' and 'nation' params)
  const countryValue = country || nation;
  const countryValidation = validateCountry(countryValue);
  if (!countryValidation.valid) {
    result.valid = false;
    result.errors.push(countryValidation.error);
  } else {
    result.filters.country = countryValidation.country;
  }

  return result;
}

module.exports = {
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
};
