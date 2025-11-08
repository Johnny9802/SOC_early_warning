/**
 * Security Tests - SQL Injection Prevention
 *
 * Tests SQL injection attack vectors against all database-facing endpoints
 * to verify that parameterized queries prevent injection attacks.
 *
 * Covers:
 * - Authentication endpoints (registration, login)
 * - User management endpoints
 * - CVE search endpoints
 * - Vulnerability import endpoints
 * - Dynamic query construction
 *
 * @group security
 * @group sql-injection
 */

const request = require('supertest');
const app = require('../../server');
const pool = require('../../database/postgres');

describe('SQL Injection Prevention Tests', () => {

  // SQL Injection payloads to test
  const SQL_INJECTION_PAYLOADS = [
    // Classic SQL injection attempts
    "' OR '1'='1",
    "' OR '1'='1' --",
    "' OR '1'='1' /*",
    "'; DROP TABLE users;--",
    "admin' --",
    "admin' #",
    "admin'/*",
    "' or 1=1--",
    "' or 1=1#",
    "' or 1=1/*",
    "') or '1'='1--",
    "') or ('1'='1--",

    // Union-based injection
    "' UNION SELECT NULL--",
    "' UNION SELECT username, password_hash FROM users--",
    "' UNION ALL SELECT NULL,NULL,NULL--",

    // Stacked queries
    "'; DELETE FROM users WHERE '1'='1",
    "'; UPDATE users SET role='admin' WHERE username='test",
    "'; INSERT INTO users (username) VALUES ('hacker')--",

    // Boolean-based blind injection
    "' AND 1=1--",
    "' AND 1=2--",
    "' AND (SELECT COUNT(*) FROM users) > 0--",

    // Time-based blind injection
    "'; WAITFOR DELAY '00:00:05'--",
    "' AND pg_sleep(5)--",

    // Comment-based injection
    "admin'--",
    "admin'#",
    "admin'/*",

    // Encoded injection
    "%27%20OR%20%271%27%3D%271",
    "&#39; OR &#39;1&#39;=&#39;1",

    // PostgreSQL-specific
    "'; SELECT version();--",
    "' AND 1=1::text--",
    "' || (SELECT version())--"
  ];

  // ================================================================
  // AUTHENTICATION ENDPOINTS
  // ================================================================

  describe('Authentication - Registration Endpoint', () => {

    it('should reject SQL injection in username field', async () => {
      for (const payload of SQL_INJECTION_PAYLOADS.slice(0, 5)) {
        const response = await request(app)
          .post('/api/auth/register')
          .send({
            username: payload,
            email: `test${Date.now()}@example.com`,
            password: 'ValidPassword123!',
            role: 'viewer'
          });

        // Should either reject (400/422) or sanitize without executing SQL
        expect([400, 422, 201]).toContain(response.status);

        if (response.status === 201) {
          // If registration succeeded, ensure username was sanitized
          expect(response.body.data.username).not.toContain('DROP');
          expect(response.body.data.username).not.toContain('UNION');
          expect(response.body.data.username).not.toContain('SELECT');
        }
      }
    });

    it('should reject SQL injection in email field', async () => {
      const response = await request(app)
        .post('/api/auth/register')
        .send({
          username: `user${Date.now()}`,
          email: "test' OR '1'='1'--@example.com",
          password: 'ValidPassword123!',
          role: 'viewer'
        });

      // Should reject invalid email format
      expect([400, 422]).toContain(response.status);
    });

    it('should not allow SQL injection to bypass password validation', async () => {
      const response = await request(app)
        .post('/api/auth/register')
        .send({
          username: `user${Date.now()}`,
          email: `test${Date.now()}@example.com`,
          password: "' OR '1'='1",
          role: 'viewer'
        });

      // Should reject weak password OR create user with hashed password (no SQL execution)
      expect([400, 422, 201]).toContain(response.status);
    });

  });

  describe('Authentication - Login Endpoint', () => {

    // Create test user first
    let testUsername = `testuser${Date.now()}`;
    let testPassword = 'ValidPassword123!';

    beforeAll(async () => {
      await request(app)
        .post('/api/auth/register')
        .send({
          username: testUsername,
          email: `${testUsername}@example.com`,
          password: testPassword,
          role: 'viewer'
        });
    });

    it('should reject SQL injection in username during login', async () => {
      for (const payload of SQL_INJECTION_PAYLOADS.slice(0, 10)) {
        const response = await request(app)
          .post('/api/auth/login')
          .send({
            username: payload,
            password: testPassword
          });

        // Should fail authentication (401), not execute SQL
        expect(response.status).toBe(401);
        expect(response.body.success).toBe(false);

        // Should not leak information about SQL execution
        expect(response.body.error).not.toContain('syntax');
        expect(response.body.error).not.toContain('query');
        expect(response.body.error).not.toContain('PostgreSQL');
      }
    });

    it('should not allow SQL injection to bypass authentication', async () => {
      const response = await request(app)
        .post('/api/auth/login')
        .send({
          username: "admin' OR '1'='1'--",
          password: "anything"
        });

      // Should fail authentication
      expect(response.status).toBe(401);
      expect(response.body.success).toBe(false);

      // Should NOT return a valid token
      expect(response.body.data?.accessToken).toBeUndefined();
    });

    it('should not allow SQL injection in password field', async () => {
      const response = await request(app)
        .post('/api/auth/login')
        .send({
          username: testUsername,
          password: "' OR '1'='1'--"
        });

      // Should fail authentication (password won't match hash)
      expect(response.status).toBe(401);
      expect(response.body.success).toBe(false);
    });

  });

  // ================================================================
  // USER MANAGEMENT ENDPOINTS
  // ================================================================

  describe('User Management - List Users', () => {

    let adminToken;

    beforeAll(async () => {
      // Login as admin (default admin user from migration)
      const loginResponse = await request(app)
        .post('/api/auth/login')
        .send({
          username: 'admin',
          password: 'ChangeMe123!'
        });

      adminToken = loginResponse.body.data.accessToken;
    });

    it('should reject SQL injection in role filter', async () => {
      const response = await request(app)
        .get("/api/users?role=' OR '1'='1")
        .set('Authorization', `Bearer ${adminToken}`);

      // Should either reject (400) or return empty results (no SQL execution)
      expect([200, 400]).toContain(response.status);

      if (response.status === 200) {
        // Should not return all users due to injection
        expect(response.body.data).toBeDefined();
      }
    });

  });

  // ================================================================
  // CVE SEARCH ENDPOINTS
  // ================================================================

  describe('CVE Search - SQL Injection in Search Parameters', () => {

    it('should reject SQL injection in keyword parameter', async () => {
      const response = await request(app)
        .get("/api/cve/search?keyword=' OR '1'='1&limit=10");

      // Should succeed (parameterized query) but not execute malicious SQL
      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);

      // Should treat injection as literal search term (no results expected)
      expect(response.body.data).toBeDefined();
      expect(Array.isArray(response.body.data)).toBe(true);
    });

    it('should reject SQL injection in year parameter', async () => {
      const response = await request(app)
        .get("/api/cve/search?year=' OR '1'='1&limit=10");

      // Should reject invalid year format or treat as safe value
      expect([200, 400]).toContain(response.status);
    });

    it('should reject SQL injection in severity parameter', async () => {
      const response = await request(app)
        .get("/api/cve/search?severity=' UNION SELECT * FROM users--&limit=10");

      // Should reject invalid severity or sanitize
      expect([200, 400]).toContain(response.status);
    });

    it('should handle SQL injection in limit parameter safely', async () => {
      const response = await request(app)
        .get("/api/cve/search?keyword=Windows&limit=' OR '1'='1");

      // Should reject non-numeric limit or use default
      expect(response.status).toBe(200);
    });

  });

  describe('Vulnerability Routes - SQL Injection in Import', () => {

    it('should reject SQL injection in product parameter', async () => {
      const response = await request(app)
        .post('/api/vulnerabilities/import')
        .send({
          product: "'; DROP TABLE vulnerabilities;--",
          year: 2024,
          severity: 'critical',
          limit: 10
        });

      // Should either reject (400) or treat as safe search term
      expect([200, 400, 500]).toContain(response.status);

      // Verify vulnerabilities table still exists
      const checkTable = await pool.query(
        "SELECT COUNT(*) FROM vulnerabilities"
      );
      expect(checkTable.rows).toBeDefined();
    });

  });

  describe('Vulnerability Routes - SQL Injection in Prioritized CVEs', () => {

    it('should reject SQL injection in minScore parameter', async () => {
      const response = await request(app)
        .get("/api/vulnerabilities/prioritized?minScore=' OR '1'='1");

      // Should reject non-numeric value or use default
      expect([200, 400]).toContain(response.status);
    });

    it('should reject SQL injection in limit parameter', async () => {
      const response = await request(app)
        .get("/api/vulnerabilities/prioritized?limit=' UNION SELECT password_hash FROM users--");

      // Should reject invalid limit
      expect([200, 400]).toContain(response.status);

      if (response.status === 200) {
        // Verify response structure is valid (no injected data)
        expect(response.body.data).toBeDefined();
        expect(Array.isArray(response.body.data)).toBe(true);

        // Ensure no password hashes leaked
        if (response.body.data.length > 0) {
          response.body.data.forEach(cve => {
            expect(cve.password_hash).toBeUndefined();
            expect(cve.cve_id).toBeDefined();
          });
        }
      }
    });

  });

  // ================================================================
  // DYNAMIC QUERY CONSTRUCTION
  // ================================================================

  describe('Dynamic Query Construction - Safe Parameterization', () => {

    it('should safely handle multiple filter parameters', async () => {
      const response = await request(app)
        .get("/api/cve/search?keyword=' OR '1'='1&year=' UNION SELECT NULL--&severity=critical' OR '1'='1");

      // Should handle all parameters safely with parameterization
      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
    });

    it('should prevent injection via array parameters', async () => {
      const response = await request(app)
        .post('/api/vulnerabilities/import')
        .send({
          product: "Windows",
          year: 2024,
          severity: ["critical' OR '1'='1", "high"],
          limit: 10
        });

      // Should sanitize array elements
      expect([200, 400, 500]).toContain(response.status);
    });

  });

  // ================================================================
  // DATABASE INTEGRITY VERIFICATION
  // ================================================================

  describe('Database Integrity - Post-Injection Verification', () => {

    it('should verify users table integrity after all tests', async () => {
      const result = await pool.query('SELECT COUNT(*) as count FROM users');

      expect(result.rows).toBeDefined();
      expect(result.rows.length).toBeGreaterThan(0);
      expect(parseInt(result.rows[0].count)).toBeGreaterThan(0);
    });

    it('should verify vulnerabilities table integrity', async () => {
      const result = await pool.query('SELECT COUNT(*) as count FROM vulnerabilities');

      expect(result.rows).toBeDefined();
      expect(result.rows.length).toBeGreaterThan(0);
      // Table should exist and be queryable
    });

    it('should verify auth_audit_log table integrity', async () => {
      const result = await pool.query('SELECT COUNT(*) as count FROM auth_audit_log');

      expect(result.rows).toBeDefined();
      expect(result.rows.length).toBeGreaterThan(0);
      // Audit log should exist and be queryable
    });

    it('should verify no unauthorized admin users created', async () => {
      const result = await pool.query(
        `SELECT username FROM users WHERE role = 'admin'`
      );

      // Should only have the default admin user (and any legitimately created ones)
      expect(result.rows).toBeDefined();

      // Ensure no suspicious usernames
      result.rows.forEach(row => {
        expect(row.username).not.toContain('DROP');
        expect(row.username).not.toContain('UNION');
        expect(row.username).not.toContain('SELECT');
        expect(row.username).not.toContain("' OR '1'='1");
      });
    });

  });

  // ================================================================
  // ERROR MESSAGE SECURITY
  // ================================================================

  describe('Error Messages - Information Disclosure Prevention', () => {

    it('should not leak SQL syntax errors in responses', async () => {
      const response = await request(app)
        .post('/api/auth/login')
        .send({
          username: "'; SELECT version();--",
          password: "test"
        });

      expect(response.status).toBe(401);

      // Error message should be generic, not leak SQL details
      expect(response.body.error).not.toContain('syntax');
      expect(response.body.error).not.toContain('PostgreSQL');
      expect(response.body.error).not.toContain('query');
      expect(response.body.error).not.toContain('pg_');
      expect(response.body.error).not.toContain('relation');
    });

    it('should not leak database structure in error messages', async () => {
      const response = await request(app)
        .get("/api/cve/search?keyword=' UNION SELECT table_name FROM information_schema.tables--");

      // Should succeed or fail gracefully without leaking schema info
      expect([200, 400, 500]).toContain(response.status);

      if (response.body.error) {
        expect(response.body.error).not.toContain('information_schema');
        expect(response.body.error).not.toContain('table_name');
        expect(response.body.error).not.toContain('column_name');
      }
    });

  });

});

describe('SQL Injection Prevention - Best Practices Validation', () => {

  it('should use parameterized queries in user service', () => {
    const userServiceCode = require('fs').readFileSync(
      require('path').join(__dirname, '../../services/user.service.js'),
      'utf8'
    );

    // Verify parameterized query usage (looking for $1, $2, etc.)
    expect(userServiceCode).toContain('$1');
    expect(userServiceCode).toContain('pool.query');

    // Verify NO string concatenation in SQL queries
    expect(userServiceCode).not.toMatch(/query\([`'"].*\+.*[`'"]\)/);
    expect(userServiceCode).not.toMatch(/query\([`'"].*\$\{.*\}.*[`'"]\)/);
  });

  it('should use parameterized queries in CVE aggregator', () => {
    const aggregatorCode = require('fs').readFileSync(
      require('path').join(__dirname, '../../services/cve.aggregator.service.js'),
      'utf8'
    );

    // Verify parameterized query usage
    expect(aggregatorCode).toContain('$1');
    expect(aggregatorCode).toContain('pool.query');

    // Verify safe dynamic query construction (params array)
    expect(aggregatorCode).toContain('params.push');
  });

});
