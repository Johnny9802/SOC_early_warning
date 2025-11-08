/**
 * Authentication Routes
 *
 * Endpoints for user authentication, registration, and token management.
 *
 * @module routes/auth
 */

const express = require('express');
const router = express.Router();
const authController = require('../controllers/auth.controller');
const authMiddleware = require('../middleware/auth');
const { validate, validateQuery } = require('../middleware/validate');
const schemas = require('../validation/schemas');
const rateLimit = require('express-rate-limit');

// Rate limiting for authentication endpoints
const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10, // 10 requests per window
  message: {
    success: false,
    error: 'Too many authentication attempts. Please try again in 15 minutes.',
    retry_after: 900
  },
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: true // Don't count successful requests
});

const registerRateLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 5, // 5 registration attempts per hour
  message: {
    success: false,
    error: 'Too many registration attempts. Please try again in 1 hour.',
    retry_after: 3600
  },
  standardHeaders: true,
  legacyHeaders: false
});

/**
 * @route   POST /api/auth/register
 * @desc    Register a new user
 * @access  Public
 * @body    { username, email, password, role }
 */
router.post(
  '/register',
  registerRateLimiter,
  validate(schemas.register),
  authController.register
);

/**
 * @route   POST /api/auth/login
 * @desc    Login user and return access token + refresh token cookie
 * @access  Public
 * @body    { username, password }
 * @returns { accessToken, tokenType, expiresIn, user }
 * @cookie  refreshToken (HttpOnly, Secure, SameSite=Strict)
 */
router.post(
  '/login',
  authRateLimiter,
  validate(schemas.login),
  authController.login
);

/**
 * @route   POST /api/auth/refresh
 * @desc    Refresh access token using refresh token from cookie
 * @access  Public (requires refresh token cookie)
 * @cookie  refreshToken
 * @returns { accessToken, tokenType, expiresIn }
 */
router.post(
  '/refresh',
  authController.refresh
);

/**
 * @route   POST /api/auth/logout
 * @desc    Logout user (blacklist access token, delete refresh token)
 * @access  Private
 * @headers Authorization: Bearer <accessToken>
 * @cookie  refreshToken (optional)
 */
router.post(
  '/logout',
  authMiddleware.optionalAuth, // Optional because user might be logging out with expired token
  authController.logout
);

/**
 * @route   GET /api/auth/me
 * @desc    Get current user information
 * @access  Private
 * @headers Authorization: Bearer <accessToken>
 * @returns { id, username, email, role, permissions, is_active, last_login, created_at }
 */
router.get(
  '/me',
  authMiddleware,
  authController.me
);

/**
 * @route   POST /api/auth/change-password
 * @desc    Change user password
 * @access  Private
 * @headers Authorization: Bearer <accessToken>
 * @body    { currentPassword, newPassword }
 */
router.post(
  '/change-password',
  authMiddleware,
  validate(schemas.changePassword),
  authController.changePassword
);

/**
 * @route   GET /api/auth/csrf-token
 * @desc    Get CSRF token (for integration with existing CSRF middleware)
 * @access  Public
 * @returns CSRF token in cookie
 */
router.get('/csrf-token', (req, res) => {
  // CSRF token is automatically set by csrf middleware
  res.json({
    success: true,
    message: 'CSRF token set in cookie'
  });
});

module.exports = router;
