const rateLimit = require('express-rate-limit');
const config = require('../config/config');

// Light rate limiter for health/status checks (high limit)
const healthLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 300, // 300 requests per 15 minutes (1 per 3 seconds average)
  message: {
    success: false,
    error: 'Health check rate limit exceeded. Please slow down.'
  },
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: false,
});

// Standard rate limiter for analytics/dashboard (moderate limit)
const analyticsLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 150, // 150 requests per 15 minutes (1 per 6 seconds average)
  message: {
    success: false,
    error: 'Analytics rate limit exceeded. Please reduce request frequency.'
  },
  standardHeaders: true,
  legacyHeaders: false,
});

// General rate limiter for most endpoints (balanced)
const generalLimiter = rateLimit({
  windowMs: config.rateLimit?.general?.windowMs || 15 * 60 * 1000,
  max: config.rateLimit?.general?.max || 200,
  message: {
    success: false,
    error: 'Too many requests from this IP, please try again later.'
  },
  standardHeaders: true,
  legacyHeaders: false,
});

// CVE specific rate limiter (stricter due to external API limits)
const cveLimiter = rateLimit({
  windowMs: config.rateLimit?.cve?.windowMs || 60 * 60 * 1000,
  max: config.rateLimit?.cve?.max || 30,
  message: {
    success: false,
    error: 'CVE API rate limit exceeded. Maximum 30 requests per hour allowed.'
  },
  standardHeaders: true,
  legacyHeaders: false,
});

// Strict rate limiter for expensive operations (scanning, AI chat)
const strictLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 50, // 50 requests per 15 minutes
  message: {
    success: false,
    error: 'Rate limit exceeded for this operation. Please wait before trying again.'
  },
  standardHeaders: true,
  legacyHeaders: false,
});

module.exports = {
  healthLimiter,
  analyticsLimiter,
  generalLimiter,
  cveLimiter,
  strictLimiter
};
