const express = require('express');
const logger = require('../utils/logger');

const router = express.Router();
const AIService = require('../services/ai.service');
const { chatOps } = require('../database/db');

const aiService = new AIService();

// Chat with AI
router.post('/message', async (req, res) => {
  try {
    const { message, conversationId, provider } = req.body;

    if (!message) {
      return res.status(400).json({
        success: false,
        error: 'Message is required'
      });
    }

    const response = await aiService.chat(message, conversationId, provider);

    res.json({
      success: true,
      data: response
    });
  } catch (error) {
    logger.error('Chat error:', error);
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to process chat message'
    });
  }
});

// Get available AI providers
router.get('/providers', async (req, res) => {
  try {
    const providers = aiService.getAvailableProviders();

    res.json({
      success: true,
      data: providers
    });
  } catch (error) {
    logger.error('Providers error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch providers'
    });
  }
});

// Get conversation history
router.get('/history/:conversationId', async (req, res) => {
  try {
    const messages = chatOps.getConversationHistory(req.params.conversationId);

    res.json({
      success: true,
      data: messages
    });
  } catch (error) {
    logger.error('History error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch conversation history'
    });
  }
});

// Get all conversations
router.get('/conversations', async (req, res) => {
  try {
    const conversations = chatOps.getAllConversations();

    res.json({
      success: true,
      data: conversations
    });
  } catch (error) {
    logger.error('Conversations error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fetch conversations'
    });
  }
});

module.exports = router;
