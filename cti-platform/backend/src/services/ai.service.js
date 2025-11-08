const axios = require('axios');
const config = require('../config/config');
const { chatOps, scanOps } = require('../database/db');
const logger = require('../utils/logger');


class AIService {
  constructor() {
    this.provider = config.apis.ai.provider;
    this.config = config.apis.ai;

    // Debug log
    logger.info('🤖 AI Service initialized');
    logger.info('   Provider:', this.provider);
    logger.info('   Groq configured:', !!this.config.groq?.apiKey && !this.config.groq.apiKey.includes('your_'));
    logger.info('   Gemini configured:', !!this.config.gemini?.apiKey && !this.config.gemini.apiKey.includes('your_'));
  }

  isConfigured(provider = null) {
    const checkProvider = provider || this.provider;
    const providerConfig = this.config[checkProvider];

    if (!providerConfig) {
      logger.warn(`AI provider "${checkProvider}" requested but not configured.`);
      return false;
    }

    const hasApiKey = !!providerConfig?.apiKey;
    const notPlaceholder = hasApiKey && !providerConfig.apiKey.includes('your_') && !providerConfig.apiKey.includes('_here');

    logger.info(`Checking ${checkProvider}: hasApiKey=${hasApiKey}, notPlaceholder=${notPlaceholder}`);

    return hasApiKey && notPlaceholder;
  }

  async chat(message, conversationId = null, provider = null) {
    // Use specified provider or default
    const selectedProvider = provider || this.provider;

    if (!this.isConfigured(selectedProvider)) {
      return this.getFallbackResponse(message);
    }

    try {
      let context = '';

      // Get recent scans for context
      const recentScans = await scanOps.getRecentScans(5);
      if (recentScans && recentScans.length > 0) {
        context = this.buildContextFromScans(recentScans);
      }

      // Get recent chat history
      const chatHistory = conversationId
        ? await chatOps.getConversationHistory(conversationId)
        : chatOps.getRecentMessages(10).reverse();

      let aiResponse;

      // Call appropriate AI provider
      switch (selectedProvider) {
        case 'groq':
          aiResponse = await this.callGroq(message, chatHistory, context);
          break;
        case 'gemini':
          aiResponse = await this.callGemini(message, chatHistory, context);
          break;
        case 'openai':
          aiResponse = await this.callOpenAI(message, chatHistory, context);
          break;
        default:
          aiResponse = await this.callGroq(message, chatHistory, context);
      }

      // Save to chat history
      chatOps.addMessage({ role: 'user', content: message, conversationId });
      chatOps.addMessage({ role: 'assistant', content: aiResponse, conversationId });

      return {
        response: aiResponse,
        provider: selectedProvider,
        context_used: !!context,
        conversationId
      };
    } catch (error) {
      logger.error(`${selectedProvider} API error:`, error.message);
      return this.getFallbackResponse(message);
    }
  }

  async callGroq(message, chatHistory, context) {
    const groqConfig = this.config.groq || {};
    const modelCandidates = this.getGroqModelCandidates(groqConfig.model);
    const attemptErrors = [];

    // Filter valid chat history
    const validHistory = chatHistory
      .slice(-5)
      .filter(msg => msg.content && msg.content.trim())
      .map(msg => ({
        role: msg.role === 'assistant' ? 'assistant' : 'user',
        content: msg.content
      }));

    const messages = [
      {
        role: 'system',
        content: `You are a cybersecurity expert AI assistant specialized in threat intelligence and IOC analysis. You help security analysts understand threats, vulnerabilities, and security incidents.${context ? `\n\nRecent scan context:\n${context}` : ''}`
      },
      ...validHistory,
      {
        role: 'user',
        content: message
      }
    ];
    for (const model of modelCandidates) {
      try {
        logger.info(`[AI] Trying Groq model "${model}"`);
        const response = await axios.post(
          'https://api.groq.com/openai/v1/chat/completions',
          {
            model,
            messages,
            temperature: 0.7,
            max_tokens: 1024
          },
          {
            headers: {
              'Authorization': `Bearer ${groqConfig.apiKey}`,
              'Content-Type': 'application/json'
            },
            timeout: 30000
          }
        );

        if (model !== groqConfig.model) {
          logger.info(`[AI] Groq response succeeded with fallback model "${model}"`);
        }

        return response.data.choices[0].message.content;
      } catch (error) {
        const errorMessage = error.response?.data?.error?.message || error.message;
        const status = error.response?.status;
        const isModelIssue = /decommissioned|not found|The model/i.test(errorMessage || '');

        attemptErrors.push({ model, status, message: errorMessage });
        logger.error('❌ Groq Error Details:', {
          model,
          status,
          data: error.response?.data,
          message: errorMessage
        });

        if (!isModelIssue) {
          throw new Error(`Groq API: ${errorMessage}`);
        }
      }
    }

    const lastError = attemptErrors[attemptErrors.length - 1];
    throw new Error(`Groq API: all configured models failed (${lastError?.message || 'unknown error'})`);
  }

  async callGemini(message, chatHistory, context) {
    const geminiConfig = this.config.gemini || {};
    const modelCandidates = this.getGeminiModelCandidates(geminiConfig.model);
    const apiVersions = geminiConfig.apiVersion
      ? [geminiConfig.apiVersion, geminiConfig.apiVersion === 'v1beta' ? 'v1' : 'v1beta']
      : ['v1beta', 'v1'];
    const attemptErrors = [];

    let conversationText = `You are a cybersecurity expert AI assistant specialized in threat intelligence and IOC analysis.${context ? `\n\nRecent scan context:\n${context}` : ''}\n\n`;

    // Filter valid chat history
    chatHistory.slice(-5).forEach(msg => {
      if (msg.content && msg.content.trim()) {
        conversationText += `${msg.role === 'user' ? 'User' : 'Assistant'}: ${msg.content}\n\n`;
      }
    });

    conversationText += `User: ${message}\n\nAssistant:`;

    for (const model of modelCandidates) {
      for (const version of apiVersions) {
        try {
          const url = `https://generativelanguage.googleapis.com/${version}/models/${model}:generateContent?key=${geminiConfig.apiKey}`;
          logger.info(`[AI] Trying Gemini model "${model}" on ${version}`);
          const response = await axios.post(
            url,
            {
              contents: [{
                parts: [{
                  text: conversationText
                }]
              }]
            },
            {
              headers: {
                'Content-Type': 'application/json'
              },
              timeout: 30000
            }
          );

          if (model !== geminiConfig.model || version !== geminiConfig.apiVersion) {
            logger.info(`[AI] Gemini response succeeded with model "${model}" (${version})`);
          }

          const promptFeedback = response.data?.promptFeedback;
          if (promptFeedback?.blockReason) {
            throw new Error(`Response blocked by safety system (${promptFeedback.blockReason})`);
          }

          const candidates = response.data?.candidates;
          if (!Array.isArray(candidates) || candidates.length === 0) {
            throw new Error('Gemini API returned no candidates');
          }

          const firstCandidate = candidates[0];
          if (firstCandidate?.safetyRatings?.some(rating => rating.probability === 'HIGH' && rating.blocked)) {
            throw new Error('Gemini safety filters blocked the response');
          }

          const parts = firstCandidate?.content?.parts || [];
          const segments = parts
            .map(part => (part.text || '').trim())
            .filter(Boolean);

          if (segments.length === 0) {
            throw new Error('Gemini API returned empty content');
          }

          return segments.join('\n\n');
        } catch (error) {
          const errorMessage = error.response?.data?.error?.message || error.message;
          const status = error.response?.status;
          const isModelIssue = /not found|unsupported|404/i.test(errorMessage || '');

          attemptErrors.push({ model, version, status, message: errorMessage });
          logger.error('❌ Gemini Error Details:', {
            model,
            version,
            status,
            data: error.response?.data,
            message: errorMessage,
            url: `https://generativelanguage.googleapis.com/${version}/models/${model}:generateContent`
          });

          if (!isModelIssue) {
            throw new Error(`Gemini API: ${errorMessage}`);
          }
        }
      }
    }

    const lastError = attemptErrors[attemptErrors.length - 1];
    throw new Error(`Gemini API: all configured models failed (${lastError?.message || 'unknown error'})`);
  }

  async callOpenAI(message, chatHistory, context) {
    const openaiConfig = this.config.openai;

    const messages = [
      {
        role: 'system',
        content: `You are a cybersecurity expert AI assistant specialized in threat intelligence and IOC analysis.${context ? `\n\nRecent scan context:\n${context}` : ''}`
      },
      ...chatHistory.slice(-5).map(msg => ({
        role: msg.role,
        content: msg.content
      })),
      {
        role: 'user',
        content: message
      }
    ];

    const response = await axios.post(
      'https://api.openai.com/v1/chat/completions',
      {
        model: openaiConfig.model,
        messages: messages,
        temperature: 0.7
      },
      {
        headers: {
          'Authorization': `Bearer ${openaiConfig.apiKey}`,
          'Content-Type': 'application/json'
        }
      }
    );

    return response.data.choices[0].message.content;
  }

  buildContextFromScans(scans) {
    const contextLines = ['Recent IOC scans:'];

    scans.forEach((scan, index) => {
      const vtData = scan.result?.virusTotal;
      const abuseData = scan.result?.abuseIPDB;

      contextLines.push(`${index + 1}. ${scan.type.toUpperCase()}: ${scan.ioc}`);

      if (vtData) {
        contextLines.push(`   Detections: ${vtData.malicious || 0}/${vtData.total || 0}`);
      }

      if (abuseData) {
        contextLines.push(`   Abuse Score: ${abuseData.abuseConfidenceScore}%`);
      }
      contextLines.push('');
    });

    return contextLines.join('\n');
  }

  getFallbackResponse(message) {
    return {
      response: 'AI provider not configured. Please set up Groq, Gemini, or OpenAI API keys in the .env file. I can still help with basic threat intelligence questions based on your scan data.',
      provider: 'fallback',
      context_used: false
    };
  }

  getAvailableProviders() {
    const providers = [];

    if (this.config.groq?.apiKey && !this.config.groq.apiKey.includes('your_')) {
      const normalizedGroqModel = this.normalizeGroqModel(
        this.config.groq.model,
        'llama-3.1-70b-versatile'
      );
      const label = normalizedGroqModel
        ? `Groq (${normalizedGroqModel})`
        : 'Groq (LLaMA)';
      providers.push({ id: 'groq', name: label, available: true });
    }

    if (this.config.gemini?.apiKey && !this.config.gemini.apiKey.includes('your_')) {
      const normalizedGeminiModel = this.normalizeGeminiModel(
        this.config.gemini.model,
        'gemini-1.5-flash'
      );
      providers.push({
        id: 'gemini',
        name: `Google Gemini (${normalizedGeminiModel})`,
        available: true
      });
    }

    if (this.config.openai?.apiKey && !this.config.openai.apiKey.includes('your_')) {
      providers.push({ id: 'openai', name: 'OpenAI GPT-4', available: true });
    }

    return providers;
  }

  getGroqModelCandidates(initialModel) {
    const defaultModel = 'llama-3.1-70b-versatile';
    const fallbackModels = Array.isArray(this.config.groq?.fallbackModels) && this.config.groq.fallbackModels.length > 0
      ? this.config.groq.fallbackModels
      : ['llama-3.1-8b-instant'];

    const candidates = [];
    const addCandidate = (model) => {
      if (model && !candidates.includes(model)) {
        candidates.push(model);
      }
    };

    const normalizedInitial = this.normalizeGroqModel(initialModel, defaultModel);
    addCandidate(normalizedInitial);
    fallbackModels.forEach(addCandidate);
    addCandidate(defaultModel);

    return candidates;
  }

  normalizeGroqModel(model, defaultModel) {
    if (!model) return defaultModel;

    const lower = model.toLowerCase();
    const deprecatedPatterns = ['mixtral', 'mistral', 'deprecated', 'legacy'];

    if (deprecatedPatterns.some(pattern => lower.includes(pattern))) {
      logger.warn(`[AI] Groq model "${model}" appears deprecated. Falling back to "${defaultModel}".`);
      return defaultModel;
    }

    return model;
  }

  getGeminiModelCandidates(initialModel) {
    const defaultModel = 'gemini-1.5-flash';
    const candidates = [];
    const addCandidate = (model) => {
      if (model && !candidates.includes(model)) {
        candidates.push(model);
      }
    };

    // Try modern models first (2025 available models)
    addCandidate('gemini-2.5-flash');      // Best price-performance 2025
    addCandidate('gemini-2.0-flash');      // Newest multimodal 2025
    addCandidate('gemini-2.5-pro');        // Advanced reasoning 2025
    addCandidate('gemini-2.0-flash-exp');  // Experimental 2025
    addCandidate('gemini-1.5-flash');      // Fallback 2024
    addCandidate('gemini-1.5-pro');        // Fallback 2024
    addCandidate(this.normalizeGeminiModel(initialModel, defaultModel));
    addCandidate(defaultModel);

    return candidates;
  }

  normalizeGeminiModel(model, defaultModel) {
    if (!model) return defaultModel;

    const normalized = model.toLowerCase();

    // 2025 models
    if (normalized.includes('gemini-2.5-flash') || normalized.includes('gemini-2.0-flash')) {
      return normalized.replace('models/', '');
    }

    if (normalized.includes('gemini-2.5-pro') || normalized.includes('gemini-2.0-pro')) {
      return normalized.replace('models/', '');
    }

    // 2024 models (still supported)
    if (normalized.includes('gemini-1.5-flash') || normalized.includes('gemini-1.5-pro')) {
      return normalized.replace('models/', '');
    }

    // Deprecated models (redirect to 2025)
    if (normalized === 'gemini-pro' || normalized === 'models/gemini-pro') {
      logger.warn('[AI] Gemini "gemini-pro" is deprecated (2025). Using "gemini-2.5-flash" instead.');
      return 'gemini-2.5-flash';
    }

    if (normalized === 'gemini-1.0-pro' || normalized === 'models/gemini-1.0-pro') {
      logger.warn('[AI] Gemini "gemini-1.0-pro" is deprecated (2025). Using "gemini-2.5-flash" instead.');
      return 'gemini-2.5-flash';
    }

    // Strip models/ prefix
    if (normalized.startsWith('models/')) {
      return model.split('/').pop();
    }

    return model;
  }

  clearChatHistory() {
    chatOps.clear();
    return { success: true, message: 'Chat history cleared' };
  }
}

module.exports = AIService;
