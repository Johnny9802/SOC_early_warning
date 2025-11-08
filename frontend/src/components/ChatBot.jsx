'use client';

import { useState, useEffect, useRef } from 'react';
import PropTypes from 'prop-types';
import { Send, X, Bot, User, Sparkles } from 'lucide-react';
import { sendChatMessage, getAIProviders } from '../services/api';

export default function ChatBot({ onClose }) {
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [conversationId, setConversationId] = useState(null);
  const [selectedProvider, setSelectedProvider] = useState('groq');
  const [providers, setProviders] = useState([]);
  const messagesEndRef = useRef(null);

  useEffect(() => {
    // Initialize conversation
    const newConvId = `conv_${Date.now()}`;
    setConversationId(newConvId);

    // Load available providers
    loadProviders();

    // Welcome message
    setMessages([
      {
        role: 'assistant',
        content: 'Hello! I\'m your CTI Assistant powered by AI. I can help you understand threat intelligence data, analyze scans, and answer security questions. How can I help you today?'
      }
    ]);
  }, []);

  const loadProviders = async () => {
    try {
      const response = await getAIProviders();
      if (response.success && response.data.length > 0) {
        setProviders(response.data);
        setSelectedProvider(response.data[0].id);
      }
    } catch (error) {
      console.error('Failed to load providers:', error);
    }
  };

  useEffect(() => {
    scrollToBottom();
  }, [messages]);

  const scrollToBottom = () => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  };

  const handleSend = async () => {
    if (!input.trim() || loading) return;

    const userMessage = input.trim();
    setInput('');
    setMessages(prev => [...prev, { role: 'user', content: userMessage }]);
    setLoading(true);

    try {
      const response = await sendChatMessage(userMessage, conversationId, selectedProvider);

      if (response.success) {
        setMessages(prev => [...prev, {
          role: 'assistant',
          content: response.data.response,
          provider: response.data.provider
        }]);
      } else {
        setMessages(prev => [...prev, {
          role: 'assistant',
          content: 'Sorry, I encountered an error processing your request. Please try again.'
        }]);
      }
    } catch (error) {
      console.error('Chat error:', error);
      setMessages(prev => [...prev, {
        role: 'assistant',
        content: 'Sorry, I\'m having trouble connecting right now. Please try again later.'
      }]);
    } finally {
      setLoading(false);
    }
  };

  const handleKeyPress = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  };

  return (
    <div className="fixed bottom-24 right-6 w-96 h-[600px] glass rounded-lg shadow-2xl flex flex-col z-50">
      {/* Header */}
      <div className="p-4 border-b border-cyber-border">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-primary/10 flex items-center justify-center">
              <Bot className="text-cyber-primary" size={20} />
            </div>
            <div>
              <h3 className="font-semibold text-cyber-text">CTI Assistant</h3>
              <p className="text-xs text-gray-400">AI-powered threat analysis</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="text-gray-400 hover:text-cyber-text transition-colors"
          >
            <X size={20} />
          </button>
        </div>

        {/* AI Provider Selector */}
        {providers.length > 0 && (
          <div className="flex items-center gap-2">
            <Sparkles className="text-cyber-primary" size={16} />
            <select
              value={selectedProvider}
              onChange={(e) => setSelectedProvider(e.target.value)}
              className="flex-1 text-xs px-2 py-1 bg-cyber-card border border-cyber-border rounded text-cyber-text focus:outline-none focus:ring-1 focus:ring-cyber-primary"
            >
              {providers.map((provider) => (
                <option key={provider.id} value={provider.id}>
                  {provider.name}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {/* Messages */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4 scrollbar-hide">
        {messages.map((message, idx) => (
          <div
            key={idx}
            className={`flex gap-3 ${message.role === 'user' ? 'flex-row-reverse' : ''}`}
          >
            <div className={`w-8 h-8 rounded-full flex items-center justify-center flex-shrink-0 ${
              message.role === 'user'
                ? 'bg-cyber-primary/10'
                : 'bg-purple-500/10'
            }`}>
              {message.role === 'user' ? (
                <User className="text-cyber-primary" size={16} />
              ) : (
                <Bot className="text-purple-500" size={16} />
              )}
            </div>
            <div className={`flex-1 ${message.role === 'user' ? 'text-right' : ''}`}>
              <div className={`inline-block p-3 rounded-lg max-w-[80%] ${
                message.role === 'user'
                  ? 'bg-cyber-primary text-cyber-bg'
                  : 'bg-cyber-card text-cyber-text'
              }`}>
                <p className="text-sm whitespace-pre-wrap">{message.content}</p>
              </div>
            </div>
          </div>
        ))}

        {loading && (
          <div className="flex gap-3">
            <div className="w-8 h-8 rounded-full bg-purple-500/10 flex items-center justify-center">
              <Bot className="text-purple-500" size={16} />
            </div>
            <div className="bg-cyber-card p-3 rounded-lg">
              <div className="flex gap-1">
                <div className="w-2 h-2 bg-gray-400 rounded-full animate-bounce" style={{ animationDelay: '0ms' }} />
                <div className="w-2 h-2 bg-gray-400 rounded-full animate-bounce" style={{ animationDelay: '150ms' }} />
                <div className="w-2 h-2 bg-gray-400 rounded-full animate-bounce" style={{ animationDelay: '300ms' }} />
              </div>
            </div>
          </div>
        )}

        <div ref={messagesEndRef} />
      </div>

      {/* Input */}
      <div className="p-4 border-t border-cyber-border">
        <div className="flex gap-2">
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyPress={handleKeyPress}
            placeholder="Ask me about threats..."
            className="flex-1 px-4 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-cyber-primary text-sm"
            disabled={loading}
          />
          <button
            onClick={handleSend}
            disabled={loading || !input.trim()}
            className="px-4 py-2 bg-cyber-primary text-cyber-bg rounded-lg hover:bg-cyber-primary/90 disabled:opacity-50 disabled:cursor-not-allowed transition-all"
          >
            <Send size={20} />
          </button>
        </div>
        <p className="text-xs text-gray-400 mt-2">
          {providers.find(p => p.id === selectedProvider)?.name || 'AI'} · Context-aware responses
        </p>
      </div>
    </div>
  );
}

ChatBot.propTypes = {
  onClose: PropTypes.func.isRequired
};
