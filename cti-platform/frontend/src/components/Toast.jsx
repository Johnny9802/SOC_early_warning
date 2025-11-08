'use client';

import { useState, useEffect, createContext, useContext } from 'react';
import PropTypes from 'prop-types';
import { X, CheckCircle, AlertTriangle, Info, AlertCircle } from 'lucide-react';

const ToastContext = createContext();

export function useToast() {
  const context = useContext(ToastContext);
  if (!context) {
    throw new Error('useToast must be used within ToastProvider');
  }
  return context;
}

const TOAST_TYPES = {
  success: {
    icon: CheckCircle,
    color: 'bg-green-500/10 border-green-500/40 text-green-400',
    iconColor: 'text-green-400'
  },
  error: {
    icon: AlertCircle,
    color: 'bg-red-500/10 border-red-500/40 text-red-400',
    iconColor: 'text-red-400'
  },
  warning: {
    icon: AlertTriangle,
    color: 'bg-yellow-500/10 border-yellow-500/40 text-yellow-400',
    iconColor: 'text-yellow-400'
  },
  info: {
    icon: Info,
    color: 'bg-blue-500/10 border-blue-500/40 text-blue-400',
    iconColor: 'text-blue-400'
  }
};

function Toast({ toast, onClose }) {
  const [isLeaving, setIsLeaving] = useState(false);
  const config = TOAST_TYPES[toast.type] || TOAST_TYPES.info;
  const Icon = config.icon;

  useEffect(() => {
    if (toast.duration > 0) {
      const timer = setTimeout(() => {
        setIsLeaving(true);
        setTimeout(onClose, 300);
      }, toast.duration);
      return () => clearTimeout(timer);
    }
  }, [toast.duration, onClose]);

  return (
    <div
      className={`
        flex items-start gap-3 p-4 rounded-lg border backdrop-blur-lg
        ${config.color}
        transition-all duration-300 ease-in-out
        ${isLeaving ? 'opacity-0 translate-x-full' : 'opacity-100 translate-x-0'}
        shadow-lg hover:shadow-xl
      `}
    >
      <Icon size={20} className={`${config.iconColor} flex-shrink-0 mt-0.5`} />
      <div className="flex-1 min-w-0">
        {toast.title && (
          <h4 className="font-semibold text-sm text-cyber-text mb-1">{toast.title}</h4>
        )}
        <p className="text-sm text-gray-300">{toast.message}</p>
        {toast.details && (
          <p className="text-xs text-gray-400 mt-1 whitespace-pre-line">{toast.details}</p>
        )}
      </div>
      <button
        onClick={() => {
          setIsLeaving(true);
          setTimeout(onClose, 300);
        }}
        className="flex-shrink-0 p-1 hover:bg-white/10 rounded transition-colors"
      >
        <X size={16} className="text-gray-400" />
      </button>
    </div>
  );
}

Toast.propTypes = {
  toast: PropTypes.shape({
    id: PropTypes.oneOfType([PropTypes.string, PropTypes.number]).isRequired,
    type: PropTypes.oneOf(['success', 'error', 'warning', 'info']).isRequired,
    title: PropTypes.string,
    message: PropTypes.string.isRequired,
    details: PropTypes.string,
    duration: PropTypes.number
  }).isRequired,
  onClose: PropTypes.func.isRequired
};

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([]);

  const addToast = ({ type = 'info', title, message, details, duration = 5000 }) => {
    const id = Date.now() + Math.random();
    const toast = { id, type, title, message, details, duration };

    setToasts((prev) => [...prev, toast]);

    return id;
  };

  const removeToast = (id) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  };

  const toast = {
    success: (message, options = {}) =>
      addToast({ type: 'success', message, ...options }),
    error: (message, options = {}) =>
      addToast({ type: 'error', message, duration: 8000, ...options }),
    warning: (message, options = {}) =>
      addToast({ type: 'warning', message, duration: 6000, ...options }),
    info: (message, options = {}) =>
      addToast({ type: 'info', message, ...options })
  };

  return (
    <ToastContext.Provider value={toast}>
      {children}
      <div className="fixed top-4 right-4 z-50 flex flex-col gap-2 max-w-md">
        {toasts.map((t) => (
          <Toast key={t.id} toast={t} onClose={() => removeToast(t.id)} />
        ))}
      </div>
    </ToastContext.Provider>
  );
}

ToastProvider.propTypes = {
  children: PropTypes.node.isRequired
};
