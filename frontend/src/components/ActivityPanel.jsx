'use client';

import { useState, useEffect } from 'react';
import PropTypes from 'prop-types';
import { X, Clock, Search, Zap, FileWarning, Users, MessageSquare, Bell, BellOff, Trash2, RefreshCw } from 'lucide-react';
import axios from 'axios';

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3001';

export default function ActivityPanel({ onClose, onActivitiesRead }) {
  const [activities, setActivities] = useState([]);
  const [filter, setFilter] = useState('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const statusColors = {
    success: 'text-green-400 bg-green-500/10 border-green-500/30',
    warning: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30',
    info: 'text-blue-400 bg-blue-500/10 border-blue-500/30',
    error: 'text-red-400 bg-red-500/10 border-red-500/30'
  };

  const iconMapping = {
    scan: Search,
    alert: Zap,
    cve: FileWarning,
    actor: Users,
    chat: MessageSquare
  };

  useEffect(() => {
    fetchActivities();
    markAllAsRead();
  }, []);

  const fetchActivities = async () => {
    try {
      setLoading(true);
      const response = await axios.get(`${API_BASE}/api/activities/recent?limit=20`);
      if (response.data.success) {
        setActivities(response.data.activities);
      }
    } catch (err) {
      console.error('Error fetching activities:', err);
      // Fallback to mock data if API fails
      setActivities([
        {
          id: 1,
          type: 'scan',
          label: 'IOC Scan completed',
          detail: 'Scanned 127.0.0.1 - Clean',
          timestamp: new Date().toISOString(),
          status: 'success',
          read: false
        },
        {
          id: 2,
          type: 'alert',
          label: 'New KEV alert',
          detail: 'CVE-2024-1234 added to KEV catalog',
          timestamp: new Date(Date.now() - 15 * 60000).toISOString(),
          status: 'warning',
          read: false
        }
      ]);
      setError('Using fallback data - API unavailable');
    } finally {
      setLoading(false);
    }
  };

  const markAllAsRead = async () => {
    try {
      await axios.patch(`${API_BASE}/api/activities/mark-read`, {
        activityIds: 'all'
      });
      if (onActivitiesRead) onActivitiesRead();
      setActivities(prev => prev.map(a => ({ ...a, read: true })));
    } catch (err) {
      console.error('Error marking as read:', err);
    }
  };

  const deleteActivity = async (activityId) => {
    try {
      await axios.delete(`${API_BASE}/api/activities/${activityId}`);
      setActivities(prev => prev.filter(a => a.id !== activityId));
    } catch (err) {
      console.error('Error deleting activity:', err);
    }
  };

  const getRelativeTime = (timestamp) => {
    const now = Date.now();
    const diff = now - new Date(timestamp).getTime();
    const minutes = Math.floor(diff / 60000);
    const hours = Math.floor(diff / 3600000);
    const days = Math.floor(diff / 86400000);

    if (minutes < 1) return 'Just now';
    if (minutes < 60) return `${minutes} min ago`;
    if (hours < 24) return `${hours} hour${hours > 1 ? 's' : ''} ago`;
    return `${days} day${days > 1 ? 's' : ''} ago`;
  };

  const filteredActivities = filter === 'all'
    ? activities
    : activities.filter(a => a.status === filter);

  const statusCounts = {
    all: activities.length,
    warning: activities.filter(a => a.status === 'warning').length,
    success: activities.filter(a => a.status === 'success').length,
    info: activities.filter(a => a.status === 'info').length
  };

  return (
    <div className="fixed top-4 right-4 w-96 h-[600px] glass rounded-lg shadow-2xl flex flex-col z-50 border border-cyber-border">
      {/* Header */}
      <div className="p-4 border-b border-cyber-border">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-primary/10 flex items-center justify-center">
              <Bell className="text-cyber-primary" size={20} />
            </div>
            <div>
              <h3 className="font-semibold text-cyber-text">Recent Activity</h3>
              <p className="text-xs text-gray-400">Last 24 hours</p>
            </div>
          </div>
          <div className="flex gap-2">
            <button
              onClick={fetchActivities}
              className="text-gray-400 hover:text-cyber-primary transition-colors p-1 hover:bg-cyber-border rounded"
              title="Refresh"
            >
              <RefreshCw size={16} />
            </button>
            <button
              onClick={onClose}
              className="text-gray-400 hover:text-cyber-text transition-colors p-1 hover:bg-cyber-border rounded"
            >
              <X size={20} />
            </button>
          </div>
        </div>

        {/* Filters */}
        <div className="flex gap-2 flex-wrap">
          <button
            onClick={() => setFilter('all')}
            className={`px-3 py-1 text-xs rounded transition-all ${
              filter === 'all'
                ? 'bg-cyber-primary text-cyber-bg font-medium'
                : 'bg-cyber-border text-gray-400 hover:text-cyber-text'
            }`}
          >
            All ({statusCounts.all})
          </button>
          <button
            onClick={() => setFilter('warning')}
            className={`px-3 py-1 text-xs rounded transition-all ${
              filter === 'warning'
                ? 'bg-yellow-500 text-black font-medium'
                : 'bg-cyber-border text-gray-400 hover:text-cyber-text'
            }`}
          >
            Alerts ({statusCounts.warning})
          </button>
          <button
            onClick={() => setFilter('success')}
            className={`px-3 py-1 text-xs rounded transition-all ${
              filter === 'success'
                ? 'bg-green-500 text-black font-medium'
                : 'bg-cyber-border text-gray-400 hover:text-cyber-text'
            }`}
          >
            Success ({statusCounts.success})
          </button>
        </div>
      </div>

      {/* Activity List */}
      <div className="flex-1 overflow-y-auto p-4 space-y-2 scrollbar-hide">
        {loading ? (
          <div className="flex justify-center items-center h-full">
            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-cyber-primary"></div>
          </div>
        ) : error ? (
          <div className="flex flex-col items-center justify-center h-full text-center">
            <p className="text-sm text-yellow-400">{error}</p>
            <button
              onClick={fetchActivities}
              className="mt-2 text-xs text-cyber-primary hover:underline"
            >
              Retry
            </button>
          </div>
        ) : filteredActivities.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full text-center">
            <BellOff size={48} className="text-gray-600 mb-3" />
            <p className="text-sm text-gray-400">
              No {filter !== 'all' ? filter : ''} activities
            </p>
          </div>
        ) : (
          filteredActivities.map((activity) => {
            const ActivityIcon = iconMapping[activity.type] || Bell;
            return (
              <div
                key={activity.id}
                className={`rounded-lg border p-3 hover:bg-cyber-border/30 transition-all group ${statusColors[activity.status]}`}
              >
                <div className="flex items-start gap-3">
                  <div className={`p-2 rounded ${
                    activity.status === 'success' ? 'bg-green-500/20' :
                    activity.status === 'warning' ? 'bg-yellow-500/20' :
                    activity.status === 'error' ? 'bg-red-500/20' :
                    'bg-blue-500/20'
                  }`}>
                    <ActivityIcon size={16} />
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="text-sm font-medium text-cyber-text truncate">
                      {activity.label}
                    </p>
                    <p className="text-xs text-gray-400 mt-1 line-clamp-2">
                      {activity.detail}
                    </p>
                    <div className="flex items-center justify-between mt-2">
                      <div className="flex items-center gap-2">
                        <Clock size={10} className="text-gray-500" />
                        <span className="text-[10px] text-gray-500">
                          {getRelativeTime(activity.timestamp)}
                        </span>
                      </div>
                      <button
                        onClick={() => deleteActivity(activity.id)}
                        className="opacity-0 group-hover:opacity-100 transition-opacity p-1 hover:bg-red-500/20 rounded"
                        title="Delete activity"
                      >
                        <Trash2 size={12} className="text-red-400" />
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Footer */}
      <div className="p-4 border-t border-cyber-border">
        <button
          onClick={fetchActivities}
          className="w-full px-4 py-2 bg-cyber-border hover:bg-cyber-border/70 rounded-lg text-sm text-gray-300 hover:text-cyber-text transition-all flex items-center justify-center gap-2"
        >
          <RefreshCw size={14} />
          Refresh Activities
        </button>
      </div>
    </div>
  );
}

ActivityPanel.propTypes = {
  onClose: PropTypes.func.isRequired,
  onActivitiesRead: PropTypes.func
};
