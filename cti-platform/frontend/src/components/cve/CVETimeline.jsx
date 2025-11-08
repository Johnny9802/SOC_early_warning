'use client';

import React, { memo } from 'react';
import { BarChart3 } from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip as RechartsTooltip
} from 'recharts';

const buildTimelineData = (cves) => {
  const buckets = new Map();

  cves.forEach((cve) => {
    if (!cve.published) return;
    const date = new Date(cve.published);
    if (Number.isNaN(date.getTime())) return;
    const key = date.toISOString().slice(0, 10);
    const bucket = buckets.get(key) || { date: key, total: 0, critical: 0, high: 0 };
    bucket.total += 1;
    // Count GRAVISSIMO as critical for timeline purposes
    if (cve.severity === 'critical' || cve.severity === 'gravissimo') bucket.critical += 1;
    if (cve.severity === 'high') bucket.high += 1;
    buckets.set(key, bucket);
  });

  return Array.from(buckets.values()).sort((a, b) => new Date(a.date) - new Date(b.date));
};

const CVETimeline = memo(({ cves }) => {
  const timelineData = buildTimelineData(cves);

  return (
    <div className="glass p-6 rounded-lg border border-cyber-border">
      <div className="flex items-center gap-3 mb-4">
        <BarChart3 className="text-cyber-primary" size={20} />
        <h3 className="text-lg font-semibold text-cyber-text">CVE Publication Timeline</h3>
      </div>
      <div className="h-64">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={timelineData}>
            <defs>
              <linearGradient id="colorTotal" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#00d9ff" stopOpacity={0.7} />
                <stop offset="95%" stopColor="#00d9ff" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e2847" />
            <XAxis dataKey="date" stroke="#64748b" />
            <YAxis stroke="#64748b" />
            <RechartsTooltip contentStyle={{ backgroundColor: '#151930', border: '1px solid #1e2847' }} />
            <Area type="monotone" dataKey="total" stroke="#00d9ff" fill="url(#colorTotal)" name="Total" />
            <Area type="monotone" dataKey="critical" stroke="#ef4444" fillOpacity={0.2} fill="#ef4444" name="Critical" />
            <Area type="monotone" dataKey="high" stroke="#f97316" fillOpacity={0.2} fill="#f97316" name="High" />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
});

CVETimeline.displayName = 'CVETimeline';

export default CVETimeline;
