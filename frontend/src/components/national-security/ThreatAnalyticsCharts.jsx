'use client';

import React, { memo } from 'react';
import PropTypes from 'prop-types';
import { Wifi, PieChart, TrendingUpIcon, Bug, Target, Users, BarChart3 } from 'lucide-react';
import {
  LineChart, Line, AreaChart, Area, BarChart, Bar, PieChart as RechartsPie, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer
} from 'recharts';
import { CHART_COLORS, SEVERITY_CHART_COLORS } from './constants';

/**
 * Custom Tooltip Component
 */
const CustomTooltip = memo(({ active, payload, label }) => {
  if (active && payload && payload.length) {
    return (
      <div className="bg-cyber-card border border-cyber-border rounded-lg p-2 shadow-lg">
        <p className="text-cyber-text font-semibold mb-1 text-xs">{label}</p>
        {payload.map((entry, index) => (
          <p key={index} className="text-xs" style={{ color: entry.color }}>
            {entry.name}: {entry.value}
          </p>
        ))}
      </div>
    );
  }
  return null;
});

CustomTooltip.displayName = 'CustomTooltip';

CustomTooltip.propTypes = {
  active: PropTypes.bool,
  payload: PropTypes.array,
  label: PropTypes.string
};

/**
 * Severity Distribution Donut Chart
 */
const SeverityDistributionChart = memo(({ data, loading }) => {
  if (loading) {
    return (
      <div className="h-60 flex items-center justify-center">
        <Wifi className="animate-spin text-cyber-primary" size={20} />
      </div>
    );
  }

  if (!data || data.length === 0) {
    return (
      <div className="h-60 flex items-center justify-center text-gray-400">
        <p className="text-xs">No severity data available</p>
      </div>
    );
  }

  return (
    <ResponsiveContainer width="100%" height={240}>
      <RechartsPie>
        <Pie
          data={data}
          cx="50%"
          cy="50%"
          innerRadius={50}
          outerRadius={80}
          fill="#8884d8"
          paddingAngle={2}
          dataKey="count"
          label={({ severity, count }) => `${severity}: ${count}`}
          labelStyle={{ fontSize: '10px', fill: '#e2e8f0' }}
        >
          {data.map((entry, index) => (
            <Cell key={`cell-${index}`} fill={SEVERITY_CHART_COLORS[entry.severity.toLowerCase()]} />
          ))}
        </Pie>
        <Tooltip content={<CustomTooltip />} />
      </RechartsPie>
    </ResponsiveContainer>
  );
});

SeverityDistributionChart.displayName = 'SeverityDistributionChart';

SeverityDistributionChart.propTypes = {
  data: PropTypes.array.isRequired,
  loading: PropTypes.bool
};

/**
 * Attack Timeline Chart (Severity over time)
 */
const AttackTimelineChart = memo(({ data, loading }) => {
  if (loading) {
    return (
      <div className="h-60 flex items-center justify-center">
        <Wifi className="animate-spin text-cyber-primary" size={20} />
      </div>
    );
  }

  if (!data || data.length === 0) {
    return (
      <div className="h-60 flex items-center justify-center text-gray-400">
        <p className="text-xs">No timeline data available</p>
      </div>
    );
  }

  return (
    <ResponsiveContainer width="100%" height={240}>
      <AreaChart data={data}>
        <defs>
          <linearGradient id="colorCritical" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor={SEVERITY_CHART_COLORS.critical} stopOpacity={0.3}/>
            <stop offset="95%" stopColor={SEVERITY_CHART_COLORS.critical} stopOpacity={0}/>
          </linearGradient>
          <linearGradient id="colorHigh" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor={SEVERITY_CHART_COLORS.high} stopOpacity={0.3}/>
            <stop offset="95%" stopColor={SEVERITY_CHART_COLORS.high} stopOpacity={0}/>
          </linearGradient>
          <linearGradient id="colorMedium" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor={SEVERITY_CHART_COLORS.medium} stopOpacity={0.3}/>
            <stop offset="95%" stopColor={SEVERITY_CHART_COLORS.medium} stopOpacity={0}/>
          </linearGradient>
          <linearGradient id="colorLow" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor={SEVERITY_CHART_COLORS.low} stopOpacity={0.3}/>
            <stop offset="95%" stopColor={SEVERITY_CHART_COLORS.low} stopOpacity={0}/>
          </linearGradient>
        </defs>
        <CartesianGrid strokeDasharray="3 3" stroke="#1e2847" />
        <XAxis
          dataKey="month"
          stroke="#6b7280"
          style={{ fontSize: '10px' }}
        />
        <YAxis
          stroke="#6b7280"
          style={{ fontSize: '10px' }}
        />
        <Tooltip content={<CustomTooltip />} />
        <Legend
          wrapperStyle={{ fontSize: '10px' }}
          iconType="line"
        />
        <Area
          type="monotone"
          dataKey="critical"
          name="Critical"
          stroke={SEVERITY_CHART_COLORS.critical}
          fillOpacity={1}
          fill="url(#colorCritical)"
          strokeWidth={2}
        />
        <Area
          type="monotone"
          dataKey="high"
          name="High"
          stroke={SEVERITY_CHART_COLORS.high}
          fillOpacity={1}
          fill="url(#colorHigh)"
          strokeWidth={2}
        />
        <Area
          type="monotone"
          dataKey="medium"
          name="Medium"
          stroke={SEVERITY_CHART_COLORS.medium}
          fillOpacity={1}
          fill="url(#colorMedium)"
          strokeWidth={2}
        />
        <Area
          type="monotone"
          dataKey="low"
          name="Low"
          stroke={SEVERITY_CHART_COLORS.low}
          fillOpacity={1}
          fill="url(#colorLow)"
          strokeWidth={2}
        />
      </AreaChart>
    </ResponsiveContainer>
  );
});

AttackTimelineChart.displayName = 'AttackTimelineChart';

AttackTimelineChart.propTypes = {
  data: PropTypes.array.isRequired,
  loading: PropTypes.bool
};

/**
 * Attack Type Breakdown Bar Chart
 */
const AttackTypeBreakdownChart = memo(({ data, loading }) => {
  if (loading) {
    return (
      <div className="h-60 flex items-center justify-center">
        <Wifi className="animate-spin text-cyber-primary" size={20} />
      </div>
    );
  }

  if (!data || data.length === 0) {
    return (
      <div className="h-60 flex items-center justify-center text-gray-400">
        <p className="text-xs">No attack type data available</p>
      </div>
    );
  }

  return (
    <ResponsiveContainer width="100%" height={240}>
      <BarChart data={data} layout="vertical">
        <CartesianGrid strokeDasharray="3 3" stroke="#1e2847" />
        <XAxis type="number" stroke="#6b7280" style={{ fontSize: '10px' }} />
        <YAxis
          type="category"
          dataKey="type"
          stroke="#6b7280"
          style={{ fontSize: '10px' }}
          width={120}
        />
        <Tooltip content={<CustomTooltip />} />
        <Bar dataKey="count" fill={CHART_COLORS.danger} radius={[0, 4, 4, 0]} />
      </BarChart>
    </ResponsiveContainer>
  );
});

AttackTypeBreakdownChart.displayName = 'AttackTypeBreakdownChart';

AttackTypeBreakdownChart.propTypes = {
  data: PropTypes.array.isRequired,
  loading: PropTypes.bool
};

/**
 * Attack Techniques Timeline Chart
 */
const AttackTechniquesChart = memo(({ data, loading }) => {
  if (loading) {
    return (
      <div className="h-60 flex items-center justify-center">
        <Wifi className="animate-spin text-cyber-primary" size={20} />
      </div>
    );
  }

  if (!data || data.length === 0) {
    return (
      <div className="h-60 flex items-center justify-center text-gray-400">
        <p className="text-xs">No technique data available</p>
      </div>
    );
  }

  return (
    <ResponsiveContainer width="100%" height={240}>
      <AreaChart data={data}>
        <defs>
          <linearGradient id="colorT1" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor={CHART_COLORS.primary} stopOpacity={0.3}/>
            <stop offset="95%" stopColor={CHART_COLORS.primary} stopOpacity={0}/>
          </linearGradient>
          <linearGradient id="colorT2" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor={CHART_COLORS.warning} stopOpacity={0.3}/>
            <stop offset="95%" stopColor={CHART_COLORS.warning} stopOpacity={0}/>
          </linearGradient>
          <linearGradient id="colorT3" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor={CHART_COLORS.danger} stopOpacity={0.3}/>
            <stop offset="95%" stopColor={CHART_COLORS.danger} stopOpacity={0}/>
          </linearGradient>
        </defs>
        <CartesianGrid strokeDasharray="3 3" stroke="#1e2847" />
        <XAxis
          dataKey="month"
          stroke="#6b7280"
          style={{ fontSize: '10px' }}
        />
        <YAxis
          stroke="#6b7280"
          style={{ fontSize: '10px' }}
        />
        <Tooltip content={<CustomTooltip />} />
        <Legend
          wrapperStyle={{ fontSize: '10px' }}
          iconType="line"
        />
        {data[0] && Object.keys(data[0]).filter(key => key !== 'month').slice(0, 5).map((key, index) => (
          <Area
            key={key}
            type="monotone"
            dataKey={key}
            stroke={[CHART_COLORS.primary, CHART_COLORS.warning, CHART_COLORS.danger, CHART_COLORS.success, CHART_COLORS.purple][index]}
            fillOpacity={1}
            fill={`url(#color${['T1', 'T2', 'T3', 'T1', 'T2'][index]})`}
            strokeWidth={2}
          />
        ))}
      </AreaChart>
    </ResponsiveContainer>
  );
});

AttackTechniquesChart.displayName = 'AttackTechniquesChart';

AttackTechniquesChart.propTypes = {
  data: PropTypes.array.isRequired,
  loading: PropTypes.bool
};

/**
 * Threat Actor Activity Bar Chart
 */
const ThreatActorActivityChart = memo(({ data, loading }) => {
  if (loading) {
    return (
      <div className="h-60 flex items-center justify-center">
        <Wifi className="animate-spin text-cyber-primary" size={20} />
      </div>
    );
  }

  if (!data || data.length === 0) {
    return (
      <div className="h-60 flex items-center justify-center text-gray-400">
        <p className="text-xs">No threat actor data available</p>
      </div>
    );
  }

  return (
    <ResponsiveContainer width="100%" height={240}>
      <BarChart data={data} layout="vertical">
        <CartesianGrid strokeDasharray="3 3" stroke="#1e2847" />
        <XAxis type="number" stroke="#6b7280" style={{ fontSize: '10px' }} />
        <YAxis
          type="category"
          dataKey="name"
          stroke="#6b7280"
          style={{ fontSize: '10px' }}
          width={100}
        />
        <Tooltip content={<CustomTooltip />} />
        <Bar dataKey="campaigns" fill={CHART_COLORS.danger} radius={[0, 4, 4, 0]} />
      </BarChart>
    </ResponsiveContainer>
  );
});

ThreatActorActivityChart.displayName = 'ThreatActorActivityChart';

ThreatActorActivityChart.propTypes = {
  data: PropTypes.array.isRequired,
  loading: PropTypes.bool
};

/**
 * Main Threat Analytics Charts Component
 * Contains all analytics charts for the National Security dashboard
 */
const ThreatAnalyticsCharts = memo(({
  severityDistributionData,
  attackTimelineData,
  attackTypeBreakdownData,
  techniqueTimelineData,
  actorActivityData,
  loading
}) => {
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2 mb-3">
        <BarChart3 className="text-cyber-primary" size={20} />
        <h2 className="text-lg font-bold text-cyber-primary">Threat Intelligence Analytics</h2>
      </div>

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Severity Distribution Donut Chart */}
        <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-1.5">
              <PieChart size={16} className="text-cyber-primary" />
              Attack Severity Distribution
            </h3>
            <span className="text-[10px] text-gray-400">Breakdown by threat level</span>
          </div>
          <SeverityDistributionChart data={severityDistributionData} loading={loading} />
        </div>

        {/* Attack Timeline with Severity Colors */}
        <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-1.5">
              <TrendingUpIcon size={16} className="text-cyber-primary" />
              Attack Timeline by Severity
            </h3>
            <span className="text-[10px] text-gray-400">Attacks over time</span>
          </div>
          <AttackTimelineChart data={attackTimelineData} loading={loading} />
        </div>

        {/* Attack Type Breakdown */}
        <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-1.5">
              <Bug size={16} className="text-cyber-primary" />
              Attack Type Breakdown
            </h3>
            <span className="text-[10px] text-gray-400">By attack category</span>
          </div>
          <AttackTypeBreakdownChart data={attackTypeBreakdownData} loading={loading} />
        </div>

        {/* Attack Techniques Timeline */}
        <div className="bg-cyber-card border border-cyber-border rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-1.5">
              <Target size={16} className="text-cyber-primary" />
              MITRE ATT&CK Techniques
            </h3>
            <span className="text-[10px] text-gray-400">Top techniques over time</span>
          </div>
          <AttackTechniquesChart data={techniqueTimelineData} loading={loading} />
        </div>

        {/* Threat Actor Activity */}
        <div className="bg-cyber-card border border-cyber-border rounded-lg p-4 lg:col-span-2">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-cyber-text flex items-center gap-1.5">
              <Users size={16} className="text-cyber-primary" />
              Threat Actor Activity
            </h3>
            <span className="text-[10px] text-gray-400">Campaigns by actor</span>
          </div>
          <ThreatActorActivityChart data={actorActivityData} loading={loading} />
        </div>
      </div>
    </div>
  );
});

ThreatAnalyticsCharts.displayName = 'ThreatAnalyticsCharts';

ThreatAnalyticsCharts.propTypes = {
  severityDistributionData: PropTypes.array.isRequired,
  attackTimelineData: PropTypes.array.isRequired,
  attackTypeBreakdownData: PropTypes.array.isRequired,
  techniqueTimelineData: PropTypes.array.isRequired,
  actorActivityData: PropTypes.array.isRequired,
  loading: PropTypes.bool
};

export default ThreatAnalyticsCharts;
