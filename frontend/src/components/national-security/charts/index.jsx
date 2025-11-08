import PropTypes from 'prop-types';
import { Wifi } from 'lucide-react';
import {
  AreaChart, Area, BarChart, Bar, PieChart as RechartsPie, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer
} from 'recharts';
import CustomTooltip from './CustomTooltip';
import { CHART_COLORS, SEVERITY_CHART_COLORS } from '../constants';

/**
 * Severity Distribution Donut Chart
 */
export function SeverityDistributionChart({ data, loading }) {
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
}

/**
 * Attack Timeline Chart
 */
export function AttackTimelineChart({ data, loading }) {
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
          dataKey="date"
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
}

/**
 * Attack Type Breakdown Bar Chart
 */
export function AttackTypeBreakdownChart({ data, loading }) {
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
}

/**
 * Attack Techniques Timeline Chart
 */
export function AttackTechniquesChart({ data, loading }) {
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
}

/**
 * Threat Actor Activity Bar Chart
 */
export function ThreatActorActivityChart({ data, loading }) {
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
}

// PropTypes
const chartPropTypes = {
  data: PropTypes.array,
  loading: PropTypes.bool
};

SeverityDistributionChart.propTypes = chartPropTypes;
AttackTimelineChart.propTypes = chartPropTypes;
AttackTypeBreakdownChart.propTypes = chartPropTypes;
AttackTechniquesChart.propTypes = chartPropTypes;
ThreatActorActivityChart.propTypes = chartPropTypes;
