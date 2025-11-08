'use client';

import { useState, useEffect } from 'react';
import { TrendingUp, TrendingDown, Activity } from 'lucide-react';
import { getScanHistory, getThreatAnalytics } from '../services/api';
import { LineChart, Line, BarChart, Bar, AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } from 'recharts';

export default function TrendsTab() {
  const [timeSeriesData, setTimeSeriesData] = useState([]);
  const [trends, setTrends] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    try {
      setLoading(true);
      const [scansRes, analyticsRes] = await Promise.all([
        getScanHistory(100),
        getThreatAnalytics()
      ]);

      if (scansRes.success) {
        processTimeSeriesData(scansRes.data);
        calculateTrends(scansRes.data);
      }
    } catch (error) {
      console.error('Failed to load trends data:', error);
    } finally {
      setLoading(false);
    }
  };

  const processTimeSeriesData = (scans) => {
    const dataByDay = {};

    scans.forEach(scan => {
      const date = new Date(scan.timestamp).toLocaleDateString();
      if (!dataByDay[date]) {
        dataByDay[date] = { date, total: 0, malicious: 0, clean: 0 };
      }
      dataByDay[date].total++;

      const malicious = scan.result?.virusTotal?.malicious || 0;
      if (malicious > 0) {
        dataByDay[date].malicious++;
      } else {
        dataByDay[date].clean++;
      }
    });

    const timeSeries = Object.values(dataByDay).sort((a, b) =>
      new Date(a.date) - new Date(b.date)
    );

    setTimeSeriesData(timeSeries);
  };

  const calculateTrends = (scans) => {
    const last7Days = scans.slice(0, Math.min(50, scans.length));
    const previous7Days = scans.slice(Math.min(50, scans.length), Math.min(100, scans.length));

    const current = {
      total: last7Days.length,
      malicious: last7Days.filter(s => (s.result?.virusTotal?.malicious || 0) > 0).length
    };

    const previous = {
      total: previous7Days.length,
      malicious: previous7Days.filter(s => (s.result?.virusTotal?.malicious || 0) > 0).length
    };

    const totalChange = previous.total > 0
      ? ((current.total - previous.total) / previous.total * 100).toFixed(1)
      : 0;

    const maliciousChange = previous.malicious > 0
      ? ((current.malicious - previous.malicious) / previous.malicious * 100).toFixed(1)
      : 0;

    setTrends([
      {
        label: 'Total Scans',
        current: current.total,
        change: totalChange,
        isPositive: totalChange > 0
      },
      {
        label: 'Malicious Detections',
        current: current.malicious,
        change: maliciousChange,
        isPositive: maliciousChange < 0 // For malicious, negative is good
      }
    ]);
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyber-primary"></div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-3xl font-bold text-cyber-text">Threat Trends</h2>
        <p className="text-gray-400 mt-1">Historical analysis and pattern detection</p>
      </div>

      {/* Trend Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {trends.map((trend, idx) => (
          <div key={idx} className="glass p-6 rounded-lg">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-gray-400 text-sm">{trend.label}</p>
                <p className="text-3xl font-bold text-cyber-primary mt-2">{trend.current}</p>
              </div>
              <div className={`flex items-center gap-2 ${
                trend.isPositive ? 'text-green-500' : 'text-red-500'
              }`}>
                {trend.isPositive ? <TrendingUp size={24} /> : <TrendingDown size={24} />}
                <span className="text-2xl font-bold">{Math.abs(trend.change)}%</span>
              </div>
            </div>
            <div className="mt-4 text-sm text-gray-400">
              {trend.isPositive ? 'Increased' : 'Decreased'} compared to previous period
            </div>
          </div>
        ))}
      </div>

      {/* Activity Over Time */}
      <div className="glass p-6 rounded-lg">
        <h3 className="text-lg font-semibold mb-4 text-cyber-text">Activity Over Time</h3>
        <ResponsiveContainer width="100%" height={300}>
          <AreaChart data={timeSeriesData}>
            <defs>
              <linearGradient id="colorTotal" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#00d9ff" stopOpacity={0.8}/>
                <stop offset="95%" stopColor="#00d9ff" stopOpacity={0}/>
              </linearGradient>
              <linearGradient id="colorMalicious" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#ef4444" stopOpacity={0.8}/>
                <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e2847" />
            <XAxis dataKey="date" stroke="#64748b" />
            <YAxis stroke="#64748b" />
            <Tooltip
              contentStyle={{ backgroundColor: '#151930', border: '1px solid #1e2847' }}
            />
            <Legend />
            <Area type="monotone" dataKey="total" stroke="#00d9ff" fillOpacity={1} fill="url(#colorTotal)" name="Total Scans" />
            <Area type="monotone" dataKey="malicious" stroke="#ef4444" fillOpacity={1} fill="url(#colorMalicious)" name="Malicious" />
          </AreaChart>
        </ResponsiveContainer>
      </div>

      {/* Detection Rate Trend */}
      <div className="glass p-6 rounded-lg">
        <h3 className="text-lg font-semibold mb-4 text-cyber-text">Malicious vs Clean</h3>
        <ResponsiveContainer width="100%" height={300}>
          <BarChart data={timeSeriesData}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e2847" />
            <XAxis dataKey="date" stroke="#64748b" />
            <YAxis stroke="#64748b" />
            <Tooltip
              contentStyle={{ backgroundColor: '#151930', border: '1px solid #1e2847' }}
            />
            <Legend />
            <Bar dataKey="malicious" fill="#ef4444" name="Malicious" />
            <Bar dataKey="clean" fill="#10b981" name="Clean" />
          </BarChart>
        </ResponsiveContainer>
      </div>

      {/* Daily Statistics */}
      <div className="glass p-6 rounded-lg">
        <h3 className="text-lg font-semibold mb-4 text-cyber-text">Daily Statistics</h3>
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr className="border-b border-cyber-border text-left">
                <th className="pb-3 text-gray-400 font-medium">Date</th>
                <th className="pb-3 text-gray-400 font-medium">Total Scans</th>
                <th className="pb-3 text-gray-400 font-medium">Malicious</th>
                <th className="pb-3 text-gray-400 font-medium">Clean</th>
                <th className="pb-3 text-gray-400 font-medium">Detection Rate</th>
              </tr>
            </thead>
            <tbody>
              {timeSeriesData.slice().reverse().map((day, idx) => {
                const rate = day.total > 0 ? ((day.malicious / day.total) * 100).toFixed(1) : 0;

                return (
                  <tr key={idx} className="border-b border-cyber-border/50">
                    <td className="py-3 text-cyber-text">{day.date}</td>
                    <td className="py-3 text-cyber-primary font-bold">{day.total}</td>
                    <td className="py-3 text-red-500">{day.malicious}</td>
                    <td className="py-3 text-green-500">{day.clean}</td>
                    <td className="py-3">
                      <div className="flex items-center gap-2">
                        <div className="flex-1 h-2 bg-cyber-card rounded-full overflow-hidden max-w-[100px]">
                          <div
                            className="h-full bg-red-500"
                            style={{ width: `${rate}%` }}
                          />
                        </div>
                        <span className="text-sm text-gray-400">{rate}%</span>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
