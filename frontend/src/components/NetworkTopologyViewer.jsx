'use client';

import { useState, useEffect, useRef } from 'react';
import PropTypes from 'prop-types';
import {
  Server,
  Shield,
  Monitor,
  Router,
  Loader2,
  AlertCircle,
  ZoomIn,
  ZoomOut,
  Maximize2,
  RefreshCcw,
  Flame
} from 'lucide-react';

// Simple network graph visualization using SVG
export default function NetworkTopologyViewer({ devices, onDeviceClick }) {
  const [topology, setTopology] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedNode, setSelectedNode] = useState(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const svgRef = useRef(null);

  useEffect(() => {
    loadTopology();
  }, []);

  const loadTopology = async () => {
    try {
      setLoading(true);
      const response = await fetch('http://localhost:3001/api/cvemaps/topology');
      const data = await response.json();

      if (data.success) {
        setTopology(data.topology);
      } else {
        setError(data.error);
      }
    } catch (err) {
      setError('Failed to load topology');
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const getNodeColor = (node) => {
    // Color based on risk level
    if (node.vulnerabilities.kev > 0) {
      return '#9333ea'; // Purple for KEV
    }
    if (node.vulnerabilities.critical > 0) {
      return '#ef4444'; // Red for critical
    }
    if (node.vulnerabilities.total > 0) {
      return '#f97316'; // Orange for any vulnerabilities
    }
    return '#00d9ff'; // Cyber blue for clean
  };

  const getExposureColor = (exposureLevel) => {
    const colors = {
      'external': '#ef4444',
      'dmz': '#f97316',
      'critical': '#9333ea',
      'internal': '#3b82f6',
      'isolated': '#10b981'
    };
    return colors[exposureLevel] || '#6b7280';
  };

  const handleNodeClick = (node) => {
    setSelectedNode(node);
    if (onDeviceClick) {
      onDeviceClick(node);
    }
  };

  const handleZoomIn = () => {
    setZoom(prev => Math.min(prev + 0.2, 3));
  };

  const handleZoomOut = () => {
    setZoom(prev => Math.max(prev - 0.2, 0.5));
  };

  const handleReset = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center p-12">
        <Loader2 className="animate-spin text-cyber-primary" size={32} />
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-6 bg-red-500/10 border border-red-500/40 rounded-lg">
        <div className="flex items-center gap-3 text-red-400">
          <AlertCircle size={24} />
          <div>
            <p className="font-semibold">Failed to load network topology</p>
            <p className="text-sm mt-1">{error}</p>
          </div>
        </div>
      </div>
    );
  }

  if (!topology || topology.nodes.length === 0) {
    return (
      <div className="text-center py-12 text-gray-400">
        <Server size={48} className="mx-auto mb-4 opacity-50" />
        <p>No network topology data available</p>
        <p className="text-sm mt-2">Add devices to visualize your network</p>
      </div>
    );
  }

  // Calculate layout for nodes
  const width = 800;
  const height = 600;
  const centerX = width / 2;
  const centerY = height / 2;

  // Simple circular layout
  const layoutNodes = topology.nodes.map((node, index) => {
    const angle = (index / topology.nodes.length) * 2 * Math.PI;
    const radius = Math.min(width, height) * 0.35;

    return {
      ...node,
      x: node.position?.x || centerX + radius * Math.cos(angle),
      y: node.position?.y || centerY + radius * Math.sin(angle)
    };
  });

  return (
    <div className="space-y-4">
      {/* Controls */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <button
            onClick={handleZoomIn}
            className="p-2 bg-cyber-card border border-cyber-border rounded-lg text-gray-400 hover:text-cyber-primary transition-all"
            title="Zoom In"
          >
            <ZoomIn size={18} />
          </button>
          <button
            onClick={handleZoomOut}
            className="p-2 bg-cyber-card border border-cyber-border rounded-lg text-gray-400 hover:text-cyber-primary transition-all"
            title="Zoom Out"
          >
            <ZoomOut size={18} />
          </button>
          <button
            onClick={handleReset}
            className="p-2 bg-cyber-card border border-cyber-border rounded-lg text-gray-400 hover:text-cyber-primary transition-all"
            title="Reset View"
          >
            <Maximize2 size={18} />
          </button>
          <button
            onClick={loadTopology}
            className="p-2 bg-cyber-card border border-cyber-border rounded-lg text-gray-400 hover:text-cyber-primary transition-all"
            title="Refresh"
          >
            <RefreshCcw size={18} />
          </button>
        </div>

        <div className="text-sm text-gray-400">
          Zoom: {(zoom * 100).toFixed(0)}%
        </div>
      </div>

      {/* Legend */}
      <div className="flex flex-wrap items-center gap-4 p-4 bg-cyber-card border border-cyber-border rounded-lg">
        <div className="flex items-center gap-2">
          <div className="w-4 h-4 rounded-full bg-purple-600"></div>
          <span className="text-xs text-gray-300">KEV</span>
        </div>
        <div className="flex items-center gap-2">
          <div className="w-4 h-4 rounded-full bg-red-500"></div>
          <span className="text-xs text-gray-300">Critical CVEs</span>
        </div>
        <div className="flex items-center gap-2">
          <div className="w-4 h-4 rounded-full bg-orange-500"></div>
          <span className="text-xs text-gray-300">Vulnerabilities</span>
        </div>
        <div className="flex items-center gap-2">
          <div className="w-4 h-4 rounded-full" style={{ backgroundColor: '#00d9ff' }}></div>
          <span className="text-xs text-gray-300">Secure</span>
        </div>
      </div>

      {/* SVG Canvas */}
      <div className="glass border border-cyber-border rounded-lg overflow-hidden">
        <svg
          ref={svgRef}
          width="100%"
          height={height}
          viewBox={`0 0 ${width} ${height}`}
          className="bg-cyber-bg/50"
        >
          <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
            {/* Draw edges */}
            {topology.edges.map((edge, index) => {
              const fromNode = layoutNodes.find(n => n.id === edge.from);
              const toNode = layoutNodes.find(n => n.id === edge.to);

              if (!fromNode || !toNode) return null;

              return (
                <line
                  key={`edge-${index}`}
                  x1={fromNode.x}
                  y1={fromNode.y}
                  x2={toNode.x}
                  y2={toNode.y}
                  stroke="#1e2847"
                  strokeWidth="2"
                  strokeDasharray="4,4"
                  opacity="0.6"
                />
              );
            })}

            {/* Draw nodes */}
            {layoutNodes.map((node) => {
              const nodeColor = getNodeColor(node);
              const isSelected = selectedNode?.id === node.id;

              return (
                <g
                  key={node.id}
                  transform={`translate(${node.x}, ${node.y})`}
                  onClick={() => handleNodeClick(node)}
                  style={{ cursor: 'pointer' }}
                >
                  {/* Outer glow for selected node */}
                  {isSelected && (
                    <circle
                      r="45"
                      fill="none"
                      stroke={nodeColor}
                      strokeWidth="3"
                      opacity="0.5"
                    />
                  )}

                  {/* Node circle with exposure ring */}
                  <circle
                    r="38"
                    fill="#0f1729"
                    stroke={getExposureColor(node.exposureLevel)}
                    strokeWidth="3"
                  />

                  {/* Inner node circle */}
                  <circle
                    r="32"
                    fill={nodeColor}
                    fillOpacity="0.2"
                    stroke={nodeColor}
                    strokeWidth="2"
                  />

                  {/* Vulnerability indicator */}
                  {node.vulnerabilities.total > 0 && (
                    <circle
                      cx="22"
                      cy="-22"
                      r="12"
                      fill={node.vulnerabilities.kev > 0 ? '#9333ea' : '#ef4444'}
                      stroke="#0f1729"
                      strokeWidth="2"
                    />
                  )}

                  {/* Vulnerability count */}
                  {node.vulnerabilities.total > 0 && (
                    <text
                      x="22"
                      y="-18"
                      textAnchor="middle"
                      fill="white"
                      fontSize="10"
                      fontWeight="bold"
                    >
                      {node.vulnerabilities.total}
                    </text>
                  )}

                  {/* Device icon placeholder (simplified) */}
                  <text
                    textAnchor="middle"
                    y="5"
                    fill={nodeColor}
                    fontSize="24"
                  >
                    {node.type === 'Firewall' ? '🛡️' :
                     node.type === 'Server' ? '💻' :
                     node.type === 'Router' ? '📡' :
                     node.type === 'PC' ? '🖥️' : '⚙️'}
                  </text>

                  {/* Node label */}
                  <text
                    y="55"
                    textAnchor="middle"
                    fill="#e5e7eb"
                    fontSize="12"
                    fontWeight="500"
                  >
                    {node.label}
                  </text>

                  {/* Device type */}
                  <text
                    y="70"
                    textAnchor="middle"
                    fill="#9ca3af"
                    fontSize="10"
                  >
                    {node.type}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      {/* Selected Node Details */}
      {selectedNode && (
        <div className="glass p-4 rounded-lg border border-cyber-primary">
          <div className="flex items-start justify-between mb-3">
            <div>
              <h3 className="text-lg font-bold text-cyber-text">{selectedNode.label}</h3>
              <p className="text-sm text-gray-400">{selectedNode.type} • {selectedNode.vendor}</p>
            </div>
            <button
              onClick={() => setSelectedNode(null)}
              className="p-1 hover:bg-cyber-border rounded transition-colors"
            >
              <AlertCircle size={16} className="text-gray-400" />
            </button>
          </div>

          <div className="grid grid-cols-3 gap-4 text-sm">
            <div>
              <p className="text-gray-400">Exposure</p>
              <p className="text-cyber-text font-semibold capitalize">{selectedNode.exposureLevel}</p>
            </div>
            <div>
              <p className="text-gray-400">Total CVEs</p>
              <p className={`font-semibold ${selectedNode.vulnerabilities.total > 0 ? 'text-orange-400' : 'text-green-400'}`}>
                {selectedNode.vulnerabilities.total}
              </p>
            </div>
            <div>
              <p className="text-gray-400">Critical</p>
              <p className="text-red-400 font-semibold">{selectedNode.vulnerabilities.critical}</p>
            </div>
          </div>

          {selectedNode.vulnerabilities.kev > 0 && (
            <div className="mt-3 p-2 bg-purple-500/10 border border-purple-500/40 rounded flex items-center gap-2">
              <Flame className="text-purple-400" size={16} />
              <span className="text-xs text-purple-300 font-semibold">
                {selectedNode.vulnerabilities.kev} Known Exploited Vulnerabilities (KEV)
              </span>
            </div>
          )}
        </div>
      )}

      {/* Stats */}
      <div className="grid grid-cols-4 gap-4">
        <div className="glass p-4 rounded-lg border border-cyber-border">
          <p className="text-xs text-gray-400 mb-1">Total Devices</p>
          <p className="text-2xl font-bold text-cyber-primary">{topology.stats.totalDevices}</p>
        </div>
        <div className="glass p-4 rounded-lg border border-cyber-border">
          <p className="text-xs text-gray-400 mb-1">Connections</p>
          <p className="text-2xl font-bold text-cyber-text">{topology.stats.totalConnections}</p>
        </div>
        <div className="glass p-4 rounded-lg border border-cyber-border">
          <p className="text-xs text-gray-400 mb-1">External</p>
          <p className="text-2xl font-bold text-red-400">{topology.stats.devicesByExposure?.external || 0}</p>
        </div>
        <div className="glass p-4 rounded-lg border border-cyber-border">
          <p className="text-xs text-gray-400 mb-1">Internal</p>
          <p className="text-2xl font-bold text-blue-400">{topology.stats.devicesByExposure?.internal || 0}</p>
        </div>
      </div>
    </div>
  );
}

NetworkTopologyViewer.propTypes = {
  devices: PropTypes.array,
  onDeviceClick: PropTypes.func
};
