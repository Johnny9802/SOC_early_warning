'use client';

import { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import dynamic from 'next/dynamic';
import PropTypes from 'prop-types';
import {
  Network,
  Target,
  ShieldAlert,
  Globe,
  Filter,
  Download,
  ZoomIn,
  ZoomOut,
  Maximize2,
  AlertTriangle,
  FileJson,
  FileText,
  Image,
  Play,
  Pause,
  SkipBack,
  SkipForward,
  Calendar,
  Database,
  Server,
  Bug,
  MapPin,
  Activity,
  Eye,
  EyeOff,
  Search,
  X
} from 'lucide-react';
import { getThreatGraph, getScanHistory } from '../services/api';

// Dynamic import to avoid SSR issues with force-graph
const ForceGraph2D = dynamic(() => import('react-force-graph-2d'), { ssr: false });

const NODE_TYPES = {
  ACTOR: 'actor',
  MALWARE: 'malware',
  TECHNIQUE: 'technique',
  CVE: 'cve',
  REGION: 'region',
  IOC: 'ioc'
};

const NODE_COLORS = {
  [NODE_TYPES.ACTOR]: '#ef4444',      // red
  [NODE_TYPES.MALWARE]: '#f59e0b',    // orange
  [NODE_TYPES.TECHNIQUE]: '#8b5cf6',  // purple
  [NODE_TYPES.CVE]: '#ec4899',        // pink
  [NODE_TYPES.REGION]: '#3b82f6',     // blue
  [NODE_TYPES.IOC]: '#10b981'         // green
};

const NODE_ICONS = {
  [NODE_TYPES.ACTOR]: '👤',
  [NODE_TYPES.MALWARE]: '🦠',
  [NODE_TYPES.TECHNIQUE]: '⚔️',
  [NODE_TYPES.CVE]: '🔓',
  [NODE_TYPES.REGION]: '🌍',
  [NODE_TYPES.IOC]: '🔍'
};

const severityStyles = {
  critical: 'text-red-400 border-red-500/60 bg-red-500/10',
  high: 'text-orange-300 border-orange-500/60 bg-orange-500/10',
  medium: 'text-yellow-300 border-yellow-500/60 bg-yellow-500/10',
  low: 'text-green-300 border-green-500/60 bg-green-500/10'
};

export default function ThreatIntelligenceGraph() {
  const [graphData, setGraphData] = useState(null);
  const [rawData, setRawData] = useState(null);
  const [scanHistory, setScanHistory] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedNode, setSelectedNode] = useState(null);
  const [hoveredNode, setHoveredNode] = useState(null);
  const [filters, setFilters] = useState({
    nodeTypes: Object.values(NODE_TYPES),
    severities: ['critical', 'high', 'medium', 'low'],
    searchQuery: ''
  });
  const [timelineIndex, setTimelineIndex] = useState(0);
  const [isPlaying, setIsPlaying] = useState(false);
  const [viewMode, setViewMode] = useState('graph'); // 'graph', 'list', 'timeline'
  const [showLabels, setShowLabels] = useState(true);
  const [highlightNodes, setHighlightNodes] = useState(new Set());
  const [highlightLinks, setHighlightLinks] = useState(new Set());

  const graphRef = useRef();
  const timelineIntervalRef = useRef();

  // Load data
  useEffect(() => {
    const loadData = async () => {
      try {
        setLoading(true);
        setError(null);

        const [graphResponse, scanResponse] = await Promise.all([
          getThreatGraph(),
          getScanHistory(100)
        ]);

        if (graphResponse.success) {
          setRawData(graphResponse.data);
        } else {
          throw new Error(graphResponse.error || 'Failed to load threat graph');
        }

        if (scanResponse.success) {
          setScanHistory(scanResponse.data || []);
        }
      } catch (err) {
        console.error('Error loading graph data:', err);
        setError(err.message || 'Failed to load threat intelligence graph');
      } finally {
        setLoading(false);
      }
    };

    loadData();
  }, []);

  // Transform data to graph format with filters
  const transformedData = useMemo(() => {
    if (!rawData) return { nodes: [], links: [] };

    const nodes = [];
    const links = [];
    const nodeMap = new Map();

    const { nodes: rawNodes, relationships, summary } = rawData;
    const { searchQuery, nodeTypes, severities } = filters;

    // Helper to check if node matches filters
    const matchesFilters = (type, severity, name) => {
      if (!nodeTypes.includes(type)) return false;
      if (severity && !severities.includes(severity.toLowerCase())) return false;
      if (searchQuery && !name.toLowerCase().includes(searchQuery.toLowerCase())) return false;
      return true;
    };

    // Add actor nodes
    if (rawNodes.actors && Array.isArray(rawNodes.actors)) {
      rawNodes.actors.forEach(actor => {
        const id = `actor-${actor.id}`;
        if (matchesFilters(NODE_TYPES.ACTOR, null, actor.name)) {
          const node = {
            id,
            name: actor.name,
            type: NODE_TYPES.ACTOR,
            group: NODE_TYPES.ACTOR,
            ...actor,
            color: NODE_COLORS[NODE_TYPES.ACTOR],
            val: 15
          };
          nodes.push(node);
          nodeMap.set(id, node);
        }
      });
    }

    // Add malware nodes
    if (rawNodes.malware && Array.isArray(rawNodes.malware)) {
      rawNodes.malware.forEach(mal => {
        const id = `malware-${mal.id}`;
        if (matchesFilters(NODE_TYPES.MALWARE, null, mal.name)) {
          const node = {
            id,
            name: mal.name,
            type: NODE_TYPES.MALWARE,
            group: NODE_TYPES.MALWARE,
            ...mal,
            color: NODE_COLORS[NODE_TYPES.MALWARE],
            val: 12
          };
          nodes.push(node);
          nodeMap.set(id, node);
        }
      });
    }

    // Add technique nodes
    if (rawNodes.techniques && Array.isArray(rawNodes.techniques)) {
      rawNodes.techniques.forEach(tech => {
        const id = `technique-${tech.id}`;
        const severity = tech.severity || 'low';
        if (matchesFilters(NODE_TYPES.TECHNIQUE, severity, tech.name)) {
          const node = {
            id,
            name: `${tech.id}: ${tech.name}`,
            type: NODE_TYPES.TECHNIQUE,
            group: NODE_TYPES.TECHNIQUE,
            ...tech,
            color: NODE_COLORS[NODE_TYPES.TECHNIQUE],
            val: 10
          };
          nodes.push(node);
          nodeMap.set(id, node);
        }
      });
    }

    // Add CVE nodes
    if (rawNodes.cves && Array.isArray(rawNodes.cves)) {
      rawNodes.cves.slice(0, 50).forEach(cve => {
        const id = `cve-${cve.id}`;
        const severity = cve.severity || 'low';
        if (matchesFilters(NODE_TYPES.CVE, severity, cve.id)) {
          const node = {
            id,
            name: cve.id,
            type: NODE_TYPES.CVE,
            group: NODE_TYPES.CVE,
            ...cve,
            color: NODE_COLORS[NODE_TYPES.CVE],
            val: 8
          };
          nodes.push(node);
          nodeMap.set(id, node);
        }
      });
    }

    // Add region nodes
    if (rawNodes.regions && Array.isArray(rawNodes.regions)) {
      rawNodes.regions.slice(0, 10).forEach(region => {
        const id = `region-${region.code}`;
        if (matchesFilters(NODE_TYPES.REGION, null, region.name)) {
          const node = {
            id,
            name: region.name,
            type: NODE_TYPES.REGION,
            group: NODE_TYPES.REGION,
            ...region,
            color: NODE_COLORS[NODE_TYPES.REGION],
            val: 10
          };
          nodes.push(node);
          nodeMap.set(id, node);
        }
      });
    }

    // Add IOC nodes from scan history
    const iocMap = new Map();
    scanHistory.forEach(scan => {
      if (scan.ioc && scan.result?.virusTotal?.malicious > 0) {
        const existing = iocMap.get(scan.ioc);
        if (existing) {
          existing.count++;
          existing.scans.push(scan);
        } else {
          iocMap.set(scan.ioc, {
            ioc: scan.ioc,
            type: scan.type,
            count: 1,
            scans: [scan]
          });
        }
      }
    });

    Array.from(iocMap.values()).slice(0, 20).forEach((iocData, idx) => {
      const id = `ioc-${idx}`;
      if (matchesFilters(NODE_TYPES.IOC, null, iocData.ioc)) {
        const node = {
          id,
          name: iocData.ioc,
          type: NODE_TYPES.IOC,
          group: NODE_TYPES.IOC,
          ...iocData,
          color: NODE_COLORS[NODE_TYPES.IOC],
          val: Math.min(15, 5 + iocData.count)
        };
        nodes.push(node);
        nodeMap.set(id, node);
      }
    });

    // Build relationships/links
    if (relationships && Array.isArray(relationships)) {
      relationships.forEach(rel => {
        let sourceId, targetId;

        // Map relationship types to node IDs
        if (rel.sourceType === 'actor') sourceId = `actor-${rawNodes.actors?.find(a => a.name === rel.source)?.id}`;
        else if (rel.sourceType === 'malware') sourceId = `malware-${rawNodes.malware?.find(m => m.name === rel.source)?.id}`;
        else if (rel.sourceType === 'technique') sourceId = `technique-${rel.source}`;
        else if (rel.sourceType === 'region') sourceId = `region-${rel.source}`;

        if (rel.targetType === 'technique') targetId = `technique-${rel.target}`;
        else if (rel.targetType === 'cve') targetId = `cve-${rel.target}`;
        else if (rel.targetType === 'region') targetId = `region-${rel.target}`;

        if (sourceId && targetId && nodeMap.has(sourceId) && nodeMap.has(targetId)) {
          links.push({
            source: sourceId,
            target: targetId,
            value: rel.weight || 1,
            type: `${rel.sourceType}-${rel.targetType}`
          });
        }
      });
    }

    // Add links from IOCs to regions based on scan data
    nodes.filter(n => n.type === NODE_TYPES.IOC).forEach(iocNode => {
      const scans = iocNode.scans || [];
      const regionCounts = new Map();

      scans.forEach(scan => {
        const countryCode = scan.result?.abuseIPDB?.countryCode;
        if (countryCode) {
          regionCounts.set(countryCode, (regionCounts.get(countryCode) || 0) + 1);
        }
      });

      regionCounts.forEach((count, code) => {
        const regionId = `region-${code}`;
        if (nodeMap.has(regionId)) {
          links.push({
            source: iocNode.id,
            target: regionId,
            value: count / scans.length,
            type: 'ioc-region'
          });
        }
      });
    });

    return { nodes, links };
  }, [rawData, scanHistory, filters]);

  useEffect(() => {
    setGraphData(transformedData);
  }, [transformedData]);

  // Timeline control
  useEffect(() => {
    if (isPlaying && scanHistory.length > 0) {
      timelineIntervalRef.current = setInterval(() => {
        setTimelineIndex(prev => (prev + 1) % scanHistory.length);
      }, 1000);
    } else {
      if (timelineIntervalRef.current) {
        clearInterval(timelineIntervalRef.current);
      }
    }

    return () => {
      if (timelineIntervalRef.current) {
        clearInterval(timelineIntervalRef.current);
      }
    };
  }, [isPlaying, scanHistory]);

  // Handle node hover
  const handleNodeHover = useCallback(node => {
    setHoveredNode(node || null);

    if (node) {
      const neighbors = new Set();
      const links = new Set();

      graphData?.links.forEach(link => {
        if (link.source.id === node.id) {
          neighbors.add(link.target.id);
          links.add(link);
        } else if (link.target.id === node.id) {
          neighbors.add(link.source.id);
          links.add(link);
        }
      });

      neighbors.add(node.id);
      setHighlightNodes(neighbors);
      setHighlightLinks(links);
    } else {
      setHighlightNodes(new Set());
      setHighlightLinks(new Set());
    }
  }, [graphData]);

  // Export functions
  const exportAsJSON = useCallback(() => {
    const data = {
      metadata: {
        exportDate: new Date().toISOString(),
        nodeCount: graphData?.nodes.length || 0,
        linkCount: graphData?.links.length || 0,
        filters: filters
      },
      graph: graphData,
      rawData: rawData
    };

    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `threat-intelligence-graph-${new Date().toISOString()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }, [graphData, rawData, filters]);

  const exportAsCSV = useCallback(() => {
    if (!graphData) return;

    // Nodes CSV
    const nodeHeaders = ['ID', 'Name', 'Type', 'Group'];
    const nodeRows = graphData.nodes.map(n => [
      n.id,
      n.name,
      n.type,
      n.group
    ]);

    const nodesCSV = [nodeHeaders, ...nodeRows].map(row => row.join(',')).join('\n');

    // Links CSV
    const linkHeaders = ['Source', 'Target', 'Type', 'Weight'];
    const linkRows = graphData.links.map(l => [
      l.source.id || l.source,
      l.target.id || l.target,
      l.type,
      l.value
    ]);

    const linksCSV = [linkHeaders, ...linkRows].map(row => row.join(',')).join('\n');

    const fullCSV = `NODES\n${nodesCSV}\n\nLINKS\n${linksCSV}`;

    const blob = new Blob([fullCSV], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `threat-intelligence-graph-${new Date().toISOString()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }, [graphData]);

  const exportAsPNG = useCallback(() => {
    if (!graphRef.current) return;

    const canvas = graphRef.current.querySelector('canvas');
    if (canvas) {
      canvas.toBlob(blob => {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `threat-intelligence-graph-${new Date().toISOString()}.png`;
        a.click();
        URL.revokeObjectURL(url);
      });
    }
  }, []);

  // Node type filter toggle
  const toggleNodeType = (type) => {
    setFilters(prev => ({
      ...prev,
      nodeTypes: prev.nodeTypes.includes(type)
        ? prev.nodeTypes.filter(t => t !== type)
        : [...prev.nodeTypes, type]
    }));
  };

  // Severity filter toggle
  const toggleSeverity = (severity) => {
    setFilters(prev => ({
      ...prev,
      severities: prev.severities.includes(severity)
        ? prev.severities.filter(s => s !== severity)
        : [...prev.severities, severity]
    }));
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full min-h-[600px]">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyber-primary mx-auto mb-4"></div>
          <p className="text-gray-400">Loading Threat Intelligence Graph...</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="glass p-6 rounded-lg border border-red-500/40 bg-red-500/5">
        <div className="flex items-center gap-3 text-red-400">
          <AlertTriangle size={20} />
          <div>
            <p className="font-semibold">Error Loading Graph</p>
            <p className="text-sm mt-1">{error}</p>
          </div>
        </div>
      </div>
    );
  }

  if (!graphData || !rawData) return null;

  const { summary } = rawData;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-3xl font-bold text-cyber-text">Threat Intelligence Graph</h2>
        <p className="text-gray-400 mt-1">
          Interactive visualization of threat actors, malware, techniques, vulnerabilities, and IOCs
        </p>
      </div>

      {/* Summary Stats */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-6 gap-4">
        <StatCard
          icon={Network}
          label="Nodes"
          value={graphData.nodes.length}
          color="text-cyan-400"
        />
        <StatCard
          icon={Activity}
          label="Connections"
          value={graphData.links.length}
          color="text-purple-400"
        />
        <StatCard
          icon={ShieldAlert}
          label="Threat Actors"
          value={graphData.nodes.filter(n => n.type === NODE_TYPES.ACTOR).length}
          color="text-red-400"
        />
        <StatCard
          icon={Bug}
          label="Malware"
          value={graphData.nodes.filter(n => n.type === NODE_TYPES.MALWARE).length}
          color="text-orange-400"
        />
        <StatCard
          icon={Target}
          label="Techniques"
          value={graphData.nodes.filter(n => n.type === NODE_TYPES.TECHNIQUE).length}
          color="text-purple-400"
        />
        <StatCard
          icon={Database}
          label="IOCs"
          value={graphData.nodes.filter(n => n.type === NODE_TYPES.IOC).length}
          color="text-green-400"
        />
      </div>

      {/* Controls */}
      <div className="glass p-4 rounded-lg border border-cyber-border space-y-4">
        {/* Search */}
        <div className="flex items-center gap-4">
          <div className="flex-1 relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" size={18} />
            <input
              type="text"
              placeholder="Search nodes..."
              value={filters.searchQuery}
              onChange={(e) => setFilters(prev => ({ ...prev, searchQuery: e.target.value }))}
              className="w-full pl-10 pr-10 py-2 bg-cyber-card border border-cyber-border rounded-lg text-cyber-text placeholder-gray-500 focus:outline-none focus:border-cyber-primary"
            />
            {filters.searchQuery && (
              <button
                onClick={() => setFilters(prev => ({ ...prev, searchQuery: '' }))}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-400 hover:text-cyber-text"
              >
                <X size={18} />
              </button>
            )}
          </div>

          <button
            onClick={() => setShowLabels(!showLabels)}
            className={`px-4 py-2 rounded-lg border ${
              showLabels
                ? 'bg-cyber-primary/10 border-cyber-primary text-cyber-primary'
                : 'bg-cyber-card border-cyber-border text-gray-400'
            } transition-all hover:border-cyber-primary`}
          >
            {showLabels ? <Eye size={18} /> : <EyeOff size={18} />}
          </button>
        </div>

        {/* Node Type Filters */}
        <div>
          <p className="text-sm text-gray-400 mb-2">Filter by Node Type:</p>
          <div className="flex flex-wrap gap-2">
            {Object.entries(NODE_TYPES).map(([key, type]) => (
              <button
                key={type}
                onClick={() => toggleNodeType(type)}
                className={`px-3 py-1.5 rounded-lg border text-sm transition-all ${
                  filters.nodeTypes.includes(type)
                    ? 'border-cyber-primary text-cyber-primary'
                    : 'border-cyber-border text-gray-400 opacity-50'
                }`}
                style={{
                  backgroundColor: filters.nodeTypes.includes(type)
                    ? `${NODE_COLORS[type]}20`
                    : 'transparent'
                }}
              >
                <span className="mr-1.5">{NODE_ICONS[type]}</span>
                {key}
              </button>
            ))}
          </div>
        </div>

        {/* Severity Filters */}
        <div>
          <p className="text-sm text-gray-400 mb-2">Filter by Severity:</p>
          <div className="flex flex-wrap gap-2">
            {['critical', 'high', 'medium', 'low'].map(severity => (
              <button
                key={severity}
                onClick={() => toggleSeverity(severity)}
                className={`px-3 py-1.5 rounded-lg border text-sm transition-all ${
                  filters.severities.includes(severity)
                    ? severityStyles[severity]
                    : 'border-cyber-border text-gray-400 opacity-50'
                }`}
              >
                {severity.toUpperCase()}
              </button>
            ))}
          </div>
        </div>

        {/* Export Buttons */}
        <div className="flex items-center gap-2 pt-2 border-t border-cyber-border">
          <p className="text-sm text-gray-400 mr-2">Export:</p>
          <button
            onClick={exportAsJSON}
            className="px-3 py-1.5 rounded-lg border border-cyber-border bg-cyber-card text-gray-300 hover:border-cyber-primary hover:text-cyber-primary transition-all flex items-center gap-2 text-sm"
          >
            <FileJson size={16} />
            JSON
          </button>
          <button
            onClick={exportAsCSV}
            className="px-3 py-1.5 rounded-lg border border-cyber-border bg-cyber-card text-gray-300 hover:border-cyber-primary hover:text-cyber-primary transition-all flex items-center gap-2 text-sm"
          >
            <FileText size={16} />
            CSV
          </button>
          <button
            onClick={exportAsPNG}
            className="px-3 py-1.5 rounded-lg border border-cyber-border bg-cyber-card text-gray-300 hover:border-cyber-primary hover:text-cyber-primary transition-all flex items-center gap-2 text-sm"
          >
            <Image size={16} />
            PNG
          </button>
        </div>
      </div>

      {/* Graph Visualization */}
      <div className="glass rounded-lg border border-cyber-border overflow-hidden">
        <div className="h-[700px] bg-cyber-card relative" ref={graphRef}>
          {graphData.nodes.length > 0 ? (
            <ForceGraph2D
              graphData={graphData}
              nodeLabel={node => showLabels ? node.name : ''}
              nodeColor={node => {
                if (highlightNodes.size > 0) {
                  return highlightNodes.has(node.id) ? node.color : '#444';
                }
                return node.color;
              }}
              nodeVal={node => node.val || 5}
              nodeCanvasObject={(node, ctx, globalScale) => {
                const label = node.name;
                const fontSize = 12 / globalScale;
                ctx.font = `${fontSize}px Sans-Serif`;

                // Draw node
                const size = node.val || 5;
                ctx.beginPath();
                ctx.arc(node.x, node.y, size, 0, 2 * Math.PI);
                ctx.fillStyle = node === hoveredNode ? '#fff' : node.color;
                ctx.fill();

                // Draw border if highlighted
                if (highlightNodes.has(node.id)) {
                  ctx.strokeStyle = '#fff';
                  ctx.lineWidth = 2 / globalScale;
                  ctx.stroke();
                }

                // Draw label if enabled
                if (showLabels || node === hoveredNode) {
                  ctx.textAlign = 'center';
                  ctx.textBaseline = 'middle';
                  ctx.fillStyle = '#fff';
                  ctx.fillText(label, node.x, node.y + size + fontSize);
                }
              }}
              linkColor={link => {
                if (highlightLinks.size > 0) {
                  return highlightLinks.has(link) ? '#ffffff80' : '#44444440';
                }
                return '#ffffff40';
              }}
              linkWidth={link => highlightLinks.has(link) ? 2 : 1}
              linkDirectionalParticles={link => highlightLinks.has(link) ? 2 : 0}
              linkDirectionalParticleWidth={2}
              onNodeClick={setSelectedNode}
              onNodeHover={handleNodeHover}
              cooldownTicks={100}
              backgroundColor="#0a0f1e"
            />
          ) : (
            <div className="flex items-center justify-center h-full">
              <div className="text-center text-gray-400">
                <Filter className="mx-auto mb-2" size={40} />
                <p>No nodes match current filters</p>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Timeline */}
      {scanHistory.length > 0 && (
        <div className="glass p-4 rounded-lg border border-cyber-border">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-3">
              <Calendar className="text-cyber-primary" size={20} />
              <h3 className="text-lg font-semibold text-cyber-text">IOC Timeline</h3>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => setTimelineIndex(0)}
                className="p-2 rounded border border-cyber-border text-gray-400 hover:text-cyber-primary hover:border-cyber-primary transition-all"
              >
                <SkipBack size={16} />
              </button>
              <button
                onClick={() => setIsPlaying(!isPlaying)}
                className="p-2 rounded border border-cyber-border text-gray-400 hover:text-cyber-primary hover:border-cyber-primary transition-all"
              >
                {isPlaying ? <Pause size={16} /> : <Play size={16} />}
              </button>
              <button
                onClick={() => setTimelineIndex(scanHistory.length - 1)}
                className="p-2 rounded border border-cyber-border text-gray-400 hover:text-cyber-primary hover:border-cyber-primary transition-all"
              >
                <SkipForward size={16} />
              </button>
            </div>
          </div>

          <div className="space-y-2">
            <input
              type="range"
              min="0"
              max={scanHistory.length - 1}
              value={timelineIndex}
              onChange={(e) => setTimelineIndex(parseInt(e.target.value))}
              className="w-full"
            />
            <div className="flex justify-between text-xs text-gray-400">
              <span>Event {timelineIndex + 1} of {scanHistory.length}</span>
              <span>{scanHistory[timelineIndex]?.timestamp || 'N/A'}</span>
            </div>

            {scanHistory[timelineIndex] && (
              <div className="p-3 bg-cyber-card rounded border border-cyber-border mt-3">
                <div className="grid grid-cols-2 gap-4 text-sm">
                  <div>
                    <span className="text-gray-400">IOC:</span>
                    <span className="ml-2 text-cyber-text font-mono">{scanHistory[timelineIndex].ioc}</span>
                  </div>
                  <div>
                    <span className="text-gray-400">Type:</span>
                    <span className="ml-2 text-cyber-text">{scanHistory[timelineIndex].type}</span>
                  </div>
                  <div>
                    <span className="text-gray-400">Malicious:</span>
                    <span className={`ml-2 ${scanHistory[timelineIndex].result?.virusTotal?.malicious > 0 ? 'text-red-400' : 'text-green-400'}`}>
                      {scanHistory[timelineIndex].result?.virusTotal?.malicious || 0} detections
                    </span>
                  </div>
                  <div>
                    <span className="text-gray-400">Country:</span>
                    <span className="ml-2 text-cyber-text">
                      {scanHistory[timelineIndex].result?.abuseIPDB?.countryCode || 'Unknown'}
                    </span>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Node Details Panel */}
      {selectedNode && (
        <div className="glass p-6 rounded-lg border border-cyber-border">
          <div className="flex items-start justify-between mb-4">
            <div className="flex items-center gap-3">
              <div
                className="w-12 h-12 rounded-full flex items-center justify-center text-2xl"
                style={{ backgroundColor: `${selectedNode.color}30`, border: `2px solid ${selectedNode.color}` }}
              >
                {NODE_ICONS[selectedNode.type]}
              </div>
              <div>
                <h3 className="text-xl font-bold text-cyber-text">{selectedNode.name}</h3>
                <p className="text-sm text-gray-400">{selectedNode.type.toUpperCase()}</p>
              </div>
            </div>
            <button
              onClick={() => setSelectedNode(null)}
              className="p-2 rounded border border-cyber-border text-gray-400 hover:text-cyber-text hover:border-cyber-primary transition-all"
            >
              <X size={18} />
            </button>
          </div>

          <div className="space-y-4">
            {selectedNode.type === NODE_TYPES.ACTOR && (
              <>
                <DetailRow label="Country" value={selectedNode.country} />
                <DetailRow label="Motivation" value={selectedNode.motivation} />
                <DetailRow label="Sophistication" value={selectedNode.sophistication?.toUpperCase()} />
                {selectedNode.aliases?.length > 0 && (
                  <DetailRow label="Aliases" value={selectedNode.aliases.join(', ')} />
                )}
                {selectedNode.primaryTechniques?.length > 0 && (
                  <div>
                    <p className="text-sm text-gray-400 mb-2">Primary Techniques:</p>
                    <div className="flex flex-wrap gap-2">
                      {selectedNode.primaryTechniques.map(tech => (
                        <span key={tech} className="px-2 py-1 bg-cyber-primary/10 text-cyber-primary rounded text-xs font-mono">
                          {tech}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )}

            {selectedNode.type === NODE_TYPES.MALWARE && (
              <>
                <DetailRow label="Types" value={selectedNode.types?.join(', ') || 'N/A'} />
                {selectedNode.capabilities?.length > 0 && (
                  <DetailRow label="Capabilities" value={selectedNode.capabilities.join(', ')} />
                )}
                {selectedNode.associatedTechniques?.length > 0 && (
                  <div>
                    <p className="text-sm text-gray-400 mb-2">Associated Techniques:</p>
                    <div className="flex flex-wrap gap-2">
                      {selectedNode.associatedTechniques.map(tech => (
                        <span key={tech} className="px-2 py-1 bg-cyber-border rounded text-xs font-mono text-gray-300">
                          {tech}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )}

            {selectedNode.type === NODE_TYPES.TECHNIQUE && (
              <>
                <DetailRow label="Technique ID" value={selectedNode.id} />
                {selectedNode.severity && (
                  <div>
                    <p className="text-sm text-gray-400 mb-1">Severity:</p>
                    <span className={`px-3 py-1 border rounded-full text-xs ${severityStyles[selectedNode.severity]}`}>
                      {selectedNode.severity.toUpperCase()}
                    </span>
                  </div>
                )}
                {selectedNode.description && (
                  <DetailRow label="Description" value={selectedNode.description} />
                )}
                {selectedNode.cves?.length > 0 && (
                  <DetailRow label="Related CVEs" value={`${selectedNode.cves.length} CVEs`} />
                )}
              </>
            )}

            {selectedNode.type === NODE_TYPES.CVE && (
              <>
                <DetailRow label="CVE ID" value={selectedNode.id} />
                {selectedNode.cvss && (
                  <DetailRow label="CVSS Score" value={selectedNode.cvss} />
                )}
                {selectedNode.severity && (
                  <div>
                    <p className="text-sm text-gray-400 mb-1">Severity:</p>
                    <span className={`px-3 py-1 border rounded-full text-xs ${severityStyles[selectedNode.severity]}`}>
                      {selectedNode.severity.toUpperCase()}
                    </span>
                  </div>
                )}
                {selectedNode.summary && (
                  <DetailRow label="Summary" value={selectedNode.summary} />
                )}
              </>
            )}

            {selectedNode.type === NODE_TYPES.REGION && (
              <>
                <DetailRow label="Country Code" value={selectedNode.code} />
                <DetailRow label="Sightings" value={selectedNode.count} />
                {selectedNode.risk && (
                  <div>
                    <p className="text-sm text-gray-400 mb-1">Risk Level:</p>
                    <span className={`px-3 py-1 border rounded-full text-xs ${severityStyles[selectedNode.risk.toLowerCase()]}`}>
                      {selectedNode.risk.toUpperCase()}
                    </span>
                  </div>
                )}
              </>
            )}

            {selectedNode.type === NODE_TYPES.IOC && (
              <>
                <DetailRow label="IOC Value" value={selectedNode.ioc} />
                <DetailRow label="Type" value={selectedNode.type} />
                <DetailRow label="Detections" value={selectedNode.count} />
                {selectedNode.scans?.length > 0 && (
                  <div>
                    <p className="text-sm text-gray-400 mb-2">Recent Scans:</p>
                    <div className="space-y-2 max-h-48 overflow-y-auto">
                      {selectedNode.scans.slice(0, 5).map((scan, idx) => (
                        <div key={idx} className="p-2 bg-cyber-card rounded border border-cyber-border text-xs">
                          <div className="flex justify-between">
                            <span className="text-gray-400">{scan.timestamp}</span>
                            <span className={scan.result?.virusTotal?.malicious > 0 ? 'text-red-400' : 'text-green-400'}>
                              {scan.result?.virusTotal?.malicious || 0} detections
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {/* Legend */}
      <div className="glass p-4 rounded-lg border border-cyber-border">
        <h3 className="text-sm font-semibold text-gray-400 mb-3">Graph Legend</h3>
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
          {Object.entries(NODE_TYPES).map(([key, type]) => (
            <div key={type} className="flex items-center gap-2">
              <div
                className="w-4 h-4 rounded-full"
                style={{ backgroundColor: NODE_COLORS[type] }}
              />
              <span className="text-xs text-gray-400">{key}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function StatCard({ icon: Icon, label, value, color }) {
  return (
    <div className="glass p-4 rounded-lg border border-cyber-border">
      <div className="flex items-center gap-3">
        <div className={`${color}`}>
          <Icon size={20} />
        </div>
        <div>
          <p className="text-xs text-gray-400">{label}</p>
          <p className="text-xl font-bold text-cyber-text">{value}</p>
        </div>
      </div>
    </div>
  );
}

function DetailRow({ label, value }) {
  return (
    <div>
      <p className="text-sm text-gray-400 mb-1">{label}:</p>
      <p className="text-cyber-text break-words">{value}</p>
    </div>
  );
}

// ThreatIntelligenceGraph doesn't receive any props - it's a standalone component
