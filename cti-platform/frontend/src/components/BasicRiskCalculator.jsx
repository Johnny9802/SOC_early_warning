'use client';

import { useState } from 'react';
import PropTypes from 'prop-types';
import { Shield, Info, CheckCircle2, RotateCcw } from 'lucide-react';

/**
 * Basic Risk Score Calculator
 * Allows customization of KEV multiplier and CVSS scaling
 */
export default function BasicRiskCalculator({ onCalculate }) {
  const [config, setConfig] = useState({
    kevMultiplier: 1.5,    // Default 50% boost for KEV
    cvssScaling: 10        // Default multiply by 10 (CVSS 0-10 → 0-100)
  });

  const [showConfig, setShowConfig] = useState(false);

  const handleChange = (field, value) => {
    setConfig(prev => ({
      ...prev,
      [field]: parseFloat(value)
    }));
  };

  const handleApply = () => {
    onCalculate(config);
  };

  const handleReset = () => {
    const defaultConfig = {
      kevMultiplier: 1.5,
      cvssScaling: 10
    };
    setConfig(defaultConfig);
    onCalculate(defaultConfig);
  };

  return (
    <div className="bg-gradient-to-br from-cyan-900/20 via-gray-900 to-green-900/20 border border-cyan-500/30 rounded-xl p-6 shadow-lg">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center space-x-3">
          <div className="p-2 bg-cyan-500/20 rounded-lg">
            <Shield className="w-5 h-5 text-cyan-400" />
          </div>
          <div>
            <h3 className="text-lg font-semibold text-cyan-400">Basic Risk Configuration</h3>
            <p className="text-xs text-gray-400">Customize CVSS scaling and KEV multiplier</p>
          </div>
        </div>
        <button
          onClick={() => setShowConfig(!showConfig)}
          className="text-sm text-cyan-400 hover:text-cyan-300 transition-colors"
        >
          {showConfig ? 'Hide' : 'Show'} Configuration
        </button>
      </div>

      {showConfig && (
        <div className="space-y-4">
          {/* Info Box */}
          <div className="bg-blue-900/20 border border-blue-500/30 rounded-lg p-3 flex items-start space-x-2">
            <Info className="w-4 h-4 text-blue-400 mt-0.5 flex-shrink-0" />
            <p className="text-xs text-blue-300">
              Basic Risk Score uses CVSS severity with optional KEV boost.
              Formula: Score = min(100, CVSS × Scaling × KEV_Multiplier)
            </p>
          </div>

          {/* Configuration Options */}
          <div className="space-y-4">
            {/* CVSS Scaling */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label className="text-sm font-medium text-gray-300">
                  CVSS Scaling Factor
                </label>
                <span className="text-sm font-bold text-cyan-400">
                  ×{config.cvssScaling.toFixed(1)}
                </span>
              </div>
              <input
                type="range"
                min="1"
                max="20"
                step="0.5"
                value={config.cvssScaling}
                onChange={(e) => handleChange('cvssScaling', e.target.value)}
                className="w-full h-2 bg-gray-700 rounded-lg appearance-none cursor-pointer slider-cyan"
              />
              <div className="flex justify-between text-xs text-gray-500">
                <span>Conservative (×1)</span>
                <span className="text-cyan-400">Current: {config.cvssScaling.toFixed(1)}</span>
                <span>Aggressive (×20)</span>
              </div>
              <p className="text-xs text-gray-400">
                Example: CVSS 8.0 × {config.cvssScaling.toFixed(1)} = {(8.0 * config.cvssScaling).toFixed(0)}/100
              </p>
            </div>

            {/* KEV Multiplier */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label className="text-sm font-medium text-gray-300">
                  KEV Multiplier
                </label>
                <span className="text-sm font-bold text-green-400">
                  ×{config.kevMultiplier.toFixed(2)}
                </span>
              </div>
              <input
                type="range"
                min="1"
                max="3"
                step="0.1"
                value={config.kevMultiplier}
                onChange={(e) => handleChange('kevMultiplier', e.target.value)}
                className="w-full h-2 bg-gray-700 rounded-lg appearance-none cursor-pointer slider-green"
              />
              <div className="flex justify-between text-xs text-gray-500">
                <span>No boost (×1.0)</span>
                <span className="text-green-400">Current: ×{config.kevMultiplier.toFixed(2)}</span>
                <span>High boost (×3.0)</span>
              </div>
              <p className="text-xs text-gray-400">
                Applied to CVEs in CISA Known Exploited Vulnerabilities catalog
              </p>
            </div>
          </div>

          {/* Example Output */}
          <div className="bg-gray-900/50 border border-gray-700 rounded-lg p-3">
            <p className="text-xs font-semibold text-gray-300 mb-2">Example Calculation:</p>
            <div className="space-y-1 text-xs text-gray-400">
              <div className="flex justify-between">
                <span>CVSS 9.0 (Critical), NOT in KEV:</span>
                <span className="text-cyan-400 font-mono">
                  9.0 × {config.cvssScaling.toFixed(1)} = {Math.min(100, 9.0 * config.cvssScaling).toFixed(0)}
                </span>
              </div>
              <div className="flex justify-between">
                <span>CVSS 9.0 (Critical), IN KEV:</span>
                <span className="text-green-400 font-mono">
                  9.0 × {config.cvssScaling.toFixed(1)} × {config.kevMultiplier.toFixed(2)} = {Math.min(100, 9.0 * config.cvssScaling * config.kevMultiplier).toFixed(0)}
                </span>
              </div>
              <div className="flex justify-between">
                <span>CVSS 5.0 (Medium), NOT in KEV:</span>
                <span className="text-yellow-400 font-mono">
                  5.0 × {config.cvssScaling.toFixed(1)} = {Math.min(100, 5.0 * config.cvssScaling).toFixed(0)}
                </span>
              </div>
            </div>
          </div>

          {/* Action Buttons */}
          <div className="flex items-center space-x-3">
            <button
              onClick={handleApply}
              className="flex-1 px-4 py-2 bg-gradient-to-r from-cyan-600 to-green-600 hover:from-cyan-500 hover:to-green-500 text-white font-semibold rounded-lg flex items-center justify-center space-x-2 transition-all"
            >
              <CheckCircle2 className="w-4 h-4" />
              <span>Apply Configuration</span>
            </button>
            <button
              onClick={handleReset}
              className="px-4 py-2 bg-gray-700 hover:bg-gray-600 text-gray-300 font-medium rounded-lg flex items-center space-x-2 transition-colors"
            >
              <RotateCcw className="w-4 h-4" />
              <span>Reset</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

BasicRiskCalculator.propTypes = {
  onCalculate: PropTypes.func.isRequired
};
