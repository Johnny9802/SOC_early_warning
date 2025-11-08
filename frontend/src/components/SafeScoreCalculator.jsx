'use client';

import { useState } from 'react';
import PropTypes from 'prop-types';
import { Sliders, Info, CheckCircle2, RotateCcw } from 'lucide-react';

/**
 * Safe Score Weight Calculator
 * Allows customization of the weighted formula components
 */
export default function SafeScoreCalculator({ onCalculate }) {
  // Default weights (must sum to 1.0)
  const [weights, setWeights] = useState({
    epss: 0.50,      // 50%
    cvss: 0.20,      // 20%
    age: 0.15,       // 15%
    kev: 0.10,       // 10%
    severity: 0.05   // 5%
  });

  const [showConfig, setShowConfig] = useState(false);

  const handleWeightChange = (component, value) => {
    const newValue = parseFloat(value) / 100; // Convert percentage to decimal
    setWeights(prev => ({
      ...prev,
      [component]: newValue
    }));
  };

  const getTotal = () => {
    return Object.values(weights).reduce((sum, w) => sum + w, 0);
  };

  const isValid = () => {
    const total = getTotal();
    return Math.abs(total - 1.0) < 0.01; // Allow small floating point errors
  };

  const handleApply = () => {
    if (isValid()) {
      onCalculate({
        weights: weights
      });
    }
  };

  const handleReset = () => {
    setWeights({
      epss: 0.50,
      cvss: 0.20,
      age: 0.15,
      kev: 0.10,
      severity: 0.05
    });
    onCalculate({
      weights: {
        epss: 0.50,
        cvss: 0.20,
        age: 0.15,
        kev: 0.10,
        severity: 0.05
      }
    });
  };

  return (
    <div className="bg-gradient-to-br from-purple-900/20 via-gray-900 to-blue-900/20 border border-purple-500/30 rounded-xl p-6 shadow-lg">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center space-x-3">
          <div className="p-2 bg-purple-500/20 rounded-lg">
            <Sliders className="w-5 h-5 text-purple-400" />
          </div>
          <div>
            <h3 className="text-lg font-semibold text-purple-400">Safe Score Configuration</h3>
            <p className="text-xs text-gray-400">Customize component weights (must sum to 100%)</p>
          </div>
        </div>
        <button
          onClick={() => setShowConfig(!showConfig)}
          className="text-sm text-purple-400 hover:text-purple-300 transition-colors"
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
              Safe Score uses guaranteed CVE data fields. Adjust weights to prioritize different risk factors.
              Formula: Score = 100 × (w₁·EPSS + w₂·CVSS + w₃·Age + w₄·KEV + w₅·Severity)
            </p>
          </div>

          {/* Weight Sliders */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* EPSS Weight */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label className="text-sm font-medium text-gray-300">
                  EPSS Score Weight
                </label>
                <span className="text-sm font-bold text-cyan-400">
                  {(weights.epss * 100).toFixed(0)}%
                </span>
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={weights.epss * 100}
                onChange={(e) => handleWeightChange('epss', e.target.value)}
                className="w-full h-2 bg-gray-700 rounded-lg appearance-none cursor-pointer slider-cyan"
              />
              <p className="text-xs text-gray-500">Exploit prediction probability from FIRST.org</p>
            </div>

            {/* CVSS Weight */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label className="text-sm font-medium text-gray-300">
                  CVSS Score Weight
                </label>
                <span className="text-sm font-bold text-blue-400">
                  {(weights.cvss * 100).toFixed(0)}%
                </span>
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={weights.cvss * 100}
                onChange={(e) => handleWeightChange('cvss', e.target.value)}
                className="w-full h-2 bg-gray-700 rounded-lg appearance-none cursor-pointer slider-blue"
              />
              <p className="text-xs text-gray-500">Technical severity score</p>
            </div>

            {/* Age Weight */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label className="text-sm font-medium text-gray-300">
                  Age Normalized Weight
                </label>
                <span className="text-sm font-bold text-yellow-400">
                  {(weights.age * 100).toFixed(0)}%
                </span>
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={weights.age * 100}
                onChange={(e) => handleWeightChange('age', e.target.value)}
                className="w-full h-2 bg-gray-700 rounded-lg appearance-none cursor-pointer slider-yellow"
              />
              <p className="text-xs text-gray-500">Time since publication (recent = higher risk)</p>
            </div>

            {/* KEV Weight */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label className="text-sm font-medium text-gray-300">
                  KEV Status Weight
                </label>
                <span className="text-sm font-bold text-green-400">
                  {(weights.kev * 100).toFixed(0)}%
                </span>
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={weights.kev * 100}
                onChange={(e) => handleWeightChange('kev', e.target.value)}
                className="w-full h-2 bg-gray-700 rounded-lg appearance-none cursor-pointer slider-green"
              />
              <p className="text-xs text-gray-500">CISA Known Exploited Vulnerabilities</p>
            </div>

            {/* Severity Weight */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label className="text-sm font-medium text-gray-300">
                  Severity Level Weight
                </label>
                <span className="text-sm font-bold text-red-400">
                  {(weights.severity * 100).toFixed(0)}%
                </span>
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={weights.severity * 100}
                onChange={(e) => handleWeightChange('severity', e.target.value)}
                className="w-full h-2 bg-gray-700 rounded-lg appearance-none cursor-pointer slider-red"
              />
              <p className="text-xs text-gray-500">Categorical severity (Critical/High/Medium/Low)</p>
            </div>
          </div>

          {/* Total Weight Display */}
          <div className={`p-3 rounded-lg border ${
            isValid()
              ? 'bg-green-900/20 border-green-500/30'
              : 'bg-red-900/20 border-red-500/30'
          }`}>
            <div className="flex items-center justify-between">
              <span className="text-sm font-medium text-gray-300">Total Weight:</span>
              <span className={`text-lg font-bold ${
                isValid() ? 'text-green-400' : 'text-red-400'
              }`}>
                {(getTotal() * 100).toFixed(1)}%
              </span>
            </div>
            {!isValid() && (
              <p className="text-xs text-red-400 mt-1">
                ⚠️ Total must equal 100% (currently {(getTotal() * 100).toFixed(1)}%)
              </p>
            )}
          </div>

          {/* Action Buttons */}
          <div className="flex items-center space-x-3">
            <button
              onClick={handleApply}
              disabled={!isValid()}
              className="flex-1 px-4 py-2 bg-gradient-to-r from-purple-600 to-blue-600 hover:from-purple-500 hover:to-blue-500 text-white font-semibold rounded-lg flex items-center justify-center space-x-2 transition-all disabled:opacity-50 disabled:cursor-not-allowed"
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

SafeScoreCalculator.propTypes = {
  onCalculate: PropTypes.func.isRequired
};
