'use client';

import { useState } from 'react';
import PropTypes from 'prop-types';
import {
  Calculator,
  Info,
  ChevronDown,
  ChevronUp,
  Settings2,
  TrendingUp,
  Shield,
  Activity,
  AlertTriangle
} from 'lucide-react';

const EPSSPlusCalculator = ({ cveData, onCalculate }) => {
  const [expanded, setExpanded] = useState(false);
  const [config, setConfig] = useState({
    // Signal toggles
    useKEV: true,
    useMetasploit: true,
    usePublicPoC: true,
    useInternetExposure: true,
    useLowDetection: true,
    useCVSS: true,
    useEPSSTrend: true,
    useActorPressure: true,

    // Weights (Likelihood Ratios)
    LR_kev: 20,
    LR_metasploit: 5,
    LR_public_poc: 3,
    K_internet_exposed: 3,
    LR_low_detection: 2,

    // CVSS weights
    beta_av_network: 0.6,
    beta_av_adjacent: 0.3,
    beta_av_local: 0.1,
    beta_pr_none: 0.5,
    beta_pr_low: 0.2,
    beta_ui_none: 0.3,
    beta_scope_changed: 0.2,

    // Trend weight
    gamma: 2.0,

    // Actor pressure weight
    lambda: 1.0
  });

  const [showFormula, setShowFormula] = useState(true);
  const [calculationSteps, setCalculationSteps] = useState(null);

  const toggleSignal = (signal) => {
    setConfig(prev => ({ ...prev, [signal]: !prev[signal] }));
  };

  const updateWeight = (weight, value) => {
    setConfig(prev => ({ ...prev, [weight]: parseFloat(value) }));
  };

  // Generate formula display based on selected signals
  const generateFormula = () => {
    const steps = [];

    steps.push({
      step: 1,
      title: "Start with EPSS Prior",
      formula: "odds₀ = EPSS / (1 - EPSS)",
      description: "Convert EPSS probability to odds for Bayesian updating"
    });

    let stepNum = 2;

    if (config.useKEV) {
      steps.push({
        step: stepNum++,
        title: "Apply KEV Signal",
        formula: `odds = odds × ${config.LR_kev}`,
        description: "CISA Known Exploited Vulnerability (critical multiplier)",
        enabled: true
      });
    }

    if (config.useMetasploit) {
      steps.push({
        step: stepNum++,
        title: "Apply Metasploit Signal",
        formula: `odds = odds × ${config.LR_metasploit}`,
        description: "Metasploit exploit module available",
        enabled: true
      });
    }

    if (config.usePublicPoC) {
      steps.push({
        step: stepNum++,
        title: "Apply Public PoC Signal",
        formula: `odds = odds × ${config.LR_public_poc}`,
        description: "Public Proof-of-Concept code available",
        enabled: true
      });
    }

    if (config.useInternetExposure) {
      steps.push({
        step: stepNum++,
        title: "Apply Internet Exposure",
        formula: `odds = odds × (1 + ${config.K_internet_exposed} × exposure%)`,
        description: "Factor based on asset exposure to internet",
        enabled: true
      });
    }

    if (config.useLowDetection) {
      steps.push({
        step: stepNum++,
        title: "Apply Detection Gap",
        formula: `odds = odds × ${config.LR_low_detection}`,
        description: "Low detection coverage for this vulnerability",
        enabled: true
      });
    }

    if (config.useCVSS) {
      steps.push({
        step: stepNum++,
        title: "Apply CVSS Component",
        formula: `odds = odds × exp(β_total)`,
        description: "Exponential boost from CVSS metrics (AV, PR, UI, Scope)",
        enabled: true,
        details: [
          `β_AV: Network=${config.beta_av_network}, Adjacent=${config.beta_av_adjacent}, Local=${config.beta_av_local}`,
          `β_PR: None=${config.beta_pr_none}, Low=${config.beta_pr_low}`,
          `β_UI: None=${config.beta_ui_none}`,
          `β_Scope: Changed=${config.beta_scope_changed}`
        ]
      });
    }

    if (config.useEPSSTrend) {
      steps.push({
        step: stepNum++,
        title: "Apply EPSS Trend",
        formula: `odds = odds × exp(${config.gamma} × slope_7d)`,
        description: "Factor based on 7-day EPSS trend",
        enabled: true
      });
    }

    steps.push({
      step: stepNum++,
      title: "Convert to Probability",
      formula: "P = odds / (1 + odds)",
      description: "Convert odds back to probability"
    });

    steps.push({
      step: stepNum++,
      title: "Scale to Base Score",
      formula: "base_score = round(P × 100)",
      description: "Scale to 0-100 range"
    });

    if (config.useActorPressure) {
      steps.push({
        step: stepNum++,
        title: "Apply Actor Pressure",
        formula: `odds_final = base_odds × exp(${config.lambda} × APS)`,
        description: "Add threat actor intelligence (Actor Pressure Score)",
        enabled: true
      });

      steps.push({
        step: stepNum++,
        title: "Final Score",
        formula: "final_score = round(P_final × 100)",
        description: "Final EPSS-Plus score (0-100)"
      });
    }

    return steps;
  };

  const handleCalculate = () => {
    const steps = generateFormula();
    setCalculationSteps(steps);
    if (onCalculate) {
      onCalculate(config);
    }
  };

  const formulaSteps = generateFormula();

  return (
    <div className="bg-gray-900/50 border border-gray-800 rounded-xl overflow-hidden">
      {/* Header */}
      <div
        className="p-4 bg-gray-800/50 flex items-center justify-between cursor-pointer hover:bg-gray-800/70 transition-colors"
        onClick={() => setExpanded(!expanded)}
      >
        <div className="flex items-center space-x-3">
          <div className="p-2 bg-cyan-600/20 rounded-lg">
            <Calculator className="w-5 h-5 text-cyan-400" />
          </div>
          <div>
            <h3 className="text-lg font-semibold">EPSS-Plus Calculator</h3>
            <p className="text-sm text-gray-400">Customize scoring variables and weights</p>
          </div>
        </div>
        {expanded ? (
          <ChevronUp className="w-5 h-5 text-gray-400" />
        ) : (
          <ChevronDown className="w-5 h-5 text-gray-400" />
        )}
      </div>

      {expanded && (
        <div className="p-6 space-y-6">
          {/* Signal Selection */}
          <div>
            <h4 className="text-sm font-semibold text-cyan-400 mb-3 flex items-center space-x-2">
              <Settings2 className="w-4 h-4" />
              <span>Select Signals to Include</span>
            </h4>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <SignalToggle
                label="CISA KEV"
                description="Known Exploited Vulnerabilities"
                enabled={config.useKEV}
                onToggle={() => toggleSignal('useKEV')}
                weight={config.LR_kev}
                onWeightChange={(v) => updateWeight('LR_kev', v)}
                icon={AlertTriangle}
                color="red"
              />
              <SignalToggle
                label="Metasploit Module"
                description="Exploit framework module"
                enabled={config.useMetasploit}
                onToggle={() => toggleSignal('useMetasploit')}
                weight={config.LR_metasploit}
                onWeightChange={(v) => updateWeight('LR_metasploit', v)}
                icon={Shield}
                color="orange"
              />
              <SignalToggle
                label="Public PoC"
                description="Proof-of-Concept available"
                enabled={config.usePublicPoC}
                onToggle={() => toggleSignal('usePublicPoC')}
                weight={config.LR_public_poc}
                onWeightChange={(v) => updateWeight('LR_public_poc', v)}
                icon={Activity}
                color="yellow"
              />
              <SignalToggle
                label="Internet Exposure"
                description="Asset exposure factor"
                enabled={config.useInternetExposure}
                onToggle={() => toggleSignal('useInternetExposure')}
                weight={config.K_internet_exposed}
                onWeightChange={(v) => updateWeight('K_internet_exposed', v)}
                icon={TrendingUp}
                color="cyan"
                isMultiplier={true}
              />
              <SignalToggle
                label="Low Detection"
                description="Detection capability gap"
                enabled={config.useLowDetection}
                onToggle={() => toggleSignal('useLowDetection')}
                weight={config.LR_low_detection}
                onWeightChange={(v) => updateWeight('LR_low_detection', v)}
                icon={Shield}
                color="blue"
              />
              <SignalToggle
                label="CVSS Metrics"
                description="Attack Vector, Privileges, etc."
                enabled={config.useCVSS}
                onToggle={() => toggleSignal('useCVSS')}
                icon={Shield}
                color="purple"
                noWeight={true}
              />
              <SignalToggle
                label="EPSS Trend"
                description="7-day slope analysis"
                enabled={config.useEPSSTrend}
                onToggle={() => toggleSignal('useEPSSTrend')}
                weight={config.gamma}
                onWeightChange={(v) => updateWeight('gamma', v)}
                icon={TrendingUp}
                color="green"
                label2="γ (gamma)"
              />
              <SignalToggle
                label="Actor Pressure"
                description="Threat actor intelligence"
                enabled={config.useActorPressure}
                onToggle={() => toggleSignal('useActorPressure')}
                weight={config.lambda}
                onWeightChange={(v) => updateWeight('lambda', v)}
                icon={Activity}
                color="red"
                label2="λ (lambda)"
              />
            </div>
          </div>

          {/* CVSS Detail Weights */}
          {config.useCVSS && (
            <div className="bg-gray-800/30 rounded-lg p-4">
              <h4 className="text-sm font-semibold text-purple-400 mb-3">CVSS Component Weights (β)</h4>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
                <WeightInput
                  label="Attack Vector: Network"
                  value={config.beta_av_network}
                  onChange={(v) => updateWeight('beta_av_network', v)}
                  min="0"
                  max="2"
                  step="0.1"
                />
                <WeightInput
                  label="Attack Vector: Adjacent"
                  value={config.beta_av_adjacent}
                  onChange={(v) => updateWeight('beta_av_adjacent', v)}
                  min="0"
                  max="2"
                  step="0.1"
                />
                <WeightInput
                  label="Attack Vector: Local"
                  value={config.beta_av_local}
                  onChange={(v) => updateWeight('beta_av_local', v)}
                  min="0"
                  max="2"
                  step="0.1"
                />
                <WeightInput
                  label="Privileges Required: None"
                  value={config.beta_pr_none}
                  onChange={(v) => updateWeight('beta_pr_none', v)}
                  min="0"
                  max="2"
                  step="0.1"
                />
                <WeightInput
                  label="Privileges Required: Low"
                  value={config.beta_pr_low}
                  onChange={(v) => updateWeight('beta_pr_low', v)}
                  min="0"
                  max="2"
                  step="0.1"
                />
                <WeightInput
                  label="User Interaction: None"
                  value={config.beta_ui_none}
                  onChange={(v) => updateWeight('beta_ui_none', v)}
                  min="0"
                  max="2"
                  step="0.1"
                />
                <WeightInput
                  label="Scope: Changed"
                  value={config.beta_scope_changed}
                  onChange={(v) => updateWeight('beta_scope_changed', v)}
                  min="0"
                  max="2"
                  step="0.1"
                />
              </div>
            </div>
          )}

          {/* Formula Display */}
          <div>
            <div className="flex items-center justify-between mb-3">
              <h4 className="text-sm font-semibold text-cyan-400 flex items-center space-x-2">
                <Info className="w-4 h-4" />
                <span>Calculation Formula</span>
              </h4>
              <button
                onClick={() => setShowFormula(!showFormula)}
                className="text-xs text-gray-400 hover:text-cyan-400 transition-colors"
              >
                {showFormula ? 'Hide' : 'Show'}
              </button>
            </div>

            {showFormula && (
              <div className="bg-gray-800/30 rounded-lg p-4 space-y-3">
                {formulaSteps.map((step, idx) => (
                  <div
                    key={idx}
                    className={`border-l-2 pl-4 py-2 ${
                      step.enabled === false ? 'border-gray-700 opacity-40' : 'border-cyan-600'
                    }`}
                  >
                    <div className="flex items-start justify-between">
                      <div className="flex-1">
                        <div className="text-xs text-gray-400 mb-1">
                          Step {step.step}: {step.title}
                        </div>
                        <div className="font-mono text-sm text-cyan-300 mb-1">
                          {step.formula}
                        </div>
                        <div className="text-xs text-gray-500">
                          {step.description}
                        </div>
                        {step.details && (
                          <div className="mt-2 space-y-1">
                            {step.details.map((detail, didx) => (
                              <div key={didx} className="text-xs text-gray-600 font-mono">
                                {detail}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                      {step.enabled !== undefined && (
                        <div className={`ml-2 px-2 py-0.5 rounded text-xs ${
                          step.enabled ? 'bg-green-500/20 text-green-400' : 'bg-gray-700 text-gray-500'
                        }`}>
                          {step.enabled ? 'Active' : 'Disabled'}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Bayesian Explanation */}
          <div className="bg-blue-500/10 border border-blue-500/30 rounded-lg p-4">
            <div className="flex items-start space-x-3">
              <Info className="w-5 h-5 text-blue-400 flex-shrink-0 mt-0.5" />
              <div className="text-sm text-blue-300">
                <strong>Bayesian Scoring:</strong> We start with EPSS as the prior probability,
                convert to odds, and multiply by likelihood ratios (LR) for each signal.
                Signals like KEV (LR={config.LR_kev}×) dramatically increase the odds of exploitation.
                CVSS metrics and trends provide exponential adjustments.
                Finally, we convert back to probability for the final 0-100 score.
              </div>
            </div>
          </div>

          {/* Calculate Button */}
          <div className="flex justify-end">
            <button
              onClick={handleCalculate}
              className="px-6 py-3 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-semibold rounded-lg flex items-center space-x-2 transition-all shadow-lg hover:shadow-cyan-500/25"
            >
              <Calculator className="w-5 h-5" />
              <span>Recalculate with Custom Settings</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
};

// Sub-components
const SignalToggle = ({
  label,
  description,
  enabled,
  onToggle,
  weight,
  onWeightChange,
  icon: Icon,
  color,
  noWeight,
  isMultiplier,
  label2
}) => {
  const colorClasses = {
    red: 'border-red-500/40 bg-red-500/10',
    orange: 'border-orange-500/40 bg-orange-500/10',
    yellow: 'border-yellow-500/40 bg-yellow-500/10',
    cyan: 'border-cyan-500/40 bg-cyan-500/10',
    blue: 'border-blue-500/40 bg-blue-500/10',
    purple: 'border-purple-500/40 bg-purple-500/10',
    green: 'border-green-500/40 bg-green-500/10'
  };

  return (
    <div className={`border rounded-lg p-3 transition-all ${
      enabled ? colorClasses[color] : 'border-gray-700 bg-gray-800/30 opacity-60'
    }`}>
      <div className="flex items-start justify-between mb-2">
        <div className="flex items-center space-x-2">
          <Icon className={`w-4 h-4 ${enabled ? `text-${color}-400` : 'text-gray-500'}`} />
          <div>
            <div className="text-sm font-semibold">{label}</div>
            <div className="text-xs text-gray-500">{description}</div>
          </div>
        </div>
        <button
          onClick={onToggle}
          className={`px-2 py-1 rounded text-xs font-medium transition-colors ${
            enabled
              ? 'bg-cyan-600 text-white'
              : 'bg-gray-700 text-gray-400'
          }`}
        >
          {enabled ? 'ON' : 'OFF'}
        </button>
      </div>

      {enabled && !noWeight && (
        <div className="mt-2">
          <label className="text-xs text-gray-400 mb-1 block">
            {label2 || (isMultiplier ? 'Factor (K)' : 'Likelihood Ratio (LR)')}
          </label>
          <input
            type="number"
            value={weight}
            onChange={(e) => onWeightChange(e.target.value)}
            step="0.1"
            min="0"
            className="w-full px-2 py-1 bg-gray-900 border border-gray-700 rounded text-sm text-gray-100 focus:outline-none focus:border-cyan-500"
          />
        </div>
      )}
    </div>
  );
};

SignalToggle.propTypes = {
  label: PropTypes.string.isRequired,
  description: PropTypes.string.isRequired,
  enabled: PropTypes.bool.isRequired,
  onToggle: PropTypes.func.isRequired,
  weight: PropTypes.number,
  onWeightChange: PropTypes.func,
  icon: PropTypes.elementType.isRequired,
  color: PropTypes.string.isRequired,
  noWeight: PropTypes.bool,
  isMultiplier: PropTypes.bool,
  label2: PropTypes.string
};

const WeightInput = ({ label, value, onChange, min, max, step }) => {
  return (
    <div>
      <label className="text-xs text-gray-400 mb-1 block">{label}</label>
      <input
        type="number"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        min={min}
        max={max}
        step={step}
        className="w-full px-2 py-1 bg-gray-900 border border-gray-700 rounded text-sm text-gray-100 focus:outline-none focus:border-purple-500"
      />
    </div>
  );
};

WeightInput.propTypes = {
  label: PropTypes.string.isRequired,
  value: PropTypes.number.isRequired,
  onChange: PropTypes.func.isRequired,
  min: PropTypes.string,
  max: PropTypes.string,
  step: PropTypes.string
};

EPSSPlusCalculator.propTypes = {
  cveData: PropTypes.object,
  onCalculate: PropTypes.func
};

export default EPSSPlusCalculator;
