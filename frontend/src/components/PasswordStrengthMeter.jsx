import React from "react";
import { Check, AlertCircle } from "lucide-react";

export default function PasswordStrengthMeter({ analysis }) {
  // 1. Never display when empty
  if (!analysis || !analysis.passwordLength) {
    return null;
  }

  const {
    valid,
    score,
    percent,
    label,
    color,
    checks = [],
    missing = []
  } = analysis;

  // 2. WHILE TYPING & REQUIREMENTS PENDING (e.g. "test1234")
  // Show concise missing requirements message instead of full meter gauge
  if (!valid) {
    return (
      <div className="sv-pwd-requirements-box" role="status" aria-live="polite">
        <div className="sv-pwd-req-header">
          <div className="sv-pwd-req-title-wrap">
            <AlertCircle size={15} className="sv-pwd-req-icon" />
            <span className="sv-pwd-req-title">Password must include:</span>
          </div>
          <span className="sv-pwd-req-count">
            {checks.filter((c) => c.passed).length} of {checks.length} met
          </span>
        </div>

        <ul className="sv-pwd-missing-list">
          {missing.map((reqText, idx) => (
            <li key={idx} className="sv-pwd-missing-item">
              <span className="sv-pwd-bullet-dot" />
              <span>{reqText}</span>
            </li>
          ))}
        </ul>
      </div>
    );
  }

  // 3. AFTER ALL REQUIREMENTS ARE FILLED -> REVEAL STRENGTH METER (Moderate / Strong / Very Strong)
  return (
    <div className="sv-pwd-meter-container sv-pwd-valid-state" role="status" aria-live="polite">
      {/* STRENGTH BAR & BADGE */}
      <div className="sv-pwd-meter-header">
        <div className="sv-pwd-success-tag">
          <Check size={14} strokeWidth={3} />
          <span>All requirements met</span>
        </div>
        <div className="sv-pwd-strength-wrap">
          <span className="sv-pwd-meter-title">Password Strength:</span>
          <span
            className="sv-pwd-strength-badge"
            style={{
              backgroundColor: `${color}20`,
              color: color,
              borderColor: `${color}60`
            }}
          >
            {label}
          </span>
        </div>
      </div>

      {/* 5-SEGMENT REAL-TIME GAUGE */}
      <div className="sv-pwd-meter-segments">
        {[0, 1, 2, 3, 4].map((segIndex) => {
          const isFilled = segIndex <= score && percent > 0;
          return (
            <div
              key={segIndex}
              className={`sv-pwd-meter-seg ${isFilled ? "filled" : ""}`}
              style={{
                backgroundColor: isFilled ? color : "var(--sv-border)"
              }}
            />
          );
        })}
      </div>
    </div>
  );
}
