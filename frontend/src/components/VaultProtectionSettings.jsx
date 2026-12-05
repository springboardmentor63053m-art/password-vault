import React, { useState, useEffect } from "react";
import { Clock, CheckCircle, AlertTriangle, ShieldCheck } from "lucide-react";

export default function VaultProtectionSettings({ theme, showToast, isVaultLocked, onTimeoutChange }) {
  const isDark = theme === "dark";
  const [autoLockMinutes, setAutoLockMinutes] = useState(15);
  const [remainingSeconds, setRemainingSeconds] = useState(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState({ type: "", message: "" });

  const getToken = () => localStorage.getItem("sv_token") || localStorage.getItem("token") || "";

  useEffect(() => {
    fetchVaultSettings();
  }, []);

  async function fetchVaultSettings() {
    try {
      setLoading(true);
      const token = getToken();
      const res = await fetch("/api/vault/settings", {
        headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) }
      });
      if (res.ok) {
        const data = await res.json();
        if (data.autoLockMinutes) {
          setAutoLockMinutes(data.autoLockMinutes);
          if (onTimeoutChange) onTimeoutChange(data.autoLockMinutes);
        }
        if (data.remainingSeconds !== undefined) {
          setRemainingSeconds(data.remainingSeconds);
        }
      }
    } catch {
      if (showToast) showToast("Failed to load vault protection settings.", "error");
    } finally {
      setLoading(false);
    }
  }

  async function handleAutoLockChange(newMinutes) {
    const mins = parseInt(newMinutes, 10);
    setAutoLockMinutes(mins);
    if (onTimeoutChange) {
      onTimeoutChange(mins);
    }
    setSaving(true);
    setFeedback({ type: "", message: "" });

    try {
      const token = getToken();
      const res = await fetch("/api/vault/settings", {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        },
        body: JSON.stringify({ autoLockMinutes: mins })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        const msg = `Auto-lock timeout updated to ${mins} minutes.`;
        setFeedback({ type: "success", message: msg });
        if (showToast) showToast(msg);
      } else {
        setFeedback({ type: "error", message: data.message || "Failed to update auto-lock preference." });
      }
    } catch {
      setFeedback({ type: "error", message: "Network connection error while saving auto-lock setting." });
    } finally {
      setSaving(false);
    }
  }

  const formatCountdown = (secs) => {
    if (secs == null || secs <= 0) return "00:00";
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${m.toString().padStart(2, "0")}:${s.toString().padStart(2, "0")}`;
  };

  return (
    <div className="sv-tab-pane sv-settings-pane">
      {/* Header */}
      <div className="sv-pane-header">
        <div className="sv-profile-header-title-row">
          <h2 className="sv-profile-pane-title">Vault Protection</h2>
          <p className="sv-profile-pane-subtitle">
            Configure automatic inactivity lock behaviors to protect stored credentials against unauthorized physical access.
          </p>
        </div>
      </div>

      {feedback.message && (
        <div className={`sv-profile-alert sv-profile-alert-${feedback.type}`}>
          {feedback.type === "success" ? <CheckCircle size={18} /> : <AlertTriangle size={18} />}
          <span>{feedback.message}</span>
        </div>
      )}

      <div className="sv-profile-grid">
        {/* AUTOMATIC VAULT LOCK ONLY */}
        <div className="sv-profile-card">
          <div className="sv-profile-card-header">
            <div className="sv-profile-card-icon-wrap">
              <Clock size={22} className="sv-profile-card-icon" />
            </div>
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <h3 className="sv-profile-card-title">Automatic Vault Lock</h3>
                <span className={`sv-status-pill ${isVaultLocked ? "sv-status-pill-warning" : "sv-status-pill-active"}`}>
                  {isVaultLocked ? "Vault Locked" : "Protection Active"}
                </span>
              </div>
              <p className="sv-profile-card-desc">
                Locks the credential vault automatically after a specified period of inactivity. Re-authentication with your account password is required to view credentials.
              </p>
            </div>
          </div>

          <div className="sv-profile-body">
            <div className="sv-profile-field-group">
              <label className="sv-profile-label" htmlFor="auto-lock-select">
                Inactivity Lock Period
              </label>
              <div className="sv-profile-input-wrap">
                <select
                  id="auto-lock-select"
                  className="sv-profile-input"
                  value={autoLockMinutes}
                  onChange={(e) => handleAutoLockChange(e.target.value)}
                  disabled={loading || saving}
                  style={{ cursor: "pointer" }}
                >
                  <option value={5}>5 Minutes</option>
                  <option value={10}>10 Minutes</option>
                  <option value={15}>15 Minutes</option>
                  <option value={30}>30 Minutes</option>
                </select>
              </div>
              <span className="sv-profile-hint">
                Inactivity tracking monitors keyboard, mouse movement, clicks, and scrolling. The timer resets instantly on valid user activity.
              </span>
            </div>

            {remainingSeconds != null && !isVaultLocked && (
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                  padding: "10px 14px",
                  background: "var(--sv-surface-hover)",
                  borderRadius: 8,
                  fontSize: "13px",
                  color: "var(--sv-text-secondary)",
                  marginTop: 12
                }}
              >
                <Clock size={15} style={{ color: "var(--sv-accent)" }} />
                <span>
                  Current inactivity timer: <strong>{formatCountdown(remainingSeconds)}</strong> remaining before automatic lock.
                </span>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
