import React, { useState, useEffect } from "react";
import {
  Monitor,
  Smartphone,
  MapPin,
  Network,
  Activity,
  Calendar,
  LogOut,
  Copy,
  Check,
  AlertTriangle,
  RefreshCw,
  X,
  CheckCircle,
  Laptop,
  Shield,
  ShieldCheck,
  Trash2
} from "lucide-react";

/**
 * Formats and normalizes an IP address:
 * - Converts expanded IPv6 localhost (0:0:0:0:0:0:0:1) and ::1 or 127.0.0.1 into "Localhost"
 * - Normalizes general IPv6 into compressed format
 * - Provides copyable IP only for actual, non-localhost IP addresses
 */
function formatIpAddress(rawIp) {
  if (!rawIp || typeof rawIp !== "string") {
    return { display: "Localhost", isLocal: true, copyableIp: null };
  }
  const trimmed = rawIp.trim();

  // Localhost IPv4 & IPv6 variants
  if (
    trimmed === "127.0.0.1" ||
    trimmed === "::1" ||
    trimmed === "0:0:0:0:0:0:0:1" ||
    trimmed === "localhost" ||
    trimmed.startsWith("127.") ||
    trimmed === "0.0.0.0"
  ) {
    return { display: "Localhost", isLocal: true, copyableIp: null };
  }

  // IPv6 normalization
  if (trimmed.includes(":")) {
    try {
      const parts = trimmed.split(":").map((part) => {
        const unpadded = part.replace(/^0+/, "");
        return unpadded === "" ? "0" : unpadded;
      });

      // Check if all are zeroes except the last is 1 (expanded ::1)
      if (parts.length === 8 && parts.slice(0, 7).every((p) => p === "0") && parts[7] === "1") {
        return { display: "Localhost", isLocal: true, copyableIp: null };
      }

      // Check if all are zeroes
      if (parts.length === 8 && parts.every((p) => p === "0")) {
        return { display: "Localhost", isLocal: true, copyableIp: null };
      }

      // Find longest sequence of consecutive "0" blocks to replace with "::"
      let maxZeroStart = -1;
      let maxZeroLen = 0;
      let currentZeroStart = -1;
      let currentZeroLen = 0;

      for (let i = 0; i < parts.length; i++) {
        if (parts[i] === "0") {
          if (currentZeroStart === -1) currentZeroStart = i;
          currentZeroLen++;
          if (currentZeroLen > maxZeroLen) {
            maxZeroStart = currentZeroStart;
            maxZeroLen = currentZeroLen;
          }
        } else {
          currentZeroStart = -1;
          currentZeroLen = 0;
        }
      }

      let formatted = trimmed;
      if (maxZeroLen > 1) {
        const left = parts.slice(0, maxZeroStart).join(":");
        const right = parts.slice(maxZeroStart + maxZeroLen).join(":");
        formatted = `${left}::${right}`;
      } else {
        formatted = parts.join(":");
      }

      return { display: formatted, isLocal: false, copyableIp: formatted };
    } catch {
      return { display: trimmed, isLocal: false, copyableIp: trimmed };
    }
  }

  // Standard IPv4 address
  return { display: trimmed, isLocal: false, copyableIp: trimmed };
}

export default function ActiveSessionsSettings({ theme, showToast }) {
  const isDark = theme === "dark";
  const [subTab, setSubTab] = useState("sessions"); // "sessions" | "devices"
  const [sessions, setSessions] = useState([]);
  const [devices, setDevices] = useState([]);
  const [loading, setLoading] = useState(true);
  const [devicesLoading, setDevicesLoading] = useState(false);
  const [actionBusy, setActionBusy] = useState(false);
  const [copiedIpId, setCopiedIpId] = useState(null);
  const [feedback, setFeedback] = useState({ type: "", message: "" });

  // Confirmation modal states
  const [confirmModal, setConfirmModal] = useState({
    isOpen: false,
    type: "", // "single_session", "all_others", "remove_device"
    targetId: null,
    targetName: ""
  });

  const getToken = () => localStorage.getItem("sv_token") || localStorage.getItem("token") || "";

  useEffect(() => {
    fetchSessions();
    fetchDevices();
  }, []);

  async function fetchSessions() {
    try {
      setLoading(true);
      const token = getToken();
      const res = await fetch("/api/user/sessions", {
        headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) }
      });
      if (res.ok) {
        const data = await res.json();
        setSessions(Array.isArray(data) ? data : []);
      } else {
        setFeedback({ type: "error", message: "Failed to retrieve active sessions from server." });
      }
    } catch {
      setFeedback({ type: "error", message: "Network connection error while fetching sessions." });
    } finally {
      setLoading(false);
    }
  }

  async function fetchDevices() {
    try {
      setDevicesLoading(true);
      const token = getToken();
      const res = await fetch("/api/user/devices", {
        headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) }
      });
      if (res.ok) {
        const data = await res.json();
        setDevices(Array.isArray(data) ? data : []);
      } else {
        setFeedback({ type: "error", message: "Failed to retrieve registered devices from server." });
      }
    } catch {
      setFeedback({ type: "error", message: "Network connection error while fetching devices." });
    } finally {
      setDevicesLoading(false);
    }
  }

  function handleCopyIp(targetId, ip) {
    if (!ip) return;
    try {
      navigator.clipboard.writeText(ip);
      setCopiedIpId(targetId);
      if (showToast) showToast(`IP ${ip} copied to clipboard.`);
      setTimeout(() => setCopiedIpId(null), 2000);
    } catch {
      const el = document.createElement("textarea");
      el.value = ip;
      document.body.appendChild(el);
      el.select();
      document.execCommand("copy");
      document.body.removeChild(el);
      setCopiedIpId(targetId);
      if (showToast) showToast(`IP ${ip} copied to clipboard.`);
      setTimeout(() => setCopiedIpId(null), 2000);
    }
  }

  function openRevokeConfirm(sessionId, browserName) {
    setConfirmModal({
      isOpen: true,
      type: "single_session",
      targetId: sessionId,
      targetName: browserName
    });
  }

  function openRevokeOthersConfirm() {
    setConfirmModal({
      isOpen: true,
      type: "all_others",
      targetId: null,
      targetName: ""
    });
  }

  function openRemoveDeviceConfirm(deviceId, deviceName) {
    setConfirmModal({
      isOpen: true,
      type: "remove_device",
      targetId: deviceId,
      targetName: deviceName
    });
  }

  function closeConfirmModal() {
    if (actionBusy) return;
    setConfirmModal({ isOpen: false, type: "", targetId: null, targetName: "" });
  }

  async function handleToggleDeviceTrust(deviceId, currentTrusted) {
    setActionBusy(true);
    setFeedback({ type: "", message: "" });
    const token = getToken();
    try {
      const res = await fetch(`/api/user/devices/${deviceId}/trust`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        },
        body: JSON.stringify({ isTrusted: !currentTrusted })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        const msg = !currentTrusted ? "Device marked as Trusted." : "Device trust status removed.";
        setFeedback({ type: "success", message: msg });
        if (showToast) showToast(msg);
        await fetchDevices();
      } else {
        setFeedback({ type: "error", message: data.message || "Failed to update device trust." });
      }
    } catch {
      setFeedback({ type: "error", message: "Network error updating device trust." });
    } finally {
      setActionBusy(false);
    }
  }

  async function handleExecuteConfirm() {
    setActionBusy(true);
    setFeedback({ type: "", message: "" });
    const token = getToken();

    try {
      if (confirmModal.type === "single_session") {
        const res = await fetch(`/api/user/sessions/${confirmModal.targetId}`, {
          method: "DELETE",
          headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) }
        });
        const data = await res.json();
        if (res.ok && data.success) {
          const msg = data.message || "Session revoked successfully.";
          setFeedback({ type: "success", message: msg });
          if (showToast) showToast(msg);
          await fetchSessions();
        } else {
          setFeedback({ type: "error", message: data.message || "Failed to revoke session." });
        }
      } else if (confirmModal.type === "all_others") {
        const res = await fetch("/api/user/sessions/revoke-others", {
          method: "POST",
          headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) }
        });
        const data = await res.json();
        if (res.ok && data.success) {
          const msg = data.message || "Logged out from all other sessions.";
          setFeedback({ type: "success", message: msg });
          if (showToast) showToast(msg);
          await fetchSessions();
        } else {
          setFeedback({ type: "error", message: data.message || "Failed to revoke other sessions." });
        }
      } else if (confirmModal.type === "remove_device") {
        const res = await fetch(`/api/user/devices/${confirmModal.targetId}`, {
          method: "DELETE",
          headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) }
        });
        const data = await res.json();
        if (res.ok && data.success) {
          const msg = data.message || "Device unregistered successfully.";
          setFeedback({ type: "success", message: msg });
          if (showToast) showToast(msg);
          await fetchDevices();
          await fetchSessions();
        } else {
          setFeedback({ type: "error", message: data.message || "Failed to remove device." });
        }
      }
    } catch {
      setFeedback({ type: "error", message: "Network error while processing request." });
    } finally {
      setActionBusy(false);
      setConfirmModal({ isOpen: false, type: "", targetId: null, targetName: "" });
    }
  }

  const isMobileDevice = (browser) => {
    if (!browser) return false;
    const b = browser.toLowerCase();
    return b.includes("mobile") || b.includes("android") || b.includes("iphone") || b.includes("ipad");
  };

  const otherSessionsCount = sessions.filter((s) => !s.isCurrent).length;

  return (
    <div className="sv-tab-pane sv-settings-pane">
      {/* Header */}
      <div className="sv-pane-header">
        <div className="sv-profile-header-title-row">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", width: "100%", flexWrap: "wrap", gap: 14 }}>
            <div>
              <h2 className="sv-profile-pane-title">Sessions & Devices</h2>
              <p className="sv-profile-pane-subtitle">
                Review and manage authenticated browser sessions and registered devices across all sign-ins.
              </p>
            </div>
            {subTab === "sessions" && otherSessionsCount > 0 && (
              <button
                type="button"
                className="sv-btn-danger"
                onClick={openRevokeOthersConfirm}
                disabled={loading || actionBusy}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 8,
                  padding: "9px 16px",
                  borderRadius: 10,
                  fontSize: "13.5px",
                  fontWeight: 700,
                  cursor: "pointer"
                }}
              >
                <LogOut size={15} />
                <span>Logout Other Sessions ({otherSessionsCount})</span>
              </button>
            )}
          </div>
        </div>

        {/* Sub-tab Navigation */}
        <div style={{ display: "flex", gap: 10, marginTop: 16 }}>
          <button
            type="button"
            className={`sv-filter-pill ${subTab === "sessions" ? "active" : ""}`}
            onClick={() => setSubTab("sessions")}
            style={{
              padding: "7px 16px",
              borderRadius: 8,
              border: subTab === "sessions" ? "2px solid #166534" : "1px solid var(--sv-border)",
              background: subTab === "sessions" ? "var(--sv-card-bg)" : "transparent",
              color: "var(--sv-text-primary)",
              fontWeight: 600,
              fontSize: "13.5px",
              cursor: "pointer",
              display: "inline-flex",
              alignItems: "center",
              gap: 8
            }}
          >
            <Laptop size={15} />
            <span>Active Sessions ({sessions.length})</span>
          </button>
          <button
            type="button"
            className={`sv-filter-pill ${subTab === "devices" ? "active" : ""}`}
            onClick={() => {
              setSubTab("devices");
              fetchDevices();
            }}
            style={{
              padding: "7px 16px",
              borderRadius: 8,
              border: subTab === "devices" ? "2px solid #166534" : "1px solid var(--sv-border)",
              background: subTab === "devices" ? "var(--sv-card-bg)" : "transparent",
              color: "var(--sv-text-primary)",
              fontWeight: 600,
              fontSize: "13.5px",
              cursor: "pointer",
              display: "inline-flex",
              alignItems: "center",
              gap: 8
            }}
          >
            <Smartphone size={15} />
            <span>Registered Devices ({devices.length})</span>
          </button>
        </div>
      </div>

      {feedback.message && (
        <div className={`sv-profile-alert sv-profile-alert-${feedback.type}`}>
          {feedback.type === "success" ? <CheckCircle size={18} /> : <AlertTriangle size={18} />}
          <span>{feedback.message}</span>
        </div>
      )}

      {/* Sessions Sub-Tab */}
      {subTab === "sessions" && (
        <>
          {loading ? (
            <div style={{ textAlign: "center", padding: "48px 0", color: "var(--sv-text-secondary)" }}>
              <RefreshCw size={26} className="sv-spin" style={{ marginBottom: 12, color: "var(--sv-accent)" }} />
              <p style={{ margin: 0, fontSize: "14px" }}>Loading authenticated sessions...</p>
            </div>
          ) : sessions.length === 0 ? (
            <div className="sv-profile-card" style={{ textAlign: "center", padding: "40px 20px" }}>
              <Laptop size={36} style={{ color: "var(--sv-text-muted)", marginBottom: 12 }} />
              <h3 style={{ margin: "0 0 8px 0" }}>No Active Sessions Found</h3>
              <p style={{ color: "var(--sv-text-secondary)", margin: 0, fontSize: "14px" }}>
                No active authenticated sessions were detected for your account.
              </p>
            </div>
          ) : (
            <div className="sv-sessions-list">
              {sessions.map((sess) => {
                const ipInfo = formatIpAddress(sess.ipAddress);
                const isMobile = isMobileDevice(sess.browser);

                return (
                  <div
                    key={sess.sessionId}
                    className={`sv-session-card ${sess.isCurrent ? "current" : ""}`}
                  >
                    <div className="sv-session-card-main">
                      {/* Browser/Device Icon */}
                      <div className={`sv-session-avatar ${sess.isCurrent ? "current" : ""}`}>
                        {isMobile ? <Smartphone size={20} /> : <Monitor size={20} />}
                      </div>

                      {/* Information Hierarchy */}
                      <div className="sv-session-info">
                        {/* Row 1: Browser name + CURRENT SESSION badge */}
                        <div className="sv-session-row-title">
                          <h4 className="sv-session-browser-name">{sess.browser || "Web Browser"}</h4>
                          {sess.isCurrent && (
                            <span className="sv-session-current-badge">
                              <span className="sv-session-badge-dot" />
                              Current Session
                            </span>
                          )}
                        </div>

                        {/* Row 2: Location, IP address, Last active status */}
                        <div className="sv-session-row-meta">
                          <span className="sv-session-meta-item" title="Location">
                            <MapPin size={13} className="sv-meta-icon" />
                            <span>{sess.location || "Location unavailable"}</span>
                          </span>

                          <span className="sv-session-meta-divider">•</span>

                          <span className="sv-session-meta-item" title="IP Address">
                            <Network size={13} className="sv-meta-icon" />
                            <span>{ipInfo.display}</span>
                            {ipInfo.copyableIp && (
                              <button
                                type="button"
                                className="sv-session-copy-ip-btn"
                                onClick={() => handleCopyIp(sess.sessionId, ipInfo.copyableIp)}
                                title="Copy IP address"
                                aria-label="Copy IP address"
                              >
                                {copiedIpId === sess.sessionId ? (
                                  <Check size={11} className="sv-copy-success" />
                                ) : (
                                  <Copy size={11} />
                                )}
                              </button>
                            )}
                          </span>

                          <span className="sv-session-meta-divider">•</span>

                          <span className="sv-session-meta-item" title="Last Active">
                            <Activity size={13} className="sv-meta-icon" />
                            <span>{sess.lastActiveAt}</span>
                          </span>
                        </div>

                        {/* Row 3: Login Date/Time */}
                        <div className="sv-session-row-footer">
                          <Calendar size={12} className="sv-footer-icon" />
                          <span>Signed in on {sess.createdAt}</span>
                        </div>
                      </div>
                    </div>

                    {/* Revoke Action */}
                    {!sess.isCurrent && (
                      <div className="sv-session-card-actions">
                        <button
                          type="button"
                          className="sv-btn-revoke-session"
                          onClick={() => openRevokeConfirm(sess.sessionId, sess.browser)}
                          disabled={actionBusy}
                          title="Revoke this session"
                        >
                          <LogOut size={13} />
                          <span>Revoke</span>
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}

      {/* Devices Sub-Tab */}
      {subTab === "devices" && (
        <>
          {devicesLoading ? (
            <div style={{ textAlign: "center", padding: "48px 0", color: "var(--sv-text-secondary)" }}>
              <RefreshCw size={26} className="sv-spin" style={{ marginBottom: 12, color: "var(--sv-accent)" }} />
              <p style={{ margin: 0, fontSize: "14px" }}>Loading registered devices...</p>
            </div>
          ) : devices.length === 0 ? (
            <div className="sv-profile-card" style={{ textAlign: "center", padding: "40px 20px" }}>
              <Smartphone size={36} style={{ color: "var(--sv-text-muted)", marginBottom: 12 }} />
              <h3 style={{ margin: "0 0 8px 0" }}>No Registered Devices</h3>
              <p style={{ color: "var(--sv-text-secondary)", margin: 0, fontSize: "14px" }}>
                No registered device profiles found for your account. Sign in from a browser to register a device.
              </p>
            </div>
          ) : (
            <div className="sv-sessions-list">
              {devices.map((dev) => {
                const ipInfo = formatIpAddress(dev.ipAddress);
                const isMobile = dev.deviceType === "Mobile" || isMobileDevice(dev.deviceOs);

                return (
                  <div key={dev.deviceId} className="sv-session-card">
                    <div className="sv-session-card-main">
                      <div className="sv-session-avatar">
                        {isMobile ? <Smartphone size={20} /> : <Monitor size={20} />}
                      </div>

                      <div className="sv-session-info">
                        {/* Device Name and Trust Badge */}
                        <div className="sv-session-row-title">
                          <h4 className="sv-session-browser-name">{dev.deviceName || "Registered Device"}</h4>
                          {dev.isTrusted ? (
                            <span
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: 4,
                                padding: "2px 8px",
                                borderRadius: 6,
                                fontSize: "11.5px",
                                fontWeight: 700,
                                background: "rgba(22, 163, 74, 0.15)",
                                color: "#166534"
                              }}
                            >
                              <ShieldCheck size={12} />
                              Trusted Device
                            </span>
                          ) : (
                            <span
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: 4,
                                padding: "2px 8px",
                                borderRadius: 6,
                                fontSize: "11.5px",
                                fontWeight: 600,
                                background: "var(--sv-surface)",
                                color: "var(--sv-text-secondary)"
                              }}
                            >
                              <Shield size={12} />
                              Recognized
                            </span>
                          )}
                        </div>

                        {/* Metadata: OS, IP, Last Seen */}
                        <div className="sv-session-row-meta">
                          <span className="sv-session-meta-item" title="Operating System">
                            <span>{dev.deviceOs || "OS"} ({dev.deviceType || "Desktop"})</span>
                          </span>

                          <span className="sv-session-meta-divider">•</span>

                          <span className="sv-session-meta-item" title="IP Address">
                            <Network size={13} className="sv-meta-icon" />
                            <span>{ipInfo.display}</span>
                          </span>

                          <span className="sv-session-meta-divider">•</span>

                          <span className="sv-session-meta-item" title="Last Seen">
                            <Activity size={13} className="sv-meta-icon" />
                            <span>Last seen: {dev.lastSeen}</span>
                          </span>
                        </div>

                        {/* First seen footer */}
                        <div className="sv-session-row-footer">
                          <Calendar size={12} className="sv-footer-icon" />
                          <span>First registered on {dev.firstSeen}</span>
                        </div>
                      </div>
                    </div>

                    {/* Actions: Trust toggle and Remove */}
                    <div className="sv-session-card-actions" style={{ display: "flex", gap: 8, alignItems: "center" }}>
                      <button
                        type="button"
                        onClick={() => handleToggleDeviceTrust(dev.deviceId, dev.isTrusted)}
                        disabled={actionBusy}
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 6,
                          padding: "6px 12px",
                          borderRadius: 8,
                          fontSize: "12.5px",
                          fontWeight: 600,
                          cursor: "pointer",
                          border: "1px solid var(--sv-border)",
                          background: dev.isTrusted ? "transparent" : "rgba(22, 163, 74, 0.1)",
                          color: dev.isTrusted ? "var(--sv-text-secondary)" : "#166534"
                        }}
                        title={dev.isTrusted ? "Revoke trusted status" : "Mark as trusted device"}
                      >
                        {dev.isTrusted ? <Shield size={13} /> : <ShieldCheck size={13} />}
                        <span>{dev.isTrusted ? "Untrust" : "Trust Device"}</span>
                      </button>

                      <button
                        type="button"
                        className="sv-btn-revoke-session"
                        onClick={() => openRemoveDeviceConfirm(dev.deviceId, dev.deviceName)}
                        disabled={actionBusy}
                        title="Remove/Unregister device"
                      >
                        <Trash2 size={13} />
                        <span>Remove</span>
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}

      {/* Confirmation Modal */}
      {confirmModal.isOpen && (
        <div className="sv-modal-overlay" role="dialog" aria-modal="true">
          <div className="sv-modal-card" style={{ maxWidth: 440 }}>
            <div className="sv-modal-header">
              <h3 style={{ display: "flex", alignItems: "center", gap: 8, margin: 0, fontSize: "18px" }}>
                <AlertTriangle size={20} className="sv-text-warning" />
                {confirmModal.type === "all_others"
                  ? "Logout Other Sessions"
                  : confirmModal.type === "remove_device"
                  ? "Remove Device"
                  : "Revoke Session"}
              </h3>
              <button className="sv-modal-close" onClick={closeConfirmModal} disabled={actionBusy}>
                <X size={18} />
              </button>
            </div>
            <div style={{ padding: "16px 0", fontSize: "14px", lineHeight: "1.6", color: "var(--sv-text-secondary)" }}>
              {confirmModal.type === "all_others" ? (
                <p style={{ margin: 0 }}>
                  Are you sure you want to log out of all other active sessions ({otherSessionsCount})?
                  Your current session will remain logged in.
                </p>
              ) : confirmModal.type === "remove_device" ? (
                <p style={{ margin: 0 }}>
                  Are you sure you want to remove <strong>{confirmModal.targetName || "this device"}</strong> from your registered devices?
                  Existing sessions will remain safe, but the device will need to be re-authenticated next time.
                </p>
              ) : (
                <p style={{ margin: 0 }}>
                  Are you sure you want to revoke the session on <strong>{confirmModal.targetName || "this browser"}</strong>?
                  That device will immediately lose access and be required to log in again.
                </p>
              )}
            </div>
            <div className="sv-modal-actions" style={{ display: "flex", justifyContent: "flex-end", gap: 10 }}>
              <button
                type="button"
                className="sv-btn-secondary"
                onClick={closeConfirmModal}
                disabled={actionBusy}
                style={{ padding: "8px 16px", borderRadius: 8, cursor: "pointer" }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="sv-btn-danger"
                onClick={handleExecuteConfirm}
                disabled={actionBusy}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 6,
                  padding: "8px 16px",
                  borderRadius: 8,
                  fontWeight: 700,
                  cursor: "pointer"
                }}
              >
                {actionBusy ? (
                  <>
                    <RefreshCw size={15} className="sv-spin" />
                    <span>Processing...</span>
                  </>
                ) : (
                  <span>
                    {confirmModal.type === "remove_device" ? "Confirm Removal" : "Confirm Revocation"}
                  </span>
                )}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
