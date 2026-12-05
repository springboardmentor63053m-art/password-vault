import { useState, useEffect } from "react";
import RecoveryKeyModal from "./RecoveryKeyModal";
import {
  ShieldCheck,
  ShieldAlert,
  Smartphone,
  KeyRound,
  Check,
  Copy,
  Download,
  AlertTriangle,
  RefreshCw,
  Lock,
  X,
  Eye,
  EyeOff,
  ArrowRight
} from "lucide-react";

export default function SecurityAuthenticationSettings({ theme, showToast, currentUser }) {
  const isDark = theme === "dark";

  const getToken = () => localStorage.getItem("sv_token") || localStorage.getItem("token") || "";

  // MFA Status state
  const [loading, setLoading] = useState(true);
  const [mfaEnabled, setMfaEnabled] = useState(false);
  const [remainingCodes, setRemainingCodes] = useState(0);

  // Modals state
  const [showSetupModal, setShowSetupModal] = useState(false);
  const [setupStep, setSetupStep] = useState(1); // 1: Password, 2: Scan & Code, 3: Recovery Codes
  const [setupPassword, setSetupPassword] = useState("");
  const [showSetupPassword, setShowSetupPassword] = useState(false);
  const [setupSecret, setSetupSecret] = useState("");
  const [setupQrCode, setSetupQrCode] = useState("");
  const [setupCode, setSetupCode] = useState("");
  const [generatedCodes, setGeneratedCodes] = useState([]);
  const [setupBusy, setSetupBusy] = useState(false);
  const [setupError, setSetupError] = useState("");
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);

  // Disable modal state
  const [showDisableModal, setShowDisableModal] = useState(false);
  const [disablePassword, setDisablePassword] = useState("");
  const [showDisablePassword, setShowDisablePassword] = useState(false);
  const [disableCode, setDisableCode] = useState("");
  const [disableIsRecovery, setDisableIsRecovery] = useState(false);
  const [disableBusy, setDisableBusy] = useState(false);
  const [disableError, setDisableError] = useState("");

  // Regenerate codes modal state
  const [showRegenModal, setShowRegenModal] = useState(false);
  const [regenPassword, setRegenPassword] = useState("");
  const [showRegenPassword, setShowRegenPassword] = useState(false);
  const [regenCode, setRegenCode] = useState("");
  const [regenBusy, setRegenBusy] = useState(false);
  const [regenError, setRegenError] = useState("");
  const [newRegenCodes, setNewRegenCodes] = useState([]);

  // Account Recovery Key state
  const [recoveryKeyStatus, setRecoveryKeyStatus] = useState(null);
  const [showRecoveryKeyPromptModal, setShowRecoveryKeyPromptModal] = useState(false);
  const [showRecoveryKeyResultModal, setShowRecoveryKeyResultModal] = useState(false);
  const [recoveryKeyPassword, setRecoveryKeyPassword] = useState("");
  const [showRecoveryKeyPassword, setShowRecoveryKeyPassword] = useState(false);
  const [recoveryKeyBusy, setRecoveryKeyBusy] = useState(false);
  const [recoveryKeyError, setRecoveryKeyError] = useState("");
  const [generatedRecoveryKey, setGeneratedRecoveryKey] = useState("");

  // Fetch MFA status
  const fetchMfaStatus = async () => {
    try {
      setLoading(true);
      const token = getToken();
      const res = await fetch("/api/user/mfa/status", {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setMfaEnabled(data.mfaEnabled || false);
        setRemainingCodes(data.remainingRecoveryCodes || 0);
      }
    } catch {
      if (showToast) showToast("Failed to load 2FA status.", "error");
    } finally {
      setLoading(false);
    }
  };

  // Fetch Account Recovery Key status
  const fetchRecoveryKeyStatus = async () => {
    try {
      const token = getToken();
      const res = await fetch("/api/user/recovery-key/status", {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setRecoveryKeyStatus(data);
      }
    } catch {
      if (showToast) showToast("Failed to load recovery key status.", "error");
    }
  };

  useEffect(() => {
    fetchMfaStatus();
    fetchRecoveryKeyStatus();
  }, []);

  const handleGenerateRecoveryKeySubmit = async (e) => {
    if (e) e.preventDefault();
    if (!recoveryKeyPassword) {
      setRecoveryKeyError("Current password is required.");
      return;
    }

    setRecoveryKeyBusy(true);
    setRecoveryKeyError("");
    try {
      const token = getToken();
      const res = await fetch("/api/user/recovery-key/generate", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ currentPassword: recoveryKeyPassword })
      });

      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error((data && data.message) || "Failed to generate Recovery Key.");
      }

      setGeneratedRecoveryKey(data.recoveryKey || "");
      setShowRecoveryKeyPromptModal(false);
      setShowRecoveryKeyResultModal(true);
      fetchRecoveryKeyStatus();
      if (showToast) showToast("Account Recovery Key generated successfully.", "success");
    } catch (err) {
      setRecoveryKeyError(err.message || "Failed to generate Recovery Key.");
    } finally {
      setRecoveryKeyBusy(false);
    }
  };

  // Handlers for Setup Flow
  const handleStartSetup = () => {
    setSetupStep(1);
    setSetupPassword("");
    setSetupSecret("");
    setSetupQrCode("");
    setSetupCode("");
    setGeneratedCodes([]);
    setSetupError("");
    setCopiedKey(false);
    setCopiedCodes(false);
    setShowSetupModal(true);
  };

  const handleVerifyPasswordForSetup = async (e) => {
    if (e) e.preventDefault();
    if (!setupPassword) {
      setSetupError("Current password is required.");
      return;
    }
    setSetupBusy(true);
    setSetupError("");
    try {
      const token = getToken();
      const res = await fetch("/api/user/mfa/setup", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ currentPassword: setupPassword })
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error((data && data.message) || "Failed to generate 2FA credentials.");
      }
      setSetupSecret(data.secret);
      setSetupQrCode(data.qrCode);
      setSetupStep(2);
    } catch (err) {
      setSetupError(err.message || "Failed to initialize setup.");
    } finally {
      setSetupBusy(false);
    }
  };

  const handleConfirmEnableMfa = async (e) => {
    if (e) e.preventDefault();
    const cleanCode = setupCode.trim().replace(/\D/g, "");
    if (cleanCode.length !== 6) {
      setSetupError("Please enter the 6-digit code shown in your authenticator app.");
      return;
    }
    setSetupBusy(true);
    setSetupError("");
    try {
      const token = getToken();
      const res = await fetch("/api/user/mfa/enable", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          currentPassword: setupPassword,
          secret: setupSecret,
          code: cleanCode
        })
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error((data && data.message) || "Invalid authenticator code. Check your device time and try again.");
      }
      setGeneratedCodes(data.recoveryCodes || []);
      setSetupStep(3);
      setMfaEnabled(true);
      setRemainingCodes((data.recoveryCodes || []).length);
      if (showToast) showToast("Two-Factor Authentication enabled successfully!", "success");
    } catch (err) {
      setSetupError(err.message || "Verification failed.");
    } finally {
      setSetupBusy(false);
    }
  };

  // Handlers for Disable Flow
  const handleOpenDisable = () => {
    setDisablePassword("");
    setDisableCode("");
    setDisableIsRecovery(false);
    setDisableError("");
    setShowDisableModal(true);
  };

  const handleConfirmDisable = async (e) => {
    if (e) e.preventDefault();
    if (!disablePassword) {
      setDisableError("Current password is required.");
      return;
    }
    if (!disableCode.trim()) {
      setDisableError("Verification code is required.");
      return;
    }
    setDisableBusy(true);
    setDisableError("");
    try {
      const token = getToken();
      const res = await fetch("/api/user/mfa/disable", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          currentPassword: disablePassword,
          code: disableCode.trim(),
          isRecoveryCode: disableIsRecovery
        })
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error((data && data.message) || "Failed to disable 2FA.");
      }
      setMfaEnabled(false);
      setRemainingCodes(0);
      setShowDisableModal(false);
      if (showToast) showToast("Two-Factor Authentication has been disabled.", "info");
    } catch (err) {
      setDisableError(err.message || "Error disabling 2FA.");
    } finally {
      setDisableBusy(false);
    }
  };

  // Handlers for Regenerate Codes Flow
  const handleOpenRegen = () => {
    setRegenPassword("");
    setRegenCode("");
    setRegenError("");
    setNewRegenCodes([]);
    setShowRegenModal(true);
  };

  const handleConfirmRegen = async (e) => {
    if (e) e.preventDefault();
    if (!regenPassword) {
      setRegenError("Current password is required.");
      return;
    }
    if (!regenCode.trim() || regenCode.trim().length !== 6) {
      setRegenError("Valid 6-digit authenticator code is required.");
      return;
    }
    setRegenBusy(true);
    setRegenError("");
    try {
      const token = getToken();
      const res = await fetch("/api/user/mfa/recovery-codes/regenerate", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          currentPassword: regenPassword,
          code: regenCode.trim()
        })
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error((data && data.message) || "Failed to regenerate recovery codes.");
      }
      setNewRegenCodes(data.recoveryCodes || []);
      setRemainingCodes((data.recoveryCodes || []).length);
      if (showToast) showToast("New emergency recovery codes generated.", "success");
    } catch (err) {
      setRegenError(err.message || "Error regenerating codes.");
    } finally {
      setRegenBusy(false);
    }
  };

  const copyToClipboard = (text, type = "key") => {
    navigator.clipboard.writeText(text);
    if (type === "key") {
      setCopiedKey(true);
      setTimeout(() => setCopiedKey(false), 2000);
    } else {
      setCopiedCodes(true);
      setTimeout(() => setCopiedCodes(false), 2000);
    }
  };

  const downloadCodesAsFile = (codes) => {
    const content = `SECUREVAULT TWO-FACTOR AUTHENTICATION RECOVERY CODES
Generated: ${new Date().toLocaleString()}
Account: Personal Vault

IMPORTANT: Each code can only be used once. Store these offline in a secure place.

${codes.map((c, i) => `${i + 1}. ${c}`).join("\n")}
`;
    const element = document.createElement("a");
    const file = new Blob([content], { type: "text/plain" });
    element.href = URL.createObjectURL(file);
    element.download = "securevault-recovery-codes.txt";
    document.body.appendChild(element);
    element.click();
    document.body.removeChild(element);
  };

  return (
    <div className="sv-tab-pane sv-edit-profile-pane">
      {/* Header */}
      <div className="sv-pane-header sv-profile-header">
        <div className="sv-profile-header-title-row">
          <h2 className="sv-profile-pane-title">
            <span className="sv-title-black">Security & </span>
            <span className="sv-title-green">Authentication</span>
          </h2>
          <p className="sv-profile-pane-subtitle">
            Configure multi-factor authentication, TOTP mobile authenticators, and emergency recovery codes.
          </p>
        </div>
      </div>

      {loading ? (
        <div style={{ padding: "40px 0", textAlign: "center" }}>
          <RefreshCw size={28} className="sv-spin" style={{ color: isDark ? "#A3D62E" : "#166534" }} />
          <p style={{ marginTop: "12px", color: isDark ? "#FFFFFF" : "#000000", fontWeight: "600" }}>Loading security configuration...</p>
        </div>
      ) : (
        <div className="sv-profile-grid">
          {/* Card 1: Two-Factor Authentication Status */}
          <div className="sv-profile-card">
            <div className="sv-profile-card-header">
              <div
                className="sv-profile-card-icon-wrap"
                style={{
                  background: isDark ? "rgba(163, 214, 46, 0.10)" : "rgba(22, 163, 74, 0.12)",
                  borderColor: isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"
                }}
              >
                <Smartphone size={22} style={{ color: isDark ? "#A3D62E" : "#15803d" }} />
              </div>
              <div>
                <h3 className="sv-profile-card-title">Two-Factor Authentication (2FA)</h3>
                <p className="sv-profile-card-desc">
                  Protect your vault with mandatory 6-digit TOTP verification on every login.
                </p>
              </div>
            </div>

            <div style={{ marginTop: "16px", display: "flex", flexDirection: "column", gap: "16px" }}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  padding: "16px",
                  borderRadius: "10px",
                  background: isDark ? "#202020" : "#f8fafc",
                  border: `1.5px solid ${isDark ? "#333333" : "#e2e8f0"}`
                }}
              >
                <div>
                  <div style={{ fontSize: "14px", fontWeight: "700", color: isDark ? "#FFFFFF" : "#0f172a", marginBottom: "4px" }}>
                    Status
                  </div>
                  <div style={{ fontSize: "13px", color: isDark ? "#A3A3A3" : "#64748b" }}>
                    {mfaEnabled
                      ? "Two-step verification is active on your account."
                      : "Account is only protected by your master password."}
                  </div>
                </div>
                <div>
                  <span
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "6px",
                      padding: "5px 12px",
                      borderRadius: "999px",
                      fontSize: "12.5px",
                      fontWeight: "800",
                      background: mfaEnabled
                        ? (isDark ? "rgba(163, 214, 46, 0.10)" : "#dcfce7")
                        : (isDark ? "rgba(255, 255, 255, 0.1)" : "#f1f5f9"),
                      color: mfaEnabled
                        ? (isDark ? "#A3D62E" : "#15803d")
                        : (isDark ? "#A3A3A3" : "#64748b"),
                      border: `1px solid ${mfaEnabled ? (isDark ? "rgba(163, 214, 46, 0.28)" : "#86efac") : (isDark ? "#444444" : "#cbd5e1")}`
                    }}
                  >
                    {mfaEnabled && <Check size={14} />}
                    {mfaEnabled ? "ENABLED" : "DISABLED"}
                  </span>
                </div>
              </div>

              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  padding: "16px",
                  borderRadius: "10px",
                  background: isDark ? "#202020" : "#f8fafc",
                  border: `1.5px solid ${isDark ? "#333333" : "#e2e8f0"}`
                }}
              >
                <div>
                  <div style={{ fontSize: "14px", fontWeight: "700", color: isDark ? "#FFFFFF" : "#0f172a", marginBottom: "4px" }}>
                    Authenticator App
                  </div>
                  <div style={{ fontSize: "13px", color: isDark ? "#A3A3A3" : "#64748b" }}>
                    {mfaEnabled
                      ? "Connected (Google Authenticator, Microsoft Authenticator, 1Password)"
                      : "No authenticator app paired yet."}
                  </div>
                </div>
                <div style={{ fontSize: "13px", fontWeight: "700", color: isDark ? "#A3D62E" : "#15803d" }}>
                  {mfaEnabled ? "Configured" : "Not Set"}
                </div>
              </div>

              <div style={{ marginTop: "8px" }}>
                {!mfaEnabled ? (
                  <button
                    type="button"
                    onClick={handleStartSetup}
                    className="sv-btn-save-profile"
                    style={{
                      background: isDark ? "#A3D62E" : "#166534",
                      color: isDark ? "#000000" : "#ffffff",
                      border: `1px solid ${isDark ? "#A3D62E" : "#166534"}`,
                      fontWeight: "800",
                      padding: "10px 20px"
                    }}
                  >
                    <ShieldCheck size={16} />
                    <span>Enable Two-Factor Authentication</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={handleOpenDisable}
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "8px",
                      padding: "10px 18px",
                      borderRadius: "8px",
                      background: "transparent",
                      color: "#ef4444",
                      border: "1.5px solid #ef4444",
                      fontSize: "13.5px",
                      fontWeight: "700",
                      cursor: "pointer"
                    }}
                  >
                    <X size={16} />
                    <span>Disable Two-Factor Authentication</span>
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Card 2: Emergency Recovery Codes */}
          <div className="sv-profile-card">
            <div className="sv-profile-card-header">
              <div
                className="sv-profile-card-icon-wrap"
                style={{
                  background: isDark ? "rgba(163, 214, 46, 0.10)" : "rgba(22, 163, 74, 0.12)",
                  borderColor: isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"
                }}
              >
                <KeyRound size={22} style={{ color: isDark ? "#A3D62E" : "#15803d" }} />
              </div>
              <div>
                <h3 className="sv-profile-card-title">Emergency Recovery Codes</h3>
                <p className="sv-profile-card-desc">
                  One-time backup codes allow emergency account access if you lose your mobile device.
                </p>
              </div>
            </div>

            <div style={{ marginTop: "16px", display: "flex", flexDirection: "column", gap: "16px" }}>
              <div
                style={{
                  padding: "16px",
                  borderRadius: "10px",
                  background: isDark ? "#202020" : "#f8fafc",
                  border: `1.5px solid ${isDark ? "#333333" : "#e2e8f0"}`
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "8px" }}>
                  <span style={{ fontSize: "14px", fontWeight: "700", color: isDark ? "#FFFFFF" : "#0f172a" }}>
                    Available Recovery Codes
                  </span>
                  <span
                    style={{
                      padding: "3px 10px",
                      borderRadius: "6px",
                      fontSize: "13px",
                      fontWeight: "800",
                      background: mfaEnabled ? (isDark ? "rgba(163, 214, 46, 0.10)" : "#dcfce7") : (isDark ? "#333333" : "#f1f5f9"),
                      color: mfaEnabled ? (isDark ? "#A3D62E" : "#15803d") : (isDark ? "#A3A3A3" : "#64748b"),
                      border: `1px solid ${mfaEnabled ? (isDark ? "rgba(163, 214, 46, 0.28)" : "#86efac") : (isDark ? "#444444" : "#cbd5e1")}`
                    }}
                  >
                    {mfaEnabled ? `${remainingCodes} of 8 remaining` : "None"}
                  </span>
                </div>
                <p style={{ margin: 0, fontSize: "13px", color: isDark ? "#A3A3A3" : "#64748b", lineHeight: 1.5 }}>
                  {mfaEnabled
                    ? remainingCodes > 2
                      ? "Each code can only be used once. If you run low, regenerate a fresh batch."
                      : "Warning: You are running low on recovery codes. Please regenerate new codes now."
                    : "Recovery codes are automatically generated once you enable Two-Factor Authentication."}
                </p>
              </div>

              {mfaEnabled && (
                <div style={{ display: "flex", gap: "12px", marginTop: "4px" }}>
                  <button
                    type="button"
                    onClick={handleOpenRegen}
                    className="sv-btn-save-profile"
                    style={{
                      background: isDark ? "#A3D62E" : "#166534",
                      color: isDark ? "#000000" : "#ffffff",
                      border: `1px solid ${isDark ? "#A3D62E" : "#166534"}`,
                      fontWeight: "800",
                      padding: "9px 18px"
                    }}
                  >
                    <RefreshCw size={15} />
                    <span>Regenerate Recovery Codes</span>
                  </button>
                </div>
              )}
            </div>
          </div>

          {/* Card 3: Account Recovery Key */}
          <div className="sv-profile-card">
            <div className="sv-profile-card-header">
              <div
                className="sv-profile-card-icon-wrap"
                style={{
                  background: isDark ? "rgba(163, 214, 46, 0.10)" : "rgba(22, 163, 74, 0.12)",
                  borderColor: isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"
                }}
              >
                <KeyRound size={22} style={{ color: isDark ? "#A3D62E" : "#15803d" }} />
              </div>
              <div>
                <h3 className="sv-profile-card-title">Account Recovery Key</h3>
                <p className="sv-profile-card-desc">
                  Unique master key used to reset your login password if forgotten, without losing encrypted vault items.
                </p>
              </div>
            </div>

            <div style={{ marginTop: "16px", display: "flex", flexDirection: "column", gap: "16px" }}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  padding: "16px",
                  borderRadius: "10px",
                  background: isDark ? "#202020" : "#f8fafc",
                  border: `1.5px solid ${isDark ? "#333333" : "#e2e8f0"}`
                }}
              >
                <div>
                  <div style={{ fontSize: "14px", fontWeight: "700", color: isDark ? "#FFFFFF" : "#0f172a", marginBottom: "4px" }}>
                    Recovery Key Status
                  </div>
                  <div style={{ fontSize: "13px", color: isDark ? "#A3A3A3" : "#64748b" }}>
                    {recoveryKeyStatus?.hasRecoveryKey
                      ? "Cryptographic Recovery Key is configured and ready."
                      : recoveryKeyStatus?.isUsed
                      ? "Your Recovery Key has been used. No replacement can be generated."
                      : "No Account Recovery Key configured. Setup recommended."}
                  </div>
                </div>
                <div>
                  <span
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "6px",
                      padding: "5px 12px",
                      borderRadius: "999px",
                      fontSize: "12.5px",
                      fontWeight: "800",
                      background: recoveryKeyStatus?.hasRecoveryKey
                        ? (isDark ? "rgba(163, 214, 46, 0.10)" : "#dcfce7")
                        : (isDark ? "rgba(239, 68, 68, 0.15)" : "#fee2e2"),
                      color: recoveryKeyStatus?.hasRecoveryKey
                        ? (isDark ? "#A3D62E" : "#15803d")
                        : (isDark ? "#ef4444" : "#dc2626"),
                      border: `1px solid ${recoveryKeyStatus?.hasRecoveryKey ? (isDark ? "rgba(163, 214, 46, 0.28)" : "#86efac") : (isDark ? "#ef4444" : "#fca5a5")}`
                    }}
                  >
                    {recoveryKeyStatus?.hasRecoveryKey ? <Check size={14} /> : <AlertTriangle size={14} />}
                    {recoveryKeyStatus?.hasRecoveryKey ? "CONFIGURED" : recoveryKeyStatus?.isUsed ? "USED — NO REPLACEMENT" : "NOT SET"}
                  </span>
                </div>
              </div>

              <div style={{ marginTop: "4px" }}>
                {/* Only show Generate button if no key exists and key hasn't been used */}
                {!recoveryKeyStatus?.hasRecoveryKey && !recoveryKeyStatus?.isUsed && (
                <button
                  type="button"
                  onClick={() => {
                    setRecoveryKeyPassword("");
                    setRecoveryKeyError("");
                    setGeneratedRecoveryKey("");
                    setShowRecoveryKeyPromptModal(true);
                  }}
                  className="sv-btn-save-profile"
                  style={{
                    background: isDark ? "#A3D62E" : "#166534",
                    color: isDark ? "#000000" : "#ffffff",
                    border: `1px solid ${isDark ? "#A3D62E" : "#166534"}`,
                    fontWeight: "800",
                    padding: "9px 18px",
                    display: "inline-flex",
                    alignItems: "center",
                    gap: "8px"
                  }}
                >
                  <KeyRound size={15} />
                  <span>Generate Recovery Key</span>
                </button>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* =========================================================================
          MODAL 1: ENROLLMENT WIZARD (3 STEPS)
          ========================================================================= */}
      {showSetupModal && (
        <div className="sv-modal-overlay" onClick={() => !setupBusy && setShowSetupModal(false)}>
          <div
            className="sv-modal-card"
            onClick={(e) => e.stopPropagation()}
            style={{
              maxWidth: "520px",
              width: "95vw",
              border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"}`,
              borderRadius: "16px",
              padding: "24px"
            }}
          >
            {/* Header */}
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "18px" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                <div
                  style={{
                    width: "36px",
                    height: "36px",
                    borderRadius: "10px",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                    background: isDark ? "rgba(163, 214, 46, 0.10)" : "rgba(22, 163, 74, 0.12)",
                    color: isDark ? "#A3D62E" : "#15803d"
                  }}
                >
                  <ShieldCheck size={20} />
                </div>
                <div>
                  <h3 style={{ margin: 0, fontSize: "17px", fontWeight: "800", color: isDark ? "#FFFFFF" : "#0f172a" }}>
                    Enable Two-Factor Authentication
                  </h3>
                  <span style={{ fontSize: "12px", color: isDark ? "#A3A3A3" : "#64748b" }}>
                    Step {setupStep} of 3
                  </span>
                </div>
              </div>
              <button
                type="button"
                className="sv-modal-close"
                onClick={() => !setupBusy && setShowSetupModal(false)}
                disabled={setupBusy}
              >
                <X size={18} />
              </button>
            </div>

            {/* Error Message */}
            {setupError && (
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                  padding: "10px 14px",
                  borderRadius: "8px",
                  marginBottom: "16px",
                  background: isDark ? "rgba(239, 68, 68, 0.15)" : "#fee2e2",
                  border: "1px solid #ef4444",
                  color: isDark ? "#fca5a5" : "#b91c1c",
                  fontSize: "13px",
                  fontWeight: "600"
                }}
              >
                <AlertTriangle size={16} style={{ flexShrink: 0 }} />
                <span>{setupError}</span>
              </div>
            )}

            {/* STEP 1: Verify Password */}
            {setupStep === 1 && (
              <form onSubmit={handleVerifyPasswordForSetup}>
                <p style={{ fontSize: "13.5px", color: isDark ? "#FFFFFF" : "#334155", margin: "0 0 16px 0", lineHeight: 1.5 }}>
                  To protect your account security, enter your current master password before generating your authenticator pairing key.
                </p>

                <div className="sv-profile-field-group" style={{ marginBottom: "20px" }}>
                  <label className="sv-profile-label">Current Login Password</label>
                  <div className="sv-profile-input-wrap">
                    <input
                      type={showSetupPassword ? "text" : "password"}
                      className="sv-profile-input"
                      placeholder="Enter your current password"
                      value={setupPassword}
                      onChange={(e) => {
                        setSetupPassword(e.target.value);
                        setSetupError("");
                      }}
                      required
                      autoFocus
                      disabled={setupBusy}
                    />
                    <button
                      type="button"
                      className="sv-profile-pwd-toggle"
                      onClick={() => setShowSetupPassword(!showSetupPassword)}
                    >
                      {showSetupPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                </div>

                <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px" }}>
                  <button
                    type="button"
                    onClick={() => setShowSetupModal(false)}
                    style={{
                      padding: "9px 16px",
                      borderRadius: "8px",
                      border: `1px solid ${isDark ? "#333333" : "#cbd5e1"}`,
                      background: "transparent",
                      color: isDark ? "#FFFFFF" : "#0f172a",
                      cursor: "pointer"
                    }}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="sv-btn-save-profile"
                    disabled={setupBusy || !setupPassword}
                    style={{
                      background: isDark ? "#A3D62E" : "#166534",
                      color: isDark ? "#000000" : "#ffffff",
                      border: `1px solid ${isDark ? "#A3D62E" : "#166534"}`,
                      fontWeight: "800",
                      padding: "9px 18px"
                    }}
                  >
                    {setupBusy ? (
                      <>
                        <RefreshCw size={15} className="sv-spin" />
                        <span>Verifying...</span>
                      </>
                    ) : (
                      <>
                        <span>Continue to QR Code</span>
                        <ArrowRight size={15} />
                      </>
                    )}
                  </button>
                </div>
              </form>
            )}

            {/* STEP 2: Scan QR Code & Enter 6-digit OTP */}
            {setupStep === 2 && (
              <form onSubmit={handleConfirmEnableMfa}>
                <p style={{ fontSize: "13px", color: isDark ? "#FFFFFF" : "#334155", margin: "0 0 14px 0", lineHeight: 1.5 }}>
                  Scan the QR code below using <strong>Google Authenticator</strong>, <strong>Microsoft Authenticator</strong>, or any compatible TOTP app.
                </p>

                {/* QR Code Container */}
                <div style={{ textAlign: "center", marginBottom: "16px" }}>
                  <div
                    style={{
                      display: "inline-block",
                      padding: "12px",
                      background: "#ffffff",
                      borderRadius: "12px",
                      border: `1.5px solid ${isDark ? "rgba(163, 214, 46, 0.45)" : "#166534"}`
                    }}
                  >
                    {setupQrCode ? (
                      <img
                        src={setupQrCode}
                        alt="2FA QR Code"
                        style={{ width: "190px", height: "190px", display: "block" }}
                      />
                    ) : (
                      <div style={{ width: "190px", height: "190px", display: "flex", alignItems: "center", justifyContent: "center" }}>
                        <RefreshCw size={24} className="sv-spin" />
                      </div>
                    )}
                  </div>
                </div>

                {/* Manual Setup Key */}
                <div style={{ marginBottom: "16px" }}>
                  <label style={{ fontSize: "12px", fontWeight: "700", color: isDark ? "#A3A3A3" : "#64748b", display: "block", marginBottom: "4px" }}>
                    Manual Entry Key (if you cannot scan QR code)
                  </label>
                  <div style={{ display: "flex", gap: "8px" }}>
                    <input
                      type="text"
                      readOnly
                      value={setupSecret}
                      style={{
                        flex: 1,
                        padding: "8px 12px",
                        fontSize: "14px",
                        fontFamily: "ui-monospace, monospace",
                        fontWeight: "700",
                        letterSpacing: "1px",
                        borderRadius: "8px",
                        background: isDark ? "#202020" : "#f1f5f9",
                        border: `1px solid ${isDark ? "#333333" : "#cbd5e1"}`,
                        color: isDark ? "#A3D62E" : "#15803d"
                      }}
                    />
                    <button
                      type="button"
                      onClick={() => copyToClipboard(setupSecret, "key")}
                      style={{
                        padding: "8px 14px",
                        borderRadius: "8px",
                        background: isDark ? "#202020" : "#f1f5f9",
                        border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#cbd5e1"}`,
                        color: isDark ? "#A3D62E" : "#15803d",
                        fontWeight: "700",
                        fontSize: "12px",
                        cursor: "pointer",
                        display: "flex",
                        alignItems: "center",
                        gap: "5px"
                      }}
                    >
                      {copiedKey ? <Check size={14} /> : <Copy size={14} />}
                      <span>{copiedKey ? "Copied" : "Copy"}</span>
                    </button>
                  </div>
                </div>

                {/* Enter 6-digit Code */}
                <div style={{ marginBottom: "20px" }}>
                  <label style={{ fontSize: "12.5px", fontWeight: "700", color: isDark ? "#FFFFFF" : "#0f172a", display: "block", marginBottom: "6px" }}>
                    Enter 6-Digit Authenticator Code
                  </label>
                  <input
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    placeholder="000000"
                    value={setupCode}
                    onChange={(e) => {
                      setSetupCode(e.target.value.replace(/\D/g, "").slice(0, 6));
                      setSetupError("");
                    }}
                    style={{
                      width: "100%",
                      height: "46px",
                      fontSize: "22px",
                      fontWeight: "800",
                      textAlign: "center",
                      letterSpacing: "6px",
                      fontFamily: "ui-monospace, monospace",
                      borderRadius: "8px",
                      border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.45)" : "#166534"}`,
                      background: isDark ? "#171717" : "#ffffff",
                      color: isDark ? "#FFFFFF" : "#0f172a"
                    }}
                    required
                    autoFocus
                  />
                </div>

                <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px" }}>
                  <button
                    type="button"
                    onClick={() => setSetupStep(1)}
                    disabled={setupBusy}
                    style={{
                      padding: "9px 16px",
                      borderRadius: "8px",
                      border: `1px solid ${isDark ? "#333333" : "#cbd5e1"}`,
                      background: "transparent",
                      color: isDark ? "#FFFFFF" : "#0f172a",
                      cursor: "pointer"
                    }}
                  >
                    Back
                  </button>
                  <button
                    type="submit"
                    className="sv-btn-save-profile"
                    disabled={setupBusy || setupCode.trim().length !== 6}
                    style={{
                      background: isDark ? "#A3D62E" : "#166534",
                      color: isDark ? "#000000" : "#ffffff",
                      border: `1px solid ${isDark ? "#A3D62E" : "#166534"}`,
                      fontWeight: "800",
                      padding: "9px 18px"
                    }}
                  >
                    {setupBusy ? (
                      <>
                        <RefreshCw size={15} className="sv-spin" />
                        <span>Verifying Code...</span>
                      </>
                    ) : (
                      <>
                        <Check size={16} />
                        <span>Verify &amp; Enable 2FA</span>
                      </>
                    )}
                  </button>
                </div>
              </form>
            )}

            {/* STEP 3: Display Recovery Codes */}
            {setupStep === 3 && (
              <div>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "10px",
                    padding: "12px 14px",
                    borderRadius: "8px",
                    background: isDark ? "rgba(163, 214, 46, 0.10)" : "#dcfce7",
                    border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"}`,
                    color: isDark ? "#A3D62E" : "#15803d",
                    marginBottom: "16px"
                  }}
                >
                  <Check size={18} style={{ flexShrink: 0 }} />
                  <span style={{ fontSize: "13.5px", fontWeight: "700" }}>
                    Two-Factor Authentication is now active!
                  </span>
                </div>

                <div
                  style={{
                    padding: "12px",
                    borderRadius: "8px",
                    background: isDark ? "rgba(239, 68, 68, 0.15)" : "#fee2e2",
                    border: "1px solid #ef4444",
                    color: isDark ? "#fca5a5" : "#b91c1c",
                    fontSize: "12.5px",
                    fontWeight: "600",
                    marginBottom: "16px",
                    display: "flex",
                    alignItems: "flex-start",
                    gap: "8px"
                  }}
                >
                  <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: "2px" }} />
                  <div>
                    Save these emergency recovery codes now. They are only displayed once and cannot be viewed again.
                  </div>
                </div>

                {/* Codes Grid */}
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(2, 1fr)",
                    gap: "10px",
                    padding: "14px",
                    background: isDark ? "#202020" : "#f8fafc",
                    border: `1.5px solid ${isDark ? "#333333" : "#e2e8f0"}`,
                    borderRadius: "10px",
                    marginBottom: "16px"
                  }}
                >
                  {generatedCodes.map((code, idx) => (
                    <div
                      key={idx}
                      style={{
                        padding: "8px 12px",
                        background: isDark ? "#171717" : "#ffffff",
                        border: `1px solid ${isDark ? "#444444" : "#cbd5e1"}`,
                        borderRadius: "6px",
                        fontFamily: "ui-monospace, monospace",
                        fontSize: "14px",
                        fontWeight: "800",
                        color: isDark ? "#FFFFFF" : "#0f172a",
                        textAlign: "center",
                        letterSpacing: "1px"
                      }}
                    >
                      {code}
                    </div>
                  ))}
                </div>

                {/* Actions: Copy & Download */}
                <div style={{ display: "flex", gap: "10px", marginBottom: "18px" }}>
                  <button
                    type="button"
                    onClick={() => copyToClipboard(generatedCodes.join("\n"), "codes")}
                    style={{
                      flex: 1,
                      padding: "9px",
                      borderRadius: "8px",
                      background: isDark ? "#202020" : "#f1f5f9",
                      border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"}`,
                      color: isDark ? "#A3D62E" : "#15803d",
                      fontWeight: "700",
                      fontSize: "13px",
                      cursor: "pointer",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "center",
                      gap: "6px"
                    }}
                  >
                    {copiedCodes ? <Check size={15} /> : <Copy size={15} />}
                    <span>{copiedCodes ? "Codes Copied" : "Copy All Codes"}</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => downloadCodesAsFile(generatedCodes)}
                    style={{
                      flex: 1,
                      padding: "9px",
                      borderRadius: "8px",
                      background: isDark ? "#202020" : "#f1f5f9",
                      border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"}`,
                      color: isDark ? "#A3D62E" : "#15803d",
                      fontWeight: "700",
                      fontSize: "13px",
                      cursor: "pointer",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "center",
                      gap: "6px"
                    }}
                  >
                    <Download size={15} />
                    <span>Download TXT</span>
                  </button>
                </div>

                <div style={{ textAlign: "right" }}>
                  <button
                    type="button"
                    onClick={() => setShowSetupModal(false)}
                    className="sv-btn-save-profile"
                    style={{
                      background: isDark ? "#A3D62E" : "#166534",
                      color: isDark ? "#000000" : "#ffffff",
                      border: `1px solid ${isDark ? "#A3D62E" : "#166534"}`,
                      fontWeight: "800",
                      padding: "9px 24px"
                    }}
                  >
                    Done
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* =========================================================================
          MODAL 2: DISABLE 2FA
          ========================================================================= */}
      {showDisableModal && (
        <div className="sv-modal-overlay" onClick={() => !disableBusy && setShowDisableModal(false)}>
          <div
            className="sv-modal-card"
            onClick={(e) => e.stopPropagation()}
            style={{
              maxWidth: "460px",
              width: "95vw",
              border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"}`,
              borderRadius: "16px",
              padding: "24px"
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "16px" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                <div
                  style={{
                    width: "36px",
                    height: "36px",
                    borderRadius: "10px",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                    background: "rgba(239, 68, 68, 0.15)",
                    color: "#ef4444"
                  }}
                >
                  <AlertTriangle size={20} />
                </div>
                <h3 style={{ margin: 0, fontSize: "17px", fontWeight: "800", color: isDark ? "#FFFFFF" : "#0f172a" }}>
                  Disable Two-Factor Authentication
                </h3>
              </div>
              <button
                type="button"
                className="sv-modal-close"
                onClick={() => !disableBusy && setShowDisableModal(false)}
              >
                <X size={18} />
              </button>
            </div>

            <p style={{ fontSize: "13.5px", color: isDark ? "#FFFFFF" : "#334155", margin: "0 0 16px 0", lineHeight: 1.5 }}>
              Disabling 2FA reduces account security. Enter your master password and your 6-digit authenticator code (or recovery code) to confirm.
            </p>

            {disableError && (
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                  padding: "10px 14px",
                  borderRadius: "8px",
                  marginBottom: "16px",
                  background: isDark ? "rgba(239, 68, 68, 0.15)" : "#fee2e2",
                  border: "1px solid #ef4444",
                  color: isDark ? "#fca5a5" : "#b91c1c",
                  fontSize: "13px",
                  fontWeight: "600"
                }}
              >
                <AlertTriangle size={16} style={{ flexShrink: 0 }} />
                <span>{disableError}</span>
              </div>
            )}

            <form onSubmit={handleConfirmDisable}>
              <div className="sv-profile-field-group" style={{ marginBottom: "14px" }}>
                <label className="sv-profile-label">Current Master Password</label>
                <div className="sv-profile-input-wrap">
                  <input
                    type={showDisablePassword ? "text" : "password"}
                    className="sv-profile-input"
                    placeholder="Enter master password"
                    value={disablePassword}
                    onChange={(e) => {
                      setDisablePassword(e.target.value);
                      setDisableError("");
                    }}
                    required
                    disabled={disableBusy}
                    autoFocus
                  />
                  <button
                    type="button"
                    className="sv-profile-pwd-toggle"
                    onClick={() => setShowDisablePassword(!showDisablePassword)}
                  >
                    {showDisablePassword ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </div>

              <div className="sv-profile-field-group" style={{ marginBottom: "14px" }}>
                <label className="sv-profile-label">
                  {disableIsRecovery ? "Emergency Recovery Code" : "6-Digit Authenticator Code"}
                </label>
                <input
                  type="text"
                  className="sv-profile-input"
                  placeholder={disableIsRecovery ? "XXXX-XXXX" : "000000"}
                  value={disableCode}
                  onChange={(e) => {
                    setDisableCode(e.target.value);
                    setDisableError("");
                  }}
                  required
                  disabled={disableBusy}
                />
              </div>

              <div style={{ marginBottom: "20px" }}>
                <button
                  type="button"
                  onClick={() => {
                    setDisableIsRecovery(!disableIsRecovery);
                    setDisableCode("");
                  }}
                  style={{
                    background: "none",
                    border: "none",
                    color: isDark ? "#A3D62E" : "#15803d",
                    fontSize: "12.5px",
                    fontWeight: "700",
                    cursor: "pointer",
                    textDecoration: "underline"
                  }}
                >
                  {disableIsRecovery
                    ? "Use 6-digit Authenticator app code instead"
                    : "Use emergency recovery code instead"}
                </button>
              </div>

              <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px" }}>
                <button
                  type="button"
                  onClick={() => setShowDisableModal(false)}
                  disabled={disableBusy}
                  style={{
                    padding: "9px 16px",
                    borderRadius: "8px",
                    border: `1px solid ${isDark ? "#333333" : "#cbd5e1"}`,
                    background: "transparent",
                    color: isDark ? "#FFFFFF" : "#0f172a",
                    cursor: "pointer"
                  }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={disableBusy || !disablePassword || !disableCode}
                  style={{
                    padding: "9px 18px",
                    borderRadius: "8px",
                    background: "#ef4444",
                    color: "#ffffff",
                    border: "none",
                    fontWeight: "800",
                    fontSize: "13.5px",
                    cursor: disableBusy ? "not-allowed" : "pointer",
                    display: "flex",
                    alignItems: "center",
                    gap: "6px"
                  }}
                >
                  {disableBusy ? (
                    <>
                      <RefreshCw size={15} className="sv-spin" />
                      <span>Disabling...</span>
                    </>
                  ) : (
                    <span>Confirm &amp; Disable 2FA</span>
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* =========================================================================
          MODAL 3: REGENERATE RECOVERY CODES
          ========================================================================= */}
      {showRegenModal && (
        <div className="sv-modal-overlay" onClick={() => !regenBusy && setShowRegenModal(false)}>
          <div
            className="sv-modal-card"
            onClick={(e) => e.stopPropagation()}
            style={{
              maxWidth: "500px",
              width: "95vw",
              border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"}`,
              borderRadius: "16px",
              padding: "24px"
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "16px" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                <div
                  style={{
                    width: "36px",
                    height: "36px",
                    borderRadius: "10px",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                    background: isDark ? "rgba(163, 214, 46, 0.10)" : "rgba(22, 163, 74, 0.12)",
                    color: isDark ? "#A3D62E" : "#15803d"
                  }}
                >
                  <RefreshCw size={20} />
                </div>
                <h3 style={{ margin: 0, fontSize: "17px", fontWeight: "800", color: isDark ? "#FFFFFF" : "#0f172a" }}>
                  Regenerate Recovery Codes
                </h3>
              </div>
              <button
                type="button"
                className="sv-modal-close"
                onClick={() => !regenBusy && setShowRegenModal(false)}
              >
                <X size={18} />
              </button>
            </div>

            {newRegenCodes.length === 0 ? (
              <form onSubmit={handleConfirmRegen}>
                <div
                  style={{
                    padding: "12px",
                    borderRadius: "8px",
                    background: isDark ? "rgba(239, 68, 68, 0.15)" : "#fee2e2",
                    border: "1px solid #ef4444",
                    color: isDark ? "#fca5a5" : "#b91c1c",
                    fontSize: "12.5px",
                    fontWeight: "600",
                    marginBottom: "16px",
                    display: "flex",
                    alignItems: "flex-start",
                    gap: "8px"
                  }}
                >
                  <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: "2px" }} />
                  <div>
                    Regenerating will immediately and permanently invalidate all of your previous recovery codes.
                  </div>
                </div>

                {regenError && (
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "8px",
                      padding: "10px 14px",
                      borderRadius: "8px",
                      marginBottom: "16px",
                      background: isDark ? "rgba(239, 68, 68, 0.15)" : "#fee2e2",
                      border: "1px solid #ef4444",
                      color: isDark ? "#fca5a5" : "#b91c1c",
                      fontSize: "13px",
                      fontWeight: "600"
                    }}
                  >
                    <AlertTriangle size={16} style={{ flexShrink: 0 }} />
                    <span>{regenError}</span>
                  </div>
                )}

                <div className="sv-profile-field-group" style={{ marginBottom: "14px" }}>
                  <label className="sv-profile-label">Current Master Password</label>
                  <div className="sv-profile-input-wrap">
                    <input
                      type={showRegenPassword ? "text" : "password"}
                      className="sv-profile-input"
                      placeholder="Enter master password"
                      value={regenPassword}
                      onChange={(e) => {
                        setRegenPassword(e.target.value);
                        setRegenError("");
                      }}
                      required
                      disabled={regenBusy}
                      autoFocus
                    />
                    <button
                      type="button"
                      className="sv-profile-pwd-toggle"
                      onClick={() => setShowRegenPassword(!showRegenPassword)}
                    >
                      {showRegenPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                </div>

                <div className="sv-profile-field-group" style={{ marginBottom: "20px" }}>
                  <label className="sv-profile-label">6-Digit Authenticator Code</label>
                  <input
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    placeholder="000000"
                    className="sv-profile-input"
                    value={regenCode}
                    onChange={(e) => {
                      setRegenCode(e.target.value.replace(/\D/g, "").slice(0, 6));
                      setRegenError("");
                    }}
                    required
                    disabled={regenBusy}
                  />
                </div>

                <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px" }}>
                  <button
                    type="button"
                    onClick={() => setShowRegenModal(false)}
                    disabled={regenBusy}
                    style={{
                      padding: "9px 16px",
                      borderRadius: "8px",
                      border: `1px solid ${isDark ? "#333333" : "#cbd5e1"}`,
                      background: "transparent",
                      color: isDark ? "#FFFFFF" : "#0f172a",
                      cursor: "pointer"
                    }}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="sv-btn-save-profile"
                    disabled={regenBusy || !regenPassword || regenCode.length !== 6}
                    style={{
                      background: isDark ? "#A3D62E" : "#166534",
                      color: isDark ? "#000000" : "#ffffff",
                      border: `1px solid ${isDark ? "#A3D62E" : "#166534"}`,
                      fontWeight: "800",
                      padding: "9px 18px"
                    }}
                  >
                    {regenBusy ? (
                      <>
                        <RefreshCw size={15} className="sv-spin" />
                        <span>Regenerating...</span>
                      </>
                    ) : (
                      <>
                        <RefreshCw size={15} />
                        <span>Regenerate Codes</span>
                      </>
                    )}
                  </button>
                </div>
              </form>
            ) : (
              <div>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "10px",
                    padding: "12px 14px",
                    borderRadius: "8px",
                    background: isDark ? "rgba(163, 214, 46, 0.10)" : "#dcfce7",
                    border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"}`,
                    color: isDark ? "#A3D62E" : "#15803d",
                    marginBottom: "16px"
                  }}
                >
                  <Check size={18} style={{ flexShrink: 0 }} />
                  <span style={{ fontSize: "13.5px", fontWeight: "700" }}>
                    New recovery codes generated successfully!
                  </span>
                </div>

                {/* Grid */}
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(2, 1fr)",
                    gap: "10px",
                    padding: "14px",
                    background: isDark ? "#202020" : "#f8fafc",
                    border: `1.5px solid ${isDark ? "#333333" : "#e2e8f0"}`,
                    borderRadius: "10px",
                    marginBottom: "16px"
                  }}
                >
                  {newRegenCodes.map((code, idx) => (
                    <div
                      key={idx}
                      style={{
                        padding: "8px 12px",
                        background: isDark ? "#171717" : "#ffffff",
                        border: `1px solid ${isDark ? "#444444" : "#cbd5e1"}`,
                        borderRadius: "6px",
                        fontFamily: "ui-monospace, monospace",
                        fontSize: "14px",
                        fontWeight: "800",
                        color: isDark ? "#FFFFFF" : "#0f172a",
                        textAlign: "center",
                        letterSpacing: "1px"
                      }}
                    >
                      {code}
                    </div>
                  ))}
                </div>

                {/* Actions */}
                <div style={{ display: "flex", gap: "10px", marginBottom: "18px" }}>
                  <button
                    type="button"
                    onClick={() => copyToClipboard(newRegenCodes.join("\n"), "codes")}
                    style={{
                      flex: 1,
                      padding: "9px",
                      borderRadius: "8px",
                      background: isDark ? "#202020" : "#f1f5f9",
                      border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"}`,
                      color: isDark ? "#A3D62E" : "#15803d",
                      fontWeight: "700",
                      fontSize: "13px",
                      cursor: "pointer",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "center",
                      gap: "6px"
                    }}
                  >
                    <Copy size={15} />
                    <span>Copy All Codes</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => downloadCodesAsFile(newRegenCodes)}
                    style={{
                      flex: 1,
                      padding: "9px",
                      borderRadius: "8px",
                      background: isDark ? "#202020" : "#f1f5f9",
                      border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"}`,
                      color: isDark ? "#A3D62E" : "#15803d",
                      fontWeight: "700",
                      fontSize: "13px",
                      cursor: "pointer",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "center",
                      gap: "6px"
                    }}
                  >
                    <Download size={15} />
                    <span>Download TXT</span>
                  </button>
                </div>

                <div style={{ textAlign: "right" }}>
                  <button
                    type="button"
                    onClick={() => setShowRegenModal(false)}
                    className="sv-btn-save-profile"
                    style={{
                      background: isDark ? "#A3D62E" : "#166534",
                      color: isDark ? "#000000" : "#ffffff",
                      border: `1px solid ${isDark ? "#A3D62E" : "#166534"}`,
                      fontWeight: "800",
                      padding: "9px 24px"
                    }}
                  >
                    Done
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
      {/* =========================================================================
          MODAL: ACCOUNT RECOVERY KEY PASSWORD CONFIRMATION
          ========================================================================= */}
      {showRecoveryKeyPromptModal && (
        <div className="sv-modal-overlay" onClick={() => !recoveryKeyBusy && setShowRecoveryKeyPromptModal(false)}>
          <div
            className="sv-modal-card"
            onClick={(e) => e.stopPropagation()}
            style={{
              maxWidth: "460px",
              width: "95vw",
              border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"}`,
              borderRadius: "16px",
              padding: "24px"
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "16px" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                <div
                  style={{
                    width: "36px",
                    height: "36px",
                    borderRadius: "10px",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                    background: isDark ? "rgba(163, 214, 46, 0.10)" : "rgba(22, 163, 74, 0.15)",
                    border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"}`
                  }}
                >
                  <KeyRound size={18} style={{ color: isDark ? "#A3D62E" : "#15803d" }} />
                </div>
                <div>
                  <h3 style={{ margin: 0, fontSize: "16px", fontWeight: "800", color: isDark ? "#FFFFFF" : "#0f172a" }}>
                    Generate Recovery Key
                  </h3>
                  <span style={{ fontSize: "12px", color: isDark ? "#A3A3A3" : "#64748b" }}>
                    Security verification required
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => !recoveryKeyBusy && setShowRecoveryKeyPromptModal(false)}
                style={{ background: "transparent", border: "none", color: isDark ? "#888" : "#999", cursor: "pointer" }}
              >
                <X size={20} />
              </button>
            </div>

            <p style={{ fontSize: "13px", color: isDark ? "#A3A3A3" : "#64748b", lineHeight: 1.5, marginBottom: "18px" }}>
              Please enter your current master password to generate your one-time Account Recovery Key. This key can only be generated once and cannot be replaced.
            </p>

            <form onSubmit={handleGenerateRecoveryKeySubmit}>
              <label style={{ fontSize: "12.5px", fontWeight: "700", display: "block", marginBottom: "6px", color: isDark ? "#FFFFFF" : "#0f172a" }}>
                Current Password
              </label>
              <div style={{ position: "relative", marginBottom: "14px" }}>
                <input
                  type={showRecoveryKeyPassword ? "text" : "password"}
                  value={recoveryKeyPassword}
                  onChange={(e) => {
                    setRecoveryKeyError("");
                    setRecoveryKeyPassword(e.target.value);
                  }}
                  placeholder="Enter your current password"
                  style={{
                    width: "100%",
                    padding: "11px 40px 11px 12px",
                    borderRadius: "8px",
                    background: isDark ? "#171717" : "#ffffff",
                    border: `1.5px solid ${isDark ? "#333333" : "#cbd5e1"}`,
                    color: isDark ? "#ffffff" : "#0f172a",
                    fontSize: "14px",
                    outline: "none"
                  }}
                  disabled={recoveryKeyBusy}
                  autoFocus
                />
                <button
                  type="button"
                  onClick={() => setShowRecoveryKeyPassword(!showRecoveryKeyPassword)}
                  style={{
                    position: "absolute",
                    right: "12px",
                    top: "50%",
                    transform: "translateY(-50%)",
                    background: "transparent",
                    border: "none",
                    color: isDark ? "#888" : "#666",
                    cursor: "pointer"
                  }}
                >
                  {showRecoveryKeyPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>

              {recoveryKeyError && (
                <div style={{ color: "#ef4444", fontSize: "13px", marginBottom: "14px" }}>
                  {recoveryKeyError}
                </div>
              )}

              <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px", marginTop: "18px" }}>
                <button
                  type="button"
                  onClick={() => setShowRecoveryKeyPromptModal(false)}
                  disabled={recoveryKeyBusy}
                  style={{
                    padding: "9px 16px",
                    borderRadius: "8px",
                    background: "transparent",
                    border: `1px solid ${isDark ? "#444444" : "#cbd5e1"}`,
                    color: isDark ? "#ffffff" : "#334155",
                    fontSize: "13px",
                    fontWeight: "600",
                    cursor: "pointer"
                  }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={recoveryKeyBusy || !recoveryKeyPassword}
                  className="sv-btn-save-profile"
                  style={{
                    background: isDark ? "#A3D62E" : "#166534",
                    color: isDark ? "#000000" : "#ffffff",
                    border: `1px solid ${isDark ? "#A3D62E" : "#166534"}`,
                    fontWeight: "800",
                    padding: "9px 18px",
                    opacity: recoveryKeyBusy || !recoveryKeyPassword ? 0.6 : 1,
                    cursor: recoveryKeyBusy || !recoveryKeyPassword ? "not-allowed" : "pointer"
                  }}
                >
                  {recoveryKeyBusy ? "Generating..." : "Generate Key"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* =========================================================================
          MODAL: DISPLAY ACCOUNT RECOVERY KEY (AFTER GENERATION)
          ========================================================================= */}
      {showRecoveryKeyResultModal && (
        <div className="sv-modal-overlay" onClick={() => {}}>
          <div
            className="sv-modal-card"
            onClick={(e) => e.stopPropagation()}
            style={{
              maxWidth: "500px",
              width: "95vw",
              border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"}`,
              borderRadius: "16px",
              padding: "24px"
            }}
          >
            <RecoveryKeyModal
              recoveryKey={generatedRecoveryKey}
              username={currentUser?.username || currentUser?.email || "Account Owner"}
              theme={theme}
              isRegistration={false}
              onAcknowledge={() => {
                setShowRecoveryKeyResultModal(false);
                setGeneratedRecoveryKey("");
              }}
            />
          </div>
        </div>
      )}
    </div>
  );
}
