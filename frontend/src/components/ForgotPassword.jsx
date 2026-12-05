import { useState, useMemo, useRef, useEffect } from "react";
import {
  KeyRound,
  ShieldCheck,
  ArrowRight,
  ArrowLeft,
  Eye,
  EyeOff,
  CheckCircle2,
  AlertCircle,
  Loader2,
  Lock,
  RefreshCw
} from "lucide-react";
import { validatePassword } from "../utils/passwordValidator";
import PasswordStrengthMeter from "./PasswordStrengthMeter";

export default function ForgotPassword({ theme, onBackToLogin }) {
  const isDark = theme === "dark";

  // Step 1: Verify Username & Recovery Key
  // Step 2: Set New Password
  // Step 3: Success message
  const [step, setStep] = useState(1);

  // Form Fields
  const [username, setUsername] = useState("");
  const [recoveryKey, setRecoveryKey] = useState("");
  const [resetToken, setResetToken] = useState("");
  const [confirmedUsername, setConfirmedUsername] = useState("");

  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [successMsg, setSuccessMsg] = useState("");

  const keyInputRef = useRef(null);
  const newPasswordRef = useRef(null);

  // Focus appropriate input on step change
  useEffect(() => {
    if (step === 1 && keyInputRef.current) {
      keyInputRef.current.focus();
    } else if (step === 2 && newPasswordRef.current) {
      newPasswordRef.current.focus();
    }
  }, [step]);

  // Real-time password validation analysis
  const passwordAnalysis = useMemo(() => {
    return validatePassword(newPassword, { username: confirmedUsername });
  }, [newPassword, confirmedUsername]);

  // Format recovery key as user types (SV-XXXX-XXXX-XXXX-XXXX)
  const handleKeyChange = (e) => {
    setErrorMsg("");
    let raw = e.target.value.toUpperCase().replace(/[^A-Z0-9]/g, "");
    // If it starts with SV, skip the prefix for formatting
    let clean = raw;
    if (clean.startsWith("SV")) {
      clean = clean.substring(2);
    }
    clean = clean.slice(0, 16);

    let formatted = "";
    for (let i = 0; i < clean.length; i++) {
      if (i > 0 && i % 4 === 0) {
        formatted += "-";
      }
      formatted += clean[i];
    }

    if (formatted.length > 0) {
      setRecoveryKey("SV-" + formatted);
    } else {
      setRecoveryKey("");
    }
  };

  // Step 1: Verify Account Recovery Key
  const handleVerify = async (e) => {
    if (e) e.preventDefault();
    setErrorMsg("");

    const trimmedUser = username.trim();
    const trimmedKey = recoveryKey.trim();

    if (!trimmedUser) {
      setErrorMsg("Please enter your registered username or email.");
      return;
    }

    if (!trimmedKey || trimmedKey.length < 8) {
      setErrorMsg("Please enter your 16-character Account Recovery Key.");
      return;
    }

    setBusy(true);
    try {
      const res = await fetch("/api/auth/forgot-password/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: trimmedUser,
          recoveryKey: trimmedKey
        })
      });

      const data = await res.json().catch(() => null);

      if (!res.ok) {
        throw new Error((data && data.message) || "Verification failed. Please check your credentials.");
      }

      if (data && data.resetToken) {
        setResetToken(data.resetToken);
        setConfirmedUsername(data.username || trimmedUser);
        setErrorMsg("");
        setStep(2);
      } else {
        throw new Error("Unexpected server response. Please try again.");
      }
    } catch (err) {
      setErrorMsg(err.message || "Unable to verify Recovery Key.");
    } finally {
      setBusy(false);
    }
  };

  // Step 2: Submit New Password
  const handleResetPassword = async (e) => {
    if (e) e.preventDefault();
    setErrorMsg("");

    if (!passwordAnalysis.valid) {
      setErrorMsg(passwordAnalysis.errors?.[0] || "Please fulfill all password security requirements.");
      return;
    }

    if (newPassword !== confirmPassword) {
      setErrorMsg("New password and confirm password do not match.");
      return;
    }

    setBusy(true);
    try {
      const res = await fetch("/api/auth/forgot-password/reset", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: confirmedUsername || username.trim(),
          resetToken: resetToken,
          newPassword: newPassword,
          confirmPassword: confirmPassword
        })
      });

      const data = await res.json().catch(() => null);

      if (!res.ok) {
        throw new Error((data && data.message) || "Failed to reset password. Please try again.");
      }

      setSuccessMsg(data?.message || "Password reset successfully! All sessions revoked.");
      setStep(3);
    } catch (err) {
      setErrorMsg(err.message || "Failed to reset password.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="sv-forgot-password-card">
      {/* Header */}
      <div className="sv-card-top" style={{ marginBottom: "18px" }}>
        <div className="sv-secure-label">
          <KeyRound size={14} />
          <span>ACCOUNT RECOVERY</span>
        </div>
      </div>

      {/* STEP 1: Verify Recovery Key */}
      {step === 1 && (
        <>
          <h2 id="auth-title" style={{ marginBottom: "8px" }}>
            <span className="sv-auth-split-title">
              <span className="sv-title-main">Reset Password</span>
              <span className="sv-title-sub">using Account Recovery Key</span>
            </span>
          </h2>

          <p className="sv-card-description" style={{ marginBottom: "20px" }}>
            Enter your registered username and the Account Recovery Key provided during account creation or security setup.
          </p>

          <form className="sv-form" onSubmit={handleVerify} noValidate>
            <label htmlFor="recovery-username">Username or Email</label>
            <input
              id="recovery-username"
              type="text"
              autoComplete="username"
              placeholder="Enter your username or email"
              value={username}
              onChange={(e) => {
                setErrorMsg("");
                setUsername(e.target.value);
              }}
              required
              disabled={busy}
            />

            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", marginTop: "14px", marginBottom: "6px" }}>
              <label htmlFor="recovery-key" style={{ margin: 0 }}>Account Recovery Key</label>
              <span style={{ fontSize: "12px", color: isDark ? "#888" : "#666" }}>Format: SV-XXXX-XXXX-XXXX-XXXX</span>
            </div>

            <input
              id="recovery-key"
              ref={keyInputRef}
              type="text"
              autoComplete="off"
              spellCheck="false"
              placeholder="SV-XXXX-XXXX-XXXX-XXXX"
              value={recoveryKey}
              onChange={handleKeyChange}
              style={{
                fontFamily: "monospace",
                letterSpacing: "1px",
                fontWeight: "600",
                fontSize: "14px"
              }}
              required
              disabled={busy}
            />

            <div
              style={{
                marginTop: "14px",
                padding: "12px 14px",
                borderRadius: "10px",
                background: isDark ? "rgba(163, 214, 46, 0.06)" : "rgba(22, 101, 52, 0.06)",
                border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.22)" : "rgba(22, 101, 52, 0.2)"}`,
                fontSize: "12px",
                lineHeight: "1.5",
                color: isDark ? "#ccc" : "#2d3748",
                display: "flex",
                gap: "10px",
                alignItems: "flex-start"
              }}
            >
              <ShieldCheck size={16} style={{ color: isDark ? "#A3D62E" : "#166534", flexShrink: 0, marginTop: "2px" }} />
              <div>
                <strong>Security Protection:</strong> Recovery Keys are strictly single-use. Existing encrypted vault items will remain preserved and accessible.
              </div>
            </div>

            {errorMsg && (
              <div className="sv-message error" role="alert" style={{ marginTop: "14px" }}>
                {errorMsg}
              </div>
            )}

            <button
              className="sv-primary sv-submit"
              type="submit"
              disabled={busy}
              style={{ marginTop: "20px" }}
            >
              {busy ? (
                <>
                  <Loader2 size={16} className="sv-spin" />
                  <span>VERIFYING KEY...</span>
                </>
              ) : (
                <>
                  <span>VERIFY RECOVERY KEY</span>
                  <ArrowRight size={16} />
                </>
              )}
            </button>
          </form>

          <p className="sv-bottom-prompt" style={{ marginTop: "20px" }}>
            Remembered your password?
            <button
              type="button"
              onClick={() => onBackToLogin()}
              disabled={busy}
              style={{
                color: isDark ? "#A3D62E" : "#166534",
                fontWeight: "600",
                marginLeft: "6px",
                background: "none",
                border: "none",
                cursor: "pointer",
                textDecoration: "underline"
              }}
            >
              Back to Sign in
            </button>
          </p>
        </>
      )}

      {/* STEP 2: Configure New Password */}
      {step === 2 && (
        <>
          <h2 id="auth-title" style={{ marginBottom: "8px" }}>
            <span className="sv-auth-split-title">
              <span className="sv-title-main">Create New Password</span>
              <span className="sv-title-sub">for @{confirmedUsername}</span>
            </span>
          </h2>

          <p className="sv-card-description" style={{ marginBottom: "16px" }}>
            Recovery Key verified. Please configure your new master password.
          </p>

          <form className="sv-form" onSubmit={handleResetPassword} noValidate>
            <label htmlFor="new-password">New Password</label>
            <div className="sv-password-field">
              <input
                id="new-password"
                ref={newPasswordRef}
                name="newPassword"
                type={showNewPassword ? "text" : "password"}
                autoComplete="new-password"
                placeholder="Enter strong new password"
                value={newPassword}
                onChange={(e) => {
                  setErrorMsg("");
                  setNewPassword(e.target.value);
                }}
                required
                disabled={busy}
              />
              <button
                type="button"
                aria-label={showNewPassword ? "Hide password" : "Show password"}
                onClick={() => setShowNewPassword(!showNewPassword)}
              >
                {showNewPassword ? <EyeOff size={17} /> : <Eye size={17} />}
              </button>
            </div>

            <PasswordStrengthMeter analysis={passwordAnalysis} />

            <label htmlFor="confirm-new-password" style={{ marginTop: "14px" }}>
              Confirm New Password
            </label>
            <div className="sv-password-field">
              <input
                id="confirm-new-password"
                name="confirmPassword"
                type={showConfirmPassword ? "text" : "password"}
                autoComplete="new-password"
                placeholder="Re-enter your new password"
                value={confirmPassword}
                onChange={(e) => {
                  setErrorMsg("");
                  setConfirmPassword(e.target.value);
                }}
                required
                disabled={busy}
              />
              <button
                type="button"
                aria-label={showConfirmPassword ? "Hide password" : "Show password"}
                onClick={() => setShowConfirmPassword(!showConfirmPassword)}
              >
                {showConfirmPassword ? <EyeOff size={17} /> : <Eye size={17} />}
              </button>
            </div>

            {errorMsg && (
              <div className="sv-message error" role="alert" style={{ marginTop: "14px" }}>
                {errorMsg}
              </div>
            )}

            <button
              className="sv-primary sv-submit"
              type="submit"
              disabled={busy}
              style={{ marginTop: "20px" }}
            >
              {busy ? (
                <>
                  <Loader2 size={16} className="sv-spin" />
                  <span>RESETTING PASSWORD...</span>
                </>
              ) : (
                <>
                  <Lock size={16} />
                  <span>RESET PASSWORD & SECURE ACCOUNT</span>
                </>
              )}
            </button>
          </form>

          <p className="sv-bottom-prompt" style={{ marginTop: "18px" }}>
            <button
              type="button"
              onClick={() => onBackToLogin()}
              disabled={busy}
              style={{
                color: isDark ? "#aaa" : "#555",
                background: "none",
                border: "none",
                cursor: "pointer",
                display: "inline-flex",
                alignItems: "center",
                gap: "6px"
              }}
            >
              <ArrowLeft size={14} />
              <span>Cancel and return to Sign in</span>
            </button>
          </p>
        </>
      )}

      {/* STEP 3: Success Screen */}
      {step === 3 && (
        <div style={{ textAlign: "center", padding: "10px 0" }}>
          <div
            style={{
              width: "56px",
              height: "56px",
              borderRadius: "50%",
              background: isDark ? "rgba(163, 214, 46, 0.10)" : "rgba(22, 101, 52, 0.12)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              margin: "0 auto 16px",
              border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.35)" : "#166534"}`
            }}
          >
            <CheckCircle2 size={30} style={{ color: isDark ? "#A3D62E" : "#166534" }} />
          </div>

          <h2 style={{ fontSize: "24px", marginBottom: "8px" }}>Password Reset Complete</h2>

          <p style={{ fontSize: "14px", color: isDark ? "#bbb" : "#4b5563", lineHeight: "1.6", marginBottom: "22px" }}>
            {successMsg || "Your master password has been successfully updated. For your protection, all other active sessions have been revoked."}
          </p>

          <div
            style={{
              padding: "12px 14px",
              borderRadius: "10px",
              background: isDark ? "#171717" : "#f0fdf4",
              border: `1px solid ${isDark ? "#262626" : "#bbf7d0"}`,
              fontSize: "13px",
              color: isDark ? "#9ae6b4" : "#166534",
              marginBottom: "24px",
              textAlign: "left",
              display: "flex",
              gap: "8px",
              alignItems: "center"
            }}
          >
            <ShieldCheck size={18} style={{ flexShrink: 0 }} />
            <span>Vault encryption keys and stored credentials are fully preserved.</span>
          </div>

          <button
            className="sv-primary sv-submit"
            type="button"
            onClick={() => onBackToLogin("Password reset successfully. Please sign in with your new password.")}
          >
            <span>PROCEED TO SIGN IN</span>
            <ArrowRight size={16} />
          </button>
        </div>
      )}
    </div>
  );
}
