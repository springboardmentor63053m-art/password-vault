import { useState, useRef, useEffect } from "react";
import { ShieldCheck, KeyRound, ArrowRight, ArrowLeft, Loader2, AlertCircle, CheckCircle2 } from "lucide-react";

export default function MfaVerification({ mfaToken, email, theme, onSuccess, onCancel }) {
  const [mfaMode, setMfaMode] = useState("totp"); // "totp" | "recovery"
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [successMsg, setSuccessMsg] = useState("");
  const inputRef = useRef(null);

  useEffect(() => {
    if (inputRef.current) {
      inputRef.current.focus();
    }
  }, [mfaMode]);

  const handleCodeChange = (e) => {
    setErrorMsg("");
    let val = e.target.value;
    if (mfaMode === "totp") {
      val = val.replace(/\D/g, "").slice(0, 6);
    } else {
      // recovery code: uppercase alphanumeric with optional hyphen
      val = val.toUpperCase().replace(/[^A-Z0-9-]/g, "").slice(0, 9);
      if (val.length === 4 && !val.includes("-") && e.nativeEvent.inputType !== "deleteContentBackward") {
        val = val + "-";
      }
    }
    setCode(val);
  };

  const handleVerify = async (e) => {
    if (e) e.preventDefault();
    setErrorMsg("");

    const cleanedCode = code.trim();
    if (mfaMode === "totp" && cleanedCode.length !== 6) {
      setErrorMsg("Please enter the complete 6-digit verification code.");
      return;
    }
    if (mfaMode === "recovery" && cleanedCode.length < 8) {
      setErrorMsg("Please enter a valid emergency recovery code.");
      return;
    }

    setBusy(true);
    try {
      const res = await fetch("/api/auth/mfa/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({
          mfaToken: mfaToken,
          code: cleanedCode,
          isRecoveryCode: mfaMode === "recovery"
        })
      });

      const data = await res.json().catch(() => null);

      if (!res.ok) {
        throw new Error((data && data.message) || "Verification failed. Please check your code and try again.");
      }

      if (data && data.token && data.user) {
        setSuccessMsg("Identity verified! Signing into SecureVault...");
        setTimeout(() => {
          onSuccess(data);
        }, 400);
      } else {
        throw new Error("Invalid server response. Please try signing in again.");
      }
    } catch (err) {
      setErrorMsg(err.message || "Failed to verify code. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  const isDark = theme === "dark";

  return (
    <div className="sv-mfa-verify-container" style={{ padding: "8px 0" }}>
      {/* Icon & Heading */}
      <div style={{ textAlign: "center", marginBottom: "22px" }}>
        <div
          style={{
            width: "56px",
            height: "56px",
            borderRadius: "16px",
            margin: "0 auto 14px",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            background: isDark ? "rgba(163, 214, 46, 0.10)" : "rgba(22, 163, 74, 0.12)",
            border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.35)" : "#166534"}`,
            color: isDark ? "#A3D62E" : "#15803d"
          }}
        >
          {mfaMode === "totp" ? <ShieldCheck size={28} /> : <KeyRound size={28} />}
        </div>
        <h2 style={{ fontSize: "21px", fontWeight: "800", margin: "0 0 10px 0", color: isDark ? "#FFFFFF" : "#0f172a" }}>
          Two-Factor Authentication
        </h2>
        {mfaMode === "recovery" && (
          <p style={{ fontSize: "13.5px", color: isDark ? "#A3A3A3" : "#64748b", margin: 0, lineHeight: 1.5 }}>
            Enter one of your 8-character single-use emergency recovery codes.
          </p>
        )}
      </div>

      {/* Form */}
      <form onSubmit={handleVerify} noValidate>
        <div style={{ marginBottom: "18px" }}>
          <label
            htmlFor="mfa-code-input"
            style={{
              display: "block",
              fontSize: "16px",
              fontWeight: "800",
              marginBottom: "10px",
              color: isDark ? "#FFFFFF" : "#1e293b",
              letterSpacing: "0.2px"
            }}
          >
            {mfaMode === "totp" ? "6-Digit Authenticator Code" : "Emergency Recovery Code"}
          </label>
          <input
            ref={inputRef}
            id="mfa-code-input"
            type="text"
            inputMode={mfaMode === "totp" ? "numeric" : "text"}
            autoComplete="one-time-code"
            placeholder={mfaMode === "totp" ? "000000" : "XXXX-XXXX"}
            value={code}
            onChange={handleCodeChange}
            disabled={busy}
            style={{
              width: "100%",
              height: "56px",
              fontSize: mfaMode === "totp" ? "28px" : "22px",
              fontWeight: "800",
              textAlign: "center",
              letterSpacing: mfaMode === "totp" ? "10px" : "4px",
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
              borderRadius: "10px",
              border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.45)" : "#166534"}`,
              background: isDark ? "#171717" : "#ffffff",
              color: isDark ? "#FFFFFF" : "#0f172a",
              boxSizing: "border-box",
              outline: "none"
            }}
          />
        </div>

        {/* Feedback Messages */}
        {errorMsg && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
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
            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <AlertCircle size={16} style={{ flexShrink: 0 }} />
              <span>{errorMsg}</span>
            </div>
            {(errorMsg.toLowerCase().includes("expired") || errorMsg.toLowerCase().includes("invalid")) && (
              <button
                type="button"
                onClick={onCancel}
                style={{
                  background: "none",
                  border: "none",
                  color: isDark ? "#ffffff" : "#991b1b",
                  textDecoration: "underline",
                  fontSize: "12px",
                  fontWeight: "700",
                  cursor: "pointer",
                  whiteSpace: "nowrap",
                  marginLeft: "8px"
                }}
              >
                Sign In
              </button>
            )}
          </div>
        )}

        {successMsg && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "8px",
              padding: "10px 14px",
              borderRadius: "8px",
              marginBottom: "16px",
              background: isDark ? "rgba(163, 214, 46, 0.10)" : "#dcfce7",
              border: `1px solid ${isDark ? "rgba(163, 214, 46, 0.28)" : "#166534"}`,
              color: isDark ? "#A3D62E" : "#15803d",
              fontSize: "13px",
              fontWeight: "600"
            }}
          >
            <CheckCircle2 size={16} style={{ flexShrink: 0 }} />
            <span>{successMsg}</span>
          </div>
        )}

        {/* Submit Button */}
        <button
          type="submit"
          className="sv-primary sv-submit"
          disabled={busy || (mfaMode === "totp" ? code.length !== 6 : code.length < 8)}
          style={{
            width: "100%",
            height: "46px",
            fontSize: "14px",
            fontWeight: "800",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            gap: "8px",
            cursor: busy ? "not-allowed" : "pointer"
          }}
        >
          {busy ? (
            <>
              <Loader2 size={18} className="sv-spin" />
              <span>VERIFYING...</span>
            </>
          ) : (
            <>
              <span>VERIFY & SIGN IN</span>
              <ArrowRight size={16} />
            </>
          )}
        </button>

        {/* Mode Switch: Recovery Code vs TOTP */}
        <div style={{ textAlign: "center", marginTop: "14px" }}>
          <button
            type="button"
            onClick={() => {
              setErrorMsg("");
              setCode("");
              setMfaMode(mfaMode === "totp" ? "recovery" : "totp");
            }}
            style={{
              background: "none",
              border: "none",
              color: isDark ? "#A3D62E" : "#15803d",
              fontSize: "13px",
              fontWeight: "700",
              cursor: "pointer",
              textDecoration: "underline"
            }}
          >
            {mfaMode === "totp"
              ? "Don't have your authenticator app? Use a recovery code"
              : "Back to authenticator app 6-digit code"}
          </button>
        </div>

        {/* Back to Login Option */}
        <div style={{ textAlign: "center", marginTop: "18px", borderTop: `1px solid ${isDark ? "#333333" : "#e2e8f0"}`, paddingTop: "14px" }}>
          <button
            type="button"
            onClick={onCancel}
            style={{
              background: "none",
              border: "none",
              color: isDark ? "#A3A3A3" : "#64748b",
              fontSize: "13px",
              fontWeight: "600",
              cursor: "pointer",
              display: "inline-flex",
              alignItems: "center",
              gap: "6px"
            }}
          >
            <ArrowLeft size={14} />
            <span>Back to Login</span>
          </button>
        </div>
      </form>
    </div>
  );
}
