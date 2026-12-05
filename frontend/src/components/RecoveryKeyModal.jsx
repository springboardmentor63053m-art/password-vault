import { useState } from "react";
import { KeyRound, Copy, Check, Download, ShieldAlert, ArrowRight, ShieldCheck } from "lucide-react";

export default function RecoveryKeyModal({ recoveryKey, username, theme, onAcknowledge, isRegistration = true }) {
  const isDark = theme === "dark";
  const [copied, setCopied] = useState(false);
  const [confirmed, setConfirmed] = useState(false);

  const handleCopy = () => {
    if (!recoveryKey) return;
    navigator.clipboard.writeText(recoveryKey);
    setCopied(true);
    setTimeout(() => setCopied(false), 2500);
  };

  const handleDownload = () => {
    if (!recoveryKey) return;
    const textContent =
`================================================================================
                    SECUREVAULT ACCOUNT RECOVERY KEY
================================================================================

Account Username: ${username || "SecureVault User"}
Created Date:     ${new Date().toLocaleString()}
Recovery Key:     ${recoveryKey}

IMPORTANT SECURITY NOTICE:
- This is your unique, cryptographically generated Account Recovery Key.
- Store this document in a secure, confidential place (e.g., an offline USB drive
  or printed hard copy in a secure safe).
- If you ever forget your master login password, this Recovery Key is the ONLY
  way to restore access to your SecureVault account.
- Each Recovery Key is single-use. Once used to reset your password, you must
  generate a new key from Settings > Security & Authentication.
- SecureVault support representatives CANNOT recover your key or your account.

================================================================================
`;
    const blob = new Blob([textContent], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `SecureVault-Recovery-Key-${username || "user"}.txt`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="sv-recovery-key-card" style={{ padding: "4px 0" }}>
      <div className="sv-card-top" style={{ marginBottom: "16px" }}>
        <div className="sv-secure-label" style={{ color: isDark ? "#A3D62E" : "#166534" }}>
          <KeyRound size={15} />
          <span>ACCOUNT RECOVERY KEY</span>
        </div>
      </div>

      <h2 style={{ fontSize: "24px", fontWeight: "800", marginBottom: "8px" }}>
        Save Your Recovery Key
      </h2>

      <p style={{ fontSize: "14px", color: isDark ? "#a3a3a3" : "#000000", lineHeight: "1.5", marginBottom: "20px" }}>
        This 16-character Account Recovery Key is your <strong>only fail-safe</strong> to regain access to your vault if you ever forget your master password.
      </p>

      {/* Warning Box */}
      <div
        style={{
          padding: "12px 14px",
          borderRadius: "10px",
          background: isDark ? "rgba(239, 68, 68, 0.1)" : "#fef2f2",
          border: `1px solid ${isDark ? "rgba(239, 68, 68, 0.3)" : "#fecaca"}`,
          fontSize: "13px",
          lineHeight: "1.5",
          color: isDark ? "#fca5a5" : "#991b1b",
          marginBottom: "18px",
          display: "flex",
          gap: "10px",
          alignItems: "flex-start"
        }}
      >
        <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: "2px" }} />
        <div>
          <strong>Will only be shown once:</strong> We do not store the original recovery key in our database (only a cryptographic hash). Save it immediately offline.
        </div>
      </div>

      {/* Key Display Box */}
      <div
        style={{
          background: isDark ? "#0A0A0A" : "#f8fafc",
          border: `1.5px dashed ${isDark ? "rgba(163, 214, 46, 0.38)" : "#166534"}`,
          borderRadius: "12px",
          padding: "18px 14px",
          textAlign: "center",
          marginBottom: "16px"
        }}
      >
        <span style={{ fontSize: "11px", textTransform: "uppercase", letterSpacing: "1px", color: isDark ? "#888" : "#64748b", display: "block", marginBottom: "8px" }}>
          Your Secret Account Recovery Key
        </span>
        <div
          style={{
            fontFamily: "monospace",
            fontSize: "20px",
            fontWeight: "700",
            letterSpacing: "2px",
            color: isDark ? "#A3D62E" : "#166534",
            wordBreak: "break-all",
            userSelect: "all"
          }}
        >
          {recoveryKey || "SV-XXXX-XXXX-XXXX-XXXX"}
        </div>
      </div>

      {/* Action Buttons: Copy and Download */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px", marginBottom: "20px" }}>
        <button
          type="button"
          onClick={handleCopy}
          className="sv-secondary-btn"
          style={{
            display: "inline-flex",
            alignItems: "center",
            justifyContent: "center",
            gap: "8px",
            padding: "10px 14px",
            borderRadius: "10px",
            fontWeight: "600",
            fontSize: "13px",
            cursor: "pointer",
            background: isDark ? "#171717" : "#f1f5f9",
            color: isDark ? "#ffffff" : "#0f172a",
            border: `1px solid ${isDark ? "#262626" : "#cbd5e1"}`
          }}
        >
          {copied ? (
            <>
              <Check size={16} style={{ color: isDark ? "#A3D62E" : "#166534" }} />
              <span>Copied!</span>
            </>
          ) : (
            <>
              <Copy size={16} />
              <span>Copy Key</span>
            </>
          )}
        </button>

        <button
          type="button"
          onClick={handleDownload}
          className="sv-secondary-btn"
          style={{
            display: "inline-flex",
            alignItems: "center",
            justifyContent: "center",
            gap: "8px",
            padding: "10px 14px",
            borderRadius: "10px",
            fontWeight: "600",
            fontSize: "13px",
            cursor: "pointer",
            background: isDark ? "#171717" : "#f1f5f9",
            color: isDark ? "#ffffff" : "#0f172a",
            border: `1px solid ${isDark ? "#262626" : "#cbd5e1"}`
          }}
        >
          <Download size={16} />
          <span>Download .txt</span>
        </button>
      </div>

      {/* Confirmation Checkbox */}
      <label
        style={{
          display: "flex",
          alignItems: "flex-start",
          gap: "10px",
          fontSize: "13px",
          color: isDark ? "#d4d4d4" : "#334155",
          cursor: "pointer",
          marginBottom: "22px",
          userSelect: "none"
        }}
      >
        <input
          type="checkbox"
          checked={confirmed}
          onChange={(e) => setConfirmed(e.target.checked)}
          style={{ marginTop: "3px", width: "16px", height: "16px", accentColor: isDark ? "#A3D62E" : "#166534" }}
        />
        <span>
          I confirm that I have safely copied or downloaded my Account Recovery Key and stored it in a secure location.
        </span>
      </label>

      {/* Proceed Button */}
      <button
        type="button"
        className="sv-primary sv-submit"
        disabled={!confirmed}
        onClick={onAcknowledge}
        style={{
          opacity: confirmed ? 1 : 0.45,
          cursor: confirmed ? "pointer" : "not-allowed"
        }}
      >
        <span>{isRegistration ? "CONTINUE TO SECUREVAULT" : "CLOSE & CONFIRM STORED"}</span>
        <ArrowRight size={16} />
      </button>
    </div>
  );
}
