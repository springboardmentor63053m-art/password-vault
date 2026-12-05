import React, { useState, useEffect, useRef } from "react";
import { Lock, Eye, EyeOff, Shield, RefreshCw, LogOut, KeyRound } from "lucide-react";

export default function VaultUnlockModal({
  isOpen,
  currentUser,
  onUnlockSuccess,
  onSignOut,
  onShowToast
}) {
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const inputRef = useRef(null);

  useEffect(() => {
    if (isOpen) {
      setPassword("");
      setError("");
      setShowPassword(false);
      setTimeout(() => {
        if (inputRef.current) {
          inputRef.current.focus();
        }
      }, 100);
    }
  }, [isOpen]);

  if (!isOpen) return null;

  async function handleUnlock(e) {
    if (e) e.preventDefault();
    if (!password.trim()) {
      setError("Please enter your account password.");
      return;
    }

    setLoading(true);
    setError("");

    const token = localStorage.getItem("sv_token");
    try {
      const res = await fetch("/api/vault/unlock", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        },
        body: JSON.stringify({ password })
      });

      const data = await res.json().catch(() => ({}));

      if (res.ok && data.unlocked) {
        if (onShowToast) {
          onShowToast("Vault unlocked successfully. Welcome back!");
        }
        if (onUnlockSuccess) {
          onUnlockSuccess();
        }
      } else {
        const msg = data.message || "Incorrect password. Re-authentication required to unlock.";
        setError(msg);
      }
    } catch {
      setError("Network connection failure. Please verify the backend server is reachable.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="sv-vault-lock-backdrop" role="dialog" aria-modal="true">
      <div className="sv-vault-lock-modal">
        {/* Pulsating Security Shield Icon */}
        <div className="sv-vault-lock-icon-wrap">
          <div className="sv-vault-lock-pulse" />
          <div className="sv-vault-lock-shield">
            <Lock size={32} className="sv-vault-lock-svg" />
          </div>
        </div>

        {/* Header */}
        <h2 className="sv-vault-lock-title">Vault is Locked</h2>
        <p className="sv-vault-lock-desc">
          Your vault was locked due to 5 minutes of inactivity or manual lock.
          Enter your account password to resume your secure session.
        </p>

        {/* User Card */}
        <div className="sv-vault-lock-user-chip">
          <div className="sv-vault-lock-avatar">
            {(currentUser?.fullName || currentUser?.username || "U").charAt(0).toUpperCase()}
          </div>
          <div className="sv-vault-lock-user-info">
            <div className="sv-vault-lock-user-name">
              {currentUser?.fullName || currentUser?.username || "Authorized User"}
            </div>
            <div className="sv-vault-lock-user-email">
              {currentUser?.email || `@${currentUser?.username || "user"}`}
            </div>
          </div>
        </div>

        {/* Error Banner */}
        {error && (
          <div className="sv-vault-lock-error" role="alert">
            <span>{error}</span>
          </div>
        )}

        {/* Password Form */}
        <form onSubmit={handleUnlock} className="sv-vault-lock-form">
          <label className="sv-vault-lock-label" htmlFor="sv-vault-master-password">
            Master / Account Password
          </label>
          <div className="sv-vault-lock-input-wrap">
            <KeyRound size={17} className="sv-vault-lock-key-icon" />
            <input
              id="sv-vault-master-password"
              ref={inputRef}
              type={showPassword ? "text" : "password"}
              placeholder="Enter password to unlock"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={loading}
              autoComplete="current-password"
            />
            <button
              type="button"
              className="sv-vault-lock-eye-btn"
              onClick={() => setShowPassword((prev) => !prev)}
              tabIndex={-1}
              title={showPassword ? "Hide password" : "Show password"}
            >
              {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
            </button>
          </div>

          <button
            type="submit"
            className="sv-vault-lock-unlock-btn"
            disabled={loading || !password.trim()}
          >
            {loading ? (
              <>
                <RefreshCw size={16} className="sv-spin" />
                <span>Unlocking Vault...</span>
              </>
            ) : (
              <>
                <Shield size={16} />
                <span>Unlock Vault</span>
              </>
            )}
          </button>
        </form>

        {/* Footer: Sign Out Alternative */}
        <div className="sv-vault-lock-footer">
          <button
            type="button"
            className="sv-vault-lock-signout-btn"
            onClick={onSignOut}
          >
            <LogOut size={14} />
            <span>Sign Out as different user</span>
          </button>
        </div>
      </div>
    </div>
  );
}
