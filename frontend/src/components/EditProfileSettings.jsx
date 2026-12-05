import React, { useState, useEffect } from "react";
import {
  User as UserIcon,
  Mail,
  KeyRound,
  Eye,
  EyeOff,
  Check,
  CheckCircle,
  XCircle,
  AlertTriangle,
  RefreshCw,
  Lock
} from "lucide-react";
import PasswordStrengthMeter from "./PasswordStrengthMeter";
import { validatePassword } from "../utils/passwordValidator";

export default function EditProfileSettings({ currentUser, onProfileUpdated, showToast, theme }) {
  const isDark = theme === "dark";

  // Profile fields state
  const [fullName, setFullName] = useState(currentUser?.fullName || "");
  const [email, setEmail] = useState(currentUser?.email || "");
  const [originalEmail, setOriginalEmail] = useState(currentUser?.email || "");
  const [currentPasswordForEmail, setCurrentPasswordForEmail] = useState("");
  const [showCurrentPasswordForEmail, setShowCurrentPasswordForEmail] = useState(false);

  const [profileLoading, setProfileLoading] = useState(false);
  const [profileSaving, setProfileSaving] = useState(false);
  const [profileSuccessMsg, setProfileSuccessMsg] = useState("");
  const [profileErrorMsg, setProfileErrorMsg] = useState("");

  // Change password fields state
  const [pwdCurrentPassword, setPwdCurrentPassword] = useState("");
  const [pwdNewPassword, setPwdNewPassword] = useState("");
  const [pwdConfirmPassword, setPwdConfirmPassword] = useState("");
  const [showPwdCurrent, setShowPwdCurrent] = useState(false);
  const [showPwdNew, setShowPwdNew] = useState(false);
  const [showPwdConfirm, setShowPwdConfirm] = useState(false);

  const [pwdChanging, setPwdChanging] = useState(false);
  const [pwdSuccessMsg, setPwdSuccessMsg] = useState("");
  const [pwdErrorMsg, setPwdErrorMsg] = useState("");

  const getToken = () => localStorage.getItem("sv_token") || localStorage.getItem("token") || "";

  useEffect(() => {
    fetchProfile();
  }, []);

  async function fetchProfile() {
    try {
      setProfileLoading(true);
      const token = getToken();
      const res = await fetch("/api/user/profile", {
        headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) }
      });
      if (res.ok) {
        const data = await res.json();
        setFullName(data.fullName || "");
        setEmail(data.email || "");
        setOriginalEmail(data.email || "");
        if (onProfileUpdated) {
          onProfileUpdated(data);
        }
      }
    } catch {
      setProfileErrorMsg("Failed to load profile information.");
    } finally {
      setProfileLoading(false);
    }
  }

  async function handleSaveProfile(e) {
    if (e) e.preventDefault();
    setProfileSuccessMsg("");
    setProfileErrorMsg("");

    const trimmedName = fullName.trim();
    const trimmedEmail = email.trim();

    if (!trimmedName) {
      setProfileErrorMsg("Full name cannot be blank.");
      return;
    }
    if (!trimmedEmail) {
      setProfileErrorMsg("Email address cannot be blank.");
      return;
    }

    const isEmailChanging = trimmedEmail.toLowerCase() !== originalEmail.toLowerCase();
    if (isEmailChanging && !currentPasswordForEmail) {
      setProfileErrorMsg("Please enter your current password to authorize changing your email address.");
      return;
    }

    setProfileSaving(true);
    try {
      const token = getToken();
      const res = await fetch("/api/user/profile", {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        },
        body: JSON.stringify({
          fullName: trimmedName,
          email: trimmedEmail,
          currentPassword: currentPasswordForEmail || undefined
        })
      });

      const data = await res.json();
      if (res.ok && data.success) {
        setProfileSuccessMsg("Profile updated successfully!");
        setOriginalEmail(trimmedEmail);
        setCurrentPasswordForEmail("");
        if (showToast) showToast("Profile information updated successfully.");
        if (data.user && onProfileUpdated) {
          onProfileUpdated(data.user);
        }
      } else {
        setProfileErrorMsg(data.message || "Failed to update profile.");
      }
    } catch {
      setProfileErrorMsg("Network error occurred while saving profile changes.");
    } finally {
      setProfileSaving(false);
    }
  }

  async function handleChangePassword(e) {
    if (e) e.preventDefault();
    setPwdSuccessMsg("");
    setPwdErrorMsg("");

    if (!pwdCurrentPassword) {
      setPwdErrorMsg("Please enter your current password.");
      return;
    }
    if (!pwdNewPassword) {
      setPwdErrorMsg("Please enter a new password.");
      return;
    }
    if (pwdNewPassword !== pwdConfirmPassword) {
      setPwdErrorMsg("New password and confirm password do not match.");
      return;
    }
    if (pwdNewPassword === pwdCurrentPassword) {
      setPwdErrorMsg("New password cannot be identical to your current password.");
      return;
    }

    setPwdChanging(true);
    try {
      const token = getToken();
      const res = await fetch("/api/user/change-password", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        },
        body: JSON.stringify({
          currentPassword: pwdCurrentPassword,
          newPassword: pwdNewPassword,
          confirmPassword: pwdConfirmPassword
        })
      });

      const data = await res.json();
      if (res.ok && (data.success || data.message)) {
        setPwdSuccessMsg("Login password changed successfully!");
        setPwdCurrentPassword("");
        setPwdNewPassword("");
        setPwdConfirmPassword("");
        if (showToast) showToast("Login password changed successfully.");
      } else {
        setPwdErrorMsg(data.message || "Failed to change password. Please check your credentials.");
      }
    } catch {
      setPwdErrorMsg("Network error occurred while changing password.");
    } finally {
      setPwdChanging(false);
    }
  }

  const isEmailChanging = email.trim().toLowerCase() !== originalEmail.trim().toLowerCase();

  return (
    <div className="sv-tab-pane sv-settings-pane">
      {/* Header */}
      <div className="sv-pane-header">
        <div className="sv-profile-header-title-row">
          <h2 className="sv-profile-pane-title">Edit Profile</h2>
          <p className="sv-profile-pane-subtitle">
            Manage your personal profile details and update your master login password.
          </p>
        </div>
      </div>

      <div className="sv-profile-grid">
        {/* SECTION A: Personal Information */}
        <div className="sv-profile-card">
          <div className="sv-profile-card-header">
            <div className="sv-profile-card-icon-wrap">
              <UserIcon size={22} className="sv-profile-card-icon" />
            </div>
            <div>
              <h3 className="sv-profile-card-title">Personal Information</h3>
              <p className="sv-profile-card-desc">Update your display name and email address.</p>
            </div>
          </div>

          {profileSuccessMsg && (
            <div className="sv-profile-alert sv-profile-alert-success">
              <CheckCircle size={18} />
              <span>{profileSuccessMsg}</span>
            </div>
          )}

          {profileErrorMsg && (
            <div className="sv-profile-alert sv-profile-alert-error">
              <AlertTriangle size={18} />
              <span>{profileErrorMsg}</span>
            </div>
          )}

          <form onSubmit={handleSaveProfile} className="sv-profile-form">
            <div className="sv-profile-field-group">
              <label className="sv-profile-label">Full Name</label>
              <div className="sv-profile-input-wrap">
                <input
                  type="text"
                  className="sv-profile-input"
                  placeholder="Enter your full name"
                  value={fullName}
                  onChange={(e) => {
                    setFullName(e.target.value);
                    setProfileErrorMsg("");
                  }}
                  required
                  disabled={profileLoading || profileSaving}
                />
              </div>
            </div>

            <div className="sv-profile-field-group">
              <label className="sv-profile-label">Email Address</label>
              <div className="sv-profile-input-wrap">
                <input
                  type="email"
                  className="sv-profile-input"
                  placeholder="Enter your email address"
                  value={email}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    setProfileErrorMsg("");
                  }}
                  required
                  disabled={profileLoading || profileSaving}
                />
              </div>
              <span className="sv-profile-hint">
                Used for account identity and security breach alerts.
              </span>
            </div>

            {isEmailChanging && (
              <div className="sv-profile-email-confirm-box" style={{ marginTop: 12, padding: 14, background: "var(--sv-surface-hover)", borderRadius: 10, border: "1px solid var(--sv-border)" }}>
                <p style={{ margin: "0 0 10px 0", fontSize: "13.5px", color: "var(--sv-text-primary)", fontWeight: 600 }}>
                  Security Verification Required
                </p>
                <p style={{ margin: "0 0 12px 0", fontSize: "13px", color: "var(--sv-text-secondary)" }}>
                  Enter your current password to authorize updating your email address to <strong>{email}</strong>.
                </p>
                <div className="sv-profile-field-group">
                  <label className="sv-profile-label">Current Password</label>
                  <div className="sv-profile-input-wrap">
                    <input
                      type={showCurrentPasswordForEmail ? "text" : "password"}
                      className="sv-profile-input"
                      placeholder="Enter your current password"
                      value={currentPasswordForEmail}
                      onChange={(e) => setCurrentPasswordForEmail(e.target.value)}
                      required={isEmailChanging}
                      disabled={profileSaving}
                    />
                    <button
                      type="button"
                      className="sv-profile-pwd-toggle"
                      onClick={() => setShowCurrentPasswordForEmail(!showCurrentPasswordForEmail)}
                    >
                      {showCurrentPasswordForEmail ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                </div>
              </div>
            )}

            <div className="sv-profile-card-actions" style={{ marginTop: 20 }}>
              <button
                type="submit"
                className="sv-btn-save-profile"
                disabled={profileLoading || profileSaving}
              >
                {profileSaving ? (
                  <>
                    <RefreshCw size={16} className="sv-spin" />
                    <span>Saving Changes...</span>
                  </>
                ) : (
                  <>
                    <Check size={16} />
                    <span>Save Changes</span>
                  </>
                )}
              </button>
            </div>
          </form>
        </div>

        {/* SECTION B: Change Login Password */}
        <div className="sv-profile-card">
          <div className="sv-profile-card-header">
            <div className="sv-profile-card-icon-wrap">
              <KeyRound size={22} className="sv-profile-card-icon" />
            </div>
            <div>
              <h3 className="sv-profile-card-title">Change Login Password</h3>
              <p className="sv-profile-card-desc">Update the password used to sign in to SecureVault.</p>
            </div>
          </div>

          {pwdSuccessMsg && (
            <div className="sv-profile-alert sv-profile-alert-success">
              <CheckCircle size={18} />
              <span>{pwdSuccessMsg}</span>
            </div>
          )}

          {pwdErrorMsg && (
            <div className="sv-profile-alert sv-profile-alert-error">
              <AlertTriangle size={18} />
              <span>{pwdErrorMsg}</span>
            </div>
          )}

          <form onSubmit={handleChangePassword} className="sv-profile-form">
            <div className="sv-profile-field-group">
              <label className="sv-profile-label">Current Password</label>
              <div className="sv-profile-input-wrap">
                <input
                  type={showPwdCurrent ? "text" : "password"}
                  className="sv-profile-input"
                  placeholder="Enter your current password"
                  value={pwdCurrentPassword}
                  onChange={(e) => {
                    setPwdCurrentPassword(e.target.value);
                    setPwdErrorMsg("");
                  }}
                  required
                  disabled={pwdChanging}
                />
                <button
                  type="button"
                  className="sv-profile-pwd-toggle"
                  onClick={() => setShowPwdCurrent(!showPwdCurrent)}
                >
                  {showPwdCurrent ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>

            <div className="sv-profile-field-group">
              <label className="sv-profile-label">New Password</label>
              <div className="sv-profile-input-wrap">
                <input
                  type={showPwdNew ? "text" : "password"}
                  className="sv-profile-input"
                  placeholder="Enter your new password"
                  value={pwdNewPassword}
                  onChange={(e) => {
                    setPwdNewPassword(e.target.value);
                    setPwdErrorMsg("");
                  }}
                  required
                  disabled={pwdChanging}
                />
                <button
                  type="button"
                  className="sv-profile-pwd-toggle"
                  onClick={() => setShowPwdNew(!showPwdNew)}
                >
                  {showPwdNew ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
              {pwdNewPassword && (
                <div style={{ marginTop: 8 }}>
                  <PasswordStrengthMeter analysis={validatePassword(pwdNewPassword, { fullName, email })} />
                </div>
              )}
            </div>

            <div className="sv-profile-field-group">
              <label className="sv-profile-label">Confirm New Password</label>
              <div className="sv-profile-input-wrap">
                <input
                  type={showPwdConfirm ? "text" : "password"}
                  className="sv-profile-input"
                  placeholder="Re-enter your new password"
                  value={pwdConfirmPassword}
                  onChange={(e) => {
                    setPwdConfirmPassword(e.target.value);
                    setPwdErrorMsg("");
                  }}
                  required
                  disabled={pwdChanging}
                />
                <button
                  type="button"
                  className="sv-profile-pwd-toggle"
                  onClick={() => setShowPwdConfirm(!showPwdConfirm)}
                >
                  {showPwdConfirm ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>

              {pwdConfirmPassword && (
                <div className="sv-profile-pwd-match-hint" style={{ marginTop: 6, fontSize: "13px" }}>
                  {pwdNewPassword === pwdConfirmPassword ? (
                    <span style={{ color: isDark ? "#A3D62E" : "#16a34a", display: "inline-flex", alignItems: "center", gap: 5 }}>
                      <CheckCircle size={14} /> Passwords match
                    </span>
                  ) : (
                    <span style={{ color: "#ef4444", display: "inline-flex", alignItems: "center", gap: 5 }}>
                      <XCircle size={14} /> Passwords do not match
                    </span>
                  )}
                </div>
              )}
            </div>

            <div className="sv-profile-card-actions" style={{ marginTop: 20 }}>
              <button
                type="submit"
                className="sv-btn-save-profile"
                disabled={pwdChanging}
              >
                {pwdChanging ? (
                  <>
                    <RefreshCw size={16} className="sv-spin" />
                    <span>Updating Password...</span>
                  </>
                ) : (
                  <>
                    <Lock size={16} />
                    <span>Change Password</span>
                  </>
                )}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}
