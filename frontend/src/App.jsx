import { useEffect, useState, useMemo } from "react";
import { Routes, Route, Navigate, useNavigate, useLocation } from "react-router-dom";
import {
  LockKeyhole,
  ArrowRight,
  Eye,
  EyeOff,
  Menu,
  X,
  Check,
  Sun,
  Moon,
  Shield,
  KeyRound,
  Users,
  BellRing
} from "lucide-react";
import Portal from "./Portal";
import "./portal.css";
import { validatePassword } from "./utils/passwordValidator";
import PasswordStrengthMeter from "./components/PasswordStrengthMeter";
import MfaVerification from "./components/MfaVerification";
import ForgotPassword from "./components/ForgotPassword";
import RecoveryKeyModal from "./components/RecoveryKeyModal";


const categories = [
  {
    word: "Secure User Authentication",
    color: "#6c8cff",
    description: "Verify identities and protect account access."
  },
  {
    word: "Password Vault",
    color: "#a78bfa",
    description: "Store and protect passwords in an encrypted vault."
  },
  {
    word: "Credential Organization",
    color: "#36bdb8",
    description: "Keep all credentials organized and easy to find."
  },
  {
    word: "Team and Admin Management",
    color: "#5685ff",
    description: "Manage team members, roles, and permissions."
  }
];
const ADMIN_ONLY_PATHS = new Set([
  "/user-management",
  "/security-monitoring",
  "/threat-analytics",
  "/breach-monitoring"
]);

function isAdminUser(user) {
  if (!user) return false;
  const role = user.role ? user.role.toUpperCase() : "";
  return role === "ADMIN" || role === "ROLE_ADMIN";
}

function ProtectedRoute({ user, requireAdmin = false, children }) {
  const location = useLocation();
  if (!user) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }
  if (requireAdmin && !isAdminUser(user)) {
    return <Navigate to="/dashboard" replace />;
  }
  return children;
}

export default function App() {
  const navigate = useNavigate();
  const location = useLocation();
  const [theme, setTheme] = useState(() => {
    const pref = localStorage.getItem("sv_theme_preference");
    if (pref === "system") {
      return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    }
    return localStorage.getItem("sv_theme") || "dark";
  });
  const [active, setActive] = useState(0);
  const [mode, setMode] = useState("login");
  const [mobileOpen, setMobileOpen] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [message, setMessage] = useState("");
  const [messageType, setMessageType] = useState("info");
  const [busy, setBusy] = useState(false);
  const [currentUser, setCurrentUser] = useState(() => {
    try {
      const savedToken = localStorage.getItem("sv_token") || localStorage.getItem("token");
      const savedUser = localStorage.getItem("sv_user");
      if (!savedToken || !savedUser) return null;
      const parsed = JSON.parse(savedUser);
      return parsed ? { ...parsed, token: parsed.token || savedToken } : null;
    } catch {
      return null;
    }
  });
  const [token, setToken] = useState(
    () => localStorage.getItem("sv_token") || localStorage.getItem("token") || ""
  );
  const [mfaChallenge, setMfaChallenge] = useState(() => {
    try {
      const stored = sessionStorage.getItem("sv_mfa_challenge");
      return stored ? JSON.parse(stored) : null;
    } catch {
      return null;
    }
  });

  const [pendingRegistration, setPendingRegistration] = useState(null);

  function handleUpdateCurrentUser(updated) {
    setCurrentUser(updated);
    if (updated) {
      try {
        localStorage.setItem("sv_user", JSON.stringify(updated));
      } catch {}
      if (updated.token) {
        setToken(updated.token);
      }
    }
  }

  function getPostLoginPath(userObj) {
    const requestedPath = location.state?.from?.pathname;
    if (requestedPath && requestedPath !== "/" && requestedPath !== "/login") {
      if (ADMIN_ONLY_PATHS.has(requestedPath) && !isAdminUser(userObj)) {
        return "/dashboard";
      }
      return requestedPath;
    }
    return "/password";
  }

  function handleMfaSuccess(data) {
    const userObj = {
      ...data.user,
      role: data.user.role ? data.user.role.toUpperCase() : "USER",
      token: data.token
    };
    sessionStorage.removeItem("sv_mfa_challenge");
    localStorage.setItem("sv_token", data.token);
    localStorage.setItem("token", data.token);
    localStorage.setItem("sv_user", JSON.stringify(userObj));
    setToken(data.token);
    setCurrentUser(userObj);
    setMode("login");
    setMfaChallenge(null);
    setForm((prev) => ({ ...prev, password: "", confirmPassword: "" }));
    navigate(getPostLoginPath(userObj), { replace: true });
  }

  function handleMfaCancel() {
    sessionStorage.removeItem("sv_mfa_challenge");
    setMode("login");
    setMfaChallenge(null);
    setMessage("");
  }

  function handleAcknowledgeRecoveryKey() {
    if (!pendingRegistration) return;
    const { token: regToken, userObj } = pendingRegistration;
    localStorage.setItem("sv_token", regToken);
    localStorage.setItem("token", regToken);
    localStorage.setItem("sv_user", JSON.stringify(userObj));
    setToken(regToken);
    setCurrentUser(userObj);
    setPendingRegistration(null);
    setMode("login");
    navigate(getPostLoginPath(userObj), { replace: true });
  }

  function toggleTheme() {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  }

  useEffect(() => {
    localStorage.setItem("sv_theme", theme);
    document.documentElement.setAttribute("data-theme", theme);
    document.body.className = theme === "light" ? "light-mode" : "dark-mode";
  }, [theme]);

  // Listen to OS theme changes if user selected "system"
  useEffect(() => {
    const mediaQuery = window.matchMedia("(prefers-color-scheme: dark)");
    const handleChange = () => {
      const pref = localStorage.getItem("sv_theme_preference");
      if (pref === "system") {
        setTheme(mediaQuery.matches ? "dark" : "light");
      }
    };
    mediaQuery.addEventListener("change", handleChange);
    return () => mediaQuery.removeEventListener("change", handleChange);
  }, []);

  const [form, setForm] = useState({
    fullName: "",
    username: "",
    email: "",
    password: "",
    confirmPassword: "",
    accepted: false
  });

  useEffect(() => {
    if (window.location.hash) {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
    if (location.pathname === "/login") {
      if (mode !== "mfa" && mode !== "recovery_key") {
        setMode("login");
      }
      const accountEl = document.getElementById("account");
      if (accountEl && window.innerWidth <= 960) {
        accountEl.scrollIntoView({ behavior: "smooth", block: "start" });
      } else {
        window.scrollTo(0, 0);
      }
    } else {
      window.scrollTo(0, 0);
    }
  }, [location.pathname]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setActive((previous) => (previous + 1) % categories.length);
    }, 2600);

    return () => window.clearInterval(timer);
  }, []);

  const current = categories[active];

  // Strong password analysis
  const passwordAnalysis = useMemo(() => {
    return validatePassword(form.password, {
      fullName: form.fullName,
      email: form.email
    });
  }, [form.password, form.fullName, form.email]);

  function changeField(event) {
    const { name, value, checked, type } = event.target;

    setForm((previous) => ({
      ...previous,
      [name]: type === "checkbox" ? checked : value
    }));
  }

  function changeMode(next) {
    setMode(next);
    setMessage("");
    setMobileOpen(false);
    setShowPassword(false);
  }

  function goToAccount(next = "signup") {
    changeMode(next);

    document.getElementById("account")?.scrollIntoView({
      behavior: "smooth",
      block: "center"
    });
  }

  function handleLogout(customMessage) {
    const savedToken = localStorage.getItem("sv_token");
    if (savedToken) {
      fetch("/api/auth/logout", {
        method: "POST",
        headers: { Authorization: `Bearer ${savedToken}` },
        credentials: "include"
      }).catch(() => {});
    }
    localStorage.removeItem("sv_token");
    localStorage.removeItem("token");
    localStorage.removeItem("sv_user");
    sessionStorage.removeItem("sv_mfa_challenge");
    setCurrentUser(null);
    setToken("");
    setMode("login");
    setMessage(typeof customMessage === "string" ? customMessage : "You have been signed out safely.");
    setMessageType(typeof customMessage === "string" && customMessage.includes("revoked") ? "error" : "info");
    if (location.pathname !== "/") {
      navigate("/login", { replace: true });
    }
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setMessage("");

    if (mode === "signup") {
      if (!form.fullName.trim()) {
        setMessageType("error");
        setMessage("Please enter your full name.");
        return;
      }

      if (!form.email.trim()) {
        setMessageType("error");
        setMessage("Please enter your email address.");
        return;
      }

      if (!passwordAnalysis.valid) {
        setMessageType("error");
        setMessage(passwordAnalysis.errors[0] || "Please fulfill all password security requirements.");
        return;
      }

      if (form.password !== form.confirmPassword) {
        setMessageType("error");
        setMessage("Your passwords do not match.");
        return;
      }

      if (!form.accepted) {
        setMessageType("error");
        setMessage("Please accept the terms to continue.");
        return;
      }

      setBusy(true);
      try {
        const emailTrimmed = form.email.trim();
        const autoUsername = emailTrimmed.split("@")[0].replace(/[^a-zA-Z0-9_]/g, "") || "user_" + Date.now().toString(36);
        const response = await fetch("/api/auth/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "include",
          body: JSON.stringify({
            fullName: form.fullName.trim(),
            username: autoUsername,
            email: emailTrimmed,
            password: form.password
          })
        });

        const data = await response.json().catch(() => null);

        if (!response.ok) {
          throw new Error((data && data.message) || "Registration failed. Please check your information.");
        }

        if (data && data.token && data.user) {
          const userObj = {
            ...data.user,
            role: data.user.role ? data.user.role.toUpperCase() : "USER",
            token: data.token
          };
          setForm({
            fullName: "",
            username: "",
            email: "",
            password: "",
            confirmPassword: "",
            accepted: false
          });

          if (data.recoveryKey) {
            setPendingRegistration({
              token: data.token,
              userObj,
              recoveryKey: data.recoveryKey
            });
            setMode("recovery_key");
          } else {
            localStorage.setItem("sv_token", data.token);
            localStorage.setItem("token", data.token);
            localStorage.setItem("sv_user", JSON.stringify(userObj));
            setToken(data.token);
            setCurrentUser(userObj);
            setMessageType("success");
            setMessage(data.message || "Registration successful! Welcome to SecureVault.");
            navigate(getPostLoginPath(userObj), { replace: true });
          }
        }
      } catch (err) {
        setMessageType("error");
        let displayErr = err.message || "Unable to reach server. Make sure the backend is running.";
        if (displayErr.toLowerCase().includes("account is suspended")) {
          displayErr = "Account is suspended.";
        }
        setMessage(displayErr);
      } finally {
        setBusy(false);
      }
    } else {
      if (!form.email.trim()) {
        setMessageType("error");
        setMessage("Please enter your email address.");
        return;
      }

      if (!form.password) {
        setMessageType("error");
        setMessage("Please enter your password.");
        return;
      }

      setBusy(true);
      try {
        const response = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "include",
          body: JSON.stringify({
            email: form.email.trim(),
            password: form.password,
            userAgent: navigator.userAgent
          })
        });

        const data = await response.json().catch(() => null);

        if (!response.ok) {
          let errorMsg = (data && data.message) || "Invalid email address or password.";
          if (errorMsg.toLowerCase().includes("account is suspended")) {
            errorMsg = "Account is suspended.";
          }
          throw new Error(errorMsg);
        }

        if (data && data.mfaRequired && data.mfaToken) {
          const challengeObj = {
            mfaToken: data.mfaToken,
            email: form.email.trim()
          };
          sessionStorage.setItem("sv_mfa_challenge", JSON.stringify(challengeObj));
          setMfaChallenge(challengeObj);
          setMode("mfa");
          setMessage("");
          return;
        }

        if (data && data.token && data.user) {
          const userObj = {
            ...data.user,
            role: data.user.role ? data.user.role.toUpperCase() : "USER",
            token: data.token
          };
          localStorage.setItem("sv_token", data.token);
          localStorage.setItem("token", data.token);
          localStorage.setItem("sv_user", JSON.stringify(userObj));
          setToken(data.token);
          setCurrentUser(userObj);
          setMessageType("success");
          setMessage(data.message || "Welcome back! Login successful.");
          setForm((prev) => ({ ...prev, password: "", confirmPassword: "" }));
          navigate(getPostLoginPath(userObj), { replace: true });
        }
      } catch (err) {
        setMessageType("error");
        let displayErr = err.message || "Unable to reach server. Make sure the backend is running.";
        if (displayErr.toLowerCase().includes("account is suspended")) {
          displayErr = "Account is suspended.";
        }
        setMessage(displayErr);
      } finally {
        setBusy(false);
      }
    }
  }

  const activeToken =
    currentUser?.token || token || localStorage.getItem("sv_token") || localStorage.getItem("token") || "";

  const landingView = (
    <div className={`sv-app ${theme === "light" ? "light-theme" : "dark-theme"}`}>
      <header className="sv-header">
        <a
          className="sv-brand"
          href="/"
          aria-label="SecureVault home"
          onClick={(e) => {
            e.preventDefault();
            setMobileOpen(false);
            navigate("/");
            window.scrollTo({ top: 0, behavior: "smooth" });
          }}
        >
          <img src="/securevault-logo.png" alt="SecureVault Logo" />
          <span>
            Secure<span className="brand-accent">Vault</span>
          </span>
        </a>

        <nav className={`sv-nav ${mobileOpen ? "open" : ""}`}>
          <a
            href="#about"
            onClick={(e) => {
              setMobileOpen(false);
              const el = document.getElementById("about");
              if (el) {
                e.preventDefault();
                el.scrollIntoView({ behavior: "smooth" });
              }
            }}
          >
            About
          </a>

          <a
            href="#features"
            onClick={(e) => {
              setMobileOpen(false);
              const el = document.getElementById("features");
              if (el) {
                e.preventDefault();
                el.scrollIntoView({ behavior: "smooth" });
              }
            }}
          >
            Features
          </a>
        </nav>

        <div className="sv-header-actions">
          <a
            href="#about"
            className="sv-header-link"
            onClick={(e) => {
              const el = document.getElementById("about");
              if (el) {
                e.preventDefault();
                el.scrollIntoView({ behavior: "smooth" });
              }
            }}
          >
            About
          </a>

          <a
            href="#features"
            className="sv-header-link"
            onClick={(e) => {
              const el = document.getElementById("features");
              if (el) {
                e.preventDefault();
                el.scrollIntoView({ behavior: "smooth" });
              }
            }}
          >
            Features
          </a>

          <button
            className="sv-theme-toggle-btn"
            onClick={toggleTheme}
            title={`Switch to ${theme === "dark" ? "Light" : "Dark"} theme`}
            aria-label="Toggle Theme"
          >
            {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            <span>{theme === "dark" ? "Light" : "Dark"}</span>
          </button>
        </div>

        <button
          className="sv-menu-button"
          aria-label={mobileOpen ? "Close menu" : "Open menu"}
          aria-expanded={mobileOpen}
          onClick={() => setMobileOpen(!mobileOpen)}
        >
          {mobileOpen ? <X size={21} /> : <Menu size={21} />}
        </button>
      </header>

      <main id="home">
        <section className="sv-hero">
          <div className="sv-hero-copy">
            <h1>
              Every credential,    <br />

              <span className="sv-muted-heading">
          
           One vault,Complete control.    
              </span>
              <br />

              <span
                className="sv-changing-word"
                key={current.word}
                style={{ "--word-color": theme === "dark" ? "#A3D62E" : current.color }}
              >
                <span className="category-content">
                  <span>{current.word}.</span>
                  <span className="category-description">

                  </span>
                </span>
              </span>
            </h1>
          </div>

          <section
            className={`sv-auth-card ${mode === "mfa" ? "sv-auth-card-mfa" : ""}`}
            id="account"
            aria-labelledby="auth-title"
            style={{
              border:
                mode === "mfa"
                  ? `1.5px solid ${theme === "dark" ? "rgba(163, 214, 46, 0.45)" : "#166534"}`
                  : `1px solid ${theme === "dark" ? "rgba(163, 214, 46, 0.28)" : "#166534"}`
            }}
          >
            {currentUser ? (
              <div className="sv-account-active">
                <div className="sv-card-top">
                  <div className="sv-secure-label">
                    <i></i> VAULT UNLOCKED
                  </div>
                </div>

                <div className="sv-user-details-card">
                  <div className="sv-user-avatar">
                    {currentUser.fullName ? currentUser.fullName.charAt(0).toUpperCase() : "U"}
                  </div>
                  <h3>{currentUser.fullName}</h3>
                  <p className="sv-user-handle">@{currentUser.username}</p>
                  <p className="sv-user-email">{currentUser.email}</p>

                  <div className="sv-account-meta">
                    <span>Master Vault</span>
                    <strong>Active & Secured</strong>
                  </div>

                  {message && (
                    <div className={`sv-message ${messageType}`} role="status">
                      {message}
                    </div>
                  )}

                  <div className="sv-user-actions" style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                    <button
                      type="button"
                      className="sv-primary"
                      onClick={() => navigate("/password")}
                    >
                      Open Password Vault <ArrowRight size={16} />
                    </button>
                    <button
                      type="button"
                      className="sv-primary sv-logout-action"
                      onClick={handleLogout}
                    >
                      Lock Vault & Sign Out
                    </button>
                  </div>
                </div>
              </div>
            ) : mode === "mfa" && mfaChallenge ? (
              <MfaVerification
                mfaToken={mfaChallenge.mfaToken}
                email={mfaChallenge.email}
                theme={theme}
                onSuccess={handleMfaSuccess}
                onCancel={handleMfaCancel}
              />
            ) : mode === "recovery_key" && pendingRegistration ? (
              <RecoveryKeyModal
                recoveryKey={pendingRegistration.recoveryKey}
                username={pendingRegistration.userObj?.username}
                theme={theme}
                onAcknowledge={handleAcknowledgeRecoveryKey}
                isRegistration={true}
              />
            ) : mode === "forgot" ? (
              <ForgotPassword
                theme={theme}
                onBackToLogin={(successMsg) => {
                  changeMode("login");
                  if (successMsg) {
                    setMessage(successMsg);
                    setMessageType("success");
                  }
                }}
              />
            ) : (
              <>
                <h2 id="auth-title">
                  {mode === "signup" ? (
                    "Create an account"
                  ) : (
                    <span className="sv-auth-split-title">
                      <span className="sv-title-main">Sign in</span>
                      <span className="sv-title-sub">to access vault</span>
                    </span>
                  )}
                </h2>

                {mode === "signup" && (
                  <p className="sv-card-description">
                    Create an account to keep everything protected.
                  </p>
                )}

                {/* Sign in first, Create account second */}
                <div
                  className="sv-auth-tabs"
                  role="tablist"
                  aria-label="Account access"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={mode === "login"}
                    className={mode === "login" ? "active" : ""}
                    onClick={() => changeMode("login")}
                  >
                    Sign in
                  </button>

                  <button
                    type="button"
                    role="tab"
                    aria-selected={mode === "signup"}
                    className={mode === "signup" ? "active" : ""}
                    onClick={() => changeMode("signup")}
                  >
                    Create account
                  </button>
                </div>

                <form
                  className="sv-form"
                  onSubmit={handleSubmit}
                  noValidate
                >
                  {mode === "signup" && (
                    <>
                      <label htmlFor="fullName">Full name</label>

                      <input
                        id="fullName"
                        name="fullName"
                        autoComplete="name"
                        placeholder="Enter your full name"
                        value={form.fullName}
                        onChange={changeField}
                        maxLength={100}
                        required
                        disabled={busy}
                      />
                    </>
                  )}

                  <label htmlFor="email">Email address</label>

                  <input
                    id="email"
                    name="email"
                    type={mode === "signup" ? "email" : "text"}
                    autoComplete="email"
                    placeholder={
                      mode === "signup" ? "you@example.com" : "Enter your email address"
                    }
                    value={form.email}
                    onChange={changeField}
                    maxLength={255}
                    required
                    disabled={busy}
                  />

                  <div className="sv-password-label">
                    <label htmlFor="password">Password</label>

                    {mode === "login" && (
                      <button
                        type="button"
                        className="sv-text-link"
                        onClick={() => changeMode("forgot")}
                      >
                        Forgot password?
                      </button>
                    )}
                  </div>

                  <div className="sv-password-field">
                    <input
                      id="password"
                      name="password"
                      type={showPassword ? "text" : "password"}
                      autoComplete={
                        mode === "signup"
                          ? "new-password"
                          : "current-password"
                      }
                      placeholder={
                        mode === "signup"
                          ? "Create a strong password"
                          : "Enter your password"
                      }
                      value={form.password}
                      onChange={changeField}
                      minLength={mode === "signup" ? 8 : 1}
                      required
                      disabled={busy}
                    />

                    <button
                      type="button"
                      aria-label={
                        showPassword ? "Hide password" : "Show password"
                      }
                      onClick={() => setShowPassword(!showPassword)}
                    >
                      {showPassword
                        ? <EyeOff size={17} />
                        : <Eye size={17} />}
                    </button>
                  </div>

                  {mode === "signup" && (
                    <>
                      <PasswordStrengthMeter
                        analysis={passwordAnalysis}
                        showChecklist={true}
                        showSuggestions={true}
                      />

                      <label htmlFor="confirmPassword">
                        Confirm password
                      </label>

                      <input
                        id="confirmPassword"
                        name="confirmPassword"
                        type="password"
                        autoComplete="new-password"
                        placeholder="Re-enter your password"
                        value={form.confirmPassword}
                        onChange={changeField}
                        required
                        disabled={busy}
                      />

                      <label className="sv-terms">
                        <input
                          type="checkbox"
                          name="accepted"
                          checked={form.accepted}
                          onChange={changeField}
                          disabled={busy}
                        />

                        <span>
                          I agree to the{" "}
                          <a
                            href="#terms"
                            onClick={(event) => event.preventDefault()}
                          >
                            Terms
                          </a>
                          {" "}and{" "}
                          <a
                            href="#privacy"
                            onClick={(event) => event.preventDefault()}
                          >
                            Privacy Policy
                          </a>.
                        </span>
                      </label>
                    </>
                  )}

                  {message && (
                    <div
                      className={`sv-message ${messageType}`}
                      role="status"
                    >
                      {message}
                    </div>
                  )}

                  <button
                    className="sv-primary sv-submit"
                    type="submit"
                    disabled={busy}
                  >
                    {busy
                      ? "PLEASE WAIT..."
                      : mode === "signup"
                      ? "CREATE SECURE ACCOUNT"
                      : "SIGN IN SECURELY"}
                    {" "}
                    <ArrowRight size={16} />
                  </button>
                </form>

                <p className="sv-bottom-prompt">
                  {mode === "signup"
                    ? "Already have an account?"
                    : "New to SecureVault?"}

                  <button
                    type="button"
                    onClick={() =>
                      changeMode(mode === "signup" ? "login" : "signup")
                    }
                  >
                    {mode === "signup"
                      ? "Sign in"
                      : "Create an account"}
                  </button>
                </p>
              </>
            )}
          </section>
        </section>

        <section className="sv-about-section" id="about">
          <div className="sv-about-inner">
            <div className="sv-about-heading">
              <h2 className="sv-about-title">
                ABOUT SECUREVAULT
              </h2>
              <p className="sv-about-lead">
                Your data is protected with AES-256 encryption, and only you can unlock your vault.
                Share credentials safely with your team, with view, edit or full-control permissions.
                Stay protected with multi-factor login, a password generator and real-time security alerts.
              </p>
            </div>

            <div className="sv-about-cards-grid">
              <div className="sv-about-card">
                <div className="sv-about-card-icon blue">
                  <KeyRound size={22} />
                </div>
                <h3>AES-256 Vault Encryption</h3>
                <p>Your data is protected with AES-256 encryption, and only you can unlock your vault.</p>
              </div>

              <div className="sv-about-card">
                <div className="sv-about-card-icon teal">
                  <Users size={22} />
                </div>
                <h3>Team Credential Sharing</h3>
                <p>Share credentials safely with your team, with view, edit or full-control permissions.</p>
              </div>

              <div className="sv-about-card">
                <div className="sv-about-card-icon amber">
                  <BellRing size={22} />
                </div>
                <h3>Multi-Factor & Real-Time Alerts</h3>
                <p>Stay protected with multi-factor login, a password generator and real-time security alerts.</p>
              </div>
            </div>
          </div>
        </section>

        <section className="sv-features-section" id="features">
          <div className="sv-section-heading">
            <span className="sv-section-eyebrow">
              ONE VAULT. EVERYTHING.
            </span>

            <h2>Your essentials, all in one place.</h2>
          </div>

          
<div className="sv-feature-grid">
  {categories.map((item, index) => (
    <button
      key={item.word}
      className={`sv-feature-card ${
        active === index ? "selected" : ""
      }`}
      style={{ "--word-color": theme === "dark" ? "#A3D62E" : item.color }}
      onClick={() => {
        setActive(index);
        document.getElementById("home")?.scrollIntoView({
          behavior: "smooth"
        });
      }}
    >
      <span className="sv-feature-number">
        {String(index + 1).padStart(2, "0")}
      </span>

      <h3>{item.word}</h3>
      <p>{item.description}</p>

      <span className="sv-feature-link">
        Explore <ArrowRight size={14} />
      </span>
    </button>
  ))}
</div>
        </section>
      </main>

      <footer className="sv-footer">
        <a
          className="sv-brand"
          href="/"
          onClick={(e) => {
            e.preventDefault();
            navigate("/");
            window.scrollTo({ top: 0, behavior: "smooth" });
          }}
        >
          <img src="/securevault-logo.png" alt="" />

          <span>
            Secure<span className="brand-accent">Vault</span>
          </span>
        </a>

        <span>© 2026 SecureVault</span>

        <span>
          <LockKeyhole size={13} />
          Your security matters.
        </span>
      </footer>
    </div>
  );

  const portalElement = (
    <Portal
      currentUser={currentUser ? { ...currentUser, token: activeToken } : null}
      onLogout={handleLogout}
      theme={theme}
      onToggleTheme={toggleTheme}
      onUpdateCurrentUser={handleUpdateCurrentUser}
      token={activeToken}
    />
  );

  return (
    <Routes>
      <Route path="/" element={landingView} />
      <Route
        path="/login"
        element={currentUser ? <Navigate to={getPostLoginPath(currentUser)} replace /> : landingView}
      />

      {/* Authenticated Routes (USER & ADMIN) */}
      <Route
        path="/dashboard"
        element={<ProtectedRoute user={currentUser}>{portalElement}</ProtectedRoute>}
      />
      <Route
        path="/password"
        element={<ProtectedRoute user={currentUser}>{portalElement}</ProtectedRoute>}
      />
      <Route
        path="/settings"
        element={<ProtectedRoute user={currentUser}>{portalElement}</ProtectedRoute>}
      />
      <Route
        path="/profile"
        element={<ProtectedRoute user={currentUser}>{portalElement}</ProtectedRoute>}
      />
      <Route
        path="/notifications"
        element={<ProtectedRoute user={currentUser}>{portalElement}</ProtectedRoute>}
      />
      <Route
        path="/audit-logs"
        element={<ProtectedRoute user={currentUser}>{portalElement}</ProtectedRoute>}
      />

      {/* Admin-Only Protected Routes (ADMIN) */}
      <Route
        path="/user-management"
        element={
          <ProtectedRoute user={currentUser} requireAdmin={true}>
            {portalElement}
          </ProtectedRoute>
        }
      />
      <Route
        path="/security-monitoring"
        element={
          <ProtectedRoute user={currentUser} requireAdmin={true}>
            {portalElement}
          </ProtectedRoute>
        }
      />
      <Route
        path="/threat-analytics"
        element={
          <ProtectedRoute user={currentUser} requireAdmin={true}>
            {portalElement}
          </ProtectedRoute>
        }
      />
      <Route
        path="/breach-monitoring"
        element={
          <ProtectedRoute user={currentUser} requireAdmin={true}>
            {portalElement}
          </ProtectedRoute>
        }
      />

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
