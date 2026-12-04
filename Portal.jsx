import React, { useState, useEffect, useMemo, useRef } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  Users,
  FileText,
  Search,
  UserPlus,
  RefreshCw,
  Lock,
  Unlock,
  AlertTriangle,
  CheckCircle,
  XCircle,
  LogOut,
  Sun,
  Moon,
  Database,
  Cpu,
  Globe,
  Download,
  Upload,
  Filter,
  Check,
  X,
  UserCheck,
  UserX,
  Radio,
  Layers,
  KeyRound,
  Eye,
  EyeOff,
  LockKeyhole,
  Key,
  LayoutDashboard,
  Folder,
  HelpCircle,
  Info,
  ShieldCheck as ShieldCheckIcon,
  Star,
  Clock,
  ChevronRight,
  ChevronDown,
  Bell,
  CheckCheck,
  ExternalLink,
  Tag,
  Trash2,
  Edit3,
  ArrowUpDown,
  ChevronLeft,
  Settings,
  User as UserIcon,
  Laptop,
  Palette
} from "lucide-react";
import ThreatAnalytics from "./ThreatAnalytics";
import SecurityMonitoring from "./SecurityMonitoring";
import BreachMonitoring from "./BreachMonitoring";
import PasswordVault from "./PasswordVault";
import SecurityAuthenticationSettings from "./components/SecurityAuthenticationSettings";
import EditProfileSettings from "./components/EditProfileSettings";
import VaultProtectionSettings from "./components/VaultProtectionSettings";
import ActiveSessionsSettings from "./components/ActiveSessionsSettings";
import AppearanceSettings from "./components/AppearanceSettings";
import { validatePassword } from "./utils/passwordValidator";
import PasswordStrengthMeter from "./components/PasswordStrengthMeter";

const ROUTE_TO_TAB = {
  "/dashboard": "overview",
  "/password": "vault",
  "/user-management": "users",
  "/security-monitoring": "security",
  "/threat-analytics": "threats",
  "/breach-monitoring": "breaches",
  "/settings": "settings",
  "/profile": "profile",
  "/notifications": "notifications",
  "/audit-logs": "audit"
};

const TAB_TO_ROUTE = {
  overview: "/dashboard",
  vault: "/password",
  users: "/user-management",
  security: "/security-monitoring",
  threats: "/threat-analytics",
  breaches: "/breach-monitoring",
  settings: "/settings",
  profile: "/profile",
  notifications: "/notifications",
  audit: "/audit-logs"
};

export default function Portal({ currentUser, onLogout, theme, onToggleTheme, onUpdateCurrentUser, token: propToken }) {
  const location = useLocation();
  const navigate = useNavigate();
  const activeTab = ROUTE_TO_TAB[location.pathname] || "vault";
  const setActiveTab = (tab) => {
    const target = TAB_TO_ROUTE[tab] || "/password";
    if (location.pathname !== target) {
      navigate(target);
    }
  };
  const [secondarySidebarOpen, setSecondarySidebarOpen] = useState(true);
  const [activityRangeDays, setActivityRangeDays] = useState(30); // 7 | 30 | 0 (all recent)
  const [hoveredActionPoint, setHoveredActionPoint] = useState(null);
  const [hoveredCategoryName, setHoveredCategoryName] = useState(null);
  const [users, setUsers] = useState([]);
  const [vaultItems, setVaultItems] = useState([]);
  const [folders, setFolders] = useState([]);
  const [vaultNavRequest, setVaultNavRequest] = useState(null);
  const [userBreachSummary, setUserBreachSummary] = useState(null);
  const [userActivity, setUserActivity] = useState([]);
  const [notificationsData, setNotificationsData] = useState([]);
  const [notifFilter, setNotifFilter] = useState("ALL"); // ALL, BREACH, SHARING
  const [selectedNotif, setSelectedNotif] = useState(null);
  const [loadingNotifs, setLoadingNotifs] = useState(false);
  const [adminUnreadAlertsCount, setAdminUnreadAlertsCount] = useState(0);
  const [highlightedBreachCaseId, setHighlightedBreachCaseId] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [auditTotalElements, setAuditTotalElements] = useState(0);
  const [auditTotalPages, setAuditTotalPages] = useState(1);
  const [auditCurrentPage, setAuditCurrentPage] = useState(0);
  const [auditPageSize, setAuditPageSize] = useState(10);
  const [auditSearch, setAuditSearch] = useState("");
  const [auditActionFilter, setAuditActionFilter] = useState("ALL");
  const [auditUserFilter, setAuditUserFilter] = useState("ALL");
  const [auditDateRange, setAuditDateRange] = useState("all");
  const [auditStartDate, setAuditStartDate] = useState("");
  const [auditEndDate, setAuditEndDate] = useState("");
  const [auditSortField, setAuditSortField] = useState("performedAt");
  const [auditSortDir, setAuditSortDir] = useState("desc");
  const [auditAvailableActions, setAuditAvailableActions] = useState([]);
  const [auditAvailableUsers, setAuditAvailableUsers] = useState([]);
  const [auditLoading, setAuditLoading] = useState(false);
  const [systemStats, setSystemStats] = useState(null);
  const [loading, setLoading] = useState(false);
  const [refreshingBreach, setRefreshingBreach] = useState(false);
  const [searchUser, setSearchUser] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL"); // ALL, ACTIVE, SUSPENDED
  const [sortOrder, setSortOrder] = useState("NEWEST"); // NEWEST, OLDEST
  const [currentPage, setCurrentPage] = useState(1);
  const [entriesPerPage, setEntriesPerPage] = useState(10);
  const [showFilterDropdown, setShowFilterDropdown] = useState(false);
  const filterDropdownRef = useRef(null);
  const [searchLog, setSearchLog] = useState("");
  const [scanRunning, setScanRunning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [scanResult, setScanResult] = useState(null);
  const [showAddUserModal, setShowAddUserModal] = useState(false);
  const [showAddUserMenu, setShowAddUserMenu] = useState(false);
  const addUserMenuRef = useRef(null);

  // Bulk CSV Import states
  const [showImportCsvModal, setShowImportCsvModal] = useState(false);
  const [csvFile, setCsvFile] = useState(null);
  const [csvFileName, setCsvFileName] = useState("");
  const [csvParsedRows, setCsvParsedRows] = useState([]);
  const [csvValidationSummary, setCsvValidationSummary] = useState({ total: 0, valid: 0, duplicatesOrErrors: 0 });
  const [importStage, setImportStage] = useState("upload"); // upload, preview, importing, completed
  const [importResults, setImportResults] = useState(null);
  const [isImporting, setIsImporting] = useState(false);
  const [isDraggingCsv, setIsDraggingCsv] = useState(false);

  const [newUserForm, setNewUserForm] = useState({
    fullName: "",
    username: "",
    email: "",
    password: "",
    role: "USER"
  });
  const [notification, setNotification] = useState({ message: "", type: "" });

  // Settings & Edit Profile states
  const [settingsSection, setSettingsSection] = useState("profile");
  const [isVaultLocked, setIsVaultLocked] = useState(false);
  const [autoLockMinutes, setAutoLockMinutes] = useState(15);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [profileFullName, setProfileFullName] = useState(currentUser?.fullName || "");
  const [profileEmail, setProfileEmail] = useState(currentUser?.email || "");
  const [originalProfileEmail, setOriginalProfileEmail] = useState(currentUser?.email || "");
  const [profileCurrentPassword, setProfileCurrentPassword] = useState("");
  const [showProfileCurrentPassword, setShowProfileCurrentPassword] = useState(false);
  const [profileLoading, setProfileLoading] = useState(false);
  const [profileSaving, setProfileSaving] = useState(false);
  const [profileSuccessMsg, setProfileSuccessMsg] = useState("");
  const [profileErrorMsg, setProfileErrorMsg] = useState("");
  const [showAssessmentInfo, setShowAssessmentInfo] = useState(false);

  // Change Login Password states
  const [pwdCurrentPassword, setPwdCurrentPassword] = useState("");
  const [pwdNewPassword, setPwdNewPassword] = useState("");
  const [pwdConfirmPassword, setPwdConfirmPassword] = useState("");
  const [showPwdCurrent, setShowPwdCurrent] = useState(false);
  const [showPwdNew, setShowPwdNew] = useState(false);
  const [showPwdConfirm, setShowPwdConfirm] = useState(false);
  const [pwdChanging, setPwdChanging] = useState(false);
  const [pwdSuccessMsg, setPwdSuccessMsg] = useState("");
  const [pwdErrorMsg, setPwdErrorMsg] = useState("");

  const adminNewUserAnalysis = useMemo(() => {
    return validatePassword(newUserForm.password, {
      fullName: newUserForm.fullName,
      email: newUserForm.email
    });
  }, [newUserForm.password, newUserForm.fullName, newUserForm.email]);

  const isAdmin =
    currentUser?.role?.toUpperCase() === "ADMIN" ||
    currentUser?.role?.toUpperCase() === "ROLE_ADMIN" ||
    currentUser?.username?.toLowerCase() === "nksruthi06" ||
    currentUser?.email?.toLowerCase() === "nksruthi06@gmail.com";
  const readStorageKey = `sv_read_notifs_${currentUser?.id || currentUser?.username || "user"}`;
  const [readNotifIds, setReadNotifIds] = useState(() => {
    try {
      const raw = localStorage.getItem(readStorageKey);
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  });
  const trashedStorageKey = `sv_trashed_notifs_${currentUser?.id || currentUser?.username || "user"}`;
  const [trashedNotifIds, setTrashedNotifIds] = useState(() => {
    try {
      const raw = localStorage.getItem(trashedStorageKey);
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  });

  function authHeaders(extra = {}) {
    const token = localStorage.getItem("sv_token");
    return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
  }

  function showToast(msg, type = "success") {
    setNotification({ message: msg, type });
    setTimeout(() => setNotification({ message: "", type: "" }), 3500);
  }

  function markNotifRead(id) {
    if (!id) return;
    setReadNotifIds((prev) => {
      if (prev.includes(id)) return prev;
      const next = [...prev, id].slice(-200);
      try {
        localStorage.setItem(readStorageKey, JSON.stringify(next));
      } catch {
        // ignore storage quota
      }
      return next;
    });
  }

  function markAllNotifsRead() {
    const allIds = notificationsData.map((n) => n.id).filter(Boolean);
    setReadNotifIds((prev) => {
      const next = Array.from(new Set([...prev, ...allIds])).slice(-200);
      try {
        localStorage.setItem(readStorageKey, JSON.stringify(next));
      } catch {
        // ignore storage quota
      }
      return next;
    });
    showToast("All notifications marked as read.");
  }

  // Initialize vault protection settings from MySQL on mount
  useEffect(() => {
    async function initVaultSettings() {
      try {
        const token = localStorage.getItem("sv_token") || localStorage.getItem("token");
        const res = await fetch("/api/vault/settings", {
          headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) }
        });
        if (res.status === 401) {
          localStorage.removeItem("sv_token");
          localStorage.removeItem("token");
          localStorage.removeItem("sv_user");
          if (onLogout) {
            onLogout("Session expired or unauthorized. Please sign in again.");
          }
          return;
        }
        if (res.ok) {
          const data = await res.json();
          if (data.autoLockMinutes) setAutoLockMinutes(data.autoLockMinutes);
          // If vault was left locked from a previous session, sign out cleanly
          if (data.isLocked) {
            if (onLogout) onLogout();
          }
        }
      } catch (err) {
        console.error("Could not load vault lock settings", err);
      }
    }
    initVaultSettings();
  }, []);

  // Cross-tab synchronization of Vault Lock state
  useEffect(() => {
    let channel;
    try {
      channel = new BroadcastChannel("sv_vault_sync");
      channel.onmessage = (event) => {
        if (event.data?.type === "VAULT_LOCKED") {
          // Another tab locked — sign out this tab too
          if (onLogout) onLogout();
        } else if (event.data?.type === "VAULT_UNLOCKED") {
          setIsVaultLocked(false);
        }
      };
    } catch {}

    const handleStorageChange = (e) => {
      if (e.key === "sv_vault_locked_ts" && e.newValue) {
        // Another tab/browser locked — sign out this tab
        if (onLogout) onLogout();
      } else if (e.key === "sv_vault_unlocked_ts" && e.newValue) {
        setIsVaultLocked(false);
      }
    };

    window.addEventListener("storage", handleStorageChange);

    return () => {
      if (channel) channel.close();
      window.removeEventListener("storage", handleStorageChange);
    };
  }, []);

  // Periodic session heartbeat & cross-browser vault lock status polling (every 5 seconds)
  useEffect(() => {
    const heartbeat = setInterval(async () => {
      const token = localStorage.getItem("sv_token") || localStorage.getItem("token");
      if (!token) return;

      try {
        const res = await fetch("/api/vault/lock-status", {
          headers: { Authorization: `Bearer ${token}` }
        });

        if (res.status === 401) {
          // Session was revoked on server!
          clearInterval(heartbeat);
          localStorage.removeItem("sv_token");
          localStorage.removeItem("token");
          localStorage.removeItem("sv_user");
          if (onLogout) {
            onLogout("Your session has been revoked.");
          }
          return;
        }

        if (res.ok) {
          const data = await res.json();
          if (data.isLocked) {
            // Backend says vault is locked — sign out cleanly (no modal)
            clearInterval(heartbeat);
            if (onLogout) onLogout();
          }
        }
      } catch {}
    }, 5000);

    return () => clearInterval(heartbeat);
  }, [onLogout]);

  // Automatic Vault Lock based on inactivity
  useEffect(() => {
    let lastActivityTime = Date.now();
    let touchThrottle = 0;

    const onUserActivity = () => {
      lastActivityTime = Date.now();
      const now = Date.now();
      if (now - touchThrottle > 60000 && !isVaultLocked) {
        touchThrottle = now;
        const token = localStorage.getItem("sv_token") || localStorage.getItem("token");
        fetch("/api/vault/touch", {
          method: "POST",
          headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) }
        }).catch(() => {});
      }
    };

    window.addEventListener("mousemove", onUserActivity, { passive: true });
    window.addEventListener("keydown", onUserActivity, { passive: true });
    window.addEventListener("click", onUserActivity, { passive: true });
    window.addEventListener("scroll", onUserActivity, { passive: true });

    const interval = setInterval(() => {
      if (isVaultLocked) return;
      const elapsedMinutes = (Date.now() - lastActivityTime) / 60000;
      if (elapsedMinutes >= autoLockMinutes) {
        handleLockVault();
      }
    }, 5000);

    return () => {
      window.removeEventListener("mousemove", onUserActivity);
      window.removeEventListener("keydown", onUserActivity);
      window.removeEventListener("click", onUserActivity);
      window.removeEventListener("scroll", onUserActivity);
      clearInterval(interval);
    };
  }, [autoLockMinutes, isVaultLocked]);

  function handleLockVault() {
    // Post lock event to other tabs before signing out
    try {
      const channel = new BroadcastChannel("sv_vault_sync");
      channel.postMessage({ type: "VAULT_LOCKED" });
      channel.close();
    } catch {}
    localStorage.setItem("sv_vault_locked_ts", Date.now().toString());
    localStorage.removeItem("sv_vault_unlocked_ts");

    // Fire-and-forget lock API call, then sign out immediately
    const token = localStorage.getItem("sv_token") || localStorage.getItem("token");
    fetch("/api/vault/lock", {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) }
    }).catch(() => {});

    // Sign out — return to login page (no unlock modal)
    if (onLogout) onLogout();
  }


  // Enforce RBAC tab & modal guards for standard users
  useEffect(() => {
    if (!isAdmin) {
      if (["users", "security", "threats", "breaches"].includes(activeTab)) {
        navigate("/dashboard", { replace: true });
      }
      if (showAddUserModal) setShowAddUserModal(false);
      if (showAddUserMenu) setShowAddUserMenu(false);
      if (showImportCsvModal) setShowImportCsvModal(false);
    }
  }, [isAdmin, activeTab, showAddUserModal, showAddUserMenu, showImportCsvModal, navigate]);

  // Click-outside listener for User Management Filter Dropdown & Add User Menu
  useEffect(() => {
    function handleClickOutside(event) {
      if (filterDropdownRef.current && !filterDropdownRef.current.contains(event.target)) {
        setShowFilterDropdown(false);
      }
      if (addUserMenuRef.current && !addUserMenuRef.current.contains(event.target)) {
        setShowAddUserMenu(false);
      }
    }
    if (showFilterDropdown || showAddUserMenu) {
      document.addEventListener("mousedown", handleClickOutside);
    }
    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
    };
  }, [showFilterDropdown, showAddUserMenu]);

  // Fetch initial data scoped strictly by user role
  useEffect(() => {
    fetchVaultItems();
    fetchFolders();
    fetchUserBreachSummary();
    fetchUserActivity();
    fetchNotifications();
    fetchAuditLogs();
    if (isAdmin) {
      fetchUsers();
      fetchStats();
      fetchAdminBreachAlerts();
    }
  }, [isAdmin]);

  useEffect(() => {
    if (activeTab === "audit") {
      fetchAuditLogs();
    }
  }, [activeTab]);

  const fetchUserProfile = async () => {
    try {
      setProfileLoading(true);
      const token = localStorage.getItem("sv_token") || localStorage.getItem("token") || currentUser?.token;
      const res = await fetch("/api/user/profile", {
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        }
      });
      if (res.ok) {
        const data = await res.json();
        setProfileFullName(data.fullName || "");
        setProfileEmail(data.email || "");
        setOriginalProfileEmail(data.email || "");
        if (onUpdateCurrentUser) {
          onUpdateCurrentUser({
            ...currentUser,
            fullName: data.fullName,
            email: data.email
          });
        }
      } else {
        const authMeRes = await fetch("/api/auth/me", {
          headers: {
            "Content-Type": "application/json",
            ...(token ? { Authorization: `Bearer ${token}` } : {})
          }
        });
        if (authMeRes.ok) {
          const authData = await authMeRes.json();
          setProfileFullName(authData.fullName || "");
          setProfileEmail(authData.email || "");
          setOriginalProfileEmail(authData.email || "");
          if (onUpdateCurrentUser) {
            onUpdateCurrentUser({
              ...currentUser,
              fullName: authData.fullName,
              email: authData.email
            });
          }
        }
      }
    } catch (err) {
      console.error("Failed to load user profile:", err);
    } finally {
      setProfileLoading(false);
    }
  };

  useEffect(() => {
    if (currentUser) {
      if (currentUser.fullName) setProfileFullName(currentUser.fullName);
      if (currentUser.email) {
        setProfileEmail(currentUser.email);
        setOriginalProfileEmail(currentUser.email);
      }
    }
  }, [currentUser]);

  useEffect(() => {
    if (activeTab === "profile") {
      setSettingsSection("profile");
      fetchUserProfile();
      setSettingsOpen(true);
    }
  }, [activeTab]);

  const handleSaveProfile = async (e) => {
    if (e) e.preventDefault();
    setProfileSuccessMsg("");
    setProfileErrorMsg("");

    const trimmedName = profileFullName.trim();
    const trimmedEmail = profileEmail.trim();

    if (!trimmedName) {
      setProfileErrorMsg("Full name is required.");
      return;
    }
    if (!trimmedEmail) {
      setProfileErrorMsg("Email address is required.");
      return;
    }

    const emailRegex = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
    if (!emailRegex.test(trimmedEmail)) {
      setProfileErrorMsg("Please enter a valid email address.");
      return;
    }

    const isEmailChanging = trimmedEmail.toLowerCase() !== originalProfileEmail.toLowerCase();
    if (isEmailChanging && !profileCurrentPassword) {
      setProfileErrorMsg("Current password verification is required to update your email address.");
      return;
    }

    try {
      setProfileSaving(true);
      const token = localStorage.getItem("sv_token") || localStorage.getItem("token") || currentUser?.token;
      const res = await fetch("/api/user/profile", {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        },
        body: JSON.stringify({
          fullName: trimmedName,
          email: trimmedEmail,
          currentPassword: profileCurrentPassword || undefined
        })
      });

      const data = await res.json();
      if (!res.ok) {
        setProfileErrorMsg(data.message || "Failed to update profile.");
        return;
      }

      setProfileSuccessMsg(data.message || "Profile updated successfully!");
      setOriginalProfileEmail(trimmedEmail);
      setProfileCurrentPassword("");

      if (data.token) {
        localStorage.setItem("sv_token", data.token);
        localStorage.setItem("token", data.token);
      }

      if (onUpdateCurrentUser && data.user) {
        onUpdateCurrentUser({
          ...currentUser,
          fullName: data.user.fullName,
          email: data.user.email,
          token: data.token || currentUser?.token || propToken
        });
      }
    } catch (err) {
      setProfileErrorMsg("An unexpected error occurred while saving profile changes.");
    } finally {
      setProfileSaving(false);
    }
  };

  const handleChangePassword = async (e) => {
    if (e) e.preventDefault();
    setPwdSuccessMsg("");
    setPwdErrorMsg("");

    if (!pwdCurrentPassword) {
      setPwdErrorMsg("Please enter your current password.");
      return;
    }
    if (!pwdNewPassword) {
      setPwdErrorMsg("Please enter your new password.");
      return;
    }
    if (!pwdConfirmPassword) {
      setPwdErrorMsg("Please confirm your new password.");
      return;
    }
    if (pwdNewPassword !== pwdConfirmPassword) {
      setPwdErrorMsg("New password and confirm new password do not match.");
      return;
    }
    if (pwdNewPassword === pwdCurrentPassword) {
      setPwdErrorMsg("New password cannot be identical to your current password.");
      return;
    }

    try {
      setPwdChanging(true);
      const token = currentUser?.token || propToken || localStorage.getItem("sv_token") || localStorage.getItem("token");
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
      if (!res.ok) {
        setPwdErrorMsg(data.message || "Failed to change password.");
        return;
      }

      setPwdSuccessMsg(data.message || "Login password changed successfully!");
      setPwdCurrentPassword("");
      setPwdNewPassword("");
      setPwdConfirmPassword("");
    } catch (err) {
      setPwdErrorMsg("An unexpected error occurred while changing your password.");
    } finally {
      setPwdChanging(false);
    }
  };

  useEffect(() => {
    const refreshData = () => {
      if (document.visibilityState === "hidden") return;
      fetchUserBreachSummary();
      fetchNotifications(true);
      if (isAdmin) {
        fetchAdminBreachAlerts();
      }
    };
    window.addEventListener("focus", refreshData);
    const pollTimer = window.setInterval(refreshData, 15000);

    return () => {
      window.removeEventListener("focus", refreshData);
      window.clearInterval(pollTimer);
    };
  }, [isAdmin]);

  // Continuous auto-refresh whenever Notification dashboard is active
  useEffect(() => {
    if (activeTab === "notifications") {
      fetchNotifications(false);
      fetchUserBreachSummary();
      if (isAdmin) fetchAdminBreachAlerts();

      const notifPollTimer = window.setInterval(() => {
        if (document.visibilityState !== "hidden") {
          fetchNotifications(true);
          fetchUserBreachSummary();
          if (isAdmin) fetchAdminBreachAlerts();
        }
      }, 4000);

      return () => {
        window.clearInterval(notifPollTimer);
      };
    }
  }, [activeTab, isAdmin]);

  async function fetchAdminBreachAlerts() {
    if (!isAdmin) return;
    const token = localStorage.getItem("sv_token");
    if (!token) return;
    try {
      const res = await fetch("/api/admin/notifications", {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setAdminUnreadAlertsCount(data?.unreadCount ?? 0);
      }
    } catch {
      // ignore offline
    }
  }

  async function fetchUserActivity() {
    const token = localStorage.getItem("sv_token");
    if (!token) return;
    try {
      const res = await fetch("/api/user/activity", {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setUserActivity(Array.isArray(data) ? data : []);
      }
    } catch {
      setUserActivity([]);
    }
  }

  async function fetchNotifications(isSilent = false) {
    const token = localStorage.getItem("sv_token");
    if (!token) return;
    if (!isSilent) setLoadingNotifs(true);
    try {
      const res = await fetch("/api/user/notifications", {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        const rawList = Array.isArray(data?.notifications) ? data.notifications : [];
        let trashedSet = new Set(trashedNotifIds);
        try {
          const rawT = localStorage.getItem(trashedStorageKey);
          if (rawT) {
            JSON.parse(rawT).forEach((id) => trashedSet.add(id));
          }
        } catch {
          // ignore
        }
        const allowed = rawList.filter((item) => {
          if (!item) return false;
          const idStr = String(item.id || "");
          const catStr = String(item.category || "").toUpperCase();
          const titleStr = String(item.title || "").toLowerCase();
          // Exclude trashed notifications
          if (trashedSet.has(idStr)) return false;
          if (item.shareId && trashedSet.has(String(item.shareId))) return false;
          if (idStr.startsWith("notif-") && trashedSet.has(idStr.substring(6))) return false;
          if (idStr.startsWith("sec-") && trashedSet.has(idStr.substring(4))) return false;
          // Exclude internal noise and activity logs
          if (idStr.startsWith("log-") || idStr.startsWith("advisory-")) {
            return false;
          }
          if (!idStr.startsWith("notif-") && (titleStr.includes("scan completed") || titleStr.includes("password updated") || titleStr.includes("password saved") || titleStr.includes("password removed"))) {
            return false;
          }
          // Include both breach alerts and credential sharing notifications
          return catStr === "BREACH" || catStr === "SHARING" || idStr.startsWith("notif-") || idStr.startsWith("share-");
        });
        setNotificationsData(allowed);
      }
    } catch {
      // keep existing state
    } finally {
      if (!isSilent) setLoadingNotifs(false);
    }
  }

  async function fetchFolders() {
    const token = localStorage.getItem("sv_token");
    if (!token) return;
    try {
      const res = await fetch("/api/folders", {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setFolders(Array.isArray(data) ? data : []);
      }
    } catch {
      setFolders([]);
    }
  }

  function openVaultView(nav = "ALL", filter = "") {
    setActiveTab("vault");
    setSecondarySidebarOpen(true);
    setVaultNavRequest({ nav, filter, ts: Date.now() });
  }

  async function fetchUserBreachSummary() {
    const token = localStorage.getItem("sv_token");
    if (!token) return;
    try {
      const res = await fetch("/api/breach/summary", {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setUserBreachSummary(data);
      }
    } catch {
      // Ignore fallback
    }
  }

  async function fetchVaultItems() {
    const token = localStorage.getItem("sv_token");
    try {
      const res = await fetch("/api/credentials", {
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (res.ok) {
        const data = await res.json();
        let rawItems = Array.isArray(data) ? data : [];
        try {
          const storedTrash = localStorage.getItem(`sv_trash_${currentUser?.id || "guest"}`);
          const trashList = storedTrash ? JSON.parse(storedTrash) : [];
          const trashedIds = new Set(trashList.map((t) => t.id));
          rawItems = rawItems.filter((it) => !trashedIds.has(it.id));
        } catch {}
        setVaultItems(rawItems);
      }
    } catch {
      // Fallback
    }
  }

  // Calculate vault stats including real backend breach monitoring telemetry (excluding any trashed credentials)
  const vaultStats = useMemo(() => {
    let activeItems = vaultItems;
    try {
      const storedTrash = localStorage.getItem(`sv_trash_${currentUser?.id || "guest"}`);
      const trashList = storedTrash ? JSON.parse(storedTrash) : [];
      const trashedIds = new Set(trashList.map((t) => t.id));
      activeItems = vaultItems.filter((it) => !trashedIds.has(it.id));
    } catch {}

    const total = activeItems.length;

    if (userBreachSummary) {
      return {
        total,
        breachedCount: userBreachSummary.breachedCount ?? 0,
        weakCount: userBreachSummary.weakCount ?? 0,
        mediumCount: userBreachSummary.mediumCount ?? 0,
        reusedCount: userBreachSummary.reusedCount ?? 0,
        strongCount: userBreachSummary.strongCount ?? 0,
        healthPct: userBreachSummary.passwordHealthScore ?? 100
      };
    }

    const breachedCount = activeItems.filter((it) => it.breached || it.isBreached).length;
    const healthPct = total === 0 ? 100 : Math.max(0, 100 - (breachedCount > 0 ? Math.min(60, 15 + Math.round((breachedCount * 45) / total)) : 0));

    return {
      total,
      breachedCount,
      weakCount: 0,
      mediumCount: 0,
      reusedCount: 0,
      strongCount: total,
      healthPct
    };
  }, [vaultItems, userBreachSummary, currentUser]);

  const passwordActionsStats = useMemo(() => {
    let accessedCount = 0;
    let addedCount = 0;
    let deletedCount = 0;
    let modifiedCount = 0;
    let viewedCount = 0;
    let copiedCount = 0;
    let sharedCount = 0;

    // Check localStorage for any passwords currently moved to Trash
    let localTrashCount = 0;
    try {
      const storedTrash = localStorage.getItem(`sv_trash_${currentUser?.id || "guest"}`);
      const trashList = storedTrash ? JSON.parse(storedTrash) : [];
      if (Array.isArray(trashList)) {
        localTrashCount = trashList.length;
      }
    } catch {}

    const cutoffMs = activityRangeDays > 0 ? Date.now() - activityRangeDays * 24 * 60 * 60 * 1000 : 0;
    const sourceLogs = userActivity;

    for (const log of sourceLogs) {
      if (!log || !log.action) continue;
      if (currentUser?.username) {
        const actor = String(log.actor || "").toLowerCase();
        const uname = String(currentUser.username || "").toLowerCase();
        const uid = String(currentUser.id || "").toLowerCase();
        if (actor && actor !== uname && actor !== uid) {
          continue;
        }
      }

      if (cutoffMs > 0 && log.timestamp) {
        const parsedMs = Date.parse(String(log.timestamp).replace(" ", "T"));
        if (!Number.isNaN(parsedMs) && parsedMs < cutoffMs) {
          continue;
        }
      }

      const act = String(log.action || "").toUpperCase();
      if (act === "CREDENTIAL_CREATED" || act === "PASSWORD_ADDED" || act === "PASSWORD_CREATED") {
        addedCount += 1;
      } else if (
        act === "CREDENTIAL_DELETED" ||
        act === "PASSWORD_DELETED" ||
        act === "PASSWORD_MOVED_TO_TRASH" ||
        act === "PASSWORD_TRASHED" ||
        act === "PASSWORD_PERMANENTLY_DELETED" ||
        act.includes("TRASH") ||
        act.includes("DELET")
      ) {
        deletedCount += 1;
      } else if (act === "CREDENTIAL_UPDATED" || act === "PASSWORD_UPDATED" || act.includes("UPDATE") || act.includes("MODIFY")) {
        modifiedCount += 1;
      } else if (act === "PASSWORD_VIEWED" || act === "CREDENTIAL_VIEWED") {
        viewedCount += 1;
        accessedCount += 1;
      } else if (act === "PASSWORD_COPIED" || act === "CREDENTIAL_COPIED") {
        copiedCount += 1;
        accessedCount += 1;
      } else if (act === "PASSWORD_ACCESSED" || act === "CREDENTIAL_ACCESSED") {
        accessedCount += 1;
      } else if (act.includes("SHARE")) {
        sharedCount += 1;
      }
    }

    // Ensure any password moved to trash is counted in deletedCount on the dashboard analytics
    deletedCount = Math.max(deletedCount, localTrashCount);

    const points = [
      { key: "accessed", line1: "Passwords", line2: "accessed", fullLabel: "Passwords accessed", count: accessedCount },
      { key: "added", line1: "Passwords", line2: "added", fullLabel: "Passwords added", count: addedCount },
      { key: "deleted", line1: "Passwords", line2: "deleted", fullLabel: "Passwords deleted", count: deletedCount },
      { key: "modified", line1: "Passwords", line2: "modified", fullLabel: "Passwords modified", count: modifiedCount },
      { key: "viewed", line1: "Passwords", line2: "viewed", fullLabel: "Passwords viewed", count: viewedCount },
      { key: "copied", line1: "Passwords", line2: "copied", fullLabel: "Passwords copied", count: copiedCount },
      { key: "shared", line1: "Passwords", line2: "shared", fullLabel: "Passwords shared", count: sharedCount }
    ];

    const maxCount = Math.max(4, ...points.map((p) => p.count));
    const yStep = Math.max(1, Math.ceil(maxCount / 4));
    const yMax = yStep * 4;

    return { points, yMax, yStep };
  }, [userActivity, activityRangeDays, currentUser]);

  const categoriesDistribution = useMemo(() => {
    let activeItems = vaultItems;
    try {
      const storedTrash = localStorage.getItem(`sv_trash_${currentUser?.id || "guest"}`);
      const trashList = storedTrash ? JSON.parse(storedTrash) : [];
      const trashedIds = new Set(trashList.map((t) => t.id));
      activeItems = vaultItems.filter((it) => !trashedIds.has(it.id));
    } catch {}

    const counts = new Map();
    for (const item of activeItems) {
      const name = item.category || "Other Websites";
      counts.set(name, (counts.get(name) || 0) + 1);
    }
    const palette = theme === "dark"
      ? ["#A3D62E", "#FFFFFF", "#F59E0B", "#EF4444", "#A3A3A3", "#777777", "#D4D4D4"]
      : ["#06b6d4", "#16a34a", "#2563eb", "#f59e0b", "#8b5cf6", "#f43f5e", "#14b8a6"];
    const total = activeItems.length;
    const entries = Array.from(counts.entries())
      .map(([name, count], idx) => ({
        name,
        count,
        pct: total > 0 ? Math.round((count / total) * 100) : 0,
        color: palette[idx % palette.length]
      }))
      .sort((a, b) => b.count - a.count)
      .map((entry, idx) => ({ ...entry, color: palette[idx % palette.length] }));

    const radius = 48;
    const circumference = 2 * Math.PI * radius;
    let cumulative = 0;
    const slices = entries.map((entry) => {
      const length = total > 0 ? (entry.count / total) * circumference : 0;
      const offset = -cumulative;
      cumulative += length;
      return {
        ...entry,
        dashArray: `${length} ${circumference}`,
        dashOffset: offset
      };
    });

    return { total, slices, circumference, radius };
  }, [vaultItems]);

  async function handleRefreshReport() {
    setRefreshingBreach(true);
    try {
      await Promise.all([
        fetchUserBreachSummary(),
        fetchVaultItems(),
        fetchUserActivity()
      ]);
      showToast("Password assessment report refreshed.");
    } catch {
      showToast("Failed to refresh report.", "error");
    } finally {
      setRefreshingBreach(false);
    }
  }

  async function fetchUsers() {
    if (!isAdmin) return;
    try {
      const res = await fetch("/api/users", { headers: authHeaders() });
      if (res.ok) {
        const data = await res.json();
        const normalized = data.map((u) => {
          const activeStatus = u.isActive !== undefined ? u.isActive !== false : (u.active !== undefined ? u.active !== false : true);
          return {
            ...u,
            isActive: activeStatus,
            active: activeStatus,
            role: u.role ? u.role.toUpperCase() : "USER"
          };
        });
        setUsers(normalized);
      }
    } catch {
      setUsers([]);
    }
  }

  async function fetchStats() {
    if (!isAdmin) return;
    try {
      const res = await fetch("/api/system/stats", { headers: authHeaders() });
      if (res.ok) {
        const data = await res.json();
        setSystemStats(data);
      }
    } catch {
      // ignore fallback
    }
  }

  async function fetchAuditLogs(overrideParams = {}) {
    setAuditLoading(true);
    try {
      const page = overrideParams.page !== undefined ? overrideParams.page : auditCurrentPage;
      const size = overrideParams.size !== undefined ? overrideParams.size : auditPageSize;
      const search = overrideParams.search !== undefined ? overrideParams.search : auditSearch;
      const sortField = overrideParams.sortField !== undefined ? overrideParams.sortField : auditSortField;
      const sortDir = overrideParams.sortDir !== undefined ? overrideParams.sortDir : auditSortDir;

      const params = new URLSearchParams({
        page: String(page),
        size: String(size),
        search: (search || "").trim(),
        sortField: sortField || "performedAt",
        sortDir: sortDir || "desc"
      });

      const endpoint = isAdmin ? "/api/system/audit-logs" : "/api/user/audit-logs";
      const res = await fetch(`${endpoint}?${params.toString()}`, { headers: authHeaders() });
      if (res.ok) {
        const data = await res.json();
        if (data && Array.isArray(data.content)) {
          setAuditLogs(data.content);
          setAuditTotalElements(data.totalElements || 0);
          setAuditTotalPages(data.totalPages || 1);
          setAuditCurrentPage(data.currentPage !== undefined ? data.currentPage : page);
          setAuditPageSize(data.pageSize || size);
          if (Array.isArray(data.availableActions)) setAuditAvailableActions(data.availableActions);
          if (Array.isArray(data.availableUsers)) setAuditAvailableUsers(data.availableUsers);
        } else if (Array.isArray(data)) {
          setAuditLogs(data);
          setAuditTotalElements(data.length);
          setAuditTotalPages(1);
          setAuditCurrentPage(0);
        }
      }
    } catch (err) {
      console.error("Failed to fetch audit logs:", err);
      setAuditLogs([]);
    } finally {
      setAuditLoading(false);
    }
  }

  // Handle CSV export of audit logs strictly matching the 6 columns
  async function handleExportAuditLogsCSV() {
    try {
      const params = new URLSearchParams({
        search: auditSearch.trim(),
        sortField: auditSortField,
        sortDir: auditSortDir
      });

      const exportEndpoint = isAdmin ? "/api/system/audit-logs/export" : "/api/user/audit-logs/export";
      const res = await fetch(`${exportEndpoint}?${params.toString()}`, {
        headers: authHeaders()
      });
      if (res.ok) {
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.setAttribute("href", url);
        link.setAttribute("download", `securevault-audit-logs-${new Date().toISOString().slice(0, 10)}.csv`);
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
        showToast("Audit logs exported to CSV successfully.");
      } else {
        exportAuditLogsClientSide();
      }
    } catch (err) {
      console.error("Failed to export audit logs via endpoint, falling back to client-side:", err);
      exportAuditLogsClientSide();
    }
  }

  function exportAuditLogsClientSide() {
    if (!auditLogs || auditLogs.length === 0) {
      showToast("No audit log records available to export.", "error");
      return;
    }
    const headers = ["Name", "Action", "Performed By", "Performed From", "Performed At", "IP Address"];
    const escapeCsv = (val) => `"${(val || "").toString().replace(/"/g, '""')}"`;
    const rows = auditLogs.map((log) => [
      escapeCsv(log.name),
      escapeCsv(mapActionDisplay(log.action)),
      escapeCsv(cleanUserFullName(log.performedByFullName || log.performedBy)),
      escapeCsv(formatBrowserDisplay(log.performedFrom)),
      escapeCsv(formatAuditDateTime(log.performedAt)),
      escapeCsv(log.ipAddress)
    ]);
    const csvContent = [headers.map(escapeCsv).join(","), ...rows.map((r) => r.join(","))].join("\n");
    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.setAttribute("href", url);
    link.setAttribute("download", `securevault-audit-logs-${new Date().toISOString().slice(0, 10)}.csv`);
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    showToast("Audit logs exported to CSV successfully.");
  }

  function handleAuditSort(field) {
    let newDir = "asc";
    if (auditSortField === field) {
      newDir = auditSortDir === "asc" ? "desc" : "asc";
    }
    setAuditSortField(field);
    setAuditSortDir(newDir);
    fetchAuditLogs({ sortField: field, sortDir: newDir, page: 0 });
  }

  function handleAuditActionFilterChange(val) {
    setAuditActionFilter(val);
    setAuditCurrentPage(0);
    fetchAuditLogs({ action: val, page: 0 });
  }

  function handleAuditUserFilterChange(val) {
    setAuditUserFilter(val);
    setAuditCurrentPage(0);
    fetchAuditLogs({ user: val, page: 0 });
  }

  function handleAuditDateRangeChange(val) {
    setAuditDateRange(val);
    setAuditCurrentPage(0);
    fetchAuditLogs({ dateRange: val, page: 0 });
  }

  function handleAuditCustomDateApply() {
    setAuditCurrentPage(0);
    fetchAuditLogs({ dateRange: "custom", startDate: auditStartDate, endDate: auditEndDate, page: 0 });
  }

  function handleAuditPageSizeChange(val) {
    const newSize = parseInt(val, 10) || 10;
    setAuditPageSize(newSize);
    setAuditCurrentPage(0);
    fetchAuditLogs({ size: newSize, page: 0 });
  }

  function handleAuditPageChange(newPage) {
    if (newPage < 0 || newPage >= auditTotalPages) return;
    setAuditCurrentPage(newPage);
    fetchAuditLogs({ page: newPage });
  }

  function handleResetAuditFilters() {
    setAuditSearch("");
    setAuditActionFilter("ALL");
    setAuditUserFilter("ALL");
    setAuditDateRange("all");
    setAuditStartDate("");
    setAuditEndDate("");
    setAuditSortField("performedAt");
    setAuditSortDir("desc");
    setAuditCurrentPage(0);
    fetchAuditLogs({
      search: "",
      action: "ALL",
      user: "ALL",
      dateRange: "all",
      startDate: "",
      endDate: "",
      sortField: "performedAt",
      sortDir: "desc",
      page: 0
    });
  }

  function renderAuditActionBadge(action) {
    const act = (action || "Audit Event").trim();
    const lower = act.toLowerCase();

    let badgeClass = "sv-audit-badge-default";

    if (lower.includes("created")) {
      badgeClass = "sv-audit-badge-created";
    } else if (lower.includes("viewed")) {
      badgeClass = "sv-audit-badge-viewed";
    } else if (lower.includes("copied")) {
      badgeClass = "sv-audit-badge-copied";
    } else if (lower.includes("updated")) {
      badgeClass = "sv-audit-badge-updated";
    } else if (lower.includes("permanently deleted")) {
      badgeClass = "sv-audit-badge-permdeleted";
    } else if (lower.includes("deleted")) {
      badgeClass = "sv-audit-badge-deleted";
    } else if (lower.includes("restored")) {
      badgeClass = "sv-audit-badge-restored";
    } else if (lower.includes("shared")) {
      badgeClass = "sv-audit-badge-shared";
    } else if (lower.includes("accessed")) {
      badgeClass = "sv-audit-badge-accessed";
    } else if (lower.includes("login")) {
      badgeClass = "sv-audit-badge-login";
    } else if (lower.includes("logout")) {
      badgeClass = "sv-audit-badge-logout";
    } else if (lower.includes("export")) {
      badgeClass = "sv-audit-badge-export";
    } else if (lower.includes("import")) {
      badgeClass = "sv-audit-badge-import";
    }

    return (
      <span className={`sv-audit-action-badge ${badgeClass}`}>
        {act}
      </span>
    );
  }

  function ChromeLogo() {
    return (
      <svg width="15" height="15" viewBox="0 0 48 48" style={{ flexShrink: 0, verticalAlign: "middle" }}>
        <path fill="#4CAF50" d="M45,24c0,11.6-9.4,21-21,21S3,35.6,3,24S12.4,3,24,3S45,12.4,45,24z"/>
        <path fill="#FFC107" d="M45,24c0,11.6-9.4,21-21,21c-2.4,0-4.6-0.4-6.7-1.2L24,31l7.3-7L45,24z"/>
        <path fill="#FF3D00" d="M45,24H24l7.3-7L24,3c11.6,0,21,9.4,21,21z"/>
        <path fill="#4CAF50" d="M24,45C12.4,45,3,35.6,3,24c0-2.4,0.4-4.6,1.2-6.7L17,24l7,7.3L24,45z"/>
        <circle fill="#FFFFFF" cx="24" cy="24" r="10"/>
        <circle fill="#2196F3" cx="24" cy="24" r="8"/>
      </svg>
    );
  }

  function mapActionDisplay(action) {
    if (!action) return "Password Accessed";
    const act = action.trim();
    const lower = act.toLowerCase();
    if (lower === "password created" || lower === "credential created" || lower === "password added") {
      return "Password Added";
    }
    if (lower === "password updated" || lower === "credential updated" || lower === "password modified") {
      return "Password Modified";
    }
    if (lower === "password viewed" || lower === "credential viewed") {
      return "Password Viewed";
    }
    if (lower === "password accessed" || lower === "credential accessed") {
      return "Password Accessed";
    }
    return act;
  }

  function formatBrowserDisplay(from) {
    if (!from || from === "Google Chrome on Windows" || from.toLowerCase().includes("chrome")) {
      const match = from && from.match(/Version\s+\d+|Chrome\s+\d+/i);
      if (match) return match[0].replace("Chrome", "Version");
      return "Version 156";
    }
    return from;
  }

  function cleanUserFullName(name) {
    if (!name) return "System";
    let s = String(name).trim();
    if (s.includes("@")) {
      s = s.split("@")[0].trim();
    }
    if (s.includes(".") || s.includes("_") || s.includes("-")) {
      s = s
        .split(/[._-]+/)
        .filter(Boolean)
        .map((w) => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase())
        .join(" ");
    } else if (s.length > 0 && s === s.toLowerCase()) {
      s = s.charAt(0).toUpperCase() + s.slice(1);
    }
    return s || "System";
  }

  function formatAuditDateTime(dateStr) {
    if (!dateStr) return "-";
    try {
      const d = new Date(dateStr.replace(" ", "T"));
      if (isNaN(d.getTime())) return dateStr;
      const month = d.toLocaleDateString("en-US", { month: "short" });
      const day = d.getDate();
      const year = d.getFullYear();
      const time = d.toLocaleTimeString("en-US", {
        hour: "2-digit",
        minute: "2-digit",
        hour12: true
      });
      return `${month} ${day}, ${year} ${time}`;
    } catch {
      return dateStr;
    }
  }

  // Toggle user role (ADMIN <-> USER)
  async function handleToggleRole(userItem) {
    if (!isAdmin) {
      showToast("Access Denied: Only Administrators can modify user roles.", "error");
      return;
    }
    if (userItem.username?.toUpperCase() === "TEST") {
      showToast("Security Guard: The primary administrator account (@TEST) cannot be demoted.", "error");
      return;
    }

    const nextRole = userItem.role?.toUpperCase() === "ADMIN" ? "USER" : "ADMIN";
    try {
      const res = await fetch(`/api/users/${userItem.id}/role`, {
        method: "PATCH",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ role: nextRole })
      });
      if (res.ok) {
        const updated = await res.json();
        setUsers((prev) => prev.map((u) => (u.id === userItem.id ? updated : u)));
        if (userItem.id === currentUser?.id) {
          onUpdateCurrentUser(updated);
        }
        showToast(`Role for @${userItem.username} updated to ${nextRole}!`);
      }
    } catch {
      // Local optimistic update
      setUsers((prev) =>
        prev.map((u) => (u.id === userItem.id ? { ...u, role: nextRole } : u))
      );
      if (userItem.id === currentUser?.id) {
        onUpdateCurrentUser({ ...currentUser, role: nextRole });
      }
      showToast(`Role updated to ${nextRole} (offline preview).`);
    }
  }

  // Toggle user status (Active <-> Suspended)
  async function handleToggleStatus(userItem) {
    if (!isAdmin) {
      showToast("Access Denied: Only Administrators can toggle account status.", "error");
      return;
    }
    if (isSelfUser(userItem) || userItem.id === currentUser?.id || userItem.email?.toLowerCase() === "nksruthi06@gmail.com" || userItem.username?.toLowerCase() === "nksruthi06") {
      showToast("Safety Guard: Your primary administrator account cannot be suspended.", "error");
      return;
    }

    const currentActive = userItem.isActive !== undefined ? userItem.isActive !== false : (userItem.active !== undefined ? userItem.active !== false : true);
    const nextActive = !currentActive;

    // Optimistically update the UI so the user sees instant feedback
    setUsers((prev) =>
      prev.map((u) =>
        String(u.id) === String(userItem.id) ? { ...u, isActive: nextActive, active: nextActive } : u
      )
    );

    try {
      const res = await fetch(`/api/users/${userItem.id}/status`, {
        method: "PATCH",
        headers: authHeaders({ "Content-Type": "application/json" })
      });
      if (res.ok) {
        const updated = await res.json();
        const finalActive = updated.isActive !== undefined ? updated.isActive !== false : (updated.active !== undefined ? updated.active !== false : nextActive);
        setUsers((prev) =>
          prev.map((u) =>
            String(u.id) === String(userItem.id) ? { ...u, ...updated, isActive: finalActive, active: finalActive } : u
          )
        );
        showToast(`Account @${userItem.username} is now ${finalActive ? "ACTIVE" : "SUSPENDED"}.`);
        fetchStats();
      } else {
        // Rollback state if server returned non-200
        setUsers((prev) =>
          prev.map((u) =>
            String(u.id) === String(userItem.id) ? { ...u, isActive: currentActive, active: currentActive } : u
          )
        );
        const err = await res.json().catch(() => ({}));
        showToast(err.message || "Failed to update account status.", "error");
      }
    } catch {
      // Offline fallback: keep optimistic update and confirm
      showToast(`Account @${userItem.username} is now ${nextActive ? "ACTIVE" : "SUSPENDED"}.`);
    }
  }

  // Delete user permanently
  async function handleDeleteUser(userItem) {
    if (!isAdmin) {
      showToast("Access Denied: Only Administrators can delete accounts.", "error");
      return;
    }
    if (
      isSelfUser(userItem) ||
      userItem.id === currentUser?.id ||
      userItem.email?.toLowerCase() === "nksruthi06@gmail.com" ||
      userItem.username?.toLowerCase() === "nksruthi06"
    ) {
      showToast("Safety Guard: Your primary administrator account cannot be deleted.", "error");
      return;
    }

    const displayName = userItem.fullName || userItem.username;
    const confirmed = window.confirm(
      `Are you sure you want to delete user "${displayName}" (${userItem.email})? This action cannot be undone.`
    );
    if (!confirmed) return;

    // Optimistically remove user from table
    setUsers((prev) => prev.filter((u) => String(u.id) !== String(userItem.id)));

    try {
      const res = await fetch(`/api/users/${userItem.id}`, {
        method: "DELETE",
        headers: authHeaders()
      });

      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        // Rollback on server error
        await fetchUsers();
        throw new Error(errData.message || `Failed to delete user (HTTP ${res.status}).`);
      }

      showToast(`User "${displayName}" deleted successfully.`);
      await fetchUsers();
      await fetchStats();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // Add new user submission
  async function handleCreateUser(e) {
    e.preventDefault();
    if (!newUserForm.username.trim() || !newUserForm.email.trim() || !newUserForm.password) {
      showToast("Please fill all required user fields.", "error");
      return;
    }

    if (!adminNewUserAnalysis.valid) {
      showToast(adminNewUserAnalysis.errors[0] || "Password does not meet security requirements.", "error");
      return;
    }

    try {
      const res = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({
          fullName: newUserForm.fullName.trim() || newUserForm.username.trim(),
          username: newUserForm.username.trim(),
          email: newUserForm.email.trim(),
          password: newUserForm.password
        })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.message || "Failed to create user.");
      }

      // All new user creations default strictly to standard User role
      await fetchUsers();
      setShowAddUserModal(false);
      setNewUserForm({ fullName: "", username: "", email: "", password: "", role: "USER" });
      showToast(`User account created successfully!`);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // Format Last Active timestamp into a readable date/time string
  function formatLastActive(timestamp) {
    if (!timestamp) return "Today";
    const d = new Date(timestamp);
    if (isNaN(d.getTime())) return "Recently active";
    const now = new Date();
    const diffMs = now.getTime() - d.getTime();
    if (diffMs < 60000 && diffMs >= 0) return "Just now";
    const diffMins = Math.floor(diffMs / 60000);
    if (diffMins < 60 && diffMins > 0) return `${diffMins} min${diffMins > 1 ? "s" : ""} ago`;
    const isToday = d.toDateString() === now.toDateString();
    const timeStr = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    if (isToday) return `Today, ${timeStr}`;
    const yesterday = new Date(now);
    yesterday.setDate(now.getDate() - 1);
    if (d.toDateString() === yesterday.toDateString()) return `Yesterday, ${timeStr}`;
    return `${d.toLocaleDateString()} ${timeStr}`;
  }

  // Run deep security scan simulation
  function startSecurityScan() {
    setScanRunning(true);
    setScanProgress(0);
    setScanResult(null);

    const interval = setInterval(() => {
      setScanProgress((prev) => {
        if (prev >= 100) {
          clearInterval(interval);
          setScanRunning(false);
          setScanResult({
            score: "99.8%",
            status: "CLEAN",
            checksRun: 42,
            vulnerabilities: 0,
            summary: "All cryptographic algorithms, database isolation boundaries, and perimeter firewalls operating within optimal parameters."
          });
          return 100;
        }
        return prev + 20;
      });
    }, 280);
  }

  // Format joined date into standard format like "26 OCT 2026"
  function formatJoinedDate(timestamp) {
    if (!timestamp) return "26 OCT 2026";
    let d;
    if (Array.isArray(timestamp)) {
      d = new Date(timestamp[0], (timestamp[1] || 1) - 1, timestamp[2] || 1);
    } else {
      d = new Date(timestamp);
    }
    if (isNaN(d.getTime())) return "26 OCT 2026";

    const day = String(d.getDate()).padStart(2, "0");
    const months = ["JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"];
    const month = months[d.getMonth()];
    const year = d.getFullYear();
    return `${day} ${month} ${year}`;
  }
  const formatDate = formatJoinedDate;

  // Export registered users list as CSV file (Requirement 3: Never export passwords/credentials)
  async function handleExportUsersCSV() {
    let exportData = (users && users.length > 0) ? users : manageableUsers;
    if (!exportData || exportData.length === 0) {
      try {
        const res = await fetch("/api/users", { headers: authHeaders() });
        if (res.ok) {
          const data = await res.json();
          if (Array.isArray(data) && data.length > 0) {
            exportData = data;
            setUsers(data.map((u) => ({ ...u, role: u.role ? u.role.toUpperCase() : "USER" })));
          }
        }
      } catch (err) {
        console.error("Failed to fetch users for CSV export:", err);
      }
    }

    if (!exportData || exportData.length === 0) {
      showToast("No registered user accounts found to export.", "error");
      return;
    }

    const headers = ["Full Name", "Username", "Email", "Account Status", "Joined Date", "Last Active"];
    const lines = [headers.join(",")];

    exportData.forEach((u) => {
      const fullName = (u.fullName || u.username || "").replace(/"/g, '""');
      const username = (u.username || "").replace(/"/g, '""');
      const email = (u.email || "").replace(/"/g, '""');
      const status = u.isActive !== false ? "Active" : "Suspended";
      const joinedDate = formatJoinedDate(u.createdAt).replace(/"/g, '""');
      const lastActive = formatLastActive(u.lastActiveAt || u.createdAt).replace(/"/g, '""');

      lines.push(`"${fullName}","${username}","${email}","${status}","${joinedDate}","${lastActive}"`);
    });

    const csvContent = "\uFEFF" + lines.join("\r\n");
    const csvBlob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(csvBlob);
    const link = document.createElement("a");
    link.href = url;
    const dateStr = new Date().toISOString().slice(0, 10);
    link.download = `securevault-users-${dateStr}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast(`Exported ${exportData.length} user record(s) to CSV successfully.`);
  }

  // Download pre-formatted sample CSV template for bulk user import
  function handleDownloadCsvTemplate() {
    const templateContent =
      "Full Name,Username,Email,Password\n" +
      "Jane Smith,janesmith,janesmith@securevault.io,VaultPass@2026!\n" +
      "David Miller,dmiller,david.miller@example.com,Secure@Key987!\n" +
      "Elena Rostova,erostova,elena.rostova@example.com,\n";
    const blob = new Blob([templateContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.setAttribute("href", url);
    link.setAttribute("download", "securevault-users-template.csv");
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    showToast("Sample CSV template downloaded.");
  }

  // Parse raw CSV string into line arrays
  function parseCSVText(text) {
    const lines = [];
    let currentLine = [];
    let currentField = "";
    let insideQuotes = false;

    for (let i = 0; i < text.length; i++) {
      const char = text[i];
      const nextChar = text[i + 1];

      if (char === '"') {
        if (insideQuotes && nextChar === '"') {
          currentField += '"';
          i++;
        } else {
          insideQuotes = !insideQuotes;
        }
      } else if (char === "," && !insideQuotes) {
        currentLine.push(currentField.trim());
        currentField = "";
      } else if ((char === "\r" || char === "\n") && !insideQuotes) {
        if (char === "\r" && nextChar === "\n") {
          i++;
        }
        currentLine.push(currentField.trim());
        currentField = "";
        if (currentLine.some((f) => f.length > 0)) {
          lines.push(currentLine);
        }
        currentLine = [];
      } else {
        currentField += char;
      }
    }
    if (currentField.length > 0 || currentLine.length > 0) {
      currentLine.push(currentField.trim());
      if (currentLine.some((f) => f.length > 0)) {
        lines.push(currentLine);
      }
    }
    return lines;
  }

  // Handle CSV file selection and parsing with pre-validation
  function handleCsvFileSelect(file) {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".csv") && file.type !== "text/csv" && file.type !== "application/vnd.ms-excel") {
      showToast("Please select a valid CSV (.csv) file.", "error");
      return;
    }

    setCsvFile(file);
    setCsvFileName(file.name);

    const reader = new FileReader();
    reader.onload = (e) => {
      try {
        const text = e.target.result;
        const rows = parseCSVText(text);

        if (!rows || rows.length < 2) {
          showToast("The CSV file is empty or missing data rows.", "error");
          return;
        }

        // Determine header indices
        const headerRow = rows[0].map((h) => h.toLowerCase().replace(/[^a-z0-9]/g, ""));
        let fullNameIdx = headerRow.findIndex((h) => h.includes("fullname") || h.includes("name"));
        let usernameIdx = headerRow.findIndex((h) => h.includes("username") || h === "user");
        let emailIdx = headerRow.findIndex((h) => h.includes("email") || h.includes("mail"));
        let passwordIdx = headerRow.findIndex((h) => h.includes("pass") || h.includes("pwd"));

        // Fallbacks if columns not explicitly labeled
        if (fullNameIdx === -1 && headerRow.length > 0) fullNameIdx = 0;
        if (usernameIdx === -1 && headerRow.length > 1) usernameIdx = 1;
        if (emailIdx === -1 && headerRow.length > 2) emailIdx = 2;
        if (passwordIdx === -1 && headerRow.length > 3) passwordIdx = 3;

        const dataRows = rows.slice(1);
        const seenEmailsInFile = new Set();
        const seenUsernamesInFile = new Set();
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

        const parsed = [];
        let validCount = 0;
        let issuesCount = 0;

        dataRows.forEach((cols, idx) => {
          const rowNum = idx + 1;
          const fullName = (fullNameIdx !== -1 && cols[fullNameIdx]) ? cols[fullNameIdx].trim() : "";
          let username = (usernameIdx !== -1 && cols[usernameIdx]) ? cols[usernameIdx].trim() : "";
          const email = (emailIdx !== -1 && cols[emailIdx]) ? cols[emailIdx].trim().toLowerCase() : "";
          const password = (passwordIdx !== -1 && cols[passwordIdx]) ? cols[passwordIdx].trim() : "";

          // Auto-derive username if blank
          if (!username && email) {
            username = email.split("@")[0].replace(/[^a-zA-Z0-9_]/g, "");
            if (username.length < 3) username += "_usr";
          }

          let status = "VALID";
          let reason = "Ready to import";

          if (!email) {
            status = "INVALID";
            reason = "Missing email address";
          } else if (!emailRegex.test(email)) {
            status = "INVALID";
            reason = `Invalid email format (${email})`;
          } else if (seenEmailsInFile.has(email)) {
            status = "DUPLICATE";
            reason = `Duplicate email in CSV (${email})`;
          } else if (username && seenUsernamesInFile.has(username.toLowerCase())) {
            status = "DUPLICATE";
            reason = `Duplicate username in CSV (@${username})`;
          } else if (users.some((u) => u.email && u.email.toLowerCase() === email)) {
            status = "DUPLICATE";
            reason = `Email already registered in system (${email})`;
          } else if (username && users.some((u) => u.username && u.username.toLowerCase() === username.toLowerCase())) {
            status = "DUPLICATE";
            reason = `Username already taken in system (@${username})`;
          }

          if (status === "VALID") {
            validCount++;
            seenEmailsInFile.add(email);
            if (username) seenUsernamesInFile.add(username.toLowerCase());
          } else {
            issuesCount++;
          }

          parsed.push({
            row: rowNum,
            fullName: fullName || username,
            username,
            email,
            password,
            status,
            reason
          });
        });

        setCsvParsedRows(parsed);
        setCsvValidationSummary({
          total: parsed.length,
          valid: validCount,
          duplicatesOrErrors: issuesCount
        });
        setImportStage("preview");
      } catch (err) {
        showToast("Error parsing CSV file: " + err.message, "error");
      }
    };
    reader.readAsText(file);
  }

  // Execute bulk import against backend API
  async function handleExecuteBulkImport() {
    const validRows = csvParsedRows.filter((r) => r.status === "VALID");
    if (validRows.length === 0) {
      showToast("No valid user accounts to import.", "error");
      return;
    }

    setIsImporting(true);
    setImportStage("importing");

    try {
      const payload = validRows.map((r) => ({
        fullName: r.fullName,
        username: r.username,
        email: r.email,
        password: r.password
      }));

      const res = await fetch("/api/users/bulk-import", {
        method: "POST",
        headers: {
          ...authHeaders(),
          "Content-Type": "application/json"
        },
        body: JSON.stringify(payload)
      });

      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.message || errData.error || `Bulk import request failed (HTTP ${res.status}).`);
      }

      const data = await res.json();
      setImportResults(data);
      setImportStage("completed");
      await fetchUsers();
      await fetchStats();
      if ((data.successfulCount || 0) > 0) {
        showToast(`Bulk import complete: ${data.successfulCount} user(s) registered successfully!`);
      } else {
        showToast(`Import completed with warnings: 0 registered, ${data.failedCount || 0} failed.`, "error");
      }
    } catch (err) {
      showToast(err.message, "error");
      setImportStage("preview");
    } finally {
      setIsImporting(false);
    }
  }

  // Export audit logs as CSV file
  function handleExportLogs() {
    handleExportAuditLogsCSV();
  }

  // Filtered lists
  const isSelfUser = (u) => {
    if (!u || !currentUser) return false;
    const sameId = u.id != null && currentUser.id != null && String(u.id) === String(currentUser.id);
    const sameUsername = u.username && currentUser.username && String(u.username).trim().toLowerCase() === String(currentUser.username).trim().toLowerCase();
    const sameEmail = u.email && currentUser.email && String(u.email).trim().toLowerCase() === String(currentUser.email).trim().toLowerCase();
    return Boolean(sameId || sameUsername || sameEmail);
  };

  const manageableUsers = useMemo(() => {
    return users.filter((u) => !isSelfUser(u));
  }, [users, currentUser]);

  const filteredUsers = useMemo(() => {
    return manageableUsers
      .filter((u) => {
        const matchesSearch =
          !searchUser.trim() ||
          (u.fullName && u.fullName.toLowerCase().includes(searchUser.toLowerCase())) ||
          (u.username && u.username.toLowerCase().includes(searchUser.toLowerCase())) ||
          (u.email && u.email.toLowerCase().includes(searchUser.toLowerCase()));

        const matchesStatus =
          statusFilter === "ALL" ||
          (statusFilter === "ACTIVE" && u.isActive !== false) ||
          (statusFilter === "SUSPENDED" && u.isActive === false);

        return matchesSearch && matchesStatus;
      })
      .sort((a, b) => {
        const dateA = a.createdAt ? new Date(a.createdAt).getTime() : 0;
        const dateB = b.createdAt ? new Date(b.createdAt).getTime() : 0;
        if (sortOrder === "OLDEST") {
          return dateA - dateB;
        }
        return dateB - dateA; // Default: NEWEST first
      });
  }, [manageableUsers, searchUser, statusFilter, sortOrder]);

  const totalPages = Math.max(1, Math.ceil(filteredUsers.length / entriesPerPage));

  const paginatedUsers = useMemo(() => {
    const start = (currentPage - 1) * entriesPerPage;
    return filteredUsers.slice(start, start + entriesPerPage);
  }, [filteredUsers, currentPage, entriesPerPage]);

  const filteredLogs = auditLogs.filter((log) => {
    if (!searchLog.trim()) return true;
    const q = searchLog.toLowerCase();
    return (
      (log.id && log.id.toLowerCase().includes(q)) ||
      (log.actor && log.actor.toLowerCase().includes(q)) ||
      (log.action && log.action.toLowerCase().includes(q)) ||
      (log.status && log.status.toLowerCase().includes(q)) ||
      (log.ipAddress && log.ipAddress.toLowerCase().includes(q))
    );
  });

  function renderCategoryBadge(category) {
    const cat = (category || "General").trim();
    const lower = cat.toLowerCase();

    let colorClass = "other";

    if (lower.includes("shop") || lower.includes("commerce")) {
      colorClass = "shopping";
    } else if (lower.includes("bank") || lower.includes("finance")) {
      colorClass = "banking";
    } else if (lower.includes("social")) {
      colorClass = "social";
    } else if (lower.includes("email") || lower.includes("mail")) {
      colorClass = "email";
    } else if (lower.includes("entertain") || lower.includes("film") || lower.includes("media") || lower.includes("video")) {
      colorClass = "entertainment";
    } else if (lower.includes("work") || lower.includes("business")) {
      colorClass = "work";
    } else if (lower.includes("person")) {
      colorClass = "personal";
    } else {
      colorClass = "other";
    }

    return (
      <span className={`sv-share-category-badge cat-${colorClass}`}>
        {cat}
      </span>
    );
  }

  function parseNotificationDetails(item) {
    if (!item) return null;
    const rawTitle = String(item.title || "").trim();
    const rawMsg = String(item.message || "").trim();
    const isSharing = String(item.category || "").toUpperCase() === "SHARING" ||
                      String(item.id || "").startsWith("notif-") ||
                      String(item.notificationType || "").startsWith("CREDENTIAL_") ||
                      String(item.notificationType || "").startsWith("ACCESS_") ||
                      String(item.notificationType || "").startsWith("SHARE_") ||
                      String(item.notificationType || "").startsWith("PERMISSION_");

    if (isSharing) {
      let sharedBy = item.sharedBy || "";
      let sharedWith = item.sharedWith || "";
      let credentialName = item.credentialName || "";
      let category = item.categoryName || item.category || "";
      let permission = item.permission || "View";
      let status = item.status || "Active";
      let sharedDateTime = item.sharedAt || item.timestamp || "";
      let expiresAt = item.expiresAt || "Until manually revoked";

      // Fallback regex parsing if fields are not explicitly set
      if (!sharedBy && rawMsg) {
        const byMatch = rawMsg.match(/Shared By:\s*([^•\n]+)/i) || rawMsg.match(/^([^\n•@]+?)\s+shared\b/i) || rawMsg.match(/@(\w+)\s+shared\b/i);
        if (byMatch) sharedBy = byMatch[1].trim();
      }
      if (!sharedWith && rawMsg) {
        const withMatch = rawMsg.match(/Shared With:\s*([^•\n]+)/i) || rawMsg.match(/with\s+([^\n•(]+?)(?:\s*\(|\.|$|•)/i);
        if (withMatch) sharedWith = withMatch[1].trim();
      }
      if (!credentialName && rawTitle) {
        const credMatch = rawTitle.match(/:\s*(.+)$/) || rawMsg.match(/shared\s+"([^"]+)"/i) || rawMsg.match(/Credential:\s*([^•\n]+)/i);
        if (credMatch) credentialName = credMatch[1].trim();
      }
      if ((!category || category === "SHARING") && rawMsg) {
        const catMatch = rawMsg.match(/Category:\s*([^•\n]+)/i);
        if (catMatch) category = catMatch[1].trim();
      }
      if (!permission && rawMsg) {
        const permMatch = rawMsg.match(/Permission:\s*([^•\n]+)/i);
        if (permMatch) permission = permMatch[1].trim();
      }
      if (!status && rawMsg) {
        const statusMatch = rawMsg.match(/Status:\s*([^•\n]+)/i);
        if (statusMatch) status = statusMatch[1].trim();
      }
      if ((!expiresAt || expiresAt === "Until manually revoked") && rawMsg) {
        const accessMatch = rawMsg.match(/Access:\s*([^•\n]+)/i) || rawMsg.match(/Expires\s+([^•\n.]+)/i);
        if (accessMatch) expiresAt = accessMatch[1].trim();
      }

      return {
        isSharing: true,
        sharedBy: sharedBy || "—",
        sharedWith: sharedWith || "—",
        credentialName: credentialName || rawTitle.replace(/^[^:]+:\s*/, "") || "Saved credential",
        category: category && category !== "SHARING" ? category : "General",
        permission: permission || "View",
        status: status || "Active",
        sharedDateTime: sharedDateTime || item.timestamp || "—",
        expiresAt: expiresAt || "Until manually revoked",
        summaryMessage: rawMsg
      };
    }

    let affectedUser = "";
    let serviceName = "";
    const titleMatch = rawTitle.match(/^User\s+(.+?):\s+(.+?)\s+is breached\.?$/i);
    if (titleMatch) {
      affectedUser = titleMatch[1].trim();
      serviceName = titleMatch[2].trim();
    }

    let category = "";
    let websiteUrl = "";
    let breachType = "";
    let detectedTime = item.timestamp || "";

    const parts = rawMsg.split("•").map((s) => s.trim()).filter(Boolean);
    const hasStructuredFields = parts.some((p) => /^(Category|Name|URL):/i.test(p));

    if (hasStructuredFields) {
      for (const p of parts) {
        if (/^Category:/i.test(p)) {
          category = p.replace(/^Category:\s*/i, "").trim();
        } else if (/^Name:/i.test(p)) {
          const parsedName = p.replace(/^Name:\s*/i, "").trim();
          if (parsedName) serviceName = parsedName;
        } else if (/^URL:/i.test(p)) {
          websiteUrl = p.replace(/^URL:\s*/i, "").trim();
        } else if (/^\d{4}-\d{2}-\d{2}/.test(p)) {
          detectedTime = p;
        } else if (!breachType) {
          breachType = p;
        }
      }
    } else if (titleMatch) {
      for (const p of parts) {
        if (/^\d{4}-\d{2}-\d{2}/.test(p)) detectedTime = p;
        else if (!breachType) breachType = p;
      }
    }

    const isAdminStructured = Boolean(titleMatch || hasStructuredFields);
    const hasRealUrl = Boolean(
      websiteUrl &&
        !/^not provided$/i.test(websiteUrl) &&
        !/^no website url$/i.test(websiteUrl)
    );

    return {
      isSharing: false,
      isAdminStructured,
      affectedUser,
      category: category || (isAdminStructured ? "Other Websites" : ""),
      serviceName,
      websiteUrl: hasRealUrl ? websiteUrl : "",
      hasRealUrl,
      breachType: breachType || (isAdminStructured ? "Leaked password" : "Password exposure"),
      detectedTime,
      summaryMessage: isAdminStructured
        ? `A stored password for ${serviceName || "this credential"}${affectedUser ? ` belonging to ${affectedUser}` : ""} matched a known data breach and needs administrator review. Passwords and login usernames are never shown here.`
        : rawMsg
    };
  }

  function handleOpenNotificationDetails(item) {
    if (!item) return;
    if (item.id) {
      markNotifRead(item.id);
    }
    setSelectedNotif(item);
  }

  async function handleDeleteNotification(notifId) {
    if (!notifId) return;
    const targetItem = notificationsData.find((n) => n.id === notifId);
    const toTrash = [notifId];
    if (targetItem?.shareId) toTrash.push(String(targetItem.shareId));
    if (String(notifId).startsWith("notif-")) toTrash.push(String(notifId).substring(6));
    if (String(notifId).startsWith("sec-")) toTrash.push(String(notifId).substring(4));

    setTrashedNotifIds((prev) => {
      const next = Array.from(new Set([...prev, ...toTrash])).slice(-500);
      try {
        localStorage.setItem(trashedStorageKey, JSON.stringify(next));
      } catch {
        // ignore storage quota
      }
      return next;
    });

    setNotificationsData((prev) => prev.filter((n) => n.id !== notifId));
    if (selectedNotif?.id === notifId) {
      setSelectedNotif(null);
    }

    const token = localStorage.getItem("sv_token");
    try {
      const res = await fetch(`/api/user/notifications/${encodeURIComponent(notifId)}`, {
        method: "DELETE",
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (!res.ok && res.status !== 404 && res.status !== 405) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.message || "Failed to delete notification.");
      }
      if (isAdmin) {
        fetchAdminBreachAlerts();
      }
      showToast("Notification deleted.");
    } catch (err) {
      showToast(err.message || "Could not delete notification.", "error");
    }
  }

  async function handleClearAllNotifications() {
    if (notificationsData.length === 0) return;
    const allIds = [];
    notificationsData.forEach((n) => {
      if (n.id) allIds.push(n.id);
      if (n.shareId) allIds.push(String(n.shareId));
      if (String(n.id).startsWith("notif-")) allIds.push(String(n.id).substring(6));
      if (String(n.id).startsWith("sec-")) allIds.push(String(n.id).substring(4));
    });

    setTrashedNotifIds((prev) => {
      const next = Array.from(new Set([...prev, ...allIds])).slice(-500);
      try {
        localStorage.setItem(trashedStorageKey, JSON.stringify(next));
      } catch {
        // ignore storage quota
      }
      return next;
    });

    setNotificationsData([]);
    setSelectedNotif(null);
    const token = localStorage.getItem("sv_token");
    try {
      const res = await fetch("/api/user/notifications", {
        method: "DELETE",
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (!res.ok && res.status !== 404 && res.status !== 405) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.message || "Failed to clear notifications.");
      }
      if (isAdmin) {
        setAdminUnreadAlertsCount(0);
      }
      showToast("All notifications deleted.");
    } catch (err) {
      showToast(err.message || "Could not delete notifications.", "error");
    }
  }

  const unreadNotifCount = useMemo(() => {
    return notificationsData.filter((n) => n.id && !readNotifIds.includes(n.id)).length;
  }, [notificationsData, readNotifIds]);

  const displayedNotifications = useMemo(() => {
    if (notifFilter === "BREACH") {
      return notificationsData.filter((n) => String(n.category || "").toUpperCase() === "BREACH");
    }
    if (notifFilter === "SHARING") {
      return notificationsData.filter((n) => {
        const cat = String(n.category || "").toUpperCase();
        return cat === "SHARING" || String(n.id || "").startsWith("notif-");
      });
    }
    return notificationsData;
  }, [notificationsData, notifFilter]);

  const unreadAlertCount = unreadNotifCount;

  return (
    <div className={`sv-portal-wrapper ${theme === "light" ? "light-mode" : "dark-mode"}`}>
      {/* Toast Notification */}
      {notification.message && (
        <div className={`sv-portal-toast ${notification.type}`}>
          {notification.type === "error" ? <AlertTriangle size={16} /> : <CheckCircle size={16} />}
          <span>{notification.message}</span>
        </div>
      )}

      {/* Top Header Bar */}
      <header className="sv-soc-header">
        <div className="sv-soc-brand">
          <img src="/securevault-logo.png" alt="SecureVault Logo" className="sv-portal-brand-logo" />
          <span className="sv-brand-title">
            Secure<span className="brand-accent">Vault</span>
          </span>
        </div>

        {/* Global Controls: Theme Toggle & User Info */}
        <div className="sv-soc-actions">
          {/* Theme Toggle Pill */}
          <button
            className="sv-theme-toggle-btn"
            onClick={onToggleTheme}
            title={`Switch to ${theme === "dark" ? "Light" : "Dark"} theme`}
            aria-label="Toggle Theme"
          >
            {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
            <span>{theme === "dark" ? "Light" : "Dark"}</span>
          </button>

          {/* User profile info */}
          <div
            className="sv-user-pill"
            style={{ cursor: "pointer" }}
            onClick={() => {
              setSettingsSection("profile");
              setActiveTab("profile");
            }}
            title="Account Settings & Edit Profile"
          >
            <div className="sv-user-pill-avatar">
              {currentUser?.fullName?.charAt(0)?.toUpperCase() || "U"}
            </div>
            <div className="sv-user-pill-text">
              <span className="sv-user-pill-name">{currentUser?.fullName || currentUser?.username}</span>
              <span className="sv-user-pill-email">{currentUser?.email}</span>
            </div>
          </div>

          {/* Lock Vault = Sign Out */}
          <button
            className="sv-header-lock-btn"
            onClick={() => onLogout()}
            title="Sign Out"
            aria-label="Sign Out"
          >
            <Lock size={15} />
            <span>Lock Vault</span>
          </button>
        </div>
      </header>

      {/* Main Command Center Layout */}
      <div className="sv-soc-body">
        {/* Sidebar Nav */}
        <nav className="sv-soc-sidebar" aria-label="Portal Navigation">
          <div className="sv-sidebar-scrollable-area">
            {/* PASSWORD VAULT */}
            <div className="sv-sidebar-section">
              <div className="sv-sidebar-label">PASSWORD VAULT</div>

              <button
                className={`sv-nav-tab ${activeTab === "overview" ? "active" : ""}`}
                onClick={() => {
                  setActiveTab("overview");
                  Promise.allSettled([
                    fetchVaultItems(),
                    fetchFolders(),
                    fetchUserBreachSummary(),
                    fetchUserActivity(),
                    fetchNotifications()
                  ]);
                }}
              >
                <LayoutDashboard size={18} />
                <span>Dashboard</span>
              </button>

              <button
                className={`sv-nav-tab ${activeTab === "vault" ? "active" : ""}`}
                onClick={() => {
                  if (activeTab === "vault") {
                    setSecondarySidebarOpen((prev) => !prev);
                  } else {
                    setActiveTab("vault");
                    setSecondarySidebarOpen(true);
                  }
                }}
                title={activeTab === "vault" ? (secondarySidebarOpen ? "Click to collapse secondary sidebar" : "Click to expand secondary sidebar") : "Open My Passwords"}
              >
                <Key size={18} />
                <span>My Passwords</span>
              </button>

              <button
                className={`sv-nav-tab ${activeTab === "notifications" ? "active" : ""}`}
                onClick={() => {
                  setActiveTab("notifications");
                  fetchNotifications();
                }}
                title="Open Notifications"
              >
                <Bell size={18} />
                <span>Notifications</span>
                {unreadNotifCount > 0 && (
                  <span className={unreadAlertCount > 0 ? "sv-badge-alert" : "sv-badge-count"}>
                    {unreadNotifCount}
                  </span>
                )}
              </button>

              {!isAdmin && (
                <button
                  className={`sv-nav-tab ${activeTab === "audit" ? "active" : ""}`}
                  onClick={() => {
                    setActiveTab("audit");
                    fetchAuditLogs();
                  }}
                  title="Open Audit Log Management"
                >
                  <FileText size={18} />
                  <span>Audit Log Management</span>
                </button>
              )}
            </div>

            {/* MANAGEMENT & SECURITY (Admin Only) */}
            {isAdmin && (
              <div className="sv-sidebar-section">
                <div className="sv-sidebar-label">MANAGEMENT & SECURITY</div>

                <button
                  className={`sv-nav-tab ${activeTab === "users" ? "active" : ""}`}
                  onClick={() => setActiveTab("users")}
                >
                  <Users size={18} />
                  <span>User Management</span>
                </button>

                <button
                  className={`sv-nav-tab ${activeTab === "security" ? "active" : ""}`}
                  onClick={() => setActiveTab("security")}
                >
                  <ShieldCheck size={18} />
                  <span>Security Monitoring</span>
                </button>

                <button
                  className={`sv-nav-tab ${activeTab === "threats" ? "active" : ""}`}
                  onClick={() => setActiveTab("threats")}
                >
                  <ShieldAlert size={18} />
                  <span>Threat Analytics</span>
                </button>

                <button
                  className={`sv-nav-tab ${activeTab === "breaches" ? "active" : ""}`}
                  onClick={() => setActiveTab("breaches")}
                >
                  <AlertTriangle size={18} />
                  <span>Breach Monitoring</span>
                  {adminUnreadAlertsCount > 0 && (
                    <span className="sv-badge-alert">{adminUnreadAlertsCount}</span>
                  )}
                </button>

                <button
                  className={`sv-nav-tab ${activeTab === "audit" ? "active" : ""}`}
                  onClick={() => {
                    setActiveTab("audit");
                    fetchAuditLogs();
                  }}
                >
                  <FileText size={18} />
                  <span>Audit Log Management</span>
                </button>
              </div>
            )}
          </div>

          {/* Settings at the very bottom of the sidebar, immediately below Audit Log Management */}
          <div className="sv-sidebar-bottom-section">
            <div className="sv-sidebar-settings-group">
              <button
                type="button"
                className={`sv-nav-tab sv-settings-tab ${
                  activeTab === "settings" || activeTab === "profile" || activeTab === "security-settings"
                    ? "active"
                    : ""
                }`}
                onClick={() => {
                  setActiveTab("settings");
                }}
                title="Settings"
              >
                <Settings size={18} />
                <span>Settings</span>
              </button>
            </div>
          </div>
        </nav>

        {/* Dynamic Content Area */}
        <main
          className={`sv-soc-content ${activeTab === "vault" ? "sv-soc-content-vault" : ""} ${
            activeTab === "settings" || activeTab === "profile" || activeTab === "security-settings"
              ? "sv-soc-content-settings"
              : ""
          }`}
        >
          {/* TAB 1: DASHBOARD OVERVIEW */}
          {activeTab === "overview" && (
            <div className="sv-tab-pane sv-dashboard-tab-pane">
              {/* Dashboard Heading (Direct on main background) */}
              <div className="sv-dashboard-heading-wrap">
                <h2 className="sv-dashboard-heading">
                  <span className="sv-dashboard-heading-my">My</span> Dashboard
                </h2>
              </div>

              {/* Dashboard Summary Cards: Total Passwords, Folders, Breached, Password Health */}
              <div className="sv-vault-summary-strip">
                <button
                  type="button"
                  className="sv-vsum-card clickable"
                  onClick={() => openVaultView("ALL", "")}
                  title="Open All Passwords"
                >
                  <div className="sv-vsum-meta">
                    <span className="sv-vsum-label">Total Passwords</span>
                    <strong className="sv-vsum-value">{vaultStats.total}</strong>
                  </div>
                  <div className="sv-vsum-icon blue">
                    <Key size={18} />
                  </div>
                </button>

                <button
                  type="button"
                  className="sv-vsum-card clickable"
                  onClick={() => openVaultView("FOLDERS", "")}
                  title="Open Folders"
                >
                  <div className="sv-vsum-meta">
                    <span className="sv-vsum-label">Folders</span>
                    <strong className="sv-vsum-value">{folders.length}</strong>
                  </div>
                  <div className="sv-vsum-icon green">
                    <Folder size={18} />
                  </div>
                </button>

                <button
                  type="button"
                  className={`sv-vsum-card clickable ${
                    vaultStats.breachedCount > 0 ? "danger" : "safe"
                  }`}
                  onClick={() => openVaultView("ALL", "BREACHED")}
                  title="Click to inspect breached credentials in My Passwords"
                >
                  <div className="sv-vsum-meta">
                    <span className="sv-vsum-label">Breached</span>
                    <strong className="sv-vsum-value">{vaultStats.breachedCount}</strong>
                  </div>
                  <div className={`sv-vsum-icon ${vaultStats.breachedCount > 0 ? "danger" : "green"}`}>
                    {vaultStats.breachedCount > 0 ? (
                      <AlertTriangle size={18} />
                    ) : (
                      <ShieldCheck size={18} />
                    )}
                  </div>
                </button>

                <div className="sv-vsum-card">
                  <div className="sv-vsum-meta" style={{ flex: 1 }}>
                    <span className="sv-vsum-label">Password Health</span>
                    <strong className="sv-vsum-value">{vaultStats.healthPct}%</strong>
                    <div className="sv-vsum-health-track">
                      <div
                        className="sv-vsum-health-fill"
                        style={{
                          width: `${vaultStats.healthPct}%`,
                          background:
                            vaultStats.healthPct >= 80
                              ? (theme === "dark" ? "#A3D62E" : "#16a34a")
                              : vaultStats.healthPct >= 50
                              ? "#f59e0b"
                              : "#ef4444"
                        }}
                      />
                    </div>
                  </div>
                  <div className="sv-vsum-icon emerald">
                    <ShieldCheck size={18} />
                  </div>
                </div>
              </div>

              {/* ROW 2: Password Assessment Score (Zoho Vault Style Full-Width Panel) */}
              <div className="sv-zoho-panel sv-zoho-assessment-card" style={{ marginBottom: "20px" }}>
                    <div className="sv-zoho-panel-head">
                      <div className="sv-zoho-panel-title">
                        <h3>Password Assessment Score</h3>
                        <button
                          type="button"
                          className={`sv-info-badge sv-info-btn ${showAssessmentInfo ? "active" : ""}`}
                          onClick={() => setShowAssessmentInfo((prev) => !prev)}
                          title="Click to view Password Assessment Score information"
                          aria-label="Toggle Password Assessment Score information"
                        >
                          i
                        </button>
                      </div>
                      <button
                        type="button"
                        className="sv-zoho-refresh-link"
                        onClick={() => openVaultView("ALL", "")}
                      >
                        <span>Open Vault</span>
                        <ChevronRight size={14} />
                      </button>
                    </div>

                    {showAssessmentInfo && (
                      <div className="sv-assessment-info-card">
                        <div className="sv-assessment-info-content">
                          <Info size={18} className="sv-assessment-info-icon" />
                          <p className="sv-assessment-info-text">
                            Evaluate the strength of your saved passwords using our exclusive Password Assessment Score. Upgrade weak passwords to stronger ones to boost your overall security score.
                          </p>
                        </div>
                        <button
                          type="button"
                          className="sv-assessment-info-close"
                          onClick={() => setShowAssessmentInfo(false)}
                          title="Close"
                          aria-label="Close"
                        >
                          <X size={15} />
                        </button>
                      </div>
                    )}

                    <div className="sv-zoho-assessment-body">
                      {/* Left Score Donut + Poor / Fair / Good / Excellent Legend */}
                      <div className="sv-zoho-score-col">
                        <div className="sv-gauge-container sv-gauge-lg">
                          <svg width="160" height="160" viewBox="0 0 120 120" className="sv-gauge-svg sv-gauge-svg-lg">
                            <circle
                              cx="60"
                              cy="60"
                              r="46"
                              fill="none"
                              stroke="rgba(148, 163, 184, 0.2)"
                              strokeWidth="14"
                            />
                            <circle
                              cx="60"
                              cy="60"
                              r="46"
                              fill="none"
                              stroke={
                                vaultStats.healthPct >= 90
                                  ? (theme === "dark" ? "#A3D62E" : "#16a34a")
                                  : vaultStats.healthPct >= 70
                                  ? (theme === "dark" ? "#A3D62E" : "#06b6d4")
                                  : vaultStats.healthPct >= 50
                                  ? "#f59e0b"
                                  : "#ef4444"
                              }
                              strokeWidth="14"
                              strokeDasharray="289"
                              strokeDashoffset={289 - (289 * vaultStats.healthPct) / 100}
                              strokeLinecap="butt"
                              transform="rotate(-90 60 60)"
                            />
                          </svg>
                          <div className="sv-gauge-text">
                            <span className="sv-gauge-pct">{vaultStats.healthPct}%</span>
                            <span className="sv-gauge-lbl">
                              {vaultStats.healthPct >= 90
                                ? "Excellent"
                                : vaultStats.healthPct >= 70
                                ? "Good"
                                : vaultStats.healthPct >= 50
                                ? "Fair"
                                : "Poor"}
                            </span>
                          </div>
                        </div>

                        <div className="sv-score-tier-legend">
                          <span className="sv-score-tier-item">
                            <span className="sv-tier-sq poor" />
                            <span>Poor</span>
                          </span>
                          <span className="sv-score-tier-item">
                            <span className="sv-tier-sq fair" />
                            <span>Fair</span>
                          </span>
                          <span className="sv-score-tier-item">
                            <span className="sv-tier-sq good" />
                            <span>Good</span>
                          </span>
                          <span className="sv-score-tier-item">
                            <span className="sv-tier-sq excellent" />
                            <span>Excellent</span>
                          </span>
                        </div>
                      </div>

                      {/* Right 4 Ring Counters: Weak, Medium, Strong, Reused (NO Breached) */}
                      <div className="sv-zoho-assessment-rings">
                        <div className="sv-zmetric-item">
                          <div className={`sv-zmetric-circle sv-ring-lg ${vaultStats.weakCount > 0 ? "red" : "emerald"}`}>
                            <span className="sv-ring-num">{vaultStats.weakCount}</span>
                            <span className="sv-ring-of">of {vaultStats.total || 0}</span>
                          </div>
                          <span className="sv-zmetric-name">Weak</span>
                        </div>

                        <div className="sv-zmetric-item">
                          <div className={`sv-zmetric-circle sv-ring-lg ${vaultStats.mediumCount > 0 ? "amber" : "emerald"}`}>
                            <span className="sv-ring-num">{vaultStats.mediumCount}</span>
                            <span className="sv-ring-of">of {vaultStats.total || 0}</span>
                          </div>
                          <span className="sv-zmetric-name">Medium</span>
                        </div>

                        <div className="sv-zmetric-item">
                          <div className="sv-zmetric-circle sv-ring-lg emerald">
                            <span className="sv-ring-num">{vaultStats.strongCount}</span>
                            <span className="sv-ring-of">of {vaultStats.total || 0}</span>
                          </div>
                          <span className="sv-zmetric-name">Strong</span>
                        </div>

                        <div className="sv-zmetric-item">
                          <div className={`sv-zmetric-circle sv-ring-lg ${vaultStats.reusedCount > 0 ? "orange" : "emerald"}`}>
                            <span className="sv-ring-num">{vaultStats.reusedCount}</span>
                            <span className="sv-ring-of">of {vaultStats.total || 0}</span>
                          </div>
                          <span className="sv-zmetric-name">Reused</span>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* ROW 3: Password Actions Area Chart + Categories Distribution Donut Chart */}
                  <div className="sv-zoho-actions-cat-grid">
                    {/* Left Panel: Password Actions Filled Area Chart */}
                    <div className="sv-zoho-panel">
                      <div className="sv-zoho-panel-head">
                        <div className="sv-zoho-panel-title">
                          <h3>Password Actions</h3>
                        </div>

                        <div className="sv-actions-view-ctrl">
                          <span className="sv-actions-view-lbl">View</span>
                          <select
                            className="sv-actions-view-select"
                            value={activityRangeDays}
                            onChange={(e) => setActivityRangeDays(Number(e.target.value))}
                            aria-label="Password actions timeframe"
                          >
                            <option value={7}>Last 7 days</option>
                            <option value={30}>Last 30 days</option>
                            <option value={0}>All recent</option>
                          </select>
                        </div>
                      </div>

                      <div className="sv-dash-chart-box">
                        {(() => {
                          const pts = passwordActionsStats.points;
                          const yMax = passwordActionsStats.yMax;
                          const yStep = passwordActionsStats.yStep;
                          const W = 680;
                          const H = 275;
                          const padL = 48;
                          const padR = 46;
                          const padT = 42;
                          const padB = 60;
                          const plotW = W - padL - padR;
                          const plotH = H - padT - padB;
                          const stepX = plotW / Math.max(pts.length - 1, 1);

                          const coords = pts.map((p, idx) => {
                            const x = padL + idx * stepX;
                            const y = padT + plotH - (p.count / yMax) * plotH;
                            return { ...p, x, y };
                          });

                          const linePoints = coords.map((c) => `${c.x},${c.y}`).join(" ");
                          const baselineY = padT + plotH;
                          const areaPoints =
                            `${coords[0].x},${baselineY} ` +
                            linePoints +
                            ` ${coords[coords.length - 1].x},${baselineY}`;

                          const yTicks = [0, yStep, yStep * 2, yStep * 3, yMax];
                          const hoveredCoord = hoveredActionPoint
                            ? coords.find((c) => c.key === hoveredActionPoint.key)
                            : null;

                          return (
                            <svg
                              viewBox={`0 0 ${W} ${H}`}
                              className="sv-dash-activity-svg"
                              role="img"
                              aria-label="Password Actions Area Chart"
                              onMouseLeave={() => setHoveredActionPoint(null)}
                            >
                              <defs>
                                <linearGradient id="svActionAreaGrad" x1="0" y1="0" x2="0" y2="1">
                                  <stop offset="0%" stopColor={theme === "dark" ? "#A3D62E" : "#06b6d4"} stopOpacity={theme === "dark" ? "0.28" : "0.82"} />
                                  <stop offset="100%" stopColor={theme === "dark" ? "#A3D62E" : "#16a34a"} stopOpacity="0.0" />
                                </linearGradient>
                              </defs>

                              {/* Horizontal Gridlines & Integer Y-Axis Ticks */}
                              {yTicks.map((tickVal, idx) => {
                                const y = padT + plotH - (tickVal / yMax) * plotH;
                                return (
                                  <g key={idx}>
                                    <line
                                      x1={padL}
                                      y1={y}
                                      x2={W - padR}
                                      y2={y}
                                      className="sv-chart-gridline"
                                    />
                                    <text x={padL - 10} y={y + 5} textAnchor="end" className="sv-chart-y-text">
                                      {tickVal}
                                    </text>
                                  </g>
                                );
                              })}

                              {/* Filled Area & Trend Line */}
                              <polygon points={areaPoints} fill="url(#svActionAreaGrad)" />
                              <polyline
                                fill="none"
                                stroke={theme === "dark" ? "#A3D62E" : "#0891b2"}
                                strokeWidth="3"
                                strokeLinejoin="round"
                                strokeLinecap="round"
                                points={linePoints}
                              />

                              {/* Vertical Hover Guide Line */}
                              {hoveredCoord && (
                                <line
                                  x1={hoveredCoord.x}
                                  y1={padT}
                                  x2={hoveredCoord.x}
                                  y2={baselineY}
                                  stroke={theme === "dark" ? "#A3D62E" : "#16a34a"}
                                  strokeWidth="1.5"
                                  strokeDasharray="4 4"
                                  pointerEvents="none"
                                />
                              )}

                              {/* Data Nodes, X-Axis Labels & Wide Non-Shifting Hover Columns */}
                              {coords.map((pt) => {
                                const isHovered = hoveredActionPoint?.key === pt.key;
                                const hitX = Math.max(padL - 16, pt.x - stepX / 2);
                                const hitW = stepX;
                                return (
                                  <g
                                    key={pt.key}
                                    style={{ cursor: "pointer" }}
                                    onMouseEnter={() => setHoveredActionPoint(pt)}
                                  >
                                    <rect
                                      x={hitX}
                                      y={padT - 10}
                                      width={hitW}
                                      height={plotH + 56}
                                      fill="transparent"
                                    />

                                    <circle
                                      cx={pt.x}
                                      cy={pt.y}
                                      r={isHovered ? 6.5 : 4.5}
                                      fill={isHovered ? (theme === "dark" ? "#A3D62E" : "#16a34a") : (theme === "dark" ? "#0D0D0D" : "#ffffff")}
                                      stroke={isHovered ? (theme === "dark" ? "#0D0D0D" : "#ffffff") : (theme === "dark" ? "#A3D62E" : "#0891b2")}
                                      strokeWidth={2.5}
                                      pointerEvents="none"
                                    />

                                    <text x={pt.x} y={baselineY + 21} textAnchor="middle" className="sv-chart-axis-text" pointerEvents="none">
                                      {pt.line1}
                                    </text>
                                    <text x={pt.x} y={baselineY + 38} textAnchor="middle" className="sv-chart-axis-text" pointerEvents="none">
                                      {pt.line2}
                                    </text>
                                  </g>
                                );
                              })}

                              {/* In-SVG Floating Tooltip (zero DOM reflow / zero shaking) */}
                              {hoveredCoord && (() => {
                                const labelText = `${hoveredCoord.fullLabel}: ${hoveredCoord.count}`;
                                const boxW = Math.max(168, labelText.length * 8.2 + 24);
                                const boxH = 30;
                                const rawX = hoveredCoord.x - boxW / 2;
                                const clampedX = Math.max(padL, Math.min(W - padR - boxW, rawX));
                                const boxY = Math.max(4, Math.min(padT - 8, hoveredCoord.y - boxH - 12));

                                return (
                                  <g pointerEvents="none">
                                    <rect
                                      x={clampedX}
                                      y={boxY}
                                      width={boxW}
                                      height={boxH}
                                      rx={8}
                                      fill={theme === "dark" ? "#171717" : "#0f172a"}
                                      stroke={theme === "dark" ? "rgba(163, 214, 46, 0.55)" : "#16a34a"}
                                      strokeWidth="1.5"
                                    />
                                    <text
                                      x={clampedX + boxW / 2}
                                      y={boxY + 20}
                                      textAnchor="middle"
                                      fill="#ffffff"
                                      fontSize="13.5"
                                      fontWeight="700"
                                    >
                                      {labelText}
                                    </text>
                                  </g>
                                );
                              })()}
                            </svg>
                          );
                        })()}
                      </div>
                    </div>

                    {/* Right Panel: Categories Distribution Donut Chart */}
                    <div className="sv-zoho-panel">
                      <div className="sv-zoho-panel-head">
                        <div className="sv-zoho-panel-title">
                          <h3>Categories Distribution</h3>
                        </div>
                      </div>

                      {categoriesDistribution.total === 0 ? (
                        <div className="sv-cat-donut-empty">
                          <svg width="180" height="180" viewBox="0 0 130 130">
                            <circle
                              cx="65"
                              cy="65"
                              r="48"
                              fill="none"
                              stroke="rgba(148, 163, 184, 0.25)"
                              strokeWidth="22"
                            />
                          </svg>
                          <span>No saved categories yet</span>
                        </div>
                      ) : (
                        <div className="sv-cat-donut-body">
                          {/* Interactive Legend */}
                          <div className="sv-cat-donut-legend">
                            {categoriesDistribution.slices.map((slice) => (
                              <button
                                key={slice.name}
                                type="button"
                                className={`sv-cat-legend-row ${hoveredCategoryName === slice.name ? "active" : ""}`}
                                onMouseEnter={() => setHoveredCategoryName(slice.name)}
                                onMouseLeave={() => setHoveredCategoryName(null)}
                                onClick={() => openVaultView("ALL", slice.name)}
                                title={`Filter My Passwords by ${slice.name}`}
                              >
                                <span className="sv-cat-swatch" style={{ background: slice.color }} />
                                <span className="sv-cat-name">{slice.name}</span>
                                <span className="sv-cat-count">
                                  {slice.count} ({slice.pct}%)
                                </span>
                              </button>
                            ))}
                          </div>

                          {/* Donut Ring SVG (constant strokeWidth prevents jump/shake) */}
                          <div className="sv-cat-donut-svg-wrap">
                            <svg width="195" height="195" viewBox="0 0 130 130" role="img" aria-label="Categories Distribution Donut Chart">
                              {categoriesDistribution.slices.map((slice) => {
                                const dimmed = hoveredCategoryName && hoveredCategoryName !== slice.name;
                                return (
                                  <circle
                                    key={slice.name}
                                    cx="65"
                                    cy="65"
                                    r={categoriesDistribution.radius}
                                    fill="none"
                                    stroke={slice.color}
                                    strokeWidth="22"
                                    strokeDasharray={slice.dashArray}
                                    strokeDashoffset={slice.dashOffset}
                                    transform="rotate(-90 65 65)"
                                    style={{
                                      cursor: "pointer",
                                      opacity: dimmed ? 0.38 : 1,
                                      transition: "opacity 0.15s ease"
                                    }}
                                    onMouseEnter={() => setHoveredCategoryName(slice.name)}
                                    onMouseLeave={() => setHoveredCategoryName(null)}
                                    onClick={() => openVaultView("ALL", slice.name)}
                                  >
                                    <title>{`${slice.name}: ${slice.count} (${slice.pct}%)`}</title>
                                  </circle>
                                );
                              })}
                            </svg>
                            <div className="sv-cat-donut-center">
                              <strong>
                                {hoveredCategoryName
                                  ? categoriesDistribution.slices.find((s) => s.name === hoveredCategoryName)?.count ?? 0
                                  : categoriesDistribution.total}
                              </strong>
                              <span>{hoveredCategoryName || "Total"}</span>
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
            </div>
          )}

          {/* TAB: PASSWORD VAULT */}
          {activeTab === "vault" && (
            <div className="sv-tab-pane sv-tab-pane-vault">
              <PasswordVault
                currentUser={currentUser}
                theme={theme}
                isVaultLocked={isVaultLocked}
                onShowToast={showToast}
                onItemsChange={setVaultItems}
                onFoldersChange={setFolders}
                vaultNavRequest={vaultNavRequest}
                secondarySidebarOpen={secondarySidebarOpen}
                onToggleSecondarySidebar={() => setSecondarySidebarOpen((prev) => !prev)}
                onRefreshTelemetry={() => {
                  fetchUserActivity();
                  fetchVaultItems();
                }}
              />
            </div>
          )}

          {/* TAB: NOTIFICATIONS (Breach Alerts & Shared Credentials) */}
          {activeTab === "notifications" && (
            <div className="sv-tab-pane">
              <div className="sv-pane-header">
                <div>
                  <h2><span className="sv-text-green-highlight">Notification</span></h2>
                </div>
                <div className="sv-pane-actions">
                  <button
                    type="button"
                    className="sv-secondary-btn"
                    onClick={markAllNotifsRead}
                    disabled={unreadNotifCount === 0}
                  >
                    <CheckCheck size={15} /> Mark all as read
                  </button>
                  <button
                    type="button"
                    className="sv-secondary-btn sv-notif-clear-btn"
                    onClick={handleClearAllNotifications}
                    disabled={notificationsData.length === 0}
                    title="Delete all notifications"
                  >
                    <Trash2 size={15} /> Clear all
                  </button>
                </div>
              </div>

              {/* Notifications Toolbar & Category Filters */}
              <div className="sv-notif-toolbar">
                <div className="sv-notif-filter-pills">
                  <button
                    type="button"
                    className={`sv-notif-filter-pill ${notifFilter === "ALL" ? "active" : ""}`}
                    onClick={() => setNotifFilter("ALL")}
                    style={theme === "dark" ? {
                      borderColor: notifFilter === "ALL" ? "rgba(163, 214, 46, 0.45)" : "#333333",
                      background: notifFilter === "ALL" ? "rgba(163, 214, 46, 0.10)" : "#171717",
                      color: notifFilter === "ALL" ? "#A3D62E" : "#FFFFFF"
                    } : undefined}
                  >
                    <span>All</span>
                    <span className="sv-notif-pill-count" style={theme === "dark" && notifFilter === "ALL" ? { background: "#A3D62E", color: "#000000" } : undefined}>
                      {notificationsData.length}
                    </span>
                  </button>
                  <button
                    type="button"
                    className={`sv-notif-filter-pill ${notifFilter === "SHARING" ? "active" : ""}`}
                    onClick={() => setNotifFilter("SHARING")}
                    style={theme === "dark" ? {
                      borderColor: notifFilter === "SHARING" ? "rgba(163, 214, 46, 0.45)" : "#333333",
                      background: notifFilter === "SHARING" ? "rgba(163, 214, 46, 0.10)" : "#171717",
                      color: notifFilter === "SHARING" ? "#A3D62E" : "#FFFFFF"
                    } : undefined}
                  >
                    <UserCheck size={14} />
                    <span>Shared Credentials</span>
                    <span className="sv-notif-pill-count" style={theme === "dark" && notifFilter === "SHARING" ? { background: "#A3D62E", color: "#000000" } : undefined}>
                      {notificationsData.filter((n) => String(n.category || "").toUpperCase() === "SHARING" || String(n.id || "").startsWith("notif-")).length}
                    </span>
                  </button>
                  <button
                    type="button"
                    className={`sv-notif-filter-pill ${notifFilter === "BREACH" ? "active" : ""}`}
                    onClick={() => setNotifFilter("BREACH")}
                    style={theme === "dark" ? {
                      borderColor: notifFilter === "BREACH" ? "rgba(163, 214, 46, 0.45)" : "#333333",
                      background: notifFilter === "BREACH" ? "rgba(163, 214, 46, 0.10)" : "#171717",
                      color: notifFilter === "BREACH" ? "#A3D62E" : "#FFFFFF"
                    } : undefined}
                  >
                    <ShieldAlert size={14} />
                    <span>Breach Alerts</span>
                    <span className="sv-notif-pill-count" style={theme === "dark" && notifFilter === "BREACH" ? { background: "#A3D62E", color: "#000000" } : undefined}>
                      {notificationsData.filter((n) => String(n.category || "").toUpperCase() === "BREACH").length}
                    </span>
                  </button>
                </div>
                <div className="sv-notif-unread-summary">
                  {unreadNotifCount > 0 ? (
                    <span>
                      <strong>{unreadNotifCount}</strong> unread notification{unreadNotifCount > 1 ? "s" : ""}
                    </span>
                  ) : (
                    <span>All caught up</span>
                  )}
                </div>
              </div>

              {/* Notifications Feed */}
              {displayedNotifications.length === 0 ? (
                <div
                  className="sv-zoho-panel sv-notif-empty-panel"
                  style={theme === "dark" ? { border: "1px solid rgba(163, 214, 46, 0.22)", background: "#171717" } : undefined}
                >
                  <div
                    className="sv-notif-empty-icon"
                    style={theme === "dark" ? { background: "rgba(163, 214, 46, 0.10)", color: "#A3D62E" } : undefined}
                  >
                    <ShieldCheck size={30} style={theme === "dark" ? { color: "#A3D62E" } : undefined} />
                  </div>
                  <h3>No notifications right now</h3>
                  <p>
                    {notifFilter === "BREACH"
                      ? "You have no active breach alerts."
                      : notifFilter === "SHARING"
                      ? "You have no shared credential notifications."
                      : "You have no breach alerts or shared credential notifications right now."}
                  </p>
                </div>
              ) : (
                <div className="sv-notif-list">
                  {displayedNotifications.map((item) => {
                    const isRead = item.id && readNotifIds.includes(item.id);
                    const isSharing = String(item.category || "").toUpperCase() === "SHARING" || String(item.id || "").startsWith("notif-");
                    const sev = String(item.severity || "HIGH").toUpperCase();
                    const sevClass = isSharing ? "share" : (sev === "CRITICAL" ? "critical" : "high");

                    return (
                      <div
                        key={item.id}
                        role="button"
                        tabIndex={0}
                        className={`sv-notif-card clickable ${sevClass} ${isRead ? "read" : "unread"}`}
                        onClick={() => handleOpenNotificationDetails(item)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            handleOpenNotificationDetails(item);
                          }
                        }}
                      >
                        <div className={`sv-notif-card-ico ${item.notificationType === "SHARED_PASSWORD_CHANGED" ? "critical" : sevClass}`}>
                          {item.notificationType === "SHARED_PASSWORD_CHANGED" ? <Key size={22} /> : isSharing ? <UserCheck size={22} /> : <ShieldAlert size={22} />}
                        </div>

                        <div className="sv-notif-card-body">
                          <div className="sv-notif-card-top">
                            <div className="sv-notif-card-title-row">
                              {!isRead && <span className="sv-notif-unread-dot" title="Unread" />}
                              <h4 className="sv-notif-headline">{item.title}</h4>
                              <span className={`sv-notif-cat-badge sv-notif-cat-badge-lg ${item.notificationType === "SHARED_PASSWORD_CHANGED" ? "critical" : sevClass}`}>
                                {item.notificationType === "SHARED_PASSWORD_CHANGED" ? "PASSWORD CHANGED" : isSharing ? "SHARED" : "BREACH"}
                              </span>
                            </div>
                            <span className="sv-notif-card-time">
                              <Clock size={14} />
                              {item.timestamp}
                            </span>
                          </div>

                          {isSharing ? (
                            <div className="sv-notif-card-details-strip">
                              <span className="sv-notif-strip-item">
                                <span className="sv-notif-strip-lbl">Shared By:</span>
                                <strong className="sv-notif-strip-val">{item.sharedBy || "—"}</strong>
                              </span>
                              <span className="sv-notif-strip-dot">•</span>
                              <span className="sv-notif-strip-item">
                                <span className="sv-notif-strip-lbl">Shared With:</span>
                                <strong className="sv-notif-strip-val">{item.sharedWith || "—"}</strong>
                              </span>
                              <span className="sv-notif-strip-dot">•</span>
                              <span className="sv-notif-strip-item">
                                <span className="sv-notif-strip-lbl">Credential:</span>
                                <strong className="sv-notif-strip-val sv-notif-strip-cred">{item.credentialName || item.title?.replace(/^[^:]+:\s*/, "") || "Saved credential"}</strong>
                              </span>
                              <span className="sv-notif-strip-dot">•</span>
                              <span className="sv-notif-strip-item">
                                {renderCategoryBadge(item.categoryName || item.category || "General")}
                              </span>
                              <span className="sv-notif-strip-dot">•</span>
                              <span className="sv-notif-strip-item">
                                <span style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  padding: "2px 8px",
                                  borderRadius: "6px",
                                  fontSize: "12px",
                                  fontWeight: "700",
                                  background: (item.permission === "Edit") ? "#fef3c7" : "#eff6ff",
                                  color: (item.permission === "Edit") ? "#b45309" : "#1d4ed8",
                                  border: `1px solid ${(item.permission === "Edit") ? "#fde68a" : "#bfdbfe"}`
                                }}>
                                  {item.permission === "Edit" ? "Edit" : "View"}
                                </span>
                              </span>
                              <span className="sv-notif-strip-dot">•</span>
                              <span className="sv-notif-strip-item">
                                <span style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: "4px",
                                  padding: "2px 8px",
                                  borderRadius: "6px",
                                  fontSize: "12px",
                                  fontWeight: "700",
                                  background: (String(item.status || "").toUpperCase() === "REVOKED") ? (theme === "dark" ? "rgba(239, 68, 68, 0.2)" : "#fee2e2") : (String(item.status || "").toUpperCase() === "EXPIRED") ? (theme === "dark" ? "rgba(249, 115, 22, 0.2)" : "#ffedd5") : (theme === "dark" ? "rgba(163, 214, 46, 0.10)" : "#dcfce7"),
                                  color: (String(item.status || "").toUpperCase() === "REVOKED") ? "#ef4444" : (String(item.status || "").toUpperCase() === "EXPIRED") ? "#f97316" : (theme === "dark" ? "#A3D62E" : "#15803d")
                                }}>
                                  {(item.status || "Active").toUpperCase() === "REVOKED" ? "Revoked" : (item.status || "Active").toUpperCase() === "EXPIRED" ? "Expired" : "Active"}
                                </span>
                              </span>
                            </div>
                          ) : (
                            item.message && <p className="sv-notif-card-msg" style={{ margin: "6px 0 8px 0", fontSize: "13px", color: "var(--portal-text)" }}>{item.message}</p>
                          )}

                          <div className="sv-notif-card-actions">
                            <button
                              type="button"
                              className="sv-notif-action-link"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleOpenNotificationDetails(item);
                              }}
                            >
                              <span>{isSharing ? "View share details" : "View details"}</span>
                              <ChevronRight size={15} />
                            </button>
                            {!isRead && (
                              <button
                                type="button"
                                className="sv-notif-mark-btn"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  markNotifRead(item.id);
                                }}
                              >
                                Mark as read
                              </button>
                            )}
                            <button
                              type="button"
                              className="sv-notif-trash-btn"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleDeleteNotification(item.id);
                              }}
                              aria-label="Delete notification"
                              title="Delete notification"
                            >
                              <Trash2 size={15} />
                            </button>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* TAB 2: USER MANAGEMENT (Admin Only) */}
          {isAdmin && activeTab === "users" && (
            <div className="sv-tab-pane">
              <div className="sv-pane-header">
                <div>
                  <h2>User <span className="sv-text-green-highlight">Management</span></h2>
                </div>
                <div className="sv-pane-actions" style={{ display: "flex", alignItems: "center", gap: "10px", position: "relative" }}>
                  {isAdmin && (
                    <>
                      <button
                        type="button"
                        className="sv-secondary-btn"
                        onClick={handleExportUsersCSV}
                        title="Export registered users to CSV"
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: "8px",
                          fontWeight: "600",
                          height: "40px",
                          padding: "0 14px",
                          borderRadius: "9px"
                        }}
                      >
                        <Download size={15} /> Export CSV
                      </button>

                      <div className="sv-relative-dropdown-wrap" ref={addUserMenuRef} style={{ position: "relative" }}>
                        <button
                          type="button"
                          className="sv-primary-btn"
                          onClick={() => setShowAddUserMenu((prev) => !prev)}
                          aria-expanded={showAddUserMenu}
                          style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "8px",
                            fontWeight: "600",
                            height: "40px",
                            padding: "0 16px",
                            borderRadius: "9px"
                          }}
                        >
                          <UserPlus size={16} /> + Add User
                          <ChevronDown
                            size={14}
                            style={{
                              transform: showAddUserMenu ? "rotate(180deg)" : "none",
                              transition: "transform 0.2s ease"
                            }}
                          />
                        </button>

                        {showAddUserMenu && (
                          <div
                            className="sv-add-user-dropdown-menu"
                            style={{
                              position: "absolute",
                              top: "calc(100% + 6px)",
                              right: 0,
                              zIndex: 110,
                              minWidth: "220px",
                              background: "var(--portal-card-bg, #ffffff)",
                              border: "1px solid var(--portal-card-border, #e2e8f0)",
                              borderRadius: "12px",
                              boxShadow: "0 12px 30px rgba(0,0,0,0.18)",
                              padding: "8px",
                              display: "flex",
                              flexDirection: "column",
                              gap: "4px"
                            }}
                          >
                            <button
                              type="button"
                              className="sv-menu-item-btn"
                              onClick={() => {
                                setShowAddUserMenu(false);
                                setShowAddUserModal(true);
                              }}
                              style={{
                                display: "flex",
                                alignItems: "center",
                                gap: "10px",
                                padding: "10px 12px",
                                width: "100%",
                                textAlign: "left",
                                background: "transparent",
                                border: "none",
                                borderRadius: "8px",
                                cursor: "pointer",
                                fontSize: "13.5px",
                                color: "var(--portal-text-primary, #0f172a)",
                                transition: "background 0.15s, color 0.15s"
                              }}
                            >
                              <UserPlus size={16} style={{ color: theme === "dark" ? "#A3D62E" : "#16a34a", flexShrink: 0 }} />
                              <div>
                                <div style={{ fontWeight: "700", color: theme === "dark" ? "#FFFFFF" : "#000000" }}>Add Manually</div>
                                <div style={{ fontSize: "11.5px", color: "var(--portal-text-muted, #64748b)" }}>
                                  Single-user registration form
                                </div>
                              </div>
                            </button>

                            <button
                              type="button"
                              className="sv-menu-item-btn"
                              onClick={() => {
                                setShowAddUserMenu(false);
                                setCsvFile(null);
                                setCsvFileName("");
                                setCsvParsedRows([]);
                                setCsvValidationSummary({ total: 0, valid: 0, duplicatesOrErrors: 0 });
                                setImportStage("upload");
                                setImportResults(null);
                                setShowImportCsvModal(true);
                              }}
                              style={{
                                display: "flex",
                                alignItems: "center",
                                gap: "10px",
                                padding: "10px 12px",
                                width: "100%",
                                textAlign: "left",
                                background: "transparent",
                                border: "none",
                                borderRadius: "8px",
                                cursor: "pointer",
                                fontSize: "13.5px",
                                color: "var(--portal-text-primary, #0f172a)",
                                transition: "background 0.15s, color 0.15s"
                              }}
                            >
                              <Upload size={16} style={{ color: theme === "dark" ? "#A3D62E" : "#16a34a", flexShrink: 0 }} />
                              <div>
                                <div style={{ fontWeight: "700", color: theme === "dark" ? "#FFFFFF" : "#000000" }}>Import CSV</div>
                                <div style={{ fontSize: "11.5px", color: "var(--portal-text-muted, #64748b)" }}>
                                  Bulk register normal users
                                </div>
                              </div>
                            </button>
                          </div>
                        )}
                      </div>
                    </>
                  )}
                </div>
              </div>

              {/* 1. Statistics Cards (Total Users, Active Users, Suspended Users) */}
              <div className="sv-vault-summary-strip" style={{ marginBottom: "20px" }}>
                <div
                  className="sv-vsum-card sv-stat-display-card"
                  title="Total registered users"
                >
                  <div className="sv-vsum-meta">
                    <span className="sv-vsum-label">Total Users</span>
                    <strong className="sv-vsum-value">{manageableUsers.length}</strong>
                    <span className="sv-vsum-sub">All registered accounts</span>
                  </div>
                  <div
                    className="sv-vsum-icon green"
                    style={theme === "dark" ? { background: "rgba(163, 214, 46, 0.10)", color: "#A3D62E" } : undefined}
                  >
                    <Users size={18} style={theme === "dark" ? { color: "#A3D62E" } : undefined} />
                  </div>
                </div>

                <div
                  className="sv-vsum-card sv-stat-display-card"
                  title="Active operational accounts"
                >
                  <div className="sv-vsum-meta">
                    <span className="sv-vsum-label">Active Users</span>
                    <strong className="sv-vsum-value">{manageableUsers.filter((u) => u.isActive !== false).length}</strong>
                    <span className="sv-vsum-sub">Operational access</span>
                  </div>
                  <div
                    className="sv-vsum-icon green"
                    style={theme === "dark" ? { background: "rgba(163, 214, 46, 0.10)", color: "#A3D62E" } : undefined}
                  >
                    <UserCheck size={18} style={theme === "dark" ? { color: "#A3D62E" } : undefined} />
                  </div>
                </div>

                <div
                  className="sv-vsum-card sv-stat-display-card"
                  title="Suspended accounts"
                >
                  <div className="sv-vsum-meta">
                    <span className="sv-vsum-label">Suspended Users</span>
                    <strong className="sv-vsum-value">{manageableUsers.filter((u) => u.isActive === false).length}</strong>
                    <span className="sv-vsum-sub">Access disabled</span>
                  </div>
                  <div
                    className="sv-vsum-icon green"
                    style={theme === "dark" ? { background: "rgba(163, 214, 46, 0.10)", color: "#A3D62E" } : undefined}
                  >
                    <UserX size={18} style={theme === "dark" ? { color: "#A3D62E" } : undefined} />
                  </div>
                </div>
              </div>

              {/* 2. Controls Bar: Search (left) + Combined Filter (right) + Entries Dropdown (right) */}
              <div className="sv-filter-bar" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "16px", flexWrap: "wrap", marginBottom: "20px" }}>
                <div className="sv-search-input-wrap">
                  <Search size={16} />
                  <input
                    type="text"
                    placeholder="Search by full name or email..."
                    value={searchUser}
                    onChange={(e) => {
                      setSearchUser(e.target.value);
                      setCurrentPage(1);
                    }}
                  />
                  {searchUser && (
                    <button className="sv-clear-search" onClick={() => { setSearchUser(""); setCurrentPage(1); }} aria-label="Clear search">
                      <X size={14} />
                    </button>
                  )}
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
                  {/* Combined Filter Dropdown */}
                  <div className="sv-relative-dropdown-wrap" ref={filterDropdownRef} style={{ position: "relative" }}>
                    <button
                      type="button"
                      className={`sv-secondary-btn sv-filter-trigger-btn ${showFilterDropdown || statusFilter !== "ALL" || sortOrder !== "NEWEST" ? "active" : ""}`}
                      onClick={() => setShowFilterDropdown((prev) => !prev)}
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: "8px",
                        height: "42px",
                        padding: "0 14px",
                        borderRadius: "9px",
                        fontWeight: "600",
                        fontSize: "14px"
                      }}
                    >
                      <Filter size={15} />
                      <span>Filter</span>
                      {(statusFilter !== "ALL" || sortOrder !== "NEWEST") && (
                        <span className="sv-badge-count" style={{ marginLeft: "4px", padding: "2px 7px", fontSize: "11px", borderRadius: "10px" }}>
                          {statusFilter !== "ALL" && sortOrder !== "NEWEST" ? "2" : "1"}
                        </span>
                      )}
                      <ChevronDown
                        size={14}
                        style={{
                          transform: showFilterDropdown ? "rotate(180deg)" : "rotate(0deg)",
                          transition: "transform 0.15s ease"
                        }}
                      />
                    </button>

                    {showFilterDropdown && (
                      <div
                        className="sv-combined-filter-menu"
                        style={{
                          position: "absolute",
                          top: "calc(100% + 6px)",
                          right: 0,
                          zIndex: 100,
                          minWidth: "230px",
                          background: "var(--portal-card-bg)",
                          border: "1px solid var(--portal-card-border)",
                          borderRadius: "12px",
                          boxShadow: "0 12px 30px rgba(0,0,0,0.22)",
                          padding: "14px",
                          display: "flex",
                          flexDirection: "column",
                          gap: "12px"
                        }}
                      >
                        {/* Account Status Section */}
                        <div>
                          <div style={{ fontSize: "11.5px", fontWeight: "700", textTransform: "uppercase", letterSpacing: "0.5px", color: "var(--portal-text-muted)", marginBottom: "8px" }}>
                            Account Status
                          </div>
                          <div style={{ display: "flex", flexDirection: "column", gap: "3px" }}>
                            {[
                              { id: "ALL", label: "All" },
                              { id: "ACTIVE", label: "Active" },
                              { id: "SUSPENDED", label: "Suspended" }
                            ].map((opt) => (
                              <button
                                key={opt.id}
                                type="button"
                                className={`sv-filter-opt-btn ${statusFilter === opt.id ? "active" : ""}`}
                                onClick={() => {
                                  setStatusFilter(opt.id);
                                  setCurrentPage(1);
                                }}
                                style={{
                                  display: "flex",
                                  alignItems: "center",
                                  justifyContent: "space-between",
                                  padding: "7px 10px",
                                  borderRadius: "7px",
                                  border: "none",
                                  background: statusFilter === opt.id ? (theme === "dark" ? "rgba(163, 214, 46, 0.10)" : "rgba(22, 163, 74, 0.12)") : "transparent",
                                  color: statusFilter === opt.id ? (theme === "dark" ? "#A3D62E" : "var(--portal-accent, #16a34a)") : "var(--portal-text)",
                                  fontWeight: statusFilter === opt.id ? "700" : "500",
                                  fontSize: "13.5px",
                                  cursor: "pointer",
                                  textAlign: "left"
                                }}
                              >
                                <span>{opt.label}</span>
                                {statusFilter === opt.id && <Check size={14} color={theme === "dark" ? "#A3D62E" : "#16a34a"} />}
                              </button>
                            ))}
                          </div>
                        </div>

                        <div style={{ height: "1px", background: "var(--portal-card-border)", margin: "0 -4px" }} />

                        {/* Sort by Date Joined Section */}
                        <div>
                          <div style={{ fontSize: "11.5px", fontWeight: "700", textTransform: "uppercase", letterSpacing: "0.5px", color: "var(--portal-text-muted)", marginBottom: "8px" }}>
                            Sort by Date Joined
                          </div>
                          <div style={{ display: "flex", flexDirection: "column", gap: "3px" }}>
                            {[
                              { id: "NEWEST", label: "Newest First" },
                              { id: "OLDEST", label: "Oldest First" }
                            ].map((opt) => (
                              <button
                                key={opt.id}
                                type="button"
                                className={`sv-filter-opt-btn ${sortOrder === opt.id ? "active" : ""}`}
                                onClick={() => {
                                  setSortOrder(opt.id);
                                  setCurrentPage(1);
                                }}
                                style={{
                                  display: "flex",
                                  alignItems: "center",
                                  justifyContent: "space-between",
                                  padding: "7px 10px",
                                  borderRadius: "7px",
                                  border: "none",
                                  background: sortOrder === opt.id ? (theme === "dark" ? "rgba(163, 214, 46, 0.10)" : "rgba(22, 163, 74, 0.12)") : "transparent",
                                  color: sortOrder === opt.id ? (theme === "dark" ? "#A3D62E" : "var(--portal-accent, #16a34a)") : "var(--portal-text)",
                                  fontWeight: sortOrder === opt.id ? "700" : "500",
                                  fontSize: "13.5px",
                                  cursor: "pointer",
                                  textAlign: "left"
                                }}
                              >
                                <span>{opt.label}</span>
                                {sortOrder === opt.id && <Check size={14} color={theme === "dark" ? "#A3D62E" : "#16a34a"} />}
                              </button>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>

                  {/* Entries Dropdown */}
                  <div className="sv-entries-control" style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <span className="sv-filter-label" style={{ fontSize: "13.5px", fontWeight: "600", color: "var(--portal-text-muted)", whiteSpace: "nowrap" }}>
                      Entries:
                    </span>
                    <select
                      className="sv-filter-select"
                      value={entriesPerPage}
                      onChange={(e) => {
                        setEntriesPerPage(Number(e.target.value));
                        setCurrentPage(1);
                      }}
                      style={{ height: "42px", padding: "0 12px", borderRadius: "9px" }}
                      aria-label="Records per page"
                    >
                      <option value={5}>5</option>
                      <option value={10}>10</option>
                      <option value={25}>25</option>
                      <option value={50}>50</option>
                    </select>
                  </div>
                </div>
              </div>

              {/* 3. Users Table */}
              <div className="sv-table-container">
                <table className="sv-data-table">
                  <thead>
                    <tr>
                      <th style={{ textAlign: "center", color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800", fontSize: "14px" }}>User</th>
                      <th style={{ textAlign: "center", color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800", fontSize: "14px" }}>Email</th>
                      <th style={{ textAlign: "center", color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800", fontSize: "14px" }}>Last Active</th>
                      <th style={{ textAlign: "center", color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800", fontSize: "14px" }}>Account Status</th>
                      <th style={{ textAlign: "center", color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800", fontSize: "14px" }}>Joined Date</th>
                      <th style={{ textAlign: "center", color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800", fontSize: "14px" }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {paginatedUsers.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="sv-empty-table" style={{ textAlign: "center", color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "600" }}>
                          No users matching your search filters.
                        </td>
                      </tr>
                    ) : (
                      paginatedUsers.map((u) => {
                        const isUserAdmin = u.role?.toUpperCase() === "ADMIN";
                        const isProtected = isSelfUser(u) || u.email?.toLowerCase() === "nksruthi06@gmail.com" || u.username?.toLowerCase() === "nksruthi06";

                        return (
                          <tr key={u.id}>
                            <td style={{ textAlign: "center" }}>
                              <div className="sv-table-user" style={{ display: "flex", alignItems: "center", justifyContent: "center" }}>
                                <div className="sv-table-user-details" style={{ textAlign: "center" }}>
                                  <strong style={{ fontSize: "15px", color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800" }}>
                                    {u.fullName || u.username}
                                  </strong>
                                </div>
                              </div>
                            </td>
                            <td style={{ textAlign: "center" }}>
                              <span style={{ fontSize: "15.5px", color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "700", letterSpacing: "0.2px" }}>
                                {u.email}
                              </span>
                            </td>
                            <td style={{ textAlign: "center" }}>
                              <span style={{ fontSize: "14.5px", color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "700" }}>
                                {formatLastActive(u.lastActiveAt || u.createdAt)}
                              </span>
                            </td>
                            <td style={{ textAlign: "center" }}>
                              <span
                                className={`sv-badge-status ${u.isActive !== false ? "active" : "suspended"}`}
                                style={{
                                  fontWeight: "800",
                                  fontSize: "12.5px",
                                  background: u.isActive !== false ? (theme === "dark" ? "rgba(163, 214, 46, 0.10)" : "rgba(16, 185, 129, 0.15)") : undefined,
                                  color: u.isActive !== false ? (theme === "dark" ? "#A3D62E" : "#10b981") : undefined,
                                  border: u.isActive !== false ? (theme === "dark" ? "1px solid rgba(163, 214, 46, 0.28)" : "1px solid rgba(16, 185, 129, 0.35)") : undefined
                                }}
                              >
                                {u.isActive !== false ? "ACTIVE" : "SUSPENDED"}
                              </span>
                            </td>
                            <td style={{ textAlign: "center" }}>
                              <span style={{ fontSize: "14.5px", color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "700" }}>
                                {formatJoinedDate(u.createdAt)}
                              </span>
                            </td>
                            <td style={{ textAlign: "center" }}>
                              <div className="sv-table-actions" style={{ display: "inline-flex", justifyContent: "center", alignItems: "center", gap: "8px" }}>
                                <button
                                  type="button"
                                  className={`sv-action-btn ${u.isActive !== false ? "danger" : "success"}`}
                                  onClick={() => handleToggleStatus(u)}
                                  title={u.isActive !== false ? "Suspend User" : "Activate User"}
                                >
                                  {u.isActive !== false ? "Suspend" : "Activate"}
                                </button>
                                <button
                                  type="button"
                                  className="sv-action-btn danger sv-user-delete-btn"
                                  disabled={isProtected}
                                  onClick={() => !isProtected && handleDeleteUser(u)}
                                  title={isProtected ? "Primary administrator account cannot be deleted" : "Delete User"}
                                  aria-label={`Delete user ${u.fullName || u.username}`}
                                  style={{
                                    display: "inline-flex",
                                    alignItems: "center",
                                    justifyContent: "center",
                                    padding: "7px 9px",
                                    color: isProtected ? "var(--portal-text-muted, #94a3b8)" : "#ef4444",
                                    opacity: isProtected ? 0.35 : 1,
                                    cursor: isProtected ? "not-allowed" : "pointer"
                                  }}
                                >
                                  <Trash2 size={15} />
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>

                {/* Pagination Controls */}
                {filteredUsers.length > 0 && (
                  <div
                    className="sv-pagination-bar"
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      padding: "14px 18px",
                      borderTop: "1px solid var(--portal-card-border)",
                      background: "var(--portal-card-bg)",
                      borderBottomLeftRadius: "14px",
                      borderBottomRightRadius: "14px",
                      flexWrap: "wrap",
                      gap: "12px"
                    }}
                  >
                    <div style={{ fontSize: "14px", color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "700" }}>
                      Showing{" "}
                      <strong style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "900" }}>
                        {(currentPage - 1) * entriesPerPage + 1}
                      </strong>{" "}
                      to{" "}
                      <strong style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "900" }}>
                        {Math.min(currentPage * entriesPerPage, filteredUsers.length)}
                      </strong>{" "}
                      of{" "}
                      <strong style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "900" }}>
                        {filteredUsers.length}
                      </strong>{" "}
                      entries
                    </div>

                    <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                      <button
                        type="button"
                        className="sv-action-btn"
                        disabled={currentPage === 1}
                        onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                        style={{
                          opacity: currentPage === 1 ? 0.45 : 1,
                          cursor: currentPage === 1 ? "not-allowed" : "pointer",
                          color: theme === "dark" ? "#FFFFFF" : "var(--portal-text)",
                          borderColor: "var(--portal-card-border)"
                        }}
                      >
                        Previous
                      </button>

                      {Array.from({ length: totalPages }, (_, i) => i + 1).map((pageNum) => (
                        <button
                          key={pageNum}
                          type="button"
                          className={`sv-action-btn ${currentPage === pageNum ? "active" : ""}`}
                          onClick={() => setCurrentPage(pageNum)}
                          style={{
                            minWidth: "32px",
                            height: "32px",
                            padding: "0 6px",
                            fontWeight: currentPage === pageNum ? "700" : "500",
                            background: currentPage === pageNum ? (theme === "dark" ? "#A3D62E" : "var(--portal-accent, #16a34a)") : "transparent",
                            color: currentPage === pageNum ? "#000000" : (theme === "dark" ? "#FFFFFF" : "var(--portal-text)"),
                            borderColor: currentPage === pageNum ? (theme === "dark" ? "#A3D62E" : "var(--portal-accent, #16a34a)") : "var(--portal-card-border)"
                          }}
                        >
                          {pageNum}
                        </button>
                      ))}

                      <button
                        type="button"
                        className="sv-action-btn"
                        disabled={currentPage === totalPages}
                        onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                        style={{
                          opacity: currentPage === totalPages ? 0.45 : 1,
                          cursor: currentPage === totalPages ? "not-allowed" : "pointer",
                          color: theme === "dark" ? "#FFFFFF" : "var(--portal-text)",
                          borderColor: "var(--portal-card-border)"
                        }}
                      >
                        Next
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 3: SECURITY MONITORING (Admin Only) */}
          {isAdmin && activeTab === "security" && (
            <SecurityMonitoring currentUser={currentUser} showToast={showToast} theme={theme} />
          )}

          {/* TAB 4: THREAT ANALYTICS (Admin Only) */}
          {isAdmin && activeTab === "threats" && (
            <ThreatAnalytics
              currentUser={currentUser}
              showToast={showToast}
              onNavigateTab={setActiveTab}
              theme={theme}
            />
          )}

          {/* TAB 4B: ADMIN BREACH MONITORING (Admin Only) */}
          {isAdmin && activeTab === "breaches" && (
            <BreachMonitoring
              currentUser={currentUser}
              showToast={showToast}
              onAlertsUpdated={fetchAdminBreachAlerts}
              highlightedCaseId={highlightedBreachCaseId}
              onClearHighlight={() => setHighlightedBreachCaseId(null)}
              theme={theme}
            />
          )}

          {/* TAB 5: AUDIT LOG MANAGEMENT */}
          {activeTab === "audit" && (
            <div className="sv-tab-pane sv-audit-log-pane">
              <div className="sv-pane-header">
                <div className="sv-audit-header-title-row">
                  <h2 className="sv-audit-pane-title">
                    <span className="sv-audit-title-auditlog">Audit Log </span>
                    <span className="sv-audit-title-management">Management</span>
                  </h2>
                </div>
              </div>

              {/* Audit Top Toolbar matching exact layout and font size */}
              <div className="sv-audit-top-bar">
                <div className="sv-audit-top-left">
                  <button className="sv-audit-export-dropdown-btn" onClick={handleExportAuditLogsCSV} title="Export audit logs to CSV">
                    <span>Export As</span>
                    <ChevronDown size={12} />
                  </button>

                  <div className="sv-audit-search-input-box">
                    <Search size={14} className="sv-audit-search-lens" />
                    <input
                      type="text"
                      placeholder="Search password"
                      value={auditSearch}
                      onChange={(e) => setAuditSearch(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          setAuditCurrentPage(0);
                          fetchAuditLogs({ search: auditSearch, page: 0 });
                        }
                      }}
                    />
                    <button
                      className="sv-audit-search-action-btn"
                      onClick={() => {
                        setAuditCurrentPage(0);
                        fetchAuditLogs({ search: auditSearch, page: 0 });
                      }}
                      title="Search"
                    >
                      <Search size={13} />
                    </button>
                  </div>
                </div>

                <div className="sv-audit-top-right">
                  <span className="sv-audit-displaying-info">
                    Displaying {auditTotalElements === 0 ? 0 : auditCurrentPage * auditPageSize + 1} - {Math.min((auditCurrentPage + 1) * auditPageSize, auditTotalElements)} of {auditTotalElements}
                  </span>
                  <div className="sv-audit-pager-arrows">
                    <button
                      className="sv-audit-pager-arrow"
                      disabled={auditCurrentPage === 0 || auditLoading}
                      onClick={() => handleAuditPageChange(auditCurrentPage - 1)}
                      title="Previous page"
                    >
                      <ChevronLeft size={14} />
                    </button>
                    <button
                      className="sv-audit-pager-arrow"
                      disabled={auditCurrentPage >= auditTotalPages - 1 || auditLoading}
                      onClick={() => handleAuditPageChange(auditCurrentPage + 1)}
                      title="Next page"
                    >
                      <ChevronRight size={14} />
                    </button>
                  </div>
                  <div className="sv-audit-shows-container">
                    <span className="sv-audit-shows-label">Shows</span>
                    <select
                      value={auditPageSize}
                      onChange={(e) => handleAuditPageSizeChange(Number(e.target.value))}
                      className="sv-audit-shows-dropdown"
                    >
                      <option value={10}>10</option>
                      <option value={23}>23</option>
                      <option value={25}>25</option>
                      <option value={50}>50</option>
                    </select>
                  </div>
                </div>
              </div>

              {/* Audit Logs Table */}
              <div className="sv-table-container sv-audit-table-container">
                <table className="sv-data-table sv-audit-table">
                  <thead>
                    <tr>
                      <th
                        className="sv-audit-th-sortable"
                        onClick={() => handleAuditSort("name")}
                        title="Sort by Name"
                      >
                        <div className="sv-th-content">
                          <span>Name</span>
                          <ArrowUpDown
                            size={12}
                            className={`sv-sort-icon ${auditSortField === "name" ? "active" : ""}`}
                          />
                        </div>
                      </th>
                      <th
                        className="sv-audit-th-sortable"
                        onClick={() => handleAuditSort("action")}
                        title="Sort by Action"
                      >
                        <div className="sv-th-content">
                          <span>Action</span>
                          <ArrowUpDown
                            size={12}
                            className={`sv-sort-icon ${auditSortField === "action" ? "active" : ""}`}
                          />
                        </div>
                      </th>
                      <th
                        className="sv-audit-th-sortable"
                        onClick={() => handleAuditSort("performedBy")}
                        title="Sort by Performed By"
                      >
                        <div className="sv-th-content">
                          <span>Performed By</span>
                          <ArrowUpDown
                            size={12}
                            className={`sv-sort-icon ${auditSortField === "performedBy" ? "active" : ""}`}
                          />
                        </div>
                      </th>
                      <th>Performed From</th>
                      <th
                        className="sv-audit-th-sortable"
                        onClick={() => handleAuditSort("performedAt")}
                        title="Sort by Performed At"
                      >
                        <div className="sv-th-content">
                          <span>Performed At</span>
                          <ArrowUpDown
                            size={12}
                            className={`sv-sort-icon ${auditSortField === "performedAt" ? "active" : ""}`}
                          />
                        </div>
                      </th>
                      <th
                        className="sv-audit-th-sortable"
                        onClick={() => handleAuditSort("ipAddress")}
                        title="Sort by IP Address"
                      >
                        <div className="sv-th-content">
                          <span>IP Address</span>
                          <ArrowUpDown
                            size={12}
                            className={`sv-sort-icon ${auditSortField === "ipAddress" ? "active" : ""}`}
                          />
                        </div>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditLoading ? (
                      <tr>
                        <td colSpan={6} className="sv-empty-table">
                          <div className="sv-audit-loading-spinner">
                            <RefreshCw size={20} className="sv-spin" />
                            <span>Loading audit records...</span>
                          </div>
                        </td>
                      </tr>
                    ) : auditLogs.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="sv-empty-table">
                          <Shield size={28} style={{ opacity: 0.35, marginBottom: 8 }} />
                          <p>No audit log records found for the selected criteria.</p>
                          {auditSearch && (
                            <button
                              className="sv-secondary-btn"
                              style={{ marginTop: 10 }}
                              onClick={() => {
                                setAuditSearch("");
                                setAuditCurrentPage(0);
                                fetchAuditLogs({ search: "", page: 0 });
                              }}
                            >
                              Clear Search
                            </button>
                          )}
                        </td>
                      </tr>
                    ) : (
                      auditLogs
                        .filter((log) => !String(log.action || "").toLowerCase().includes("login") && !String(log.action || "").toLowerCase().includes("logout"))
                        .map((log) => (
                        <tr key={log.id} className="sv-audit-row">
                          {/* Column 1: Name */}
                          <td className="sv-audit-col-name">
                            <span className="sv-audit-item-name" title={log.name}>
                              {log.name || "Github"}
                            </span>
                          </td>

                          {/* Column 2: Action */}
                          <td className="sv-audit-col-action">
                            <span className="sv-audit-action-text">{mapActionDisplay(log.action)}</span>
                          </td>

                          {/* Column 3: Performed By */}
                          <td className="sv-audit-col-user">
                            <span className="sv-audit-fullname" title={cleanUserFullName(log.performedByFullName || log.performedBy || currentUser?.fullName || currentUser?.username || "User")}>
                              {cleanUserFullName(log.performedByFullName || log.performedBy || currentUser?.fullName || currentUser?.username || "User")}
                            </span>
                          </td>

                          {/* Column 4: Performed From */}
                          <td className="sv-audit-col-from">
                            <div className="sv-audit-from-cell">
                              <ChromeLogo />
                              <span className="sv-audit-from-text" title={log.performedFrom}>
                                {formatBrowserDisplay(log.performedFrom)}
                              </span>
                            </div>
                          </td>

                          {/* Column 5: Performed At */}
                          <td className="sv-audit-col-time">
                            <div className="sv-audit-time-cell">
                              <Clock size={14} className="sv-audit-clock-icon" />
                              <span className="sv-audit-time-text" title={log.performedAt}>
                                {formatAuditDateTime(log.performedAt)}
                              </span>
                            </div>
                          </td>

                          {/* Column 6: IP Address */}
                          <td className="sv-audit-col-ip">
                            <span className="sv-audit-ip-text" title={log.ipAddress}>
                              {log.ipAddress || "106.51.150.22"}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              {/* Professional Pagination Bar */}
              <div className="sv-audit-pagination-bar">
                <div className="sv-audit-pagination-left">
                  <span className="sv-audit-pagination-info">
                    Showing <strong>{auditTotalElements === 0 ? 0 : auditCurrentPage * auditPageSize + 1}</strong>–<strong>{Math.min((auditCurrentPage + 1) * auditPageSize, auditTotalElements)}</strong> of <strong>{auditTotalElements}</strong> records
                  </span>
                </div>

                <div className="sv-audit-pagination-controls">
                  <button
                    className="sv-audit-page-btn"
                    disabled={auditCurrentPage === 0 || auditLoading}
                    onClick={() => handleAuditPageChange(auditCurrentPage - 1)}
                    title="Previous page"
                  >
                    <ChevronLeft size={15} /> Prev
                  </button>

                  <div className="sv-audit-page-numbers">
                    {Array.from({ length: auditTotalPages }, (_, i) => i)
                      .filter((p) => p === 0 || p === auditTotalPages - 1 || Math.abs(p - auditCurrentPage) <= 1)
                      .map((p, idx, arr) => (
                        <React.Fragment key={p}>
                          {idx > 0 && arr[idx - 1] !== p - 1 && (
                            <span className="sv-audit-page-dots">…</span>
                          )}
                          <button
                            className={`sv-audit-page-number-btn ${auditCurrentPage === p ? "active" : ""}`}
                            onClick={() => handleAuditPageChange(p)}
                            disabled={auditLoading}
                          >
                            {p + 1}
                          </button>
                        </React.Fragment>
                      ))}
                  </div>

                  <button
                    className="sv-audit-page-btn"
                    disabled={auditCurrentPage >= auditTotalPages - 1 || auditLoading}
                    onClick={() => handleAuditPageChange(auditCurrentPage + 1)}
                    title="Next page"
                  >
                    Next <ChevronRight size={15} />
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* LEGACY TAB 6: SETTINGS / EDIT PROFILE (Replaced by unified 3-column Settings Module) */}
          {false && activeTab === "profile" && (
            <div className="sv-tab-pane sv-edit-profile-pane">
              {/* Header Title */}
              <div className="sv-pane-header sv-profile-header">
                <div className="sv-profile-header-title-row">
                  <h2 className="sv-profile-pane-title">
                    <span className="sv-title-black">Edit </span>
                    <span className="sv-title-green">Profile</span>
                  </h2>
                  <p className="sv-profile-pane-subtitle">
                    Manage your personal account details, email address, and login authentication credentials.
                  </p>
                </div>
              </div>

              {/* Edit Profile Main Content Grid */}
              <div className="sv-profile-grid">
                {/* SECTION A: Personal Information */}
                <div className="sv-profile-card">
                  <div className="sv-profile-card-header">
                    <div className="sv-profile-card-icon-wrap">
                      <UserIcon size={22} className="sv-profile-card-icon" />
                    </div>
                    <div>
                      <h3 className="sv-profile-card-title">Personal Information</h3>
                      <p className="sv-profile-card-desc">Update your account name and email address.</p>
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
                      <input
                        type="text"
                        className="sv-profile-input"
                        placeholder="Enter your full name"
                        value={profileFullName}
                        onChange={(e) => {
                          setProfileFullName(e.target.value);
                          setProfileErrorMsg("");
                        }}
                        required
                        disabled={profileLoading || profileSaving}
                      />
                    </div>

                    <div className="sv-profile-field-group">
                      <label className="sv-profile-label">Email Address</label>
                      <input
                        type="email"
                        className="sv-profile-input"
                        placeholder="name@example.com"
                        value={profileEmail}
                        onChange={(e) => {
                          setProfileEmail(e.target.value);
                          setProfileErrorMsg("");
                        }}
                        required
                        disabled={profileLoading || profileSaving}
                      />
                      <span className="sv-profile-hint">
                        Used for account authentication, master sign-in, and security breach notices.
                      </span>
                    </div>

                    {profileEmail.trim().toLowerCase() !== originalProfileEmail.trim().toLowerCase() && (
                      <div className="sv-profile-email-confirm-box">
                        <div className="sv-profile-notice-badge">
                          <ShieldAlert size={16} />
                          <span>Identity Verification Required</span>
                        </div>
                        <p className="sv-profile-confirm-text">
                          To protect your account security, enter your current password to authorize this email change.
                        </p>
                        <div className="sv-profile-field-group">
                          <label className="sv-profile-label">Current Password</label>
                          <div className="sv-profile-input-wrap">
                            <input
                              type={showProfileCurrentPassword ? "text" : "password"}
                              className="sv-profile-input"
                              placeholder="Enter current password to verify"
                              value={profileCurrentPassword}
                              onChange={(e) => setProfileCurrentPassword(e.target.value)}
                              required
                            />
                            <button
                              type="button"
                              className="sv-profile-pwd-toggle"
                              onClick={() => setShowProfileCurrentPassword(!showProfileCurrentPassword)}
                              title={showProfileCurrentPassword ? "Hide password" : "Show password"}
                            >
                              {showProfileCurrentPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                            </button>
                          </div>
                        </div>
                      </div>
                    )}

                    <div className="sv-profile-card-actions">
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
                      <p className="sv-profile-card-desc">Change the password used to sign in to SecureVault.</p>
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
                          placeholder="Enter your current login password"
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
                          title={showPwdCurrent ? "Hide password" : "Show password"}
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
                          placeholder="Enter your new login password"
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
                          title={showPwdNew ? "Hide password" : "Show password"}
                        >
                          {showPwdNew ? <EyeOff size={16} /> : <Eye size={16} />}
                        </button>
                      </div>

                      {pwdNewPassword && (
                        <div style={{ marginTop: 8 }}>
                          <PasswordStrengthMeter password={pwdNewPassword} />
                        </div>
                      )}
                    </div>

                    <div className="sv-profile-field-group">
                      <label className="sv-profile-label">Confirm New Password</label>
                      <div className="sv-profile-input-wrap">
                        <input
                          type={showPwdConfirm ? "text" : "password"}
                          className="sv-profile-input"
                          placeholder="Re-enter your new login password"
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
                          title={showPwdConfirm ? "Hide password" : "Show password"}
                        >
                          {showPwdConfirm ? <EyeOff size={16} /> : <Eye size={16} />}
                        </button>
                      </div>

                      {pwdConfirmPassword && (
                        <div className="sv-profile-pwd-match-hint">
                          {pwdNewPassword === pwdConfirmPassword ? (
                            <span className="sv-match-success">
                              <CheckCircle size={14} /> Passwords match
                            </span>
                          ) : (
                            <span className="sv-match-error">
                              <XCircle size={14} /> Passwords do not match
                            </span>
                          )}
                        </div>
                      )}
                    </div>

                    <div className="sv-profile-card-actions">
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
          )}

          {/* TAB: SETTINGS MODULE (Three-column layout: Main Sidebar | Settings Secondary Sidebar | Settings Content) */}
          {(activeTab === "settings" || activeTab === "profile" || activeTab === "security-settings") && (() => {
            const effectiveSettingsSection = activeTab === "profile" ? "profile" : settingsSection;
            return (
            <div className="sv-settings-module-container">
              {/* COLUMN 2: NEW SETTINGS SIDEBAR */}
              <aside className="sv-settings-secondary-sidebar">
                <div className="sv-settings-sidebar-header">
                  <h3 className="sv-settings-sidebar-title">Settings</h3>
                </div>
                <nav className="sv-settings-sidebar-nav">
                  <button
                    type="button"
                    className={`sv-settings-nav-btn ${effectiveSettingsSection === "profile" ? "active" : ""}`}
                    onClick={() => {
                      setSettingsSection("profile");
                      setActiveTab("profile");
                    }}
                  >
                    <UserIcon size={18} />
                    <span>Edit Profile</span>
                  </button>
                  <button
                    type="button"
                    className={`sv-settings-nav-btn ${effectiveSettingsSection === "security" ? "active" : ""}`}
                    onClick={() => {
                      setSettingsSection("security");
                      setActiveTab("settings");
                    }}
                  >
                    <ShieldCheckIcon size={18} />
                    <span>Security & Authentication</span>
                  </button>
                  <button
                    type="button"
                    className={`sv-settings-nav-btn ${effectiveSettingsSection === "vault-protection" ? "active" : ""}`}
                    onClick={() => {
                      setSettingsSection("vault-protection");
                      setActiveTab("settings");
                    }}
                  >
                    <Lock size={18} />
                    <span>Vault Protection</span>
                  </button>
                  <button
                    type="button"
                    className={`sv-settings-nav-btn ${effectiveSettingsSection === "sessions" ? "active" : ""}`}
                    onClick={() => {
                      setSettingsSection("sessions");
                      setActiveTab("settings");
                    }}
                  >
                    <Laptop size={18} />
                    <span>Active Sessions</span>
                  </button>
                  <button
                    type="button"
                    className={`sv-settings-nav-btn ${effectiveSettingsSection === "appearance" ? "active" : ""}`}
                    onClick={() => {
                      setSettingsSection("appearance");
                      setActiveTab("settings");
                    }}
                  >
                    <Palette size={18} />
                    <span>Appearance</span>
                  </button>
                </nav>
              </aside>

              {/* COLUMN 3: SETTINGS CONTENT */}
              <section className="sv-settings-content-wrapper">
                {effectiveSettingsSection === "profile" && (
                  <EditProfileSettings
                    currentUser={currentUser}
                    onProfileUpdated={(updated) => {
                      if (onUpdateCurrentUser) onUpdateCurrentUser(updated);
                    }}
                    showToast={showToast}
                    theme={theme}
                  />
                )}
                {effectiveSettingsSection === "security" && (
                  <SecurityAuthenticationSettings theme={theme} showToast={showToast} />
                )}
                {effectiveSettingsSection === "vault-protection" && (
                  <VaultProtectionSettings
                    theme={theme}
                    showToast={showToast}
                    isVaultLocked={isVaultLocked}
                    onTimeoutChange={(mins) => setAutoLockMinutes(mins)}
                  />
                )}
                {effectiveSettingsSection === "sessions" && (
                  <ActiveSessionsSettings theme={theme} showToast={showToast} />
                )}
                {effectiveSettingsSection === "appearance" && (
                  <AppearanceSettings
                    theme={theme}
                    onThemeChange={(newTheme, pref) => {
                      if (onToggleTheme) {
                        onToggleTheme(newTheme);
                      }
                      if (pref) {
                        localStorage.setItem("sv_theme_preference", pref);
                      }
                    }}
                    showToast={showToast}
                  />
                )}
              </section>
            </div>
            );
          })()}
        </main>
      </div>

      {/* Add User Modal (Admin Only) */}
      {isAdmin && showAddUserModal && (
        <div className="sv-modal-overlay">
          <div className="sv-modal-card">
            <div className="sv-modal-header">
              <h3>Create New User Account</h3>
              <button className="sv-modal-close" onClick={() => setShowAddUserModal(false)}>
                <X size={18} />
              </button>
            </div>
            <form className="sv-form" onSubmit={handleCreateUser}>
              <label>Full Name</label>
              <input
                type="text"
                placeholder="e.g. Sarah Connor"
                value={newUserForm.fullName}
                onChange={(e) => setNewUserForm({ ...newUserForm, fullName: e.target.value })}
                required
              />

              <label>Username</label>
              <input
                type="text"
                placeholder="e.g. sconnor"
                value={newUserForm.username}
                onChange={(e) => setNewUserForm({ ...newUserForm, username: e.target.value })}
                required
              />

              <label>Email Address</label>
              <input
                type="email"
                placeholder="sconnor@securevault.io"
                value={newUserForm.email}
                onChange={(e) => setNewUserForm({ ...newUserForm, email: e.target.value })}
                required
              />

              <label>Password</label>
              <input
                type="password"
                placeholder="Enter initial password (min 8 chars)"
                value={newUserForm.password}
                onChange={(e) => setNewUserForm({ ...newUserForm, password: e.target.value })}
                minLength={8}
                required
              />

              <PasswordStrengthMeter
                analysis={adminNewUserAnalysis}
                showChecklist={true}
                showSuggestions={true}
              />

              <div className="sv-modal-actions">
                <button type="button" className="sv-secondary-btn" onClick={() => setShowAddUserModal(false)}>
                  Cancel
                </button>
                <button
                  type="submit"
                  className="sv-primary-btn"
                  disabled={!adminNewUserAnalysis.valid}
                >
                  Create User
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Bulk User Import CSV Modal (Admin Only - Accessible only from + Add User menu) */}
      {isAdmin && showImportCsvModal && (
        <div className="sv-modal-overlay">
          <div className="sv-modal-card" style={{ maxWidth: "750px", width: "95%" }}>
            <div className="sv-modal-header">
              <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                <div style={{ width: "36px", height: "36px", borderRadius: "8px", background: theme === "dark" ? "rgba(163, 214, 46, 0.10)" : "rgba(22, 163, 74, 0.1)", display: "flex", alignItems: "center", justifyContent: "center", color: theme === "dark" ? "#A3D62E" : "#16a34a" }}>
                  <Upload size={20} />
                </div>
                <div>
                  <h3 style={{ margin: 0, fontSize: "17px", fontWeight: "800", color: theme === "dark" ? "#FFFFFF" : "#000000" }}>
                    Bulk User Registration (Import CSV)
                  </h3>
                  <p style={{ margin: "2px 0 0", fontSize: "12.5px", color: "var(--portal-text-muted, #64748b)" }}>
                    Register multiple standard user accounts from a CSV file.
                  </p>
                </div>
              </div>
              <button
                type="button"
                className="sv-modal-close"
                onClick={() => {
                  if (!isImporting) setShowImportCsvModal(false);
                }}
              >
                <X size={18} />
              </button>
            </div>

            {/* STAGE 1: FILE UPLOAD & DROPZONE */}
            {importStage === "upload" && (
              <div style={{ padding: "16px 0 8px", display: "flex", flexDirection: "column", gap: "16px" }}>
                <div
                  onDragOver={(e) => { e.preventDefault(); setIsDraggingCsv(true); }}
                  onDragLeave={() => setIsDraggingCsv(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setIsDraggingCsv(false);
                    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
                      handleCsvFileSelect(e.dataTransfer.files[0]);
                    }
                  }}
                  style={{
                    border: isDraggingCsv ? (theme === "dark" ? "1.5px dashed rgba(163, 214, 46, 0.55)" : "2px dashed #16a34a") : "2px dashed var(--portal-card-border, #cbd5e1)",
                    borderRadius: "12px",
                    background: isDraggingCsv ? (theme === "dark" ? "rgba(163, 214, 46, 0.10)" : "rgba(22, 163, 74, 0.05)") : "var(--portal-bg, #f8fafc)",
                    padding: "36px 20px",
                    textAlign: "center",
                    cursor: "pointer",
                    transition: "all 0.2s ease"
                  }}
                  onClick={() => document.getElementById("sv-csv-file-input").click()}
                >
                  <input
                    id="sv-csv-file-input"
                    type="file"
                    accept=".csv,text/csv,application/vnd.ms-excel"
                    style={{ display: "none" }}
                    onChange={(e) => {
                      if (e.target.files && e.target.files[0]) {
                        handleCsvFileSelect(e.target.files[0]);
                      }
                    }}
                  />
                  <div style={{ width: "48px", height: "48px", borderRadius: "50%", background: theme === "dark" ? "rgba(163, 214, 46, 0.10)" : "rgba(22, 163, 74, 0.12)", color: theme === "dark" ? "#A3D62E" : "#16a34a", display: "flex", alignItems: "center", justifyContent: "center", margin: "0 auto 12px" }}>
                    <Upload size={24} />
                  </div>
                  <div style={{ fontSize: "15px", fontWeight: "700", color: theme === "dark" ? "#FFFFFF" : "#000000", marginBottom: "4px" }}>
                    Click to browse or drag and drop your CSV file here
                  </div>
                  <div style={{ fontSize: "12.5px", color: "var(--portal-text-muted, #64748b)" }}>
                    Supported format: CSV with columns Full Name, Username, Email, and optional Password
                  </div>
                </div>

                {/* Template Download & Guidelines */}
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", background: theme === "dark" ? "rgba(163, 214, 46, 0.06)" : "rgba(22, 163, 74, 0.04)", border: theme === "dark" ? "1px solid rgba(163, 214, 46, 0.22)" : "1px solid rgba(22, 163, 74, 0.2)", borderRadius: "10px", padding: "12px 16px", flexWrap: "wrap", gap: "10px" }}>
                  <div>
                    <div style={{ fontSize: "13px", fontWeight: "700", color: theme === "dark" ? "#FFFFFF" : "#000000" }}>Need a sample CSV template?</div>
                    <div style={{ fontSize: "12px", color: "var(--portal-text-muted, #64748b)" }}>Download our pre-structured template to verify format requirements.</div>
                  </div>
                  <button
                    type="button"
                    className="sv-secondary-btn"
                    onClick={handleDownloadCsvTemplate}
                    style={{ display: "inline-flex", alignItems: "center", gap: "6px", fontSize: "12.5px", height: "34px", padding: "0 12px", borderRadius: "7px" }}
                  >
                    <Download size={14} /> Download Sample Template
                  </button>
                </div>
              </div>
            )}

            {/* STAGE 2: PREVIEW & DUPLICATE VALIDATION */}
            {importStage === "preview" && (
              <div style={{ padding: "12px 0 4px", display: "flex", flexDirection: "column", gap: "14px" }}>
                {/* Metric Summary Badges */}
                <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "6px", padding: "6px 12px", borderRadius: "8px", background: "var(--portal-bg, #f1f5f9)", fontSize: "12.5px", fontWeight: "700", color: theme === "dark" ? "#FFFFFF" : "#000000" }}>
                    <span>File:</span> <span style={{ color: "var(--portal-text-muted, #64748b)" }}>{csvFileName}</span>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: "6px", padding: "6px 12px", borderRadius: "8px", background: "var(--portal-bg, #f1f5f9)", fontSize: "12.5px", fontWeight: "700", color: theme === "dark" ? "#FFFFFF" : "#000000" }}>
                    <span>Total Rows:</span> <span>{csvValidationSummary.total}</span>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: "6px", padding: "6px 12px", borderRadius: "8px", background: theme === "dark" ? "rgba(163, 214, 46, 0.10)" : "#dcfce7", color: theme === "dark" ? "#A3D62E" : "#15803d", fontSize: "12.5px", fontWeight: "800" }}>
                    <CheckCircle size={14} />
                    <span>Valid to Import: {csvValidationSummary.valid}</span>
                  </div>
                  {csvValidationSummary.duplicatesOrErrors > 0 && (
                    <div style={{ display: "flex", alignItems: "center", gap: "6px", padding: "6px 12px", borderRadius: "8px", background: "#fef3c7", color: "#b45309", fontSize: "12.5px", fontWeight: "800" }}>
                      <AlertTriangle size={14} />
                      <span>Duplicates / Issues: {csvValidationSummary.duplicatesOrErrors}</span>
                    </div>
                  )}
                </div>

                {csvValidationSummary.duplicatesOrErrors > 0 && (
                  <div style={{ background: "rgba(245, 158, 11, 0.08)", border: "1px solid rgba(245, 158, 11, 0.3)", borderRadius: "8px", padding: "10px 14px", fontSize: "12.5px", color: "#92400e", display: "flex", alignItems: "center", gap: "8px" }}>
                    <AlertTriangle size={16} style={{ flexShrink: 0 }} />
                    <span>
                      Duplicate usernames or emails were detected. Only the <strong>{csvValidationSummary.valid} valid records</strong> will be imported; conflicting entries will be safely skipped.
                    </span>
                  </div>
                )}

                {/* Preview Table */}
                <div style={{ maxHeight: "280px", overflowY: "auto", border: "1px solid var(--portal-card-border, #cbd5e1)", borderRadius: "8px" }}>
                  <table className="sv-portal-table" style={{ width: "100%", margin: 0 }}>
                    <thead>
                      <tr>
                        <th style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800", width: "40px" }}>#</th>
                        <th style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800" }}>Full Name</th>
                        <th style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800" }}>Username</th>
                        <th style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800" }}>Email</th>
                        <th style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800" }}>Validation Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {csvParsedRows.map((r) => (
                        <tr key={r.row} style={{ background: r.status === "VALID" ? "transparent" : "rgba(239, 68, 68, 0.03)" }}>
                          <td style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "700" }}>{r.row}</td>
                          <td style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "700" }}>{r.fullName || "—"}</td>
                          <td style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "600" }}>@{r.username}</td>
                          <td style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "700", fontSize: "13px" }}>{r.email}</td>
                          <td>
                            {r.status === "VALID" ? (
                              <span style={{ display: "inline-flex", alignItems: "center", gap: "5px", padding: "3px 8px", borderRadius: "6px", background: theme === "dark" ? "rgba(163, 214, 46, 0.10)" : "#dcfce7", color: theme === "dark" ? "#A3D62E" : "#15803d", fontSize: "11.5px", fontWeight: "800" }}>
                                <CheckCircle size={12} /> Ready
                              </span>
                            ) : (
                              <span style={{ display: "inline-flex", alignItems: "center", gap: "5px", padding: "3px 8px", borderRadius: "6px", background: "#fef3c7", color: "#b45309", fontSize: "11.5px", fontWeight: "800" }} title={r.reason}>
                                <AlertTriangle size={12} /> {r.reason}
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="sv-modal-actions" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: "6px" }}>
                  <button
                    type="button"
                    className="sv-secondary-btn"
                    onClick={() => {
                      setCsvFile(null);
                      setCsvFileName("");
                      setCsvParsedRows([]);
                      setImportStage("upload");
                    }}
                  >
                    Choose Different File
                  </button>

                  <div style={{ display: "flex", gap: "10px" }}>
                    <button
                      type="button"
                      className="sv-secondary-btn"
                      onClick={() => setShowImportCsvModal(false)}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="sv-primary-btn"
                      onClick={handleExecuteBulkImport}
                      disabled={csvValidationSummary.valid === 0}
                    >
                      <Upload size={15} /> Import {csvValidationSummary.valid} User{csvValidationSummary.valid === 1 ? "" : "s"}
                    </button>
                  </div>
                </div>
              </div>
            )}

            {/* STAGE 3: IMPORTING PROGRESS */}
            {importStage === "importing" && (
              <div style={{ padding: "40px 20px", textAlign: "center", display: "flex", flexDirection: "column", alignItems: "center", gap: "14px" }}>
                <RefreshCw size={36} className="sv-spin" style={{ color: theme === "dark" ? "#A3D62E" : "#16a34a" }} />
                <div style={{ fontSize: "16px", fontWeight: "800", color: theme === "dark" ? "#FFFFFF" : "#000000" }}>
                  Registering users into SecureVault...
                </div>
                <div style={{ fontSize: "13px", color: "var(--portal-text-muted, #64748b)", maxWidth: "420px" }}>
                  Hashing security credentials with BCrypt, persisting standard User accounts, and initializing personal vaults.
                </div>
              </div>
            )}

            {/* STAGE 4: RESULTS DISPLAY */}
            {importStage === "completed" && importResults && (
              <div style={{ padding: "12px 0 4px", display: "flex", flexDirection: "column", gap: "14px" }}>
                {/* Result Highlights */}
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", background: theme === "dark" ? "rgba(163, 214, 46, 0.06)" : "rgba(22, 163, 74, 0.08)", border: theme === "dark" ? "1px solid rgba(163, 214, 46, 0.22)" : "1px solid rgba(22, 163, 74, 0.25)", borderRadius: "10px", padding: "14px 18px", flexWrap: "wrap", gap: "10px" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
                    <div style={{ width: "40px", height: "40px", borderRadius: "50%", background: theme === "dark" ? "#A3D62E" : "#16a34a", color: theme === "dark" ? "#000000" : "#ffffff", display: "flex", alignItems: "center", justifyContent: "center" }}>
                      <CheckCircle size={22} />
                    </div>
                    <div>
                      <div style={{ fontSize: "15px", fontWeight: "800", color: theme === "dark" ? "#FFFFFF" : "#000000" }}>Bulk Registration Complete</div>
                      <div style={{ fontSize: "12.5px", color: "var(--portal-text-muted, #64748b)" }}>
                        Database transaction committed. All created users are registered as normal users.
                      </div>
                    </div>
                  </div>

                  <div style={{ display: "flex", gap: "8px" }}>
                    <div style={{ padding: "6px 12px", borderRadius: "8px", background: theme === "dark" ? "rgba(163, 214, 46, 0.10)" : "#dcfce7", color: theme === "dark" ? "#A3D62E" : "#15803d", fontWeight: "800", fontSize: "13px" }}>
                      ✓ {importResults.successfulCount || 0} Successful
                    </div>
                    {importResults.failedCount > 0 && (
                      <div style={{ padding: "6px 12px", borderRadius: "8px", background: "#fee2e2", color: "#b91c1c", fontWeight: "800", fontSize: "13px" }}>
                        ✕ {importResults.failedCount} Skipped
                      </div>
                    )}
                  </div>
                </div>

                {/* Detailed Results Table */}
                <div style={{ maxHeight: "250px", overflowY: "auto", border: "1px solid var(--portal-card-border, #cbd5e1)", borderRadius: "8px" }}>
                  <table className="sv-portal-table" style={{ width: "100%", margin: 0 }}>
                    <thead>
                      <tr>
                        <th style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800", width: "40px" }}>#</th>
                        <th style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800" }}>Full Name</th>
                        <th style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800" }}>Username</th>
                        <th style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800" }}>Email</th>
                        <th style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "800" }}>Result Message</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(importResults.results || []).map((res) => (
                        <tr key={res.row}>
                          <td style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "700" }}>{res.row}</td>
                          <td style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "700" }}>{res.fullName || "—"}</td>
                          <td style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "600" }}>@{res.username}</td>
                          <td style={{ color: theme === "dark" ? "#FFFFFF" : "#000000", fontWeight: "700", fontSize: "13px" }}>{res.email}</td>
                          <td>
                            {res.status === "SUCCESS" ? (
                              <span style={{ display: "inline-flex", alignItems: "center", gap: "5px", padding: "3px 8px", borderRadius: "6px", background: theme === "dark" ? "rgba(163, 214, 46, 0.10)" : "#dcfce7", color: theme === "dark" ? "#A3D62E" : "#15803d", fontSize: "11.5px", fontWeight: "800" }}>
                                <CheckCircle size={12} /> {res.message || "Created"}
                              </span>
                            ) : (
                              <span style={{ display: "inline-flex", alignItems: "center", gap: "5px", padding: "3px 8px", borderRadius: "6px", background: "#fee2e2", color: "#b91c1c", fontSize: "11.5px", fontWeight: "800" }}>
                                <XCircle size={12} /> {res.message || res.reason || "Failed"}
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="sv-modal-actions" style={{ justifyContent: "flex-end" }}>
                  <button
                    type="button"
                    className="sv-primary-btn"
                    onClick={() => {
                      setShowImportCsvModal(false);
                      setImportStage("upload");
                      setCsvFile(null);
                      setImportResults(null);
                    }}
                  >
                    Done & View Users
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}



      {/* MODAL: NOTIFICATION DETAILS (Formatted details for Breach and Shared Credentials) */}
      {selectedNotif && (() => {
        const isSharing = String(selectedNotif.category || "").toUpperCase() === "SHARING" || String(selectedNotif.id || "").startsWith("notif-");
        const parsed = parseNotificationDetails(selectedNotif);

        if (isSharing) {
          const credName = parsed?.credentialName || selectedNotif.credentialName || selectedNotif.title || "Shared Credential";
          const perm = (parsed?.permission || selectedNotif.permission) === "Edit" ? "Edit" : "View";
          const rawStatus = String(parsed?.status || selectedNotif.status || "Active").toUpperCase();
          const displayStatus = rawStatus === "REVOKED" ? "Revoked" : rawStatus === "EXPIRED" ? "Expired" : "Active";
          const sharedDate = parsed?.sharedDateTime || selectedNotif.sharedAt || selectedNotif.timestamp || "—";
          const expiryDate = parsed?.expiresAt || selectedNotif.expiresAt || "Until manually revoked";
          const categoryName = parsed?.category || selectedNotif.categoryName || selectedNotif.category || "General";

          return (
            <div className="sv-modal-overlay" onClick={() => setSelectedNotif(null)}>
              <div
                className="sv-modal-card sv-shared-credential-modal"
                style={{
                  maxWidth: "650px",
                  width: "100%",
                  borderRadius: "14px",
                  overflow: "hidden",
                  border: `1.5px solid ${theme === "dark" ? "rgba(163, 214, 46, 0.42)" : "#15803d"}`,
                  boxShadow: theme === "dark" ? "0 20px 35px -8px rgba(0, 0, 0, 0.6)" : "0 20px 35px -8px rgba(0, 0, 0, 0.16), 0 10px 16px -5px rgba(21, 128, 61, 0.2)"
                }}
                onClick={(e) => e.stopPropagation()}
              >
                {/* Header: Credential Name displayed prominently at top */}
                <div className="sv-modal-header" style={{ padding: "22px 28px 18px", borderBottom: "1px solid var(--portal-border, #e2e8f0)", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "14px" }}>
                    <div style={{ width: "42px", height: "42px", borderRadius: "10px", background: theme === "dark" ? "rgba(163, 214, 46, 0.10)" : "rgba(21, 128, 61, 0.12)", color: theme === "dark" ? "#A3D62E" : "#15803d", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0 }}>
                      <Key size={20} />
                    </div>
                    <div>
                      <h3 style={{ margin: 0, fontSize: "19px", fontWeight: 700, color: "var(--portal-text, #0f172a)", lineHeight: 1.25 }}>
                        {credName}
                      </h3>
                      <span style={{ fontSize: "12.5px", color: "var(--portal-text-muted, #64748b)" }}>Shared Credential Details</span>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="sv-modal-close"
                    onClick={() => setSelectedNotif(null)}
                    aria-label="Close notification details"
                  >
                    <X size={18} />
                  </button>
                </div>

                {/* Optional notification summary message banner */}
                {selectedNotif.message && (
                  <div style={{
                    margin: "18px 28px 0",
                    padding: "12px 16px",
                    borderRadius: "8px",
                    background: theme === "dark" ? "rgba(163, 214, 46, 0.06)" : "#f0fdf4",
                    border: `1px solid ${theme === "dark" ? "rgba(163, 214, 46, 0.25)" : "#86efac"}`,
                    color: theme === "dark" ? "#A3D62E" : "#166534",
                    fontSize: "13.5px",
                    fontWeight: 600,
                    display: "flex",
                    alignItems: "center",
                    gap: "10px"
                  }}>
                    <Key size={18} style={{ flexShrink: 0 }} />
                    <span>{selectedNotif.message}</span>
                  </div>
                )}

                {/* Two-Column Details Grid */}
                <div style={{ padding: "26px 28px 24px", display: "grid", gridTemplateColumns: "1fr 1fr", gap: "20px 32px" }}>
                  <div>
                    <span style={{ display: "block", fontSize: "11.5px", fontWeight: 600, color: "var(--portal-text-muted, #64748b)", textTransform: "uppercase", letterSpacing: "0.5px", marginBottom: "6px" }}>
                      Credential Name
                    </span>
                    <strong style={{ fontSize: "15px", color: "var(--portal-text, #0f172a)", fontWeight: 700 }}>
                      {credName}
                    </strong>
                  </div>

                  <div>
                    <span style={{ display: "block", fontSize: "11.5px", fontWeight: 600, color: "var(--portal-text-muted, #64748b)", textTransform: "uppercase", letterSpacing: "0.5px", marginBottom: "6px" }}>
                      Category
                    </span>
                    <div>
                      {renderCategoryBadge(categoryName)}
                    </div>
                  </div>

                  <div>
                    <span style={{ display: "block", fontSize: "11.5px", fontWeight: 600, color: "var(--portal-text-muted, #64748b)", textTransform: "uppercase", letterSpacing: "0.5px", marginBottom: "6px" }}>
                      Shared By
                    </span>
                    <strong style={{ fontSize: "14px", color: "var(--portal-text, #0f172a)", fontWeight: 600 }}>
                      {parsed?.sharedBy || selectedNotif.sharedBy || "—"}
                    </strong>
                  </div>

                  <div>
                    <span style={{ display: "block", fontSize: "11.5px", fontWeight: 600, color: "var(--portal-text-muted, #64748b)", textTransform: "uppercase", letterSpacing: "0.5px", marginBottom: "6px" }}>
                      Shared With
                    </span>
                    <strong style={{ fontSize: "14px", color: "var(--portal-text, #0f172a)", fontWeight: 600 }}>
                      {parsed?.sharedWith || selectedNotif.sharedWith || "—"}
                    </strong>
                  </div>

                  <div>
                    <span style={{ display: "block", fontSize: "11.5px", fontWeight: 600, color: "var(--portal-text-muted, #64748b)", textTransform: "uppercase", letterSpacing: "0.5px", marginBottom: "6px" }}>
                      Permission
                    </span>
                    <div>
                      <span style={{
                        display: "inline-flex",
                        alignItems: "center",
                        padding: "3px 10px",
                        borderRadius: "5px",
                        fontSize: "12.5px",
                        fontWeight: 600,
                        background: perm === "Edit" ? "rgba(245, 158, 11, 0.12)" : (theme === "dark" ? "#202020" : "rgba(37, 99, 235, 0.12)"),
                        color: perm === "Edit" ? "#d97706" : (theme === "dark" ? "#FFFFFF" : "#2563eb"),
                        border: `1px solid ${perm === "Edit" ? "rgba(245, 158, 11, 0.3)" : (theme === "dark" ? "#333333" : "rgba(37, 99, 235, 0.3)")}`
                      }}>
                        {perm}
                      </span>
                    </div>
                  </div>

                  <div>
                    <span style={{ display: "block", fontSize: "11.5px", fontWeight: 600, color: "var(--portal-text-muted, #64748b)", textTransform: "uppercase", letterSpacing: "0.5px", marginBottom: "6px" }}>
                      Share Status
                    </span>
                    <div>
                      <span style={{
                        display: "inline-flex",
                        alignItems: "center",
                        padding: "3px 10px",
                        borderRadius: "5px",
                        fontSize: "12.5px",
                        fontWeight: 600,
                        background: displayStatus === "Revoked" ? "rgba(239, 68, 68, 0.12)" : displayStatus === "Expired" ? "rgba(249, 115, 22, 0.12)" : (theme === "dark" ? "rgba(163, 214, 46, 0.10)" : "rgba(21, 128, 61, 0.12)"),
                        color: displayStatus === "Revoked" ? "#dc2626" : displayStatus === "Expired" ? "#ea580c" : (theme === "dark" ? "#A3D62E" : "#15803d"),
                        border: `1px solid ${displayStatus === "Revoked" ? "rgba(239, 68, 68, 0.3)" : displayStatus === "Expired" ? "rgba(249, 115, 22, 0.3)" : (theme === "dark" ? "rgba(163, 214, 46, 0.28)" : "rgba(21, 128, 61, 0.3)")}`
                      }}>
                        {displayStatus}
                      </span>
                    </div>
                  </div>

                  <div>
                    <span style={{ display: "block", fontSize: "11.5px", fontWeight: 600, color: "var(--portal-text-muted, #64748b)", textTransform: "uppercase", letterSpacing: "0.5px", marginBottom: "6px" }}>
                      Shared Date
                    </span>
                    <span style={{ fontSize: "13.5px", color: "var(--portal-text, #0f172a)", fontWeight: 500 }}>
                      {sharedDate}
                    </span>
                  </div>

                  <div>
                    <span style={{ display: "block", fontSize: "11.5px", fontWeight: 600, color: "var(--portal-text-muted, #64748b)", textTransform: "uppercase", letterSpacing: "0.5px", marginBottom: "6px" }}>
                      Expiry Date
                    </span>
                    <span style={{ fontSize: "13.5px", color: "var(--portal-text, #0f172a)", fontWeight: 500 }}>
                      {expiryDate}
                    </span>
                  </div>
                </div>

                {/* Bottom Actions: Close */}
                <div className="sv-modal-actions" style={{ padding: "16px 28px", borderTop: "1px solid var(--portal-border, #e2e8f0)", display: "flex", justifyContent: "flex-end", gap: "12px" }}>
                  <button type="button" className="sv-secondary-btn" onClick={() => setSelectedNotif(null)}>
                    Close
                  </button>
                </div>
              </div>
            </div>
          );
        }

        const sev = String(selectedNotif.severity || "HIGH").toUpperCase();
        const sevClass = (sev === "CRITICAL" ? "critical" : "high");

        return (
          <div className="sv-modal-overlay" onClick={() => setSelectedNotif(null)}>
            <div className="sv-modal-card sv-notif-detail-modal" onClick={(e) => e.stopPropagation()}>
              <div className="sv-modal-header">
                <div className="sv-notif-modal-title-group">
                  <div className={`sv-notif-card-ico ${sevClass}`}>
                    <ShieldAlert size={22} />
                  </div>
                  <div>
                    <div className="sv-notif-modal-badges">
                      <span className={`sv-notif-cat-badge sv-notif-cat-badge-lg ${sevClass}`}>
                        BREACH
                      </span>
                      <span className="sv-notif-card-time">
                        <Clock size={13} />
                        {parsed?.detectedTime || selectedNotif.timestamp}
                      </span>
                    </div>
                    <h3>{selectedNotif.title}</h3>
                  </div>
                </div>
                <button
                  type="button"
                  className="sv-modal-close"
                  onClick={() => setSelectedNotif(null)}
                  aria-label="Close notification details"
                >
                  <X size={18} />
                </button>
              </div>

              <div className="sv-notif-detail-msgbox" role="status">
                <strong>Security Alert</strong>
                <p>{parsed?.summaryMessage || selectedNotif.message}</p>
              </div>

              {parsed?.isAdminStructured ? (
                <div className="sv-notif-detail-grid">
                  <div className="sv-notif-detail-field">
                    <span className="sv-notif-field-lbl">User</span>
                    <strong className="sv-notif-field-val">{parsed.affectedUser || "Account User"}</strong>
                  </div>
                  <div className="sv-notif-detail-field">
                    <span className="sv-notif-field-lbl">Category</span>
                    <div>
                      <span className="sv-breach-category-pill">
                        <Tag size={12} />
                        <span>{parsed.category}</span>
                      </span>
                    </div>
                  </div>
                  <div className="sv-notif-detail-field">
                    <span className="sv-notif-field-lbl">Credential Name</span>
                    <strong className="sv-notif-field-val">{parsed.serviceName || "Saved credential"}</strong>
                  </div>
                  <div className="sv-notif-detail-field">
                    <span className="sv-notif-field-lbl">Website URL</span>
                    {parsed.hasRealUrl ? (
                      <a
                        href={parsed.websiteUrl.startsWith("http") ? parsed.websiteUrl : `https://${parsed.websiteUrl}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="sv-breach-url-link"
                      >
                        <span>{parsed.websiteUrl}</span>
                        <ExternalLink size={12} />
                      </a>
                    ) : (
                      <span className="sv-notif-field-muted">Not provided</span>
                    )}
                  </div>
                  <div className="sv-notif-detail-field">
                    <span className="sv-notif-field-lbl">Breach Type</span>
                    <span className="sv-notif-field-val">{parsed.breachType}</span>
                  </div>
                  <div className="sv-notif-detail-field">
                    <span className="sv-notif-field-lbl">Detected At</span>
                    <span className="sv-notif-field-val">{parsed.detectedTime || selectedNotif.timestamp}</span>
                  </div>
                </div>
              ) : (
                <div className="sv-notif-user-steps">
                  <span>Recommended Action: Open <strong>My Passwords</strong>, look for the breach warning badge, and save a strong new password.</span>
                </div>
              )}

              <div className="sv-modal-actions">
                <button type="button" className="sv-secondary-btn" onClick={() => setSelectedNotif(null)}>
                  Close
                </button>
                <button
                  type="button"
                  className="sv-primary-btn"
                  onClick={() => {
                    const target = selectedNotif;
                    setSelectedNotif(null);
                    if (target.actionTab === "breaches" && isAdmin) {
                      setHighlightedBreachCaseId(target.caseId || null);
                      setActiveTab("breaches");
                    } else if (target.vaultNav) {
                      openVaultView(target.vaultNav, "");
                    } else {
                      openVaultView("ALL", "");
                    }
                  }}
                >
                  <span>{selectedNotif.actionLabel || "Open My Passwords"}</span>
                  <ChevronRight size={15} />
                </button>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
}
