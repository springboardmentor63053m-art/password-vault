import React, { useState, useEffect, useMemo } from "react";
import {
  Laptop,
  Smartphone,
  RefreshCw,
  Lock,
  Clock,
  AlertTriangle,
  Check,
  Activity,
  ShieldCheck,
  Search,
  LogIn,
  ChevronLeft,
  ChevronRight,
  Globe,
  X,
  Share2,
  Eye,
  Edit3,
  Folder,
  ShoppingBag,
  CreditCard,
  Mail,
  Film,
  Briefcase,
  User,
  ShieldAlert,
  AlertCircle,
  CheckCircle2
} from "lucide-react";

export default function SecurityMonitoring({ currentUser, showToast, theme }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Login Activity State
  const [loginActivity, setLoginActivity] = useState([]);
  const [laLoading, setLaLoading] = useState(true);
  const [laError, setLaError] = useState(null);
  const [laPage, setLaPage] = useState(0);
  const [laSize, setLaSize] = useState(10);
  const [laTotalElements, setLaTotalElements] = useState(0);
  const [laTotalPages, setLaTotalPages] = useState(0);
  const [laSearch, setLaSearch] = useState("");
  const [laStatus, setLaStatus] = useState("ALL");
  const [laBrowser, setLaBrowser] = useState("ALL");
  const [laDateRange, setLaDateRange] = useState("ALL");
  const [laStartDate, setLaStartDate] = useState("");
  const [laEndDate, setLaEndDate] = useState("");
  const [laSort, setLaSort] = useState("newest");
  const [availableBrowsers, setAvailableBrowsers] = useState(["Chrome", "Edge", "Firefox", "Safari"]);

  // Credential Sharing Activity State
  const [sharingActivity, setSharingActivity] = useState([]);
  const [csaLoading, setCsaLoading] = useState(true);
  const [csaError, setCsaError] = useState(null);
  const [csaPage, setCsaPage] = useState(0);
  const [csaSize, setCsaSize] = useState(10);
  const [csaTotalElements, setCsaTotalElements] = useState(0);
  const [csaTotalPages, setCsaTotalPages] = useState(0);
  const [csaSearch, setCsaSearch] = useState("");
  const [csaStatus, setCsaStatus] = useState("ALL");
  const [csaPermission, setCsaPermission] = useState("ALL");
  const [csaSort, setCsaSort] = useState("newest");

  // Suspicious Activity Detection State
  const [suspiciousActivity, setSuspiciousActivity] = useState([]);
  const [saLoading, setSaLoading] = useState(true);
  const [saError, setSaError] = useState(null);
  const [saPage, setSaPage] = useState(0);
  const [saSize, setSaSize] = useState(10);
  const [saTotalElements, setSaTotalElements] = useState(0);
  const [saTotalPages, setSaTotalPages] = useState(0);
  const [saSearch, setSaSearch] = useState("");
  const [saStatus, setSaStatus] = useState("ALL");
  const [saSeverity, setSaSeverity] = useState("ALL");
  const [saSort, setSaSort] = useState("newest");
  const [saSummary, setSaSummary] = useState({
    totalAlerts: 0,
    newAlerts: 0,
    investigatingAlerts: 0,
    resolvedAlerts: 0,
    highSeverity: 0
  });

  // Alert Details Modal State
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [relatedEvents, setRelatedEvents] = useState([]);
  const [isAlertModalOpen, setIsAlertModalOpen] = useState(false);
  const [alertModalLoading, setAlertModalLoading] = useState(false);
  const [statusUpdating, setStatusUpdating] = useState(false);
  const [reviewerNotesInput, setReviewerNotesInput] = useState("");

  const isAdmin =
    currentUser?.role?.toUpperCase() === "ADMIN" ||
    currentUser?.role?.toUpperCase() === "ROLE_ADMIN";

  useEffect(() => {
    fetchSecurityData();
    fetchLoginActivity(0, 10);
    fetchSharingActivity(0, 10);
    fetchSuspiciousActivity(0, 10);
  }, []);

  useEffect(() => {
    fetchLoginActivity(0, laSize);
  }, [laStatus, laDateRange, laStartDate, laEndDate, laSort]);

  useEffect(() => {
    fetchSharingActivity(0, csaSize);
  }, [csaStatus, csaPermission, csaSort]);

  useEffect(() => {
    fetchSuspiciousActivity(0, saSize);
  }, [saStatus, saSeverity, saSort]);

  async function fetchSharingActivity(targetPage = csaPage, targetSize = csaSize, overrideSearch = null) {
    setCsaLoading(true);
    setCsaError(null);
    try {
      const params = new URLSearchParams();
      const currentSearch = overrideSearch !== null ? overrideSearch : csaSearch;
      if (currentSearch && currentSearch.trim()) params.append("search", currentSearch.trim());
      if (csaStatus && csaStatus !== "ALL") params.append("status", csaStatus);
      if (csaPermission && csaPermission !== "ALL") params.append("permission", csaPermission);
      params.append("sort", csaSort);
      params.append("page", String(targetPage));
      params.append("size", String(targetSize));

      const res = await fetch(`/api/security/sharing-activity?${params.toString()}`, {
        headers: authHeaders()
      });
      if (res.ok) {
        const json = await res.json();
        setSharingActivity(json.content || []);
        setCsaPage(json.page || 0);
        setCsaSize(json.size || targetSize);
        setCsaTotalElements(json.totalElements || 0);
        setCsaTotalPages(json.totalPages || 0);
        setCsaError(null);
      } else {
        setCsaError("Failed to fetch credential sharing activities.");
      }
    } catch (err) {
      setCsaError("Credential sharing activity service temporarily offline.");
    } finally {
      setCsaLoading(false);
    }
  }

  function handleCsaSearchSubmit(e) {
    if (e) e.preventDefault();
    fetchSharingActivity(0, csaSize);
  }

  function handleCsaClearSearch() {
    setCsaSearch("");
    fetchSharingActivity(0, csaSize, "");
  }

  // =========================================================================
  // SUSPICIOUS ACTIVITY DETECTION: API CLIENT & ACTION HANDLERS
  // =========================================================================
  async function fetchSuspiciousActivity(targetPage = saPage, targetSize = saSize, overrideSearch = null) {
    setSaLoading(true);
    setSaError(null);
    try {
      const params = new URLSearchParams();
      const currentSearch = overrideSearch !== null ? overrideSearch : saSearch;
      if (currentSearch && currentSearch.trim()) params.append("search", currentSearch.trim());
      if (saStatus && saStatus !== "ALL") params.append("status", saStatus);
      if (saSeverity && saSeverity !== "ALL") params.append("severity", saSeverity);
      params.append("sort", saSort);
      params.append("page", String(targetPage));
      params.append("size", String(targetSize));

      const res = await fetch(`/api/security/suspicious-activity?${params.toString()}`, {
        headers: authHeaders()
      });
      if (res.ok) {
        const json = await res.json();
        setSuspiciousActivity(json.content || []);
        setSaPage(json.page || 0);
        setSaSize(json.size || targetSize);
        setSaTotalElements(json.totalElements || 0);
        setSaTotalPages(json.totalPages || 0);
        if (json.summary) {
          setSaSummary(json.summary);
        }
        setSaError(null);
      } else {
        setSaError("Failed to fetch suspicious activity telemetries.");
      }
    } catch (err) {
      setSaError("Suspicious activity detection service temporarily offline.");
    } finally {
      setSaLoading(false);
    }
  }

  function handleSaSearchSubmit(e) {
    if (e) e.preventDefault();
    fetchSuspiciousActivity(0, saSize);
  }

  function handleSaClearSearch() {
    setSaSearch("");
    fetchSuspiciousActivity(0, saSize, "");
  }

  async function handleOpenAlertDetails(alert) {
    setSelectedAlert(alert);
    setReviewerNotesInput(alert?.reviewerNotes || "");
    setRelatedEvents([]);
    setIsAlertModalOpen(true);
    setAlertModalLoading(true);

    try {
      const res = await fetch(`/api/security/suspicious-activity/${encodeURIComponent(alert.id)}/details`, {
        headers: authHeaders()
      });
      if (res.ok) {
        const json = await res.json();
        const alertData = json.alert || json;
        setSelectedAlert(alertData);
        setReviewerNotesInput(alertData.reviewerNotes || "");
        setRelatedEvents(json.relatedEvents || alertData.relatedEvents || []);
      }
    } catch {
      showToast("Failed to load alert details.", "error");
    } finally {
      setAlertModalLoading(false);
    }
  }

  async function handleUpdateAlertStatus(alertId, newStatus, customNotes = null) {
    if (!isAdmin) {
      showToast("Access Denied: Only administrators can update alert status.", "error");
      return;
    }
    setStatusUpdating(true);
    try {
      const notesToSend = customNotes !== null ? customNotes : reviewerNotesInput;
      const res = await fetch(`/api/security/suspicious-activity/${encodeURIComponent(alertId)}/status`, {
        method: "PATCH",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          status: newStatus,
          notes: notesToSend
        })
      });
      if (res.ok) {
        const updated = await res.json();
        showToast(`Alert status updated to ${updated.status || newStatus}.`);
        if (selectedAlert && selectedAlert.id === alertId) {
          setSelectedAlert(updated);
        }
        setSuspiciousActivity((prev) =>
          prev.map((item) => (item.id === alertId ? updated : item))
        );
        fetchSecurityData();
        fetchSuspiciousActivity(saPage, saSize);
      } else {
        const errorData = await res.json().catch(() => ({}));
        showToast(errorData.message || "Failed to update alert status.", "error");
      }
    } catch {
      showToast("Error updating suspicious activity status.", "error");
    } finally {
      setStatusUpdating(false);
    }
  }

  function renderAlertSeverityBadge(severity) {
    const sev = (severity || "LOW").toUpperCase();
    let badgeClass = "low";
    if (sev === "HIGH" || sev === "CRITICAL") badgeClass = "high";
    else if (sev === "MEDIUM") badgeClass = "medium";

    return (
      <span className={`sv-sec-sev-badge ${badgeClass}`}>
        <span className="sv-sev-dot" />
        {sev}
      </span>
    );
  }

  function renderAlertStatusBadge(status) {
    const st = (status || "NEW").toUpperCase();
    let badgeClass = "new";
    let label = "New";

    if (st === "INVESTIGATING") {
      badgeClass = "investigating";
      label = "Investigating";
    } else if (st === "RESOLVED") {
      badgeClass = "resolved";
      label = "Resolved";
    } else if (st === "DISMISSED" || st === "FALSE_POSITIVE") {
      badgeClass = "dismissed";
      label = "Dismissed";
    }

    return (
      <span className={`sv-sec-status-pill ${badgeClass}`}>
        {label}
      </span>
    );
  }

  function cleanActivityType(rawType) {
    if (!rawType) return "Suspicious Activity";
    const s = String(rawType).trim();
    const lower = s.toLowerCase();
    if (lower.includes("device") || lower.includes("unfamiliar")) return "Unfamiliar Device";
    if (lower.includes("failed") || lower.includes("lockout") || lower.includes("attempt")) return "Multiple Failed Logins";
    if (lower.includes("location") || lower.includes("travel") || lower.includes("unusual location")) return "Unusual Location";
    if (lower.includes("multi_ip") || lower.includes("multi-ip") || lower.includes("different ip") || (lower.includes("ip") && lower.includes("login"))) return "Multi-IP Login Attempts";
    if (lower.includes("session") || lower.includes("concurrent")) return "Unusual Session Activity";
    if (lower.includes("mfa")) return "Repeated MFA Failures";
    const cleaned = s.replace(/^Rule\s+[A-Za-z0-9_-]+\s+triggered:\s*/i, "").replace(/^RULE-[A-Za-z0-9_-]+:\s*/i, "").trim();
    return cleaned || "Suspicious Activity";
  }

  function extractBrowser(item) {
    if (!item) return "Unknown";
    let b = item.browser;
    if (b && b !== "Unknown" && b !== "Other") {
      const lower = b.toLowerCase();
      if (lower.includes("edge") || lower.includes("edg")) return "Edge";
      if (lower.includes("chrome") || lower.includes("crios")) return "Chrome";
      if (lower.includes("firefox") || lower.includes("fxios")) return "Firefox";
      if (lower.includes("safari")) return "Safari";
      if (lower.includes("opera") || lower.includes("opr")) return "Opera";
      if (lower.includes("brave")) return "Brave";
      return b;
    }
    const raw = String(item.device || item.userAgent || item.deviceIdentifier || "").toLowerCase();
    if (raw.includes("edg/") || raw.includes("edge")) return "Edge";
    if (raw.includes("opr/") || raw.includes("opera")) return "Opera";
    if (raw.includes("brave")) return "Brave";
    if (raw.includes("firefox") || raw.includes("fxios")) return "Firefox";
    if (raw.includes("safari") && !raw.includes("chrome")) return "Safari";
    if (raw.includes("chrome") || raw.includes("crios")) return "Chrome";
    return "Unknown";
  }

  function extractOS(item) {
    if (!item) return "Unknown";
    if (item.operatingSystem && item.operatingSystem !== "Unknown") return item.operatingSystem;
    const raw = String(item.device || item.userAgent || "").toLowerCase();
    if (raw.includes("android")) return "Android";
    if (raw.includes("iphone") || raw.includes("ipad") || raw.includes("ios")) return "iOS";
    if (raw.includes("mac") || raw.includes("darwin")) return "macOS";
    if (raw.includes("linux") || raw.includes("ubuntu")) return "Linux";
    if (raw.includes("win")) return "Windows";
    return "Unknown";
  }

  function formatLocation(loc, ip) {
    const rawIp = String(ip || "").trim();
    if (rawIp === "127.0.0.1" || rawIp === "::1" || rawIp === "0:0:0:0:0:0:0:1" || rawIp.startsWith("192.168.") || rawIp.startsWith("10.") || rawIp.startsWith("172.16.") || rawIp.startsWith("172.17.") || rawIp.startsWith("172.18.") || rawIp.startsWith("172.19.") || rawIp.startsWith("172.2") || rawIp.startsWith("172.3")) {
      return "Localhost";
    }
    if (!loc || loc === "—" || loc.toLowerCase().includes("unavailable") || loc.toLowerCase().includes("unknown")) {
      return "Location Unavailable";
    }
    if (loc.toLowerCase().includes("localhost") || loc.toLowerCase().includes("local")) {
      return "Localhost";
    }
    return loc;
  }

  function cleanDetectionReason(rawReason) {
    if (!rawReason) return "Flagged by operational security monitoring rules.";
    let cleaned = String(rawReason).replace(/^Rule\s+[A-Za-z0-9_-]+\s+triggered:\s*/i, "");
    cleaned = cleaned.replace(/^RULE-[A-Za-z0-9_-]+:\s*/i, "");
    cleaned = cleaned.replace(/device\s*identifier\s*[A-Za-z0-9_#-]+/gi, "");
    cleaned = cleaned.replace(/\b(FP|DEV|DID)-[A-Za-z0-9_-]+/gi, "");
    cleaned = cleaned.replace(/device\s*fingerprint[:\s]*[A-Za-z0-9_-]+/gi, "");
    cleaned = cleaned.replace(/device\s*id[:\s]*[A-Za-z0-9_-]+/gi, "");
    cleaned = cleaned.replace(/\(device:[^)]+\)/gi, "");
    cleaned = cleaned.replace(/\s{2,}/g, " ").trim();
    return cleaned || "Flagged by operational security monitoring rules.";
  }

  function getActivityTypeColorClass(typeStr) {
    const lower = (typeStr || "").toLowerCase();
    if (lower.includes("device") || lower.includes("unfamiliar")) return "act-device";
    if (lower.includes("failed") || lower.includes("lockout") || lower.includes("attempt")) return "act-failed";
    if (lower.includes("location") || lower.includes("travel")) return "act-location";
    if (lower.includes("multi_ip") || lower.includes("multi-ip") || lower.includes("different ip") || lower.includes("ip")) return "act-multi-ip";
    if (lower.includes("session") || lower.includes("concurrent")) return "act-session";
    if (lower.includes("mfa")) return "act-mfa";
    return "act-other";
  }

  function renderActivityTypeCell(activityType) {
    const typeStr = cleanActivityType(activityType);
    const colorClass = getActivityTypeColorClass(typeStr);

    return (
      <span className={`sv-sec-activity-badge ${colorClass}`}>
        {typeStr}
      </span>
    );
  }

  function formatAlertDateTime(rawIso) {
    if (!rawIso || rawIso === "—") return "—";
    if (rawIso.includes(" ")) {
      const parts = rawIso.split(" ");
      const datePart = formatLoginDate(parts[0]);
      return `${datePart} ${parts[1] || ""}`;
    }
    if (rawIso.includes("T")) {
      const [d, t] = rawIso.split("T");
      const datePart = formatLoginDate(d);
      const timePart = t.split(".")[0];
      return `${datePart} ${timePart}`;
    }
    return rawIso;
  }

  function getSimpleEventDescription(evt) {
    const eventType = (evt.eventType || "").toUpperCase();
    const details = (evt.details || "").trim();

    // 1. New device detected
    if (eventType.includes("DEVICE") || details.toLowerCase().includes("device")) {
      return "New device detected";
    }

    // 2. Unusual location
    if (eventType.includes("LOCATION") || details.toLowerCase().includes("location")) {
      return "Unusual login location detected";
    }

    // 3. Logout
    if (eventType === "LOGOUT" || details.toLowerCase().includes("session ended") || details.toLowerCase().includes("logged out")) {
      return "Logged out";
    }

    // 4. Successful login
    if (eventType === "LOGIN_SUCCESS" || String(evt.result).toUpperCase() === "SUCCESS") {
      return "Logged in successfully";
    }

    // 5. Failed login
    if (eventType === "LOGIN_FAILURE" || String(evt.result).toUpperCase() === "FAILED" || String(evt.result).toUpperCase() === "FAILURE") {
      if (details.toLowerCase().includes("account not found") || details.toLowerCase().includes("not found")) {
        return "Failed login – Account not found";
      }
      if (details.toLowerCase().includes("incorrect password") || details.toLowerCase().includes("invalid credentials") || details.toLowerCase().includes("invalid password")) {
        return "Failed login – Incorrect password";
      }
      if (details.toLowerCase().includes("locked") || details.toLowerCase().includes("lockout")) {
        return "Failed login – Account locked";
      }
      return "Failed login";
    }

    // 6. Account locked
    if (eventType.includes("MULTIPLE") || eventType.includes("LOCK") || details.toLowerCase().includes("locked")) {
      return "Account locked";
    }

    // 7. Access denied
    if (eventType.includes("ACCESS") || details.toLowerCase().includes("access denied")) {
      return "Access denied";
    }

    return evt.eventType || "Security activity";
  }

  function formatTimelineDateTime(rawIso) {
    if (!rawIso || rawIso === "—") return "—";
    try {
      const d = new Date(rawIso);
      if (!isNaN(d.getTime())) {
        const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        const month = months[d.getMonth()];
        const day = String(d.getDate()).padStart(2, "0");
        const year = d.getFullYear();
        let hours = d.getHours();
        const minutes = String(d.getMinutes()).padStart(2, "0");
        const ampm = hours >= 12 ? "PM" : "AM";
        hours = hours % 12;
        hours = hours ? hours : 12;
        const strHours = String(hours).padStart(2, "0");
        return `${month} ${day}, ${year} · ${strHours}:${minutes} ${ampm}`;
      }
    } catch (e) {}
    return formatAlertDateTime(rawIso);
  }

  // Simplified and deduplicated timeline events for Security Alert Modal (3 details only)
  const simplifiedRelatedEvents = useMemo(() => {
    if (!relatedEvents || !Array.isArray(relatedEvents)) return [];

    const seen = new Set();
    const deduped = [];

    for (const evt of relatedEvents) {
      const username = evt.userId || selectedAlert?.user || selectedAlert?.targetUserFullName || selectedAlert?.username || selectedAlert?.targetUser || "User";
      const description = getSimpleEventDescription(evt);
      const time = formatTimelineDateTime(evt.timestamp || evt.eventTimestamp);

      // Deduplicate identical event, user, and timestamp
      const dedupKey = `${description.toLowerCase()}|${username.toLowerCase()}|${time}`;
      if (seen.has(dedupKey)) {
        continue;
      }
      seen.add(dedupKey);

      deduped.push({
        id: evt.id || evt.eventId,
        username,
        description,
        time
      });
    }

    return deduped;
  }, [relatedEvents, selectedAlert]);


  async function fetchLoginActivity(targetPage = laPage, targetSize = laSize, overrideSearch = null) {
    setLaLoading(true);
    setLaError(null);
    try {
      const params = new URLSearchParams();
      const currentSearch = overrideSearch !== null ? overrideSearch : laSearch;
      if (currentSearch && currentSearch.trim()) params.append("search", currentSearch.trim());
      if (laStatus && laStatus !== "ALL") params.append("status", laStatus);
      if (laBrowser && laBrowser !== "ALL") params.append("browser", laBrowser);
      if (laDateRange && laDateRange !== "ALL") params.append("dateRange", laDateRange);
      if (laDateRange === "CUSTOM" && laStartDate) params.append("startDate", laStartDate);
      if (laDateRange === "CUSTOM" && laEndDate) params.append("endDate", laEndDate);
      params.append("sort", laSort);
      params.append("page", String(targetPage));
      params.append("size", String(targetSize));

      const res = await fetch(`/api/security/login-activity?${params.toString()}`, {
        headers: authHeaders()
      });
      if (res.ok) {
        const json = await res.json();
        setLoginActivity(json.content || []);
        setLaPage(json.page || 0);
        setLaSize(json.size || targetSize);
        setLaTotalElements(json.totalElements || 0);
        setLaTotalPages(json.totalPages || 0);
        if (json.availableBrowsers && json.availableBrowsers.length > 0) {
          setAvailableBrowsers(json.availableBrowsers);
        }
        setLaError(null);
      } else {
        setLaError("Failed to fetch login activity records.");
      }
    } catch (err) {
      setLaError("Login activity service temporarily offline.");
    } finally {
      setLaLoading(false);
    }
  }

  function formatLoginDate(rawDate) {
    if (!rawDate || rawDate === "—") return "—";
    const dateOnly = rawDate.includes(" ") ? rawDate.split(" ")[0] : rawDate;
    const parts = dateOnly.split("-");
    if (parts.length === 3) {
      const yyyy = parts[0];
      const mm = parts[1];
      const dd = parts[2];
      const yy = yyyy.length === 4 ? yyyy.substring(2) : yyyy;
      return `${dd}/${mm}/${yy}`;
    }
    return dateOnly;
  }

  function formatSharedDate(rawDateTime) {
    if (!rawDateTime || rawDateTime === "—") return "—";
    let datePart = "";
    if (rawDateTime.includes(" ")) {
      datePart = rawDateTime.split(" ")[0];
    } else if (rawDateTime.includes("T")) {
      datePart = rawDateTime.split("T")[0];
    } else {
      datePart = rawDateTime;
    }
    const parts = datePart.split("-");
    if (parts.length === 3) {
      const yyyy = parts[0];
      const mm = parts[1];
      const dd = parts[2];
      const yy = yyyy.length === 4 ? yyyy.substring(2) : yyyy;
      return `${dd}/${mm}/${yy}`;
    }
    return datePart;
  }

  function formatSharedTime(rawDateTime) {
    if (!rawDateTime || rawDateTime === "—") return "—";
    let timeStr = "";
    if (rawDateTime.includes(" ")) {
      timeStr = rawDateTime.split(" ")[1];
    } else if (rawDateTime.includes("T")) {
      timeStr = rawDateTime.split("T")[1];
    } else {
      timeStr = rawDateTime;
    }
    if (timeStr.includes(".")) {
      timeStr = timeStr.split(".")[0];
    }
    return timeStr || "—";
  }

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

  function ChromeIcon({ size = 26 }) {
    return (
      <svg width={size} height={size} viewBox="0 0 48 48" style={{ display: "block" }}>
        <defs>
          <linearGradient id="chrome-grad-a" x1="3.2173" y1="15" x2="44.7812" y2="15" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#d93025" />
            <stop offset="100%" stopColor="#ea4335" />
          </linearGradient>
          <linearGradient id="chrome-grad-b" x1="20.7219" y1="47.6791" x2="41.5039" y2="11.6837" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#fcc934" />
            <stop offset="100%" stopColor="#fbbc04" />
          </linearGradient>
          <linearGradient id="chrome-grad-c" x1="26.5981" y1="46.5015" x2="5.8161" y2="10.506" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#1e8e3e" />
            <stop offset="100%" stopColor="#34a853" />
          </linearGradient>
        </defs>
        <circle cx="24" cy="23.9947" r="12" fill="#ffffff" />
        <path d="M24,12H44.7812a23.9939,23.9939,0,0,0-41.5639.0029L13.6079,30l.0093-.0024A11.9852,11.9852,0,0,1,24,12Z" fill="url(#chrome-grad-a)" />
        <circle cx="24" cy="24" r="9.5" fill="#1a73e8" />
        <path d="M34.3913,30.0029,24.0007,48A23.994,23.994,0,0,0,44.78,12.0031H23.9989l-.0025.0093A11.985,11.985,0,0,1,34.3913,30.0029Z" fill="url(#chrome-grad-b)" />
        <path d="M13.6086,30.0031,3.218,12.006A23.994,23.994,0,0,0,24,48L24.0007,36.0024A11.9854,11.9854,0,0,1,13.6086,30.0031Z" fill="url(#chrome-grad-c)" />
      </svg>
    );
  }

  function EdgeIcon({ size = 26 }) {
    return (
      <img
        src="/edge-logo.png"
        alt="Edge"
        width={size}
        height={size}
        style={{ display: "block", objectFit: "contain", width: size, height: size }}
      />
    );
  }

  function FirefoxIcon({ size = 26 }) {
    return (
      <svg width={size} height={size} viewBox="0 0 512 512" style={{ display: "block" }}>
        <defs>
          <linearGradient id="ff-orange-grad" x1="15.8%" y1="84.2%" x2="84.2%" y2="15.8%">
            <stop offset="0%" stopColor="#FF533B"/>
            <stop offset="26.3%" stopColor="#FF7528"/>
            <stop offset="60.4%" stopColor="#FF9B19"/>
            <stop offset="100%" stopColor="#FFC107"/>
          </linearGradient>
          <linearGradient id="ff-purple-grad" x1="23.9%" y1="76.1%" x2="73.8%" y2="26.2%">
            <stop offset="0%" stopColor="#8000FF"/>
            <stop offset="50%" stopColor="#A200FF"/>
            <stop offset="100%" stopColor="#E91E63"/>
          </linearGradient>
          <linearGradient id="ff-tail-grad" x1="30.2%" y1="69.8%" x2="79.3%" y2="20.7%">
            <stop offset="0%" stopColor="#FF533B"/>
            <stop offset="47.1%" stopColor="#FF2A6D"/>
            <stop offset="100%" stopColor="#B000B9"/>
          </linearGradient>
        </defs>
        <path fill="url(#ff-purple-grad)" d="M260.6 15.6c-48.4 4.5-94.4 23.4-132.8 54.5-44.4 36.4-74.9 88.6-86.4 146.4-11.6 57.9-2.5 118.8 25.5 169.8 28 51.1 71.7 91.9 125 116.8 53.4 25 114.3 32.1 172.9 20.3 22.8-4.6 44.5-12.8 64.3-24.3-51.5 5.5-103.7-4.1-148-27.4-44.3-23.4-78.1-60.6-97.1-104.5-19-43.8-21.8-93.5-7.9-139.7 13.9-46.1 41.7-86.4 78.4-115.8 36.6-29.4 81.5-47.5 128.8-52.5-22.1-7.8-45.5-11.9-69.8-14.2z"/>
        <path fill="url(#ff-tail-grad)" d="M370.8 174.4c-22.3-15.6-48.4-25.5-75.9-28.7-27.5-3.2-55.5 1.1-81.2 12.5-25.6 11.4-48 29.5-64.8 52.8-16.7 23.3-27.4 51.1-30.8 80.2-3.4 29.1 0.5 58.6 11.4 85.7 10.9 27.1 28.7 51 51.7 69.2 23 18.2 50.4 30.2 79.5 34.8 29.1 4.6 59 1.8 87.2-8.3-43.1 26.6-96.1 34.3-145 20.9-48.9-13.4-90.1-46.1-113.8-89.9-23.7-43.8-27.8-95.9-11.3-143.1 16.5-47.2 50.1-86.6 94.2-109.9 44.1-23.3 96.6-28.4 144.7-14.2-12.7-8.6-26.6-15.1-41.5-19.3z"/>
        <path fill="url(#ff-orange-grad)" d="M428.1 266.3c-1.3-33-10.4-65.2-26.7-93.6-16.3-28.3-39.7-52.1-68.4-69.1-28.6-17-61.9-26.6-96.1-27.9-34.2-1.3-68.5 6.1-99 21.6 44.1-25.9 97.4-36.1 148.6-28.5 51.3 7.6 96.8 35 128.3 74.9 31.5 39.9 47.4 90.1 44.6 140.7-2.8 50.6-24.5 97.8-60.8 133.4 20.9-16.9 38.6-38 52-62.4 13.4-24.4 21.6-51.5 24.3-79.1 2.6-27.6-.2-55.5-8.2-81z"/>
      </svg>
    );
  }

  function SafariIcon({ size = 26 }) {
    return (
      <svg width={size} height={size} viewBox="0 0 48 48" style={{ display: "block" }}>
        <circle cx="24" cy="24" r="22" fill="#007AFF"/>
        <circle cx="24" cy="24" r="20" fill="#1B93F9"/>
        <circle cx="24" cy="24" r="18" fill="#FFFFFF" fillOpacity="0.2"/>
        <polygon points="32,16 26.5,25.5 16,32 21.5,22.5" fill="#FF3B30"/>
        <polygon points="16,32 21.5,22.5 24,24" fill="#E5E5EA"/>
        <polygon points="32,16 24,24 26.5,25.5" fill="#D1D1D6"/>
        <circle cx="24" cy="24" r="3" fill="#FFFFFF"/>
      </svg>
    );
  }

  function OperaIcon({ size = 26 }) {
    return (
      <svg width={size} height={size} viewBox="0 0 48 48" style={{ display: "block" }}>
        <circle cx="24" cy="24" r="22" fill="#FF1B2D"/>
        <ellipse cx="24" cy="24" rx="10" ry="16" fill="#FFFFFF"/>
      </svg>
    );
  }

  function BraveIcon({ size = 26 }) {
    return (
      <svg width={size} height={size} viewBox="0 0 48 48" style={{ display: "block" }}>
        <path fill="#FB542B" d="M24 4l16 6v14c0 10-6.8 19-16 22-9.2-3-16-12-16-22V10l16-6z"/>
        <path fill="#FF7A00" d="M24 10l11 4v10c0 7-4.7 13.5-11 16-6.3-2.5-11-9-11-16V14l11-4z"/>
        <circle cx="24" cy="24" r="6" fill="#FFFFFF"/>
      </svg>
    );
  }

  function OtherBrowserIcon({ size = 26 }) {
    return (
      <svg width={size} height={size} viewBox="0 0 48 48" style={{ display: "block" }}>
        <circle cx="24" cy="24" r="22" fill="#4B5563"/>
        <circle cx="24" cy="24" r="15" fill="none" stroke="#FFFFFF" strokeWidth="2.5"/>
        <ellipse cx="24" cy="24" rx="7" ry="15" fill="none" stroke="#FFFFFF" strokeWidth="2.5"/>
        <line x1="9" y1="24" x2="39" y2="24" stroke="#FFFFFF" strokeWidth="2.5"/>
      </svg>
    );
  }

  function renderBrowserBadge(browser) {
    const b = (browser || "Unknown").trim();
    const lower = b.toLowerCase();
    let icon = null;
    if (lower.includes("edge")) {
      icon = <EdgeIcon size={26} />;
    } else if (lower.includes("chrome") || lower.includes("crios")) {
      icon = <ChromeIcon size={26} />;
    } else if (lower.includes("firefox") || lower.includes("fxios")) {
      icon = <FirefoxIcon size={26} />;
    } else if (lower.includes("safari")) {
      icon = <SafariIcon size={26} />;
    } else if (lower.includes("opera") || lower.includes("opr")) {
      icon = <OperaIcon size={26} />;
    } else if (lower.includes("brave")) {
      icon = <BraveIcon size={26} />;
    } else {
      icon = <OtherBrowserIcon size={26} />;
    }

    return (
      <div className="sv-sec-browser-logo-only" title={b}>
        {icon}
      </div>
    );
  }

  function handleSearchSubmit(e) {
    if (e) e.preventDefault();
    fetchLoginActivity(0, laSize);
  }

  function handleClearSearch() {
    setLaSearch("");
    fetchLoginActivity(0, laSize, "");
  }

  function authHeaders(extra = {}) {
    const token = localStorage.getItem("sv_token");
    return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
  }

  async function fetchSecurityData() {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/security/monitoring", {
        headers: authHeaders()
      });
      if (res.ok) {
        const json = await res.json();
        setData(json);
        setError(null);
      } else {
        const errText = "Failed to fetch security monitoring telemetry.";
        setError(errText);
        showToast(errText, "error");
      }
    } catch (err) {
      const errText = "Security telemetry service temporarily offline.";
      setError(errText);
      showToast(errText, "error");
    } finally {
      setLoading(false);
    }
  }

  const overview = data?.overview || {};

  return (
    <div className="sv-tab-pane sv-security-monitoring-root">
      {/* HEADER */}
      <div className="sv-pane-header">
        <div>
          <h2>Security <span className="sv-text-green-highlight">Monitoring</span></h2>
        </div>
      </div>

      {/* ERROR BANNER */}
      {error && !data && (
        <div className="sv-sec-error-banner" style={{ marginTop: "16px" }}>
          <AlertTriangle size={18} />
          <span>{error}</span>
          <button
            className="sv-secondary-btn"
            onClick={fetchSecurityData}
            style={{ marginLeft: "auto", padding: "4px 10px" }}
          >
            Retry
          </button>
        </div>
      )}

      {/* =========================================================================
          SECTION A: SECURITY OVERVIEW (4 SUMMARY CARDS - TODAY PERIOD)
          ========================================================================= */}
      <div className="sv-sec-overview-grid">
        {/* Card 1: Total Login Attempts */}
        <div className="sv-sec-card">
          <div className="sv-sec-card-header">
            <div className="sv-sec-icon-wrap blue">
              <Activity size={20} />
            </div>
            <span className="sv-sec-card-tag default">TODAY</span>
          </div>
          <div className="sv-sec-card-body">
            <span className="sv-sec-card-label">Total Login Attempts</span>
            <strong className="sv-sec-card-val">
              {loading && !data ? (
                <span className="sv-sec-skeleton" />
              ) : overview.totalLoginAttempts != null ? (
                Number(overview.totalLoginAttempts).toLocaleString()
              ) : (
                "0"
              )}
            </strong>
          </div>
          <div className="sv-sec-card-foot">
            <span>Total login attempts today</span>
          </div>
        </div>

        {/* Card 2: Successful Logins */}
        <div className="sv-sec-card">
          <div className="sv-sec-card-header">
            <div className="sv-sec-icon-wrap green">
              <ShieldCheck size={20} />
            </div>
            <span className="sv-sec-card-tag success">TODAY</span>
          </div>
          <div className="sv-sec-card-body">
            <span className="sv-sec-card-label">Successful Logins</span>
            <strong className="sv-sec-card-val">
              {loading && !data ? (
                <span className="sv-sec-skeleton" />
              ) : overview.successfulLogins != null ? (
                Number(overview.successfulLogins).toLocaleString()
              ) : (
                "0"
              )}
            </strong>
          </div>
          <div className="sv-sec-card-foot">
            <span>Authenticated successfully today</span>
          </div>
        </div>

        {/* Card 3: Failed Login Attempts */}
        <div className="sv-sec-card">
          <div className="sv-sec-card-header">
            <div className="sv-sec-icon-wrap red">
              <AlertTriangle size={20} />
            </div>
            <span className="sv-sec-card-tag danger">TODAY</span>
          </div>
          <div className="sv-sec-card-body">
            <span className="sv-sec-card-label">Failed Login Attempts</span>
            <strong className="sv-sec-card-val">
              {loading && !data ? (
                <span className="sv-sec-skeleton" />
              ) : overview.failedLoginAttempts != null ? (
                Number(overview.failedLoginAttempts).toLocaleString()
              ) : (
                "0"
              )}
            </strong>
          </div>
          <div className="sv-sec-card-foot">
            <span>Rejected or blocked attempts today</span>
          </div>
        </div>
      </div>

      {/* =========================================================================
          SECTION B: LOGIN ACTIVITY (AUDIT TRAIL & MONITORING)
          ========================================================================= */}
      <div className="sv-panel sv-sec-panel">
        <div className="sv-panel-header">
          <div className="sv-panel-title-wrap">
            <h3 className="sv-login-act-title">Login Activity</h3>
          </div>
        </div>

        {/* CONTROLS TOOLBAR: Search, Filters, Sorting, Entries per page */}
        <div className="sv-sec-toolbar">
          {/* Search Bar */}
          <div className="sv-sec-search-wrap">
            <Search size={15} className="sv-text-muted" />
            <input
              type="text"
              placeholder="Search by username, email or IP address..."
              value={laSearch}
              onChange={(e) => setLaSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  handleSearchSubmit(e);
                }
              }}
            />
            {laSearch && (
              <button
                className="sv-clear-search-btn"
                onClick={handleClearSearch}
                title="Clear search"
                type="button"
              >
                <X size={14} />
              </button>
            )}
          </div>

          {/* Filters Row */}
          <div className="sv-sec-filters-row">
            {/* Filter by Status */}
            <div className="sv-sec-filter-item">
              <label>Status:</label>
              <select
                className="sv-sec-select"
                value={laStatus}
                onChange={(e) => setLaStatus(e.target.value)}
              >
                <option value="ALL">All Statuses</option>
                <option value="ACTIVE">Active</option>
                <option value="SUCCESS">Success</option>
                <option value="FAILED">Failed</option>
              </select>
            </div>

            {/* Filter by Date Range */}
            <div className="sv-sec-filter-item">
              <label>Date Range:</label>
              <select
                className="sv-sec-select"
                value={laDateRange}
                onChange={(e) => setLaDateRange(e.target.value)}
              >
                <option value="ALL">All Time</option>
                <option value="TODAY">Today</option>
                <option value="7D">Last 7 Days</option>
                <option value="30D">Last 30 Days</option>
                <option value="CUSTOM">Custom Range</option>
              </select>
            </div>

            {/* Custom Date Pickers */}
            {laDateRange === "CUSTOM" && (
              <div className="sv-sec-custom-dates">
                <input
                  type="date"
                  className="sv-sec-date-input"
                  value={laStartDate}
                  onChange={(e) => setLaStartDate(e.target.value)}
                  title="Start Date"
                />
                <span className="sv-text-muted">to</span>
                <input
                  type="date"
                  className="sv-sec-date-input"
                  value={laEndDate}
                  onChange={(e) => setLaEndDate(e.target.value)}
                  title="End Date"
                />
              </div>
            )}

            {/* Sort Order */}
            <div className="sv-sec-filter-item">
              <label>Sort:</label>
              <select
                className="sv-sec-select"
                value={laSort}
                onChange={(e) => setLaSort(e.target.value)}
              >
                <option value="newest">Newest First</option>
                <option value="oldest">Oldest First</option>
              </select>
            </div>

            {/* Entries per page */}
            <div className="sv-sec-filter-item">
              <label>Show:</label>
              <select
                className="sv-sec-select"
                value={laSize}
                onChange={(e) => {
                  const newSize = Number(e.target.value);
                  setLaSize(newSize);
                  fetchLoginActivity(0, newSize);
                }}
              >
                <option value={5}>5 per page</option>
                <option value={10}>10 per page</option>
                <option value={25}>25 per page</option>
                <option value={50}>50 per page</option>
              </select>
            </div>

            {/* Apply / Refresh button */}
            <button
              className="sv-btn-action-small"
              onClick={() => fetchLoginActivity(0, laSize)}
              disabled={laLoading}
              title="Apply filters & refresh"
              type="button"
            >
              <RefreshCw size={12} className={laLoading ? "sv-spin" : ""} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {/* LOGIN ACTIVITY TABLE */}
        <div className="sv-table-container">
          <table className="sv-data-table">
            <thead>
              <tr>
                <th>Full Name</th>
                <th>Login Date</th>
                <th>Login Time</th>
                <th>Logout Time</th>
                <th>IP Address</th>
                <th>Browser</th>
                <th>Location</th>
                <th>Login Status</th>
              </tr>
            </thead>
            <tbody>
              {laLoading ? (
                <tr>
                  <td colSpan={8} className="sv-empty-table" style={{ padding: "32px", textAlign: "center" }}>
                    <RefreshCw size={22} className="sv-spin sv-text-accent" style={{ marginBottom: "8px" }} />
                    <div style={{ fontWeight: 600 }}>Loading login activity...</div>
                  </td>
                </tr>
              ) : laError ? (
                <tr>
                  <td colSpan={8} className="sv-empty-table" style={{ padding: "32px", textAlign: "center" }}>
                    <AlertTriangle size={22} style={{ color: "#ef4444", marginBottom: "8px" }} />
                    <div style={{ color: "#ef4444", fontWeight: 600 }}>{laError}</div>
                    <button
                      className="sv-secondary-btn"
                      onClick={() => fetchLoginActivity(laPage, laSize)}
                      style={{ marginTop: "10px", padding: "4px 12px" }}
                      type="button"
                    >
                      Retry
                    </button>
                  </td>
                </tr>
              ) : loginActivity.length === 0 ? (
                <tr>
                  <td colSpan={8} className="sv-empty-table" style={{ padding: "32px", textAlign: "center" }}>
                    <AlertTriangle size={24} style={{ color: "var(--portal-text-muted)", marginBottom: "8px" }} />
                    <div style={{ fontWeight: 600, color: "var(--portal-text)", marginBottom: "4px" }}>
                      No login activity found.
                    </div>
                    <div style={{ fontSize: "13.5px", color: "var(--portal-text-muted)" }}>
                      {laSearch || laStatus !== "ALL" || laDateRange !== "ALL"
                        ? "Try clearing or adjusting your search filters."
                        : "Login activity records will appear here as users sign in."}
                    </div>
                  </td>
                </tr>
              ) : (
                loginActivity.map((item) => {
                  const isSuccess = String(item.status).toUpperCase() === "SUCCESS";
                  const rawDate = item.loginDate || (item.loginTime ? item.loginTime.split(" ")[0] : "—");
                  const dateVal = formatLoginDate(rawDate);
                  const timeVal = item.loginTimeOnly || (item.loginTime ? item.loginTime.split(" ")[1] : "—");
                  const logoutVal = item.logoutTimeOnly || (item.logoutTime && item.logoutTime.includes(" ") ? item.logoutTime.split(" ")[1] : item.logoutTime);

                  return (
                    <tr key={item.id}>
                      {/* 1. Full Name */}
                      <td>
                        <div className="sv-user-cell">
                          <strong className="sv-user-fullname">{item.fullName || item.username || "—"}</strong>
                        </div>
                      </td>

                      {/* 2. Login Date (dd/mm/yy in black text) */}
                      <td>
                        <span className="sv-black-text">{dateVal}</span>
                      </td>

                      {/* 3. Login Time (black text) */}
                      <td>
                        <span className="sv-black-text">{timeVal}</span>
                      </td>

                      {/* 4. Logout Time (Active if active session, time if logged out, — if failed/none) */}
                      <td>
                        {item.active ? (
                          <span className="sv-status-pill green">Active</span>
                        ) : logoutVal ? (
                          <span className="sv-black-text">{logoutVal}</span>
                        ) : (
                          <span className="sv-text-muted">—</span>
                        )}
                      </td>

                      {/* 5. IP Address */}
                      <td>
                        <span className="sv-sec-ip-badge">{item.ipAddress || "—"}</span>
                      </td>

                      {/* 6. Browser */}
                      <td>
                        {renderBrowserBadge(item.browser)}
                      </td>

                      {/* 7. Location */}
                      <td>
                        {item.location && item.location.trim() && item.location !== "—" ? (
                          <div className="sv-location-cell">
                            <Globe size={13} className="sv-text-muted" />
                            <span>{item.location}</span>
                          </div>
                        ) : (
                          <span className="sv-text-muted">Unavailable</span>
                        )}
                      </td>

                      {/* 8. Login Status (Dark green SUCCESS or bold red failure reason) */}
                      <td>
                        {isSuccess ? (
                          <span className="sv-sec-success-status">SUCCESS</span>
                        ) : (
                          <span className="sv-sec-failure-reason">{item.failureReason || "Invalid Credentials"}</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* PAGINATION CONTROLS */}
        {!laLoading && laTotalElements > 0 && (
          <div className="sv-table-pagination">
            <span className="sv-pagination-info">
              Showing {laTotalElements === 0 ? 0 : laPage * laSize + 1} to{" "}
              {Math.min((laPage + 1) * laSize, laTotalElements)} of {laTotalElements} entries
            </span>
            <div className="sv-page-btns">
              <button
                className="sv-page-btn"
                onClick={() => fetchLoginActivity(laPage - 1, laSize)}
                disabled={laPage <= 0}
                title="Previous page"
                type="button"
              >
                <ChevronLeft size={14} /> Previous
              </button>
              <span className="sv-page-indicator">
                Page {laPage + 1} of {Math.max(1, laTotalPages)}
              </span>
              <button
                className="sv-page-btn"
                onClick={() => fetchLoginActivity(laPage + 1, laSize)}
                disabled={laPage >= laTotalPages - 1}
                title="Next page"
                type="button"
              >
                Next <ChevronRight size={14} />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* =========================================================================
          SECTION: CREDENTIAL SHARING ACTIVITY (AUDIT TRAIL & PERMISSIONS)
          ========================================================================= */}
      <div className="sv-panel sv-sec-panel">
        <div className="sv-panel-header">
          <div className="sv-panel-title-wrap">
            <h3 className="sv-login-act-title">Credential Sharing Activity</h3>
          </div>
        </div>

        {/* CONTROLS TOOLBAR: Search, Filters, Sorting, Entries per page */}
        <div className="sv-sec-toolbar">
          {/* Search Bar */}
          <div className="sv-sec-search-wrap">
            <Search size={15} className="sv-text-muted" />
            <input
              type="text"
              placeholder="Search by Shared By, Shared With, or Credential Name..."
              value={csaSearch}
              onChange={(e) => setCsaSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  handleCsaSearchSubmit(e);
                }
              }}
            />
            {csaSearch && (
              <button
                className="sv-clear-search-btn"
                onClick={handleCsaClearSearch}
                title="Clear search"
                type="button"
              >
                <X size={14} />
              </button>
            )}
          </div>

          {/* Filters Row */}
          <div className="sv-sec-filters-row">
            {/* Filter by Status */}
            <div className="sv-sec-filter-item">
              <label>Status:</label>
              <select
                className="sv-sec-select"
                value={csaStatus}
                onChange={(e) => setCsaStatus(e.target.value)}
              >
                <option value="ALL">All Statuses</option>
                <option value="ACTIVE">Active</option>
                <option value="REVOKED">Revoked</option>
                <option value="EXPIRED">Expired</option>
              </select>
            </div>

            {/* Filter by Permission */}
            <div className="sv-sec-filter-item">
              <label>Permission:</label>
              <select
                className="sv-sec-select"
                value={csaPermission}
                onChange={(e) => setCsaPermission(e.target.value)}
              >
                <option value="ALL">All Permissions</option>
                <option value="VIEW">View</option>
                <option value="EDIT">Edit</option>
              </select>
            </div>

            {/* Sort Order */}
            <div className="sv-sec-filter-item">
              <label>Sort:</label>
              <select
                className="sv-sec-select"
                value={csaSort}
                onChange={(e) => setCsaSort(e.target.value)}
              >
                <option value="newest">Newest First</option>
                <option value="oldest">Oldest First</option>
              </select>
            </div>

            {/* Entries per page */}
            <div className="sv-sec-filter-item">
              <label>Show:</label>
              <select
                className="sv-sec-select"
                value={csaSize}
                onChange={(e) => {
                  const newSize = parseInt(e.target.value, 10);
                  setCsaSize(newSize);
                  fetchSharingActivity(0, newSize);
                }}
              >
                <option value="5">5 per page</option>
                <option value="10">10 per page</option>
                <option value="25">25 per page</option>
                <option value="50">50 per page</option>
              </select>
            </div>

            {/* Refresh Button */}
            <button
              className="sv-sec-btn-icon"
              onClick={() => fetchSharingActivity(csaPage, csaSize)}
              title="Refresh sharing activity"
              disabled={csaLoading}
              type="button"
            >
              <RefreshCw size={14} className={csaLoading ? "sv-spin" : ""} />
            </button>
          </div>
        </div>

        {/* ERROR NOTICE */}
        {csaError && (
          <div className="sv-sec-alert error">
            <AlertTriangle size={15} />
            <span>{csaError}</span>
          </div>
        )}

        {/* TABLE CONTAINER */}
        <div className="sv-table-container">
          <table className="sv-data-table">
            <thead>
              <tr>
                <th>Shared By</th>
                <th>Shared With</th>
                <th>Credential Name</th>
                <th>Category</th>
                <th>Shared Date</th>
                <th>Shared Time</th>
                <th>Permission</th>
                <th>Share Status</th>
              </tr>
            </thead>
            <tbody>
              {csaLoading && sharingActivity.length === 0 ? (
                <tr>
                  <td colSpan={8} className="sv-table-empty">
                    <div className="sv-loading-indicator">
                      <div className="sv-spinner" />
                      <span>Loading credential sharing telemetry...</span>
                    </div>
                  </td>
                </tr>
              ) : sharingActivity.length === 0 ? (
                <tr>
                  <td colSpan={8} className="sv-empty-table-cell">
                    <div className="sv-empty-table-state">
                      <h4>No Credential Sharing Activity</h4>
                      <p>
                        {csaSearch || csaStatus !== "ALL" || csaPermission !== "ALL"
                          ? "No sharing activity matching your filter criteria was found."
                          : "No credentials have been shared yet. Once users share credentials, activities will appear here."}
                      </p>
                    </div>
                  </td>
                </tr>
              ) : (
                sharingActivity.map((item) => (
                  <tr key={item.id}>
                    {/* 1. Shared By (Full name only) */}
                    <td>
                      <span className="sv-share-user-fullname">{item.sharedBy || "—"}</span>
                    </td>

                    {/* 2. Shared With (Full name only) */}
                    <td>
                      <span className="sv-share-user-fullname">{item.sharedWith || "—"}</span>
                    </td>

                    {/* 3. Credential Name (Increased size) */}
                    <td>
                      <div className="sv-share-cred-name">
                        <Lock size={16} className="sv-text-muted" />
                        <span>{item.credentialName || "—"}</span>
                      </div>
                    </td>

                    {/* 4. Category (Color-coded for each category) */}
                    <td>
                      {renderCategoryBadge(item.category)}
                    </td>

                    {/* 5. Shared Date */}
                    <td>
                      <span className="sv-black-text">{formatSharedDate(item.sharedAtFormatted || item.sharedAt)}</span>
                    </td>

                    {/* 6. Shared Time */}
                    <td>
                      <span className="sv-black-text">{formatSharedTime(item.sharedAtFormatted || item.sharedAt)}</span>
                    </td>

                    {/* 7. Permission */}
                    <td>
                      <span className={`sv-share-perm-badge ${(item.permission || "View").toLowerCase()}`}>
                        {item.permission === "Edit" ? <Edit3 size={13} /> : <Eye size={13} />}
                        {item.permission || "View"}
                      </span>
                    </td>

                    {/* 8. Share Status */}
                    <td>
                      <span className={`sv-share-badge ${(item.status || "Active").toLowerCase()}`}>
                        {item.status || "Active"}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* PAGINATION CONTROLS */}
        {!csaLoading && csaTotalElements > 0 && (
          <div className="sv-table-pagination">
            <span className="sv-pagination-info">
              Showing {csaTotalElements === 0 ? 0 : csaPage * csaSize + 1} to{" "}
              {Math.min((csaPage + 1) * csaSize, csaTotalElements)} of {csaTotalElements} entries
            </span>
            <div className="sv-page-btns">
              <button
                className="sv-page-btn"
                onClick={() => fetchSharingActivity(csaPage - 1, csaSize)}
                disabled={csaPage <= 0}
                title="Previous page"
                type="button"
              >
                <ChevronLeft size={14} /> Previous
              </button>
              <span className="sv-page-indicator">
                Page {csaPage + 1} of {Math.max(1, csaTotalPages)}
              </span>
              <button
                className="sv-page-btn"
                onClick={() => fetchSharingActivity(csaPage + 1, csaSize)}
                disabled={csaPage >= csaTotalPages - 1}
                title="Next page"
                type="button"
              >
                Next <ChevronRight size={14} />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* =========================================================================
          SECTION: SUSPICIOUS ACTIVITY DETECTION (OPERATIONAL MONITORING & ALERTS)
          ========================================================================= */}
      <div className="sv-panel sv-sec-panel">
        <div className="sv-panel-header">
          <div className="sv-panel-title-wrap">
            <h3 className="sv-login-act-title">Suspicious Activity Detection</h3>
          </div>
        </div>

        {/* CONTROLS TOOLBAR: Search, Filters, Sorting, Entries per page */}
        <div className="sv-sec-toolbar">
          {/* Search Bar */}
          <div className="sv-sec-search-wrap">
            <Search size={15} className="sv-text-muted" />
            <input
              type="text"
              placeholder="Search by User, IP, Browser, OS, or Activity Type..."
              value={saSearch}
              onChange={(e) => setSaSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  handleSaSearchSubmit(e);
                }
              }}
            />
            {saSearch && (
              <button
                className="sv-clear-search-btn"
                onClick={handleSaClearSearch}
                title="Clear search"
                type="button"
              >
                <X size={14} />
              </button>
            )}
          </div>

          {/* Filters Row */}
          <div className="sv-sec-filters-row">
            {/* Filter by Status */}
            <div className="sv-sec-filter-item">
              <label>Status:</label>
              <select
                className="sv-sec-select"
                value={saStatus}
                onChange={(e) => setSaStatus(e.target.value)}
              >
                <option value="ALL">All Statuses</option>
                <option value="NEW">New</option>
                <option value="INVESTIGATING">Investigating</option>
                <option value="RESOLVED">Resolved</option>
                <option value="DISMISSED">Dismissed</option>
              </select>
            </div>

            {/* Filter by Severity */}
            <div className="sv-sec-filter-item">
              <label>Severity:</label>
              <select
                className="sv-sec-select"
                value={saSeverity}
                onChange={(e) => setSaSeverity(e.target.value)}
              >
                <option value="ALL">All Severities</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>
            </div>

            {/* Sort Order */}
            <div className="sv-sec-filter-item">
              <label>Sort:</label>
              <select
                className="sv-sec-select"
                value={saSort}
                onChange={(e) => setSaSort(e.target.value)}
              >
                <option value="newest">Newest First</option>
                <option value="oldest">Oldest First</option>
              </select>
            </div>

            {/* Entries per page */}
            <div className="sv-sec-filter-item">
              <label>Show:</label>
              <select
                className="sv-sec-select"
                value={saSize}
                onChange={(e) => {
                  const newSize = parseInt(e.target.value, 10);
                  setSaSize(newSize);
                  fetchSuspiciousActivity(0, newSize);
                }}
              >
                <option value="5">5 per page</option>
                <option value="10">10 per page</option>
                <option value="25">25 per page</option>
                <option value="50">50 per page</option>
              </select>
            </div>

            {/* Refresh Button */}
            <button
              className="sv-sec-btn-icon"
              onClick={() => fetchSuspiciousActivity(saPage, saSize)}
              title="Refresh suspicious activities"
              disabled={saLoading}
              type="button"
            >
              <RefreshCw size={14} className={saLoading ? "sv-spin" : ""} />
            </button>
          </div>
        </div>

        {/* ERROR NOTICE */}
        {saError && (
          <div className="sv-sec-alert error">
            <AlertTriangle size={15} />
            <span>{saError}</span>
          </div>
        )}

        {/* TABLE CONTAINER */}
        <div className="sv-table-container">
          <table className="sv-data-table">
            <thead>
              <tr>
                <th>User</th>
                <th>Activity Type</th>
                <th>IP Address</th>
                <th>Browser</th>
                <th>Operating System</th>
                <th>Location</th>
                <th>Detected Date</th>
                <th>Detected Time</th>
                <th>Severity</th>
                <th style={{ textAlign: "right" }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {saLoading && suspiciousActivity.length === 0 ? (
                <tr>
                  <td colSpan={10} className="sv-table-empty">
                    <div className="sv-loading-indicator">
                      <div className="sv-spinner" />
                      <span>Scanning operational security events for anomalies...</span>
                    </div>
                  </td>
                </tr>
              ) : suspiciousActivity.length === 0 ? (
                <tr>
                  <td colSpan={10} className="sv-empty-table-cell">
                    <div className="sv-empty-table-state">
                      <h4>No Suspicious Activity Detected</h4>
                      <p>
                        {saSearch || saStatus !== "ALL" || saSeverity !== "ALL"
                          ? "No suspicious activities matching your filter criteria were found."
                          : "Operational monitoring is active. All user sessions and login attempts conform to expected security rules."}
                      </p>
                    </div>
                  </td>
                </tr>
              ) : (
                suspiciousActivity.map((item) => (
                  <tr key={item.id}>
                    {/* 1. User (Full name only) */}
                    <td>
                      <span className="sv-share-user-fullname">
                        {item.user || item.targetUserFullName || item.username || item.targetUser || "—"}
                      </span>
                    </td>

                    {/* 2. Activity Type */}
                    <td>
                      {renderActivityTypeCell(item.activityType || item.threatType)}
                    </td>

                    {/* 3. IP Address */}
                    <td>
                      <span className="sv-sec-ip-badge">{item.ipAddress || item.originIp || "—"}</span>
                    </td>

                    {/* 4. Browser Name */}
                    <td>
                      <span className="sv-sec-browser-badge">{extractBrowser(item)}</span>
                    </td>

                    {/* 5. Operating System */}
                    <td>
                      <div className="sv-sec-device-cell">
                        {["Android", "iOS"].includes(extractOS(item)) ? (
                          <Smartphone size={14} className="sv-text-muted" />
                        ) : (
                          <Laptop size={14} className="sv-text-muted" />
                        )}
                        <span>{extractOS(item)}</span>
                      </div>
                    </td>

                    {/* 6. Location */}
                    <td>
                      <div className="sv-location-cell">
                        <Globe size={13} className="sv-text-muted" />
                        <span>{formatLocation(item.location, item.ipAddress || item.originIp)}</span>
                      </div>
                    </td>

                    {/* 7. Detected Date */}
                    <td>
                      <span className="sv-black-text">
                        {formatSharedDate(item.detectedAtFormatted || item.detectedAt)}
                      </span>
                    </td>

                    {/* 7. Detected Time */}
                    <td>
                      <span className="sv-black-text">
                        {formatSharedTime(item.detectedAtFormatted || item.detectedAt)}
                      </span>
                    </td>

                    {/* 8. Severity */}
                    <td>
                      {renderAlertSeverityBadge(item.severity)}
                    </td>

                    {/* Actions */}
                    <td style={{ textAlign: "right" }}>
                      <div className="sv-table-action-btns">
                        <button
                          className="sv-sa-btn details"
                          onClick={() => handleOpenAlertDetails(item)}
                          title="View alert details and related events"
                          type="button"
                        >
                          <Eye size={13} />
                          <span>Details</span>
                        </button>
                        {isAdmin && item.status === "NEW" && (
                          <button
                            className="sv-sa-btn investigate"
                            onClick={() => handleUpdateAlertStatus(item.id, "INVESTIGATING", "Investigation initiated by admin")}
                            title="Mark as Investigating"
                            type="button"
                            disabled={statusUpdating}
                          >
                            Investigate
                          </button>
                        )}
                        {isAdmin && (item.status === "NEW" || item.status === "INVESTIGATING") && (
                          <button
                            className="sv-sa-btn resolve"
                            onClick={() => handleUpdateAlertStatus(item.id, "RESOLVED", "Alert reviewed and resolved by admin")}
                            title="Mark as Resolved"
                            type="button"
                            disabled={statusUpdating}
                          >
                            Resolve
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* PAGINATION CONTROLS */}
        {!saLoading && saTotalElements > 0 && (
          <div className="sv-table-pagination">
            <span className="sv-pagination-info">
              Showing {saTotalElements === 0 ? 0 : saPage * saSize + 1} to{" "}
              {Math.min((saPage + 1) * saSize, saTotalElements)} of {saTotalElements} entries
            </span>
            <div className="sv-page-btns">
              <button
                className="sv-page-btn"
                onClick={() => fetchSuspiciousActivity(saPage - 1, saSize)}
                disabled={saPage <= 0}
                title="Previous page"
                type="button"
              >
                <ChevronLeft size={14} /> Previous
              </button>
              <span className="sv-page-indicator">
                Page {saPage + 1} of {Math.max(1, saTotalPages)}
              </span>
              <button
                className="sv-page-btn"
                onClick={() => fetchSuspiciousActivity(saPage + 1, saSize)}
                disabled={saPage >= saTotalPages - 1}
                title="Next page"
                type="button"
              >
                Next <ChevronRight size={14} />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* =========================================================================
          MODAL: ALERT DETAILS & RELATED SECURITY EVENTS
          ========================================================================= */}
      {isAlertModalOpen && selectedAlert && (
        <div className="sv-modal-overlay" onClick={() => setIsAlertModalOpen(false)}>
          <div className="sv-modal-card sv-alert-details-modal" onClick={(e) => e.stopPropagation()}>
            <div className="sv-modal-header">
              <div className="sv-modal-header-title">
                <div>
                  <h3 style={{ margin: 0, fontSize: "17px" }}>Suspicious Activity Details</h3>
                </div>
              </div>
              <div className="sv-modal-header-actions">
                {renderAlertSeverityBadge(selectedAlert.severity)}
                {renderAlertStatusBadge(selectedAlert.status)}
                <button
                  className="sv-modal-close"
                  onClick={() => setIsAlertModalOpen(false)}
                  title="Close modal"
                  type="button"
                >
                  <X size={18} />
                </button>
              </div>
            </div>

            <div className="sv-modal-body">
              {/* ALERT SUMMARY GRID */}
              <div className="sv-alert-meta-grid">
                <div className="sv-alert-meta-item">
                  <span className="sv-meta-label">Target User</span>
                  <strong className="sv-meta-val">{selectedAlert.user || selectedAlert.targetUserFullName || selectedAlert.username || selectedAlert.targetUser || "—"}</strong>
                </div>
                <div className="sv-alert-meta-item">
                  <span className="sv-meta-label">Alert Type</span>
                  <div style={{ marginTop: "4px" }}>
                    <span className={`sv-sec-activity-badge ${getActivityTypeColorClass(cleanActivityType(selectedAlert.activityType || selectedAlert.threatType))}`}>
                      {cleanActivityType(selectedAlert.activityType || selectedAlert.threatType)}
                    </span>
                  </div>
                </div>
                <div className="sv-alert-meta-item">
                  <span className="sv-meta-label">Severity</span>
                  <div style={{ marginTop: "4px" }}>
                    {renderAlertSeverityBadge(selectedAlert.severity)}
                  </div>
                </div>
                <div className="sv-alert-meta-item">
                  <span className="sv-meta-label">Status</span>
                  <div style={{ marginTop: "4px" }}>
                    {renderAlertStatusBadge(selectedAlert.status)}
                  </div>
                </div>
                <div className="sv-alert-meta-item">
                  <span className="sv-meta-label">Source IP Address</span>
                  <strong className="sv-meta-val">{selectedAlert.ipAddress || selectedAlert.originIp || "—"}</strong>
                </div>
                <div className="sv-alert-meta-item">
                  <span className="sv-meta-label">Browser</span>
                  <strong className="sv-meta-val">{extractBrowser(selectedAlert)}</strong>
                </div>
                <div className="sv-alert-meta-item">
                  <span className="sv-meta-label">Actual Location</span>
                  <strong className="sv-meta-val">
                    {formatLocation(selectedAlert.location, selectedAlert.ipAddress || selectedAlert.originIp)}
                  </strong>
                </div>
                <div className="sv-alert-meta-item">
                  <span className="sv-meta-label">Detected Date</span>
                  <strong className="sv-meta-val">{formatSharedDate(selectedAlert.detectedAt)}</strong>
                </div>
                <div className="sv-alert-meta-item">
                  <span className="sv-meta-label">Detected Time</span>
                  <strong className="sv-meta-val">{formatSharedTime(selectedAlert.detectedAt)}</strong>
                </div>
              </div>

              {/* RELATED SECURITY EVENTS TIMELINE - Clean 3-detail Activity Timeline */}
              <div className="sv-related-events-section">
                <div className="sv-related-events-header">
                  <h4 className="sv-modal-section-title">Activity Timeline</h4>
                  <span className="sv-timeline-count-badge">
                    {simplifiedRelatedEvents.length} {simplifiedRelatedEvents.length === 1 ? "activity" : "activities"}
                  </span>
                </div>

                {alertModalLoading ? (
                  <div className="sv-modal-loading">
                    <div className="sv-spinner" />
                    <span>Fetching activity telemetry...</span>
                  </div>
                ) : simplifiedRelatedEvents.length === 0 ? (
                  <div className="sv-related-empty">
                    <CheckCircle2 size={24} className="sv-text-accent" />
                    <p>No additional activities recorded in the surrounding detection window.</p>
                  </div>
                ) : (
                  <div className="sv-compact-timeline">
                    {simplifiedRelatedEvents.map((item, idx) => (
                      <div key={item.id || idx} className="sv-compact-timeline-item">
                        <div className="sv-compact-timeline-user">{item.username}</div>
                        <div className="sv-compact-timeline-desc">{item.description}</div>
                        <div className="sv-compact-timeline-time">{item.time}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div className="sv-modal-footer">
              <button
                className="sv-secondary-btn"
                onClick={() => setIsAlertModalOpen(false)}
                type="button"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
