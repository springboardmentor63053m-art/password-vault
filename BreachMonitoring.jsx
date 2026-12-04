import React, { useState, useEffect, useMemo, useRef, useCallback } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  Users,
  RefreshCw,
  AlertTriangle,
  CheckCircle,
  Globe,
  KeyRound,
  Mail,
  Bell,
  Download,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Send,
  X,
  Info,
  ExternalLink,
  Tag
} from "lucide-react";

const EVENTS_PAGE_SIZE = 6;

/**
 * Plain-language Admin Breach Monitoring view.
 * Answers at a glance: Is everything fine? Who is affected, which service, and have they been told?
 */
export default function BreachMonitoring({
  currentUser,
  showToast,
  onAlertsUpdated,
  highlightedCaseId = null,
  onClearHighlight,
  theme
}) {
  const [summary, setSummary] = useState(null);
  const [recentEvents, setRecentEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState("");
  const [successBanner, setSuccessBanner] = useState("");

  // PDF export state (High-fidelity native print)
  const [isPrinting, setIsPrinting] = useState(false);
  const highlightedRowRef = useRef(null);

  // Selection & paging state
  const [selectedRowKeys, setSelectedRowKeys] = useState([]);
  const [eventsPage, setEventsPage] = useState(1);

  // Notify confirm dialog
  const [notifyModal, setNotifyModal] = useState(null); // { targets: [{ userId, userName, userEmail, services }] }
  const [notifying, setNotifying] = useState(false);
  const [notifyError, setNotifyError] = useState("");

  const handleExportPdf = useCallback(() => {
    setIsPrinting(true);
    setTimeout(() => {
      window.print();
      setTimeout(() => {
        setIsPrinting(false);
      }, 1000);
    }, 150);
  }, []);

  useEffect(() => {
    const handleAfterPrint = () => {
      setIsPrinting(false);
    };
    window.addEventListener("afterprint", handleAfterPrint);
    return () => window.removeEventListener("afterprint", handleAfterPrint);
  }, []);

  useEffect(() => {
    fetchAllBreachData();
    const pollTimer = setInterval(() => {
      if (document.visibilityState !== "hidden") {
        fetchAllBreachData(true);
      }
    }, 10000);
    return () => clearInterval(pollTimer);
  }, []);

  // Automatically jump to the page containing highlightedCaseId when opened from an admin notification
  useEffect(() => {
    if (!highlightedCaseId || recentEvents.length === 0) return;
    const idx = recentEvents.findIndex((ev) => ev.caseId === highlightedCaseId);
    if (idx >= 0) {
      const targetPage = Math.floor(idx / EVENTS_PAGE_SIZE) + 1;
      setEventsPage(targetPage);
    }
  }, [highlightedCaseId, recentEvents]);

  useEffect(() => {
    if (highlightedCaseId && highlightedRowRef.current) {
      highlightedRowRef.current.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }, [highlightedCaseId, eventsPage, recentEvents]);

  function authHeaders(extra = {}) {
    const token = localStorage.getItem("sv_token");
    return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
  }

  async function fetchAllBreachData(silent = false) {
    if (!silent) setLoading(true);
    setErrorMsg("");
    try {
      const headers = authHeaders();
      const [sumRes, recentRes] = await Promise.all([
        fetch("/api/admin/breach/summary", { headers }),
        fetch("/api/admin/breach/recent", { headers })
      ]);

      if (sumRes.status === 403 || recentRes.status === 403) {
        setErrorMsg("Only administrators can view this page.");
        return;
      }
      if (sumRes.status === 401 || recentRes.status === 401) {
        setErrorMsg("Your session has expired. Please sign in again.");
        return;
      }
      if (!sumRes.ok) {
        throw new Error("Unable to load breach check results right now.");
      }

      const [sumData, recentData] = await Promise.all([
        sumRes.json(),
        recentRes.ok ? recentRes.json() : []
      ]);

      setSummary(sumData);
      setRecentEvents(Array.isArray(recentData) ? recentData : []);
      if (!silent) setSelectedRowKeys([]);

      if (onAlertsUpdated) {
        onAlertsUpdated();
      }
    } catch (err) {
      if (!silent) setErrorMsg(err.message || "Unable to load breach check results.");
    } finally {
      if (!silent) setLoading(false);
    }
  }

  async function handleExportReport(format) {
    setExportOpen(false);
    setExportingFormat(format);
    setErrorMsg("");
    try {
      const res = await fetch(`/api/admin/breach/report?format=${encodeURIComponent(format)}`, {
        headers: authHeaders()
      });
      if (res.status === 403) {
        throw new Error("Only administrators can export reports.");
      }
      if (!res.ok) {
        throw new Error("Could not generate the report file.");
      }
      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `breach-monitoring-report.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
      if (showToast) {
        showToast(`Report downloaded as ${format.toUpperCase()}.`);
      }
    } catch (err) {
      const msg = err.message || "Report download failed.";
      setErrorMsg(msg);
      if (showToast) showToast(msg, "error");
    } finally {
      setExportingFormat("");
    }
  }

  function getOpenServicesForUser(userId) {
    const newServices = [];
    const fallbackServices = [];
    for (const ev of recentEvents) {
      if (ev.userId !== userId) continue;
      const svc = ev.serviceName || "Saved credential";
      if (ev.status === "NEW" && !newServices.includes(svc)) {
        newServices.push(svc);
      } else if (ev.status === "NOTIFIED" && !fallbackServices.includes(svc)) {
        fallbackServices.push(svc);
      }
    }
    return newServices.length > 0 ? newServices : fallbackServices;
  }

  function formatExactMessageForServices(services) {
    if (!services || services.length === 0) {
      return "A password stored in your vault was found in a known data breach. Open your vault and change it.";
    }
    if (services.length === 1) {
      return `Your password for ${services[0]} was found in a known data breach. Open your vault and change it.`;
    }
    return `Your passwords for ${services.join(", ")} were found in a known data breach. Open your vault and change them.`;
  }

  function isEventRowAdmin(ev) {
    if (!ev) return false;
    if (ev.admin === true) return true;
    if (ev.userRole && String(ev.userRole).toUpperCase().includes("ADMIN")) return true;
    if (currentUser?.id && ev.userId && String(ev.userId) === String(currentUser.id)) return true;
    if (
      currentUser?.email &&
      ev.userEmail &&
      ev.userEmail.trim().toLowerCase() === currentUser.email.trim().toLowerCase()
    ) {
      return true;
    }
    if (
      currentUser?.username &&
      ev.user &&
      ev.user.trim().toLowerCase() === currentUser.username.trim().toLowerCase()
    ) {
      return true;
    }
    if (
      currentUser?.fullName &&
      (ev.userName || ev.user) &&
      (String(ev.userName || "").trim().toLowerCase() === currentUser.fullName.trim().toLowerCase() ||
       String(ev.user || "").trim().toLowerCase() === currentUser.fullName.trim().toLowerCase())
    ) {
      return true;
    }
    const currentIsAdmin = String(currentUser?.role || "").toUpperCase().includes("ADMIN");
    if (currentIsAdmin) {
      if (ev.userEmail && currentUser?.email && ev.userEmail.trim().toLowerCase() === currentUser.email.trim().toLowerCase()) {
        return true;
      }
      if (ev.userName && currentUser?.fullName && ev.userName.trim().toLowerCase() === currentUser.fullName.trim().toLowerCase()) {
        return true;
      }
    }
    return false;
  }

  function getEventRowKey(ev, fallbackIdx = "") {
    return ev?.caseKey || ev?.caseId || `${ev?.userId || "u"}-${ev?.serviceName || "s"}-${ev?.detectedAt || fallbackIdx}`;
  }

  function openSingleNotifyDialog(eventRow) {
    const st = String(eventRow?.status || "NEW").toUpperCase();
    if (!eventRow?.userId || st === "FIXED" || isEventRowAdmin(eventRow)) return;
    setNotifyError("");
    setNotifyModal({
      caseIds: eventRow.caseId ? [eventRow.caseId] : null,
      targets: [
        {
          userId: eventRow.userId,
          userName: eventRow.userName || eventRow.user || "Account User",
          userEmail: eventRow.userEmail || "",
          services: eventRow.caseId
            ? [eventRow.serviceName || "Saved credential"]
            : getOpenServicesForUser(eventRow.userId)
        }
      ]
    });
  }

  function openBatchNotifyDialog() {
    if (selectedRowKeys.length === 0) {
      const hint = "Please select one or more rows using the checkboxes below first.";
      setErrorMsg(hint);
      if (showToast) showToast(hint, "error");
      return;
    }
    const targetMap = new Map();
    const selectedCaseIds = [];
    for (let i = 0; i < recentEvents.length; i++) {
      const ev = recentEvents[i];
      const rowKey = getEventRowKey(ev, i);
      const st = String(ev.status || "NEW").toUpperCase();
      if (!ev.userId || st === "FIXED" || isEventRowAdmin(ev) || !selectedRowKeys.includes(rowKey)) continue;

      if (ev.caseId && !selectedCaseIds.includes(ev.caseId)) {
        selectedCaseIds.push(ev.caseId);
      }

      const svc = ev.serviceName || "Saved credential";
      const existing = targetMap.get(ev.userId);
      const canNotifyRow = Boolean(ev.canNotify) || st === "NEW";
      if (!existing) {
        targetMap.set(ev.userId, {
          userId: ev.userId,
          userName: ev.userName || eventRowNameFallback(ev),
          userEmail: ev.userEmail || "",
          services: [svc],
          canNotify: canNotifyRow
        });
      } else {
        if (!existing.services.includes(svc)) {
          existing.services.push(svc);
        }
        if (canNotifyRow) {
          existing.canNotify = true;
        }
      }
    }
    const targets = Array.from(targetMap.values());
    if (targets.length === 0) {
      setSelectedRowKeys([]);
      const msg = "No open breach rows are available for the selected items.";
      setErrorMsg(msg);
      if (showToast) showToast(msg, "error");
      return;
    }
    setErrorMsg("");
    setNotifyError("");
    setNotifyModal({ targets, caseIds: selectedCaseIds.length > 0 ? selectedCaseIds : null });
  }

  function eventRowNameFallback(ev) {
    return ev?.userName || ev?.user || "Account User";
  }

  async function handleConfirmSendNotification(e) {
    e.preventDefault();
    if (!notifyModal?.targets?.length) return;
    setNotifying(true);
    setNotifyError("");

    try {
      const isSingle = notifyModal.targets.length === 1;
      const endpoint = isSingle ? "/api/admin/breach/notify-user" : "/api/admin/breach/notify-users";
      const caseIds = Array.isArray(notifyModal.caseIds) && notifyModal.caseIds.length > 0
        ? notifyModal.caseIds
        : undefined;
      const payload = isSingle
        ? { userId: notifyModal.targets[0].userId, note: "", ...(caseIds ? { caseIds } : {}) }
        : { userIds: notifyModal.targets.map((t) => t.userId), note: "", ...(caseIds ? { caseIds } : {}) };

      const res = await fetch(endpoint, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(payload)
      });

      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(body.message || body.error || `Could not send notification (HTTP ${res.status}).`);
      }

      setNotifyModal(null);
      setSuccessBanner(body.message || "Notification sent to the selected user(s).");
      if (showToast) {
        showToast(body.message || "Notification sent.");
      }
      await fetchAllBreachData();
    } catch (err) {
      setNotifyError(err.message || "Failed to send notification.");
    } finally {
      setNotifying(false);
    }
  }

  function formatLocalDateTime(ts) {
    if (!ts) return "Not yet";
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return String(ts);
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit"
    });
  }

  function formatDuration(durationMs, finishedAt) {
    if (!finishedAt && (!durationMs || durationMs <= 0)) return "In progress";
    if (!durationMs || durationMs < 1000) return "< 1 sec";
    const secs = Math.floor(durationMs / 1000);
    if (secs < 60) return `${secs} sec`;
    const mins = Math.floor(secs / 60);
    const rem = secs % 60;
    return rem > 0 ? `${mins} min ${rem} sec` : `${mins} min`;
  }

  function formatScanResultPlain(raw) {
    if (!raw) return "Not run yet";
    const s = String(raw).toUpperCase();
    if (s === "COMPLETED") return "Completed";
    if (s === "COMPLETED_WITH_ERRORS") return "Completed with warnings";
    if (s === "FAILED") return "Failed";
    if (s === "RUNNING") return "Running";
    return "Completed";
  }

  function formatTriggerPlain(raw) {
    const s = String(raw || "").toUpperCase();
    if (s === "SCHEDULED_NIGHTLY") return "Automatic";
    if (s === "MANUAL_USER") return "User check";
    return "Admin";
  }

  function toggleRowSelection(rowKey) {
    if (!rowKey) return;
    setSelectedRowKeys((prev) =>
      prev.includes(rowKey) ? prev.filter((k) => k !== rowKey) : [...prev, rowKey]
    );
  }

  // Derived metrics
  const totalCredentials = summary?.totalCredentials ?? 0;
  const compromisedTotal = summary?.compromisedCredentials ?? 0;
  const compromisedPct = totalCredentials > 0 ? Math.round((compromisedTotal / totalCredentials) * 100) : 0;
  const affectedUsers = summary?.affectedUsersCount ?? 0;
  const newCount = summary?.newCount ?? 0;
  const notifiedCount = summary?.notifiedCount ?? 0;
  const fixedCount = summary?.fixedCount ?? 0;
  const couldNotCheckCount = summary?.couldNotCheckCount ?? 0;
  const hasAnyScan = Boolean(summary?.lastScanAt) || recentEvents.length > 0;

  // Paging for Recent breach events
  const eventsTotalPages = Math.max(1, Math.ceil(recentEvents.length / EVENTS_PAGE_SIZE));
  const safeEventsPage = Math.min(eventsPage, eventsTotalPages);
  const pagedEvents = isPrinting
    ? recentEvents
    : recentEvents.slice(
        (safeEventsPage - 1) * EVENTS_PAGE_SIZE,
        safeEventsPage * EVENTS_PAGE_SIZE
      );
  const selectableRowKeysOnPage = useMemo(() => {
    const keys = [];
    for (let i = 0; i < pagedEvents.length; i++) {
      const ev = pagedEvents[i];
      const st = String(ev.status || "NEW").toUpperCase();
      if (ev.userId && st !== "FIXED" && !isEventRowAdmin(ev)) {
        keys.push(getEventRowKey(ev, i));
      }
    }
    return keys;
  }, [pagedEvents, currentUser]);
  const allPageNotifiableSelected =
    selectableRowKeysOnPage.length > 0 &&
    selectableRowKeysOnPage.every((k) => selectedRowKeys.includes(k));

  function toggleSelectAllOnPage() {
    if (allPageNotifiableSelected) {
      setSelectedRowKeys((prev) => prev.filter((k) => !selectableRowKeysOnPage.includes(k)));
    } else {
      setSelectedRowKeys((prev) => Array.from(new Set([...prev, ...selectableRowKeysOnPage])));
    }
  }

  return (
    <div className="sv-tab-pane sv-breach-admin-pane">
      {/* Executive Print-Only Header */}
      <div className="sv-breach-print-header">
        <div className="sv-breach-print-brand">
          <h1 className="sv-breach-print-title">
            Secure<span>Vault</span> SOC
          </h1>
          <div className="sv-breach-print-sub">Breach Monitoring & Password Hygiene Intelligence Report</div>
        </div>
        <div className="sv-breach-print-meta">
          <div className="sv-breach-print-badge">Status: {compromisedTotal > 0 ? "Action Required" : "All Clear"}</div>
          <div className="sv-breach-print-date">Generated: {new Date().toLocaleString()}</div>
        </div>
      </div>

      {/* 1. Header */}
      <div className="sv-pane-header">
        <div>
          <h2>Breach <span style={{ color: theme === "dark" ? "#A3D62E" : "#15803d" }}>Monitoring</span></h2>
        </div>

        <div className="sv-pane-actions">
          <button
            type="button"
            className="sv-secondary-btn sv-breach-export-btn"
            onClick={handleExportPdf}
            disabled={loading}
            title="Export Breach Monitoring report as PDF"
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "6px",
              padding: "7px 14px",
              fontSize: "13px",
              fontWeight: "600",
              borderRadius: "8px",
              background: theme === "dark" ? "#A3D62E" : "#15803d",
              color: theme === "dark" ? "#000000" : "#ffffff",
              border: "none",
              cursor: "pointer",
              transition: "all 0.15s ease"
            }}
          >
            <Download size={15} />
            <span>Export PDF</span>
          </button>
        </div>
      </div>

      {/* Error Message with Try Again Button */}
      {errorMsg && (
        <div className="sv-breach-error-banner sv-breach-error-action" role="alert">
          <div className="sv-breach-banner-msg">
            <AlertTriangle size={18} />
            <span>{errorMsg}</span>
          </div>
          <button type="button" className="sv-secondary-btn sv-try-again-btn" onClick={fetchAllBreachData}>
            Try again
          </button>
        </div>
      )}

      {/* Success Banner after notifying users or finishing scan */}
      {successBanner && (
        <div className="sv-breach-success-banner" role="status">
          <div className="sv-breach-banner-msg">
            <CheckCircle size={18} />
            <span>{successBanner}</span>
          </div>
          <button
            type="button"
            className="sv-breach-dismiss-btn"
            onClick={() => setSuccessBanner("")}
            aria-label="Close success message"
          >
            <X size={15} />
          </button>
        </div>
      )}

      {/* Loading Skeletons */}
      {loading && !summary ? (
        <div className="sv-breach-skeleton-wrap" aria-busy="true" aria-label="Loading Breach Monitoring">
          <div className="sv-skel sv-skel-banner" />
          <div className="sv-zoho-kpi-grid">
            {[1, 2, 3, 4].map((n) => (
              <div key={n} className="sv-skel sv-skel-card" />
            ))}
          </div>
          <div className="sv-skel sv-skel-panel" />
          <div className="sv-skel sv-skel-panel" />
        </div>
      ) : (
        <>
          {/* Optional service error notice if service was unreachable */}
          {(summary?.lastScanHadErrors || couldNotCheckCount > 0) && (
            <div className="sv-breach-service-warn" style={{ marginBottom: "18px" }}>
              The last scan could not reach the breach check service for some items. They will be checked again on the next run.
            </div>
          )}

          {/* 3. Two Summary Cards */}
          <div className="sv-zoho-kpi-grid sv-breach-kpi-2col">
            <div className={`sv-zoho-kpi-card ${compromisedTotal > 0 ? "sv-breach-kpi-danger" : ""}`}>
              <div className="sv-zkpi-info">
                <span className="sv-zkpi-label">Compromised credentials</span>
                <strong className="sv-zkpi-value">
                  {compromisedTotal}
                </strong>
                <span className={`sv-zkpi-subtext ${compromisedTotal === 0 ? "positive" : "danger"}`}>
                  {compromisedTotal === 0 ? "None compromised" : "Needs password change"}
                </span>
              </div>
              <div className={`sv-zkpi-icon-wrap ${compromisedTotal > 0 ? "danger" : "emerald"}`}>
                {compromisedTotal > 0 ? <ShieldAlert size={24} /> : <ShieldCheck size={24} />}
              </div>
            </div>

            <div className="sv-zoho-kpi-card">
              <div className="sv-zkpi-info">
                <span className="sv-zkpi-label">Users affected</span>
                <strong className="sv-zkpi-value">{affectedUsers}</strong>
                <span className="sv-zkpi-subtext">
                  {affectedUsers > 0
                    ? `${affectedUsers} ${affectedUsers === 1 ? "user has" : "users have"} breached items`
                    : "All user accounts safe"}
                </span>
              </div>
              <div className="sv-zkpi-icon-wrap purple">
                <Users size={24} />
              </div>
            </div>
          </div>

          {/* 4. Needs Attention Pills Only (Shown when compromised cases exist) */}
          {compromisedTotal > 0 && (
            <div className="sv-zoho-panel sv-needs-attention-box">
              <div className="sv-needs-att-head">
                <h3>Needs attention</h3>
              </div>

              <div className="sv-needs-att-counts">
                <div className="sv-needs-pill new" title="Admin has not notified the user yet">
                  <AlertTriangle size={16} />
                  <span>New:</span>
                  <strong>{newCount}</strong>
                </div>
                <div className="sv-needs-pill notified" title="Admin sent the breach message">
                  <Bell size={16} />
                  <span>Notified:</span>
                  <strong>{notifiedCount}</strong>
                </div>
                <div className="sv-needs-pill fixed" title="User changed password and re-check passed">
                  <CheckCircle size={16} />
                  <span>Fixed:</span>
                  <strong>{fixedCount}</strong>
                </div>
              </div>
            </div>
          )}

          {/* 5. Recent Breach Events Table (One row per breached credential, newest first, paged, checkboxes) */}
          <div className="sv-zoho-panel" style={{ marginBottom: "24px" }}>
            <div className="sv-zoho-panel-head sv-events-head">
              <div className="sv-zoho-panel-title">
                <ShieldAlert size={18} />
                <h3>Recent breach events</h3>
                <span className="sv-badge-count">{recentEvents.length}</span>
                {highlightedCaseId && onClearHighlight && (
                  <button
                    type="button"
                    className="sv-bell-mark-read"
                    onClick={onClearHighlight}
                    title="Clear row highlight"
                  >
                    Clear highlight
                  </button>
                )}
              </div>

              <div className="sv-events-bulk-actions">
                <button
                  type="button"
                  className={`sv-primary-btn sv-notify-batch-btn ${selectedRowKeys.length === 0 ? "is-empty" : ""}`}
                  onClick={openBatchNotifyDialog}
                  title={
                    selectedRowKeys.length === 0
                      ? "Select one or more rows to notify users"
                      : "Send breach notifications to selected users"
                  }
                >
                  <Send size={14} />
                  <span>
                    {selectedRowKeys.length > 0
                      ? `Notify selected users (${selectedRowKeys.length})`
                      : "Notify selected users"}
                  </span>
                </button>
              </div>
            </div>

            {recentEvents.length === 0 ? (
              <div className="sv-breach-empty-box">
                <CheckCircle size={28} color={theme === "dark" ? "#A3D62E" : "#16a34a"} />
                <p>No compromised credentials have been found. Everything looks safe.</p>
              </div>
            ) : (
              <>
                <div className="sv-table-container" style={{ boxShadow: "none", border: "none" }}>
                  <table className="sv-data-table sv-breach-events-table">
                    <thead>
                      <tr>
                        <th className="sv-breach-chk-th" style={{ width: "42px" }}>
                          <input
                            type="checkbox"
                            className="sv-breach-checkbox"
                            checked={allPageNotifiableSelected}
                            disabled={selectableRowKeysOnPage.length === 0}
                            onChange={toggleSelectAllOnPage}
                            aria-label="Select all users who can be notified on this page"
                          />
                        </th>
                        <th>User</th>
                        <th>Category</th>
                        <th>Name</th>
                        <th>URL</th>
                        <th>Type</th>
                        <th>Detected on</th>
                        <th>Status</th>
                        <th className="sv-breach-action-th" style={{ textAlign: "right" }}>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {pagedEvents.map((ev, idx) => {
                        const rowKey = getEventRowKey(ev, idx);
                        const checked = selectedRowKeys.includes(rowKey);
                        const statusKey = String(ev.status || "NEW").toUpperCase();
                        const isHighlighted = Boolean(highlightedCaseId && ev.caseId === highlightedCaseId);
                        const isRowAdmin = isEventRowAdmin(ev);
                        return (
                          <tr
                            key={rowKey}
                            ref={isHighlighted ? highlightedRowRef : null}
                            className={isHighlighted ? "sv-breach-row-highlighted" : ""}
                          >
                            <td className="sv-breach-chk-td">
                              <input
                                type="checkbox"
                                className="sv-breach-checkbox"
                                checked={Boolean(checked)}
                                disabled={isRowAdmin || statusKey === "FIXED" || !ev.userId}
                                onChange={() => toggleRowSelection(rowKey)}
                                aria-label={`Select ${ev.userName || "user"} (${ev.serviceName || "service"})`}
                                title={
                                  isRowAdmin
                                    ? "Admin account receives notifications automatically"
                                    : statusKey === "FIXED"
                                    ? "Already resolved"
                                    : "Select to notify user"
                                }
                              />
                            </td>
                            <td>
                              <div className="sv-breach-user-cell">
                                <strong>{ev.userName || ev.user}</strong>
                                {ev.userEmail && <span>{ev.userEmail}</span>}
                              </div>
                            </td>
                            <td>
                              <span className="sv-breach-category-pill">
                                <Tag size={12} />
                                <span>{ev.category || "Other Websites"}</span>
                              </span>
                            </td>
                            <td>
                              <strong className="sv-breach-service-name">{ev.serviceName || "Saved credential"}</strong>
                            </td>
                            <td>
                              {ev.websiteUrl ? (
                                <a
                                  href={ev.websiteUrl.startsWith("http") ? ev.websiteUrl : `https://${ev.websiteUrl}`}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="sv-breach-url-link"
                                  title={ev.websiteUrl}
                                >
                                  <span>{ev.websiteUrl}</span>
                                  <ExternalLink size={12} />
                                </a>
                              ) : (
                                <span className="sv-text-muted">—</span>
                              )}
                            </td>
                            <td>
                              <span className="sv-breach-type-pill">
                                {ev.breachType === "BREACHED_WEBSITE" ? (
                                  <Globe size={14} />
                                ) : ev.breachType === "BREACHED_EMAIL" ? (
                                  <Mail size={14} />
                                ) : (
                                  <KeyRound size={14} />
                                )}
                                <span>{ev.typeLabel}</span>
                              </span>
                            </td>
                            <td className="sv-text-muted">{formatLocalDateTime(ev.detectedAt)}</td>
                            <td>
                              <span
                                className={`sv-case-status-badge ${statusKey.toLowerCase()}`}
                                title={
                                  ev.notifiedAt
                                    ? `Notified on ${formatLocalDateTime(ev.notifiedAt)}${ev.notifiedBy ? ` by ${ev.notifiedBy}` : ""}`
                                    : ev.statusLabel
                                }
                              >
                                {statusKey === "FIXED" ? (
                                  <CheckCircle size={13} />
                                ) : statusKey === "NOTIFIED" ? (
                                  <Bell size={13} />
                                ) : (
                                  <AlertTriangle size={13} />
                                )}
                                <span>{ev.statusLabel || "New"}</span>
                              </span>
                            </td>
                            <td className="sv-breach-action-td" style={{ textAlign: "right" }}>
                              {statusKey === "FIXED" ? (
                                <span className="sv-fixed-done-lbl">Resolved</span>
                              ) : isRowAdmin ? (
                                <span className="sv-text-muted" style={{ fontSize: "14px", fontWeight: "600" }} title="Administrator receives notifications automatically">—</span>
                              ) : (
                                <button
                                  type="button"
                                  className="sv-action-btn sv-notify-row-btn"
                                  onClick={() => openSingleNotifyDialog(ev)}
                                >
                                  <Send size={13} />
                                  <span>{statusKey === "NOTIFIED" ? "Notify again" : "Notify user"}</span>
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {eventsTotalPages > 1 && (
                  <div className="sv-table-pagination">
                    <span className="sv-text-muted">
                      Page {safeEventsPage} of {eventsTotalPages}
                    </span>
                    <div className="sv-page-btns">
                      <button
                        type="button"
                        className="sv-secondary-btn sv-page-btn"
                        disabled={safeEventsPage <= 1}
                        onClick={() => setEventsPage((p) => Math.max(1, p - 1))}
                        aria-label="Previous events page"
                      >
                        <ChevronLeft size={15} />
                        <span>Previous</span>
                      </button>
                      <button
                        type="button"
                        className="sv-secondary-btn sv-page-btn"
                        disabled={safeEventsPage >= eventsTotalPages}
                        onClick={() => setEventsPage((p) => Math.min(eventsTotalPages, p + 1))}
                        aria-label="Next events page"
                      >
                        <span>Next</span>
                        <ChevronRight size={15} />
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </>
      )}

      {/* Confirm Notification Modal */}
      {notifyModal && (
        <div className="sv-modal-overlay" onClick={() => !notifying && setNotifyModal(null)}>
          <div className="sv-modal-card sv-notify-confirm-modal" onClick={(e) => e.stopPropagation()}>
            <div className="sv-modal-header">
              <h3>
                {notifyModal.targets.length === 1
                  ? `Notify ${notifyModal.targets[0].userName}`
                  : `Notify ${notifyModal.targets.length} selected users`}
              </h3>
              <button
                type="button"
                className="sv-modal-close"
                onClick={() => !notifying && setNotifyModal(null)}
                aria-label="Close confirmation dialog"
              >
                <X size={18} />
              </button>
            </div>

            <form className="sv-form" onSubmit={handleConfirmSendNotification}>
              <div className="sv-notify-targets-box">
                <span className="sv-notify-section-lbl">Recipients</span>
                <div className="sv-notify-recipients-chips">
                  {notifyModal.targets.map((t) => (
                    <span key={t.userId} className="sv-notify-recipient-chip">
                      <strong>{t.userName}</strong>
                      {t.userEmail ? ` (${t.userEmail})` : ""}
                    </span>
                  ))}
                </div>
              </div>

              <div className="sv-notify-preview-box">
                <span className="sv-notify-section-lbl">Message</span>
                {notifyModal.targets.map((t) => (
                  <p key={t.userId} className="sv-notify-preview-line">
                    {notifyModal.targets.length > 1 && <strong>{t.userName}: </strong>}
                    {formatExactMessageForServices(t.services)}
                  </p>
                ))}
              </div>

              {notifyError && (
                <div className="sv-breach-error-inline" role="alert">
                  <AlertTriangle size={15} />
                  <span>{notifyError}</span>
                </div>
              )}

              <div className="sv-modal-actions">
                <button
                  type="button"
                  className="sv-secondary-btn"
                  disabled={notifying}
                  onClick={() => setNotifyModal(null)}
                >
                  Cancel
                </button>
                <button type="submit" className="sv-primary-btn" disabled={notifying}>
                  <Send size={14} />
                  <span>{notifying ? "Sending..." : "Send notification"}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
