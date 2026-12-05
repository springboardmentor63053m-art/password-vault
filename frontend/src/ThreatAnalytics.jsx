import React, { useState, useEffect, useMemo, useCallback } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Network,
  TrendingUp,
  TrendingDown,
  RefreshCw,
  Activity,
  Layers,
  ArrowUpRight,
  BarChart3,
  Search,
  Filter,
  ShieldOff,
  Eye,
  Ban,
  CheckCircle2,
  X,
  ChevronLeft,
  ChevronRight,
  Clock,
  MapPin,
  Globe,
  User,
  AlertOctagon,
  HelpCircle,
  ArrowUpDown,
  Laptop,
  Compass,
  Cpu,
  Smartphone,
  Download
} from "lucide-react";

// Client-side cache for instant date-range switching and fast response
const threatDashboardCache = {};

// =========================================================================
// REUSABLE DONUT CHART COMPONENT
// =========================================================================
function SvDonutChart({ data, total, emptyLabel = "No threat activity", onSegmentClick }) {
  const [hoveredIdx, setHoveredIdx] = useState(null);
  const isDark = typeof document !== "undefined" && document.body.classList.contains("dark-mode");

  const size = 160;
  const strokeWidth = 24;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const center = size / 2;

  const validData = Array.isArray(data) ? data : [];
  const safeTotal = Number(total) || 0;

  // Compute SVG arc dash arrays and offsets
  const slices = useMemo(() => {
    if (!validData.length || safeTotal === 0) return [];
    let accumulated = 0;
    return validData.map((item, idx) => {
      const count = Number(item.count) || 0;
      const ratio = safeTotal > 0 ? count / safeTotal : 0;
      const dashLength = ratio * circumference;
      const dasharray = `${dashLength} ${circumference}`;
      const dashoffset = -accumulated * circumference;
      accumulated += ratio;
      return {
        ...item,
        idx,
        dasharray,
        dashoffset
      };
    });
  }, [validData, safeTotal, circumference]);

  const activeItem = hoveredIdx !== null && validData[hoveredIdx] ? validData[hoveredIdx] : null;

  return (
    <div className="sv-donut-layout">
      <div className="sv-donut-svg-wrap">
        {safeTotal === 0 ? (
          <svg className="sv-donut-svg" viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
            <circle
              cx={center}
              cy={center}
              r={radius}
              fill="none"
              stroke="var(--portal-card-border)"
              strokeWidth={strokeWidth}
              strokeDasharray="4 4"
            />
          </svg>
        ) : (
          <svg className="sv-donut-svg" viewBox={`0 0 ${size} ${size}`} role="img" aria-label="Distribution donut chart">
            {/* Background circle track */}
            <circle
              cx={center}
              cy={center}
              r={radius}
              fill="none"
              stroke="rgba(0, 0, 0, 0.04)"
              strokeWidth={strokeWidth}
            />
            {/* Slices */}
            {slices.map((slice) => {
              const isHovered = hoveredIdx === slice.idx;
              return (
                <circle
                  key={slice.name || slice.idx}
                  className="sv-donut-segment"
                  cx={center}
                  cy={center}
                  r={radius}
                  stroke={slice.color || "#64748b"}
                  strokeWidth={isHovered ? strokeWidth + 4 : strokeWidth}
                  strokeDasharray={slice.dasharray}
                  strokeDashoffset={slice.dashoffset}
                  onMouseEnter={() => setHoveredIdx(slice.idx)}
                  onMouseLeave={() => setHoveredIdx(null)}
                  onClick={() => onSegmentClick?.(slice)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      onSegmentClick?.(slice);
                    }
                  }}
                  aria-label={`${slice.name}: ${slice.count} threats (${slice.percentage}%)`}
                />
              );
            })}
          </svg>
        )}

        {/* Center Text */}
        <div className="sv-donut-center-info">
          {safeTotal === 0 ? (
            <>
              <span className="sv-donut-center-val" style={{ fontSize: "16px", color: "var(--portal-text-muted)" }}>0</span>
              <span className="sv-donut-center-sub">Threats</span>
            </>
          ) : activeItem ? (
            <>
              <span className="sv-donut-center-val" style={{ color: activeItem.color || "var(--portal-text)" }}>
                {activeItem.percentage}%
              </span>
              <span className="sv-donut-center-sub" title={activeItem.name}>
                {activeItem.name}
              </span>
            </>
          ) : (
            <>
              <span className="sv-donut-center-val">{safeTotal.toLocaleString()}</span>
              <span className="sv-donut-center-sub">Total</span>
            </>
          )}
        </div>
      </div>

      {/* Legend list */}
      {safeTotal === 0 ? (
        <div className="sv-device-empty">
          <ShieldCheck size={28} style={{ color: isDark ? "#A3D62E" : "#166534" }} />
          <strong>{emptyLabel}</strong>
          <span>No threat telemetry recorded in this period</span>
        </div>
      ) : (
        <div className="sv-donut-legend-list">
          {validData.map((item, idx) => {
            const isHovered = hoveredIdx === idx;
            return (
              <div
                key={item.name || idx}
                className={`sv-donut-legend-item ${isHovered ? "active" : ""}`}
                onMouseEnter={() => setHoveredIdx(idx)}
                onMouseLeave={() => setHoveredIdx(null)}
                onClick={() => onSegmentClick?.(item)}
                title={`Click to filter Security Monitoring for ${item.name} (${item.count} threats, ${item.percentage}%)`}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSegmentClick?.(item);
                  }
                }}
              >
                <div className="sv-donut-legend-left">
                  <span className="sv-donut-legend-dot" style={{ backgroundColor: item.color || "#64748b" }} />
                  <span>{item.name}</span>
                </div>
                <div className="sv-donut-legend-right">
                  <span className="sv-donut-legend-count">{Number(item.count || 0).toLocaleString()}</span>
                  <span className="sv-donut-legend-pct">{Number(item.percentage || 0).toFixed(1)}%</span>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

// =========================================================================
// LOCATION HORIZONTAL BAR CHART COMPONENT
// =========================================================================
function SvLocationBarChart({ data, total, onLocationClick }) {
  const [hoveredLoc, setHoveredLoc] = useState(null);
  const isDark = typeof document !== "undefined" && document.body.classList.contains("dark-mode");

  const validData = Array.isArray(data) ? data : [];
  const safeTotal = Number(total) || 0;

  if (safeTotal === 0 || !validData.length) {
    return (
      <div className="sv-device-empty">
        <ShieldCheck size={28} style={{ color: isDark ? "#A3D62E" : "#166534" }} />
        <strong>No Location Telemetry</strong>
        <span>No location-associated threats detected in this period</span>
      </div>
    );
  }

  return (
    <div className="sv-loc-chart-wrap">
      {validData.slice(0, 6).map((item, idx) => {
        const isUnknown = Boolean(item.isUnknown || (item.name && item.name.toLowerCase() === "unknown"));
        const count = Number(item.count || 0);
        const pct = Number(item.percentage || 0);
        const isHovered = hoveredLoc === item.name;

        return (
          <div
            key={item.name || idx}
            className={`sv-loc-bar-row ${isHovered ? "active" : ""}`}
            onMouseEnter={() => setHoveredLoc(item.name)}
            onMouseLeave={() => setHoveredLoc(null)}
            onClick={() => onLocationClick?.(item)}
            title={`Click to filter Security Monitoring for ${item.name} (${count} threats, ${pct.toFixed(1)}%)`}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                onLocationClick?.(item);
              }
            }}
          >
            <div className={`sv-loc-bar-label ${isUnknown ? "unknown" : ""}`}>
              {isUnknown ? (
                <HelpCircle size={13} style={{ color: "var(--portal-text-muted)", flexShrink: 0 }} />
              ) : (
                <MapPin size={13} style={{ color: isDark ? "#A3D62E" : "#166534", flexShrink: 0 }} />
              )}
              <span title={item.name}>{item.name}</span>
            </div>

            <div className="sv-loc-bar-track" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
              <div
                className={`sv-loc-bar-fill ${isUnknown ? "unknown" : ""}`}
                style={{ width: `${Math.min(Math.max(pct, 2), 100)}%` }}
              />
            </div>

            <div className="sv-loc-bar-metrics">
              <span className="sv-loc-bar-count">{count.toLocaleString()}</span>
              <span className="sv-loc-bar-pct">{pct.toFixed(1)}%</span>
            </div>
          </div>
        );
      })}
    </div>
  );
}

// =========================================================================
// HELPER: Resolve Simple Activity Description for Timeline
// =========================================================================
function getSimpleActivityDescription(event) {
  const title = (event.title || "").trim();
  const eventType = (event.eventType || "").toUpperCase();
  const rule = (event.ruleCode || "").toUpperCase();
  const details = (event.details || event.explanation || event.description || "").trim();

  // 1. New device detected
  if (
    eventType.includes("DEVICE") ||
    rule.includes("DEVICE") ||
    title.toLowerCase().includes("device")
  ) {
    return "New device detected";
  }

  // 2. Unusual location
  if (
    eventType.includes("LOCATION") ||
    rule.includes("LOCATION") ||
    title.toLowerCase().includes("location")
  ) {
    return "Unusual login location detected";
  }

  // 3. Logout
  if (
    eventType === "LOGOUT" ||
    title.toLowerCase() === "logged out" ||
    details.toLowerCase().includes("session ended")
  ) {
    return "Logged out";
  }

  // 4. Successful login
  if (
    eventType === "LOGIN_SUCCESS" ||
    title.toLowerCase().includes("successful login") ||
    title.toLowerCase().includes("logged in")
  ) {
    return "Logged in successfully";
  }

  // 5. Failed login
  if (
    eventType === "LOGIN_FAILURE" ||
    title.toLowerCase().includes("failed login")
  ) {
    if (details.toLowerCase().includes("account not found") || details.toLowerCase().includes("not found")) {
      return "Failed login – Account not found";
    }
    if (details.toLowerCase().includes("incorrect password") || details.toLowerCase().includes("invalid credentials") || details.toLowerCase().includes("invalid password")) {
      return "Failed login – Incorrect password";
    }
    if (details.toLowerCase().includes("locked") || details.toLowerCase().includes("lockout")) {
      return "Failed login – Account locked";
    }
    if (title.includes("–") || title.includes("-")) {
      return title;
    }
    return "Failed login";
  }

  // 6. Account locked
  if (
    title.toLowerCase().includes("locked") ||
    rule.includes("FAILED-LOGINS") ||
    eventType.includes("MULTIPLE_ATTEMPTS")
  ) {
    return "Account locked";
  }

  // 7. Access Denied
  if (
    eventType.includes("ACCESS") ||
    rule.includes("ACCESS") ||
    title.toLowerCase().includes("access")
  ) {
    return "Access denied";
  }

  return title || "Authentication event";
}

export default function ThreatAnalytics({ currentUser, showToast, onNavigateTab, theme }) {
  const isDark = theme === "dark" || (typeof document !== "undefined" && document.body.classList.contains("dark-mode"));
  const lowColor = isDark ? "#A3D62E" : "#0d9488";
  // Date Range state: "today", "7d", "30d", "90d" (Default is today)
  const [dateRange, setDateRange] = useState("today");
  const [backendData, setBackendData] = useState(() => threatDashboardCache["today"]?.data || null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState(null);

  // Interactive series visibility toggles
  const [visibleSeries, setVisibleSeries] = useState({
    critical: true,
    high: true,
    medium: true,
    low: true
  });

  // Hovered point for interactive tooltips
  const [hoveredPoint, setHoveredPoint] = useState(null);

  function getAuthHeaders(extra = {}) {
    const token = localStorage.getItem("sv_token");
    return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
  }

  // Fast fetch with Stale-While-Revalidate caching for instantaneous UI switching
  const fetchThreatDashboard = useCallback(
    async (range = dateRange, forceRefresh = false) => {
      if (!forceRefresh && threatDashboardCache[range]) {
        setBackendData(threatDashboardCache[range].data);
        setError(null);
      } else {
        setIsLoading(true);
      }

      try {
        const res = await fetch(`/api/system/threats?dateRange=${range}`, {
          headers: getAuthHeaders()
        });
        if (res.ok) {
          const data = await res.json();
          threatDashboardCache[range] = {
            data,
            timestamp: Date.now()
          };
          setBackendData(data);
          setError(null);
        } else {
          setError(`HTTP ${res.status}: Failed to fetch threat telemetry`);
        }
      } catch (err) {
        setError(err.message || "Failed to connect to backend service");
      } finally {
        setIsLoading(false);
      }
    },
    [dateRange]
  );

  useEffect(() => {
    fetchThreatDashboard(dateRange);
    const pollTimer = setInterval(() => {
      if (document.visibilityState !== "hidden") {
        fetchThreatDashboard(dateRange, false);
      }
    }, 10000);
    return () => clearInterval(pollTimer);
  }, [dateRange, fetchThreatDashboard]);

  // =========================================================================
  // 1. THE 4 THREAT ANALYTICS SUMMARY CARDS (Calculated directly from backend data)
  // =========================================================================
  const summaryCards = useMemo(() => {
    const rawSummary = backendData?.summaryCards || {};
    const totalThreats = backendData?.totalThreats ?? rawSummary.totalThreats ?? 0;
    const criticalThreats = backendData?.criticalThreats ?? rawSummary.criticalThreats ?? 0;
    const highRiskIps = backendData?.highRiskIps ?? rawSummary.highRiskIps ?? 0;

    const threatTrendObj = backendData?.threatTrend || rawSummary.threatTrend || {};
    const trendLabel =
      backendData?.threatTrendLabel ||
      threatTrendObj.label ||
      (threatTrendObj.hasPreviousData ? `${threatTrendObj.percentage}%` : "No previous data");
    const trendDirection = backendData?.threatTrendDirection || threatTrendObj.direction || "NEUTRAL";
    const previousPeriodThreats = backendData?.previousPeriodThreats ?? threatTrendObj.previousPeriodThreats ?? 0;

    return {
      totalThreats: Number(totalThreats || 0),
      criticalThreats: Number(criticalThreats || 0),
      highRiskIps: Number(highRiskIps || 0),
      trendLabel: trendLabel || "No previous data",
      trendDirection: trendDirection || "NEUTRAL",
      previousPeriodThreats: Number(previousPeriodThreats || 0)
    };
  }, [backendData]);

  // Dynamic comparison window text based on selected date filter
  const trendComparisonText = useMemo(() => {
    switch (dateRange) {
      case "today":
        return "vs equivalent time yesterday (00:00 to now)";
      case "7d":
        return "vs previous 7-day period";
      case "30d":
        return "vs previous 30-day period";
      case "90d":
        return "vs previous 90-day period";
      default:
        return "vs previous equivalent period";
    }
  }, [dateRange]);

  const { trendClass, trendValClass } = useMemo(() => {
    if (summaryCards.trendLabel === "No previous data") {
      return { trendClass: "trend-neutral", trendValClass: "is-neutral" };
    }
    if (summaryCards.trendDirection === "DOWN") {
      return { trendClass: "trend-down", trendValClass: "is-down" };
    }
    if (summaryCards.trendDirection === "UP") {
      return { trendClass: "trend-up", trendValClass: "is-up" };
    }
    return { trendClass: "trend-neutral", trendValClass: "is-neutral" };
  }, [summaryCards.trendLabel, summaryCards.trendDirection]);

  // =========================================================================
  // 2. THREAT TRENDS OVER TIME DATA & CHART GEOMETRY
  // =========================================================================
  const rawTrends = useMemo(() => {
    if (backendData?.threatTrends && Array.isArray(backendData.threatTrends)) {
      return backendData.threatTrends;
    }
    return [];
  }, [backendData]);

  // Totals per severity across the active date range (for legend badges)
  const severityTotals = useMemo(() => {
    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    let total = 0;

    for (const pt of rawTrends) {
      critical += Number(pt.critical || 0);
      high += Number(pt.high || 0);
      medium += Number(pt.medium || 0);
      low += Number(pt.low || 0);
      total += Number(pt.total || 0);
    }

    return { critical, high, medium, low, total };
  }, [rawTrends]);

  // Toggle series visibility
  const toggleSeries = (key) => {
    setVisibleSeries((prev) => ({
      ...prev,
      [key]: !prev[key]
    }));
  };

  // Dimensions
  const W = 920;
  const H = 340;
  const padL = 50;
  const padR = 25;
  const padT = 30;
  const padB = 45;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const baselineY = padT + plotH;

  // Maximum value for dynamic Y-axis scaling
  const yMax = useMemo(() => {
    const maxVal = Math.max(
      ...rawTrends.map((d) => Math.max(d.critical || 0, d.high || 0, d.medium || 0, d.low || 0)),
      3
    );
    return Math.max(Math.ceil(maxVal * 1.15), 4);
  }, [rawTrends]);

  // Y-axis integer ticks
  const yTicks = useMemo(() => {
    const ticks = [];
    const count = 4;
    for (let i = 0; i <= count; i++) {
      ticks.push(Math.round((yMax / count) * i));
    }
    return Array.from(new Set(ticks)).sort((a, b) => a - b);
  }, [yMax]);

  // Coordinates calculation for all points
  const chartPoints = useMemo(() => {
    const n = rawTrends.length;
    if (n === 0) return [];
    const stepX = n > 1 ? plotW / (n - 1) : plotW / 2;

    return rawTrends.map((item, idx) => {
      const x = padL + (n > 1 ? idx * stepX : plotW / 2);
      const critVal = Number(item.critical || 0);
      const highVal = Number(item.high || 0);
      const medVal = Number(item.medium || 0);
      const lowVal = Number(item.low || 0);

      const critY = baselineY - (critVal / yMax) * plotH;
      const highY = baselineY - (highVal / yMax) * plotH;
      const medY = baselineY - (medVal / yMax) * plotH;
      const lowY = baselineY - (lowVal / yMax) * plotH;

      return {
        ...item,
        index: idx,
        x,
        critY,
        highY,
        medY,
        lowY,
        critVal,
        highVal,
        medVal,
        lowVal,
        stepX
      };
    });
  }, [rawTrends, yMax, plotW, plotH, baselineY, padL]);

  // SVG Line & Area strings
  const criticalLine = useMemo(
    () => chartPoints.map((p) => `${p.x},${p.critY}`).join(" "),
    [chartPoints]
  );
  const criticalArea = useMemo(
    () =>
      chartPoints.length > 0
        ? `${chartPoints[0].x},${baselineY} ${criticalLine} ${chartPoints[chartPoints.length - 1].x},${baselineY}`
        : "",
    [chartPoints, criticalLine, baselineY]
  );

  const highLine = useMemo(
    () => chartPoints.map((p) => `${p.x},${p.highY}`).join(" "),
    [chartPoints]
  );
  const highArea = useMemo(
    () =>
      chartPoints.length > 0
        ? `${chartPoints[0].x},${baselineY} ${highLine} ${chartPoints[chartPoints.length - 1].x},${baselineY}`
        : "",
    [chartPoints, highLine, baselineY]
  );

  const mediumLine = useMemo(
    () => chartPoints.map((p) => `${p.x},${p.medY}`).join(" "),
    [chartPoints]
  );
  const mediumArea = useMemo(
    () =>
      chartPoints.length > 0
        ? `${chartPoints[0].x},${baselineY} ${mediumLine} ${chartPoints[chartPoints.length - 1].x},${baselineY}`
        : "",
    [chartPoints, mediumLine, baselineY]
  );

  const lowLine = useMemo(
    () => chartPoints.map((p) => `${p.x},${p.lowY}`).join(" "),
    [chartPoints]
  );
  const lowArea = useMemo(
    () =>
      chartPoints.length > 0
        ? `${chartPoints[0].x},${baselineY} ${lowLine} ${chartPoints[chartPoints.length - 1].x},${baselineY}`
        : "",
    [chartPoints, lowLine, baselineY]
  );

  // Label interval decimation for clean X-axis presentation
  const isLabelVisible = (idx, total) => {
    if (total <= 8) return true;
    if (total <= 14) return idx % 2 === 0 || idx === total - 1;
    if (total <= 30) return idx % 5 === 0 || idx === total - 1;
    return idx % 14 === 0 || idx === total - 1;
  };

  // Click handler to navigate to Security Monitoring
  const handlePointClick = (pt, severity = null) => {
    if (onNavigateTab) {
      onNavigateTab("security");
      showToast?.(
        `Navigating to Security Monitoring for ${pt.label || pt.date}${severity ? ` (${severity})` : ""}`,
        "info"
      );
    } else {
      showToast?.(`Selected ${pt.label || pt.date}: ${pt.total} detected threats`, "info");
    }
  };

  // =========================================================================
  // 3. THREAT TYPE DISTRIBUTION DATA & HOVER STATE
  // =========================================================================
  const threatTypeDistribution = useMemo(() => {
    if (backendData?.threatTypeDistribution && Array.isArray(backendData.threatTypeDistribution)) {
      return backendData.threatTypeDistribution;
    }
    return [];
  }, [backendData]);

  const [hoveredType, setHoveredType] = useState(null);

  const handleThreatTypeClick = (item) => {
    if (onNavigateTab) {
      onNavigateTab("security");
      showToast?.(
        `Filtering Security Monitoring for ${item.label} (${item.count} ${item.count === 1 ? "threat" : "threats"})`,
        "info"
      );
    } else {
      showToast?.(`Selected ${item.label}: ${item.count} threats (${item.percentage}%)`, "info");
    }
  };

  // =========================================================================
  // 4. DEVICE & LOCATION ANALYSIS DATA
  // =========================================================================
  const deviceAndLocationData = useMemo(() => {
    return (
      backendData?.deviceAndLocationAnalysis || {
        operatingSystems: [],
        osTotal: 0,
        browsers: [],
        browserTotal: 0,
        locations: [],
        locationTotal: 0,
        deviceFamiliarity: [],
        deviceFamiliarityTotal: 0,
        totalThreats: 0
      }
    );
  }, [backendData]);

  const handleDeviceAnalysisClick = (category, dimensionTitle) => {
    if (onNavigateTab) {
      onNavigateTab("security");
      showToast?.(
        `Filtering Security Monitoring for ${category.name} (${category.count} ${category.count === 1 ? "threat" : "threats"})`,
        "info"
      );
    } else {
      showToast?.(`Selected ${dimensionTitle}: ${category.name} (${category.count} threats, ${category.percentage}%)`, "info");
    }
  };

  // =========================================================================
  // 4. IP ADDRESS RISK ANALYSIS DATA & STATE
  // =========================================================================
  const rawIpRiskAnalysis = useMemo(() => {
    if (backendData?.ipRiskAnalysis && Array.isArray(backendData.ipRiskAnalysis)) {
      return backendData.ipRiskAnalysis;
    }
    return [];
  }, [backendData]);

  // Filtering, Searching, Sorting, and Pagination
  const [ipSearch, setIpSearch] = useState("");
  const [riskFilter, setRiskFilter] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [sortBy, setSortBy] = useState("threats_desc");
  const [ipPage, setIpPage] = useState(1);
  const [isPrinting, setIsPrinting] = useState(false);
  const ipPageSize = 5;

  // Slide-over Drawer State
  const [selectedIpRecord, setSelectedIpRecord] = useState(null);
  const [isDrawerOpen, setIsDrawerOpen] = useState(false);

  // Block / Unblock Modal State
  const [ipToBlock, setIpToBlock] = useState(null);
  const [blockReason, setBlockReason] = useState("Suspicious activity detected in Threat Analytics");
  const [isBlockingSubmitting, setIsBlockingSubmitting] = useState(false);

  const [ipToUnblock, setIpToUnblock] = useState(null);
  const [isUnblockingSubmitting, setIsUnblockingSubmitting] = useState(false);

  // Filtered & Sorted IP List
  const filteredIps = useMemo(() => {
    let list = [...rawIpRiskAnalysis];

    // Search query filter (matches IP address or location)
    if (ipSearch.trim()) {
      const q = ipSearch.trim().toLowerCase();
      list = list.filter(
        (item) =>
          item.ipAddress?.toLowerCase().includes(q) ||
          item.location?.toLowerCase().includes(q)
      );
    }

    // Risk level filter
    if (riskFilter !== "ALL") {
      list = list.filter((item) => item.riskLevel?.toUpperCase() === riskFilter);
    }

    // Status filter
    if (statusFilter !== "ALL") {
      if (statusFilter === "BLOCKED") {
        list = list.filter((item) => item.isBlocked || item.status === "BLOCKED");
      } else if (statusFilter === "NOT_BLOCKED" || statusFilter === "ACTIVE") {
        list = list.filter((item) => !item.isBlocked && item.status !== "BLOCKED");
      } else {
        list = list.filter((item) => item.status?.toUpperCase() === statusFilter);
      }
    }

    // Sorting
    list.sort((a, b) => {
      if (sortBy === "threats_desc") {
        return (Number(b.totalThreats) || 0) - (Number(a.totalThreats) || 0);
      }
      if (sortBy === "threats_asc") {
        return (Number(a.totalThreats) || 0) - (Number(b.totalThreats) || 0);
      }
      if (sortBy === "last_seen_desc") {
        return String(b.lastSeenRaw || "").localeCompare(String(a.lastSeenRaw || ""));
      }
      if (sortBy === "last_seen_asc") {
        return String(a.lastSeenRaw || "").localeCompare(String(b.lastSeenRaw || ""));
      }
      return 0;
    });

    return list;
  }, [rawIpRiskAnalysis, ipSearch, riskFilter, statusFilter, sortBy]);

  // Reset page when filters change
  useEffect(() => {
    setIpPage(1);
  }, [ipSearch, riskFilter, statusFilter, sortBy]);

  // Pagination calculation
  const totalIpPages = Math.max(1, Math.ceil(filteredIps.length / ipPageSize));
  const paginatedIps = useMemo(() => {
    if (isPrinting) {
      return filteredIps;
    }
    const start = (ipPage - 1) * ipPageSize;
    return filteredIps.slice(start, start + ipPageSize);
  }, [filteredIps, ipPage, ipPageSize, isPrinting]);

  // Drawer handlers
  const openIpDrawer = (record) => {
    setSelectedIpRecord(record);
    setIsDrawerOpen(true);
  };

  const closeIpDrawer = () => {
    setIsDrawerOpen(false);
    setSelectedIpRecord(null);
  };

  // Simplified, deduplicated activity timeline for IP Details Drawer (3 details only: Username, Description, Time)
  const simplifiedTimeline = useMemo(() => {
    if (!selectedIpRecord?.timeline || !Array.isArray(selectedIpRecord.timeline)) return [];

    const seenKeys = new Set();
    const deduped = [];

    for (const event of selectedIpRecord.timeline) {
      const username = event.account || event.user || event.targetUser || "Unknown User";
      const description = getSimpleActivityDescription(event);
      const time = event.timestamp || "";

      // Deduplicate entries that represent the same underlying event
      const dedupKey = `${description.toLowerCase()}|${username.toLowerCase()}|${time}`;
      if (seenKeys.has(dedupKey)) {
        continue;
      }
      seenKeys.add(dedupKey);

      deduped.push({
        id: event.id,
        username,
        description,
        time
      });
    }

    return deduped;
  }, [selectedIpRecord]);

  // Block Modal handlers
  const openBlockModal = (record) => {
    setIpToBlock(record);
    setBlockReason("Suspicious activity detected in Threat Analytics");
  };

  const closeBlockModal = () => {
    setIpToBlock(null);
    setBlockReason("");
  };

  const isLoopbackIp = (ip) => {
    if (!ip) return false;
    const clean = ip.trim().toLowerCase();
    return clean === "127.0.0.1" || clean === "::1" || clean === "localhost" || clean === "0:0:0:0:0:0:0:1";
  };

  const handleConfirmBlock = async () => {
    if (!ipToBlock?.ipAddress) return;
    const ip = ipToBlock.ipAddress;
    if (isLoopbackIp(ip)) {
      showToast?.("Cannot block loopback/localhost IP to protect system administrator access.", "error");
      return;
    }
    setIsBlockingSubmitting(true);
    try {
      const res = await fetch("/api/system/threats/ips/block", {
        method: "POST",
        headers: getAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          ipAddress: ip,
          reason: blockReason || "Suspicious activity detected in Threat Analytics"
        })
      });

      const data = await res.json().catch(() => ({}));

      if (res.ok && data.success) {
        showToast?.(`IP ${ip} has been successfully blocked. Incoming requests will be rejected (403 Forbidden).`, "success");
        closeBlockModal();
        if (selectedIpRecord && selectedIpRecord.ipAddress === ip) {
          setSelectedIpRecord((prev) => ({
            ...prev,
            status: "BLOCKED",
            isBlocked: true,
            blockReason: blockReason || "Suspicious activity detected in Threat Analytics"
          }));
        }
        delete threatDashboardCache[dateRange];
        fetchThreatDashboard(dateRange, true);
      } else {
        showToast?.(data.message || `Failed to block IP ${ip}`, "error");
      }
    } catch (err) {
      showToast?.(err.message || `Network error while blocking IP ${ip}`, "error");
    } finally {
      setIsBlockingSubmitting(false);
    }
  };

  // Unblock Modal handlers
  const openUnblockModal = (record) => {
    setIpToUnblock(record);
  };

  const closeUnblockModal = () => {
    setIpToUnblock(null);
  };

  const handleConfirmUnblock = async () => {
    if (!ipToUnblock?.ipAddress) return;
    const ip = ipToUnblock.ipAddress;
    setIsUnblockingSubmitting(true);
    try {
      const res = await fetch("/api/system/threats/ips/unblock", {
        method: "POST",
        headers: getAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ ipAddress: ip })
      });

      const data = await res.json().catch(() => ({}));

      if (res.ok && data.success) {
        showToast?.(`IP ${ip} has been unblocked. Traffic permissions restored.`, "success");
        closeUnblockModal();
        if (selectedIpRecord && selectedIpRecord.ipAddress === ip) {
          setSelectedIpRecord((prev) => ({
            ...prev,
            status: "ACTIVE",
            isBlocked: false,
            blockReason: null
          }));
        }
        delete threatDashboardCache[dateRange];
        fetchThreatDashboard(dateRange, true);
      } else {
        showToast?.(data.message || `Failed to unblock IP ${ip}`, "error");
      }
    } catch (err) {
      showToast?.(err.message || `Network error while unblocking IP ${ip}`, "error");
    } finally {
      setIsUnblockingSubmitting(false);
    }
  };

  // =========================================================================
  // EXPORT DASHBOARD DATA AS PDF (High-Fidelity Native Print to PDF)
  // =========================================================================
  const handleExportPdf = useCallback(() => {
    setIsPrinting(true);
    // Allow state update to render all IP records in the DOM before printing
    setTimeout(() => {
      window.print();
      // Fallback timeout to reset pagination if afterprint does not fire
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

  const rangeLabel =
    dateRange === "today"
      ? "Today"
      : dateRange === "7d"
      ? "Last 7 Days"
      : dateRange === "30d"
      ? "Last 30 Days"
      : "Last 90 Days";

  return (
    <div className="sv-tab-pane sv-threat-analytics-root">
      {/* =========================================================================
          PRINT-ONLY EXECUTIVE REPORT HEADER (Visible only during PDF Export / Print)
          ========================================================================= */}
      <div className="sv-threat-print-header">
        <div className="sv-threat-print-brand">
          <h1 className="sv-threat-print-title">
            Secure<span>Vault</span> SOC
          </h1>
          <div className="sv-threat-print-sub">Threat Analytics Intelligence & Telemetry Report</div>
        </div>
        <div className="sv-threat-print-meta">
          <div className="sv-threat-print-badge">Period: {rangeLabel}</div>
          <div className="sv-threat-print-date">Generated: {new Date().toLocaleString()}</div>
        </div>
      </div>
      {/* =========================================================================
          DASHBOARD HEADER: Title & Date Range Selector
          ========================================================================= */}
      <div className="sv-pane-header sv-threat-header-wrap">
        <div>
          <h2>
            Threat <span className="sv-text-green-highlight">Analytics</span>
          </h2>
        </div>

        <div className="sv-threat-header-controls">
          {/* Shared Date Range Selector: Today, Last 7 Days, Last 30 Days, Last 90 Days */}
          <div className="sv-date-range-pills" title="Filter security telemetry by date range">
            <span className="sv-date-range-label">Period:</span>
            {[
              { id: "today", label: "Today" },
              { id: "7d", label: "Last 7 Days" },
              { id: "30d", label: "Last 30 Days" },
              { id: "90d", label: "Last 90 Days" }
            ].map((p) => (
              <button
                key={p.id}
                className={`sv-date-pill-btn ${dateRange === p.id ? "active" : ""}`}
                onClick={() => setDateRange(p.id)}
              >
                {p.label}
              </button>
            ))}
          </div>

          {/* Export Report as PDF Button */}
          <button
            type="button"
            className="sv-threat-export-btn"
            onClick={handleExportPdf}
            title="Export Threat Analytics dashboard data as PDF"
          >
            <Download size={15} />
            <span>Export PDF</span>
          </button>
        </div>
      </div>

      {/* =========================================================================
          THREAT ANALYTICS SUMMARY CARDS (EXACTLY 4 CARDS)
          ========================================================================= */}
      <div className="sv-threat-cards-grid">
        {/* Card 1 – Total Threats */}
        <div className="sv-threat-kpi-card">
          <div className="sv-threat-kpi-header">
            <div className="sv-threat-kpi-icon-wrap teal">
              <ShieldAlert size={22} />
            </div>
            <span className="sv-threat-kpi-tag teal">DETECTED</span>
          </div>
          <div className="sv-threat-kpi-body">
            <span className="sv-threat-kpi-label">Total Threats</span>
            <strong className="sv-threat-kpi-val">
              {isLoading && !backendData ? (
                <span className="sv-sec-skeleton" />
              ) : (
                Number(summaryCards.totalThreats || 0).toLocaleString()
              )}
            </strong>
          </div>
        </div>

        {/* Card 2 – Critical Threats */}
        <div className="sv-threat-kpi-card">
          <div className="sv-threat-kpi-header">
            <div className="sv-threat-kpi-icon-wrap red">
              <AlertTriangle size={22} />
            </div>
            <span className="sv-threat-kpi-tag red">CRITICAL</span>
          </div>
          <div className="sv-threat-kpi-body">
            <span className="sv-threat-kpi-label">Critical Threats</span>
            <strong className="sv-threat-kpi-val red">
              {isLoading && !backendData ? (
                <span className="sv-sec-skeleton" />
              ) : (
                Number(summaryCards.criticalThreats || 0).toLocaleString()
              )}
            </strong>
          </div>
        </div>

        {/* Card 3 – High-Risk IPs */}
        <div className="sv-threat-kpi-card">
          <div className="sv-threat-kpi-header">
            <div className="sv-threat-kpi-icon-wrap orange">
              <Network size={22} />
            </div>
            <span className="sv-threat-kpi-tag orange">DISTINCT</span>
          </div>
          <div className="sv-threat-kpi-body">
            <span className="sv-threat-kpi-label">High-Risk IPs</span>
            <strong className="sv-threat-kpi-val orange">
              {isLoading && !backendData ? (
                <span className="sv-sec-skeleton" />
              ) : (
                Number(summaryCards.highRiskIps || 0).toLocaleString()
              )}
            </strong>
          </div>
        </div>

        {/* Card 4 – Threat Trend */}
        <div className="sv-threat-kpi-card">
          <div className="sv-threat-kpi-header">
            <div className={`sv-threat-kpi-icon-wrap ${trendClass}`}>
              {summaryCards.trendDirection === "DOWN" ? (
                <TrendingDown size={22} />
              ) : (
                <TrendingUp size={22} />
              )}
            </div>
            <span className={`sv-threat-kpi-tag ${trendClass}`}>
              {summaryCards.trendLabel === "No previous data"
                ? "BASELINE"
                : summaryCards.trendDirection === "DOWN"
                ? "DECREASE"
                : summaryCards.trendDirection === "UP"
                ? "INCREASE"
                : "STABLE"}
            </span>
          </div>
          <div className="sv-threat-kpi-body">
            <span className="sv-threat-kpi-label">Threat Trend</span>
            <strong className={`sv-threat-kpi-val trend-text ${trendValClass}`}>
              {isLoading && !backendData ? (
                <span className="sv-sec-skeleton" />
              ) : (
                <>
                  {summaryCards.trendLabel !== "No previous data" && summaryCards.trendDirection === "UP" && (
                    <TrendingUp size={22} />
                  )}
                  {summaryCards.trendLabel !== "No previous data" && summaryCards.trendDirection === "DOWN" && (
                    <TrendingDown size={22} />
                  )}
                  <span>{summaryCards.trendLabel}</span>
                </>
              )}
            </strong>
          </div>
        </div>
      </div>

      {/* =========================================================================
          THREAT TRENDS OVER TIME SECTION
          ========================================================================= */}
      <div className="sv-threat-trends-card">
        <div className="sv-threat-trends-top">
          <div className="sv-threat-trends-heading">
            <h3>
              <Activity size={18} style={{ color: isDark ? "#A3D62E" : "#16a34a" }} />
              Threat Trends Over Time
            </h3>
          </div>

          {/* Interactive Legend with Severity Counts & Toggle Capability */}
          <div className="sv-threat-trends-legend" role="group" aria-label="Chart severity series">
            <button
              type="button"
              className={`sv-threat-legend-btn ${!visibleSeries.critical ? "is-disabled" : ""}`}
              onClick={() => toggleSeries("critical")}
              title="Click to toggle Critical threats visibility"
            >
              <span className="sv-threat-legend-dot critical" />
              <span>Critical</span>
              <span className="sv-threat-legend-count">{severityTotals.critical}</span>
            </button>

            <button
              type="button"
              className={`sv-threat-legend-btn ${!visibleSeries.high ? "is-disabled" : ""}`}
              onClick={() => toggleSeries("high")}
              title="Click to toggle High threats visibility"
            >
              <span className="sv-threat-legend-dot high" />
              <span>High</span>
              <span className="sv-threat-legend-count">{severityTotals.high}</span>
            </button>

            <button
              type="button"
              className={`sv-threat-legend-btn ${!visibleSeries.medium ? "is-disabled" : ""}`}
              onClick={() => toggleSeries("medium")}
              title="Click to toggle Medium threats visibility"
            >
              <span className="sv-threat-legend-dot medium" />
              <span>Medium</span>
              <span className="sv-threat-legend-count">{severityTotals.medium}</span>
            </button>

            <button
              type="button"
              className={`sv-threat-legend-btn ${!visibleSeries.low ? "is-disabled" : ""}`}
              onClick={() => toggleSeries("low")}
              title="Click to toggle Low threats visibility"
            >
              <span className="sv-threat-legend-dot low" />
              <span>Low</span>
              <span className="sv-threat-legend-count">{severityTotals.low}</span>
            </button>
          </div>
        </div>

        {/* Loading State */}
        {isLoading && !backendData ? (
          <div className="sv-threat-chart-skeleton" />
        ) : error && (!rawTrends || rawTrends.length === 0) ? (
          /* Error State */
          <div className="sv-threat-empty-chart">
            <div className="sv-threat-empty-icon" style={{ background: "rgba(239, 68, 68, 0.15)", color: "#ef4444" }}>
              <AlertTriangle size={24} />
            </div>
            <h4>Unable to Load Threat Trends</h4>
            <p>{error}</p>
            <button className="sv-secondary-btn" onClick={() => fetchThreatDashboard(dateRange, true)}>
              <RefreshCw size={14} /> Retry
            </button>
          </div>
        ) : rawTrends.length === 0 || severityTotals.total === 0 ? (
          /* Empty State */
          <div className="sv-threat-empty-chart">
            <div className="sv-threat-empty-icon">
              <ShieldCheck size={28} />
            </div>
            <h4>No Security Threats Detected</h4>
            <p>
              All backend detection rules reported zero security anomalies across the selected{" "}
              {dateRange === "today" ? "day" : dateRange} timeframe.
            </p>
          </div>
        ) : (
          /* SVG Multi-Series Line & Area Chart */
          <div className="sv-threat-chart-wrap" onMouseLeave={() => setHoveredPoint(null)}>
            <svg
              viewBox={`0 0 ${W} ${H}`}
              className="sv-threat-svg-chart"
              role="img"
              aria-label="Threat Trends Over Time Line Chart"
            >
              <defs>
                <linearGradient id="svCritGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#ef4444" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#ef4444" stopOpacity="0.0" />
                </linearGradient>
                <linearGradient id="svHighGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#f97316" stopOpacity="0.25" />
                  <stop offset="100%" stopColor="#f97316" stopOpacity="0.0" />
                </linearGradient>
                <linearGradient id="svMedGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#f59e0b" stopOpacity="0.22" />
                  <stop offset="100%" stopColor="#f59e0b" stopOpacity="0.0" />
                </linearGradient>
                <linearGradient id="svLowGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={lowColor} stopOpacity="0.22" />
                  <stop offset="100%" stopColor={lowColor} stopOpacity="0.0" />
                </linearGradient>
              </defs>

              {/* Y-Axis Label */}
              <text
                x={padL - 10}
                y={padT - 12}
                textAnchor="start"
                className="sv-threat-chart-axis-label"
              >
                Threats
              </text>

              {/* Horizontal Gridlines & Integer Y-Axis Ticks */}
              {yTicks.map((tickVal, idx) => {
                const y = baselineY - (tickVal / yMax) * plotH;
                return (
                  <g key={`ytick-${idx}`}>
                    <line
                      x1={padL}
                      y1={y}
                      x2={W - padR}
                      y2={y}
                      className="sv-threat-chart-gridline"
                    />
                    <text
                      x={padL - 10}
                      y={y + 4}
                      textAnchor="end"
                      className="sv-threat-chart-y-text"
                    >
                      {tickVal}
                    </text>
                  </g>
                );
              })}

              {/* X-Axis Baseline */}
              <line
                x1={padL}
                y1={baselineY}
                x2={W - padR}
                y2={baselineY}
                stroke="var(--portal-border-subtle, rgba(255, 255, 255, 0.15))"
                strokeWidth="1.5"
              />

              {/* Low Severity Area & Line */}
              {visibleSeries.low && lowArea && (
                <polygon points={lowArea} fill="url(#svLowGrad)" pointerEvents="none" />
              )}
              {visibleSeries.low && lowLine && (
                <polyline
                  fill="none"
                  stroke={lowColor}
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  points={lowLine}
                  pointerEvents="none"
                />
              )}

              {/* Medium Severity Area & Line */}
              {visibleSeries.medium && mediumArea && (
                <polygon points={mediumArea} fill="url(#svMedGrad)" pointerEvents="none" />
              )}
              {visibleSeries.medium && mediumLine && (
                <polyline
                  fill="none"
                  stroke="#f59e0b"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  points={mediumLine}
                  pointerEvents="none"
                />
              )}

              {/* High Severity Area & Line */}
              {visibleSeries.high && highArea && (
                <polygon points={highArea} fill="url(#svHighGrad)" pointerEvents="none" />
              )}
              {visibleSeries.high && highLine && (
                <polyline
                  fill="none"
                  stroke="#f97316"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  points={highLine}
                  pointerEvents="none"
                />
              )}

              {/* Critical Severity Area & Line */}
              {visibleSeries.critical && criticalArea && (
                <polygon points={criticalArea} fill="url(#svCritGrad)" pointerEvents="none" />
              )}
              {visibleSeries.critical && criticalLine && (
                <polyline
                  fill="none"
                  stroke="#ef4444"
                  strokeWidth="2.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  points={criticalLine}
                  pointerEvents="none"
                />
              )}

              {/* Vertical Guideline on Hover */}
              {hoveredPoint && (
                <line
                  x1={hoveredPoint.x}
                  y1={padT}
                  x2={hoveredPoint.x}
                  y2={baselineY}
                  stroke={isDark ? "#A3D62E" : "#16a34a"}
                  strokeWidth="1.5"
                  strokeDasharray="4 4"
                  pointerEvents="none"
                />
              )}

              {/* Interactive Data Nodes & Hit Columns */}
              {chartPoints.map((pt) => {
                const isHovered = hoveredPoint?.index === pt.index;
                const colWidth = pt.stepX || 20;
                const colX = Math.max(padL, pt.x - colWidth / 2);
                const showXLabel = isLabelVisible(pt.index, chartPoints.length);

                return (
                  <g
                    key={`col-${pt.index}`}
                    style={{ cursor: "pointer" }}
                    onMouseEnter={() => setHoveredPoint(pt)}
                    onClick={() => handlePointClick(pt)}
                  >
                    {/* Invisible Hit Rect */}
                    <rect
                      x={colX}
                      y={padT}
                      width={colWidth}
                      height={plotH + padB}
                      fill="transparent"
                    />

                    {/* Low Node */}
                    {visibleSeries.low && (pt.lowVal > 0 || isHovered) && (
                      <circle
                        cx={pt.x}
                        cy={pt.lowY}
                        r={isHovered ? 5.5 : 3.5}
                        fill={lowColor}
                        stroke="#ffffff"
                        strokeWidth={1.5}
                        pointerEvents="none"
                      />
                    )}

                    {/* Medium Node */}
                    {visibleSeries.medium && (pt.medVal > 0 || isHovered) && (
                      <circle
                        cx={pt.x}
                        cy={pt.medY}
                        r={isHovered ? 5.5 : 3.5}
                        fill="#f59e0b"
                        stroke="#ffffff"
                        strokeWidth={1.5}
                        pointerEvents="none"
                      />
                    )}

                    {/* High Node */}
                    {visibleSeries.high && (pt.highVal > 0 || isHovered) && (
                      <circle
                        cx={pt.x}
                        cy={pt.highY}
                        r={isHovered ? 6 : 4}
                        fill="#f97316"
                        stroke="#ffffff"
                        strokeWidth={1.5}
                        pointerEvents="none"
                      />
                    )}

                    {/* Critical Node */}
                    {visibleSeries.critical && (pt.critVal > 0 || isHovered) && (
                      <circle
                        cx={pt.x}
                        cy={pt.critY}
                        r={isHovered ? 6.5 : 4.5}
                        fill="#ef4444"
                        stroke="#ffffff"
                        strokeWidth={2}
                        pointerEvents="none"
                      />
                    )}

                    {/* X-Axis Date Label */}
                    {showXLabel && (
                      <text
                        x={pt.x}
                        y={baselineY + 20}
                        textAnchor="middle"
                        className="sv-threat-chart-x-text"
                        pointerEvents="none"
                      >
                        {pt.date}
                      </text>
                    )}
                  </g>
                );
              })}

              {/* Floating Tooltip Card */}
              {hoveredPoint && (() => {
                const boxW = 210;
                const boxH = 135;
                const rawX = hoveredPoint.x - boxW / 2;
                const clampedX = Math.max(padL + 4, Math.min(W - padR - boxW - 4, rawX));
                const boxY = Math.max(padT - 6, Math.min(baselineY - boxH - 10, hoveredPoint.critY - boxH - 12));

                return (
                  <g pointerEvents="none">
                    {/* Tooltip Background Drop Shadow */}
                    <rect
                      x={clampedX + 2}
                      y={boxY + 2}
                      width={boxW}
                      height={boxH}
                      rx={8}
                      fill="rgba(0, 0, 0, 0.45)"
                    />
                    {/* Tooltip Box */}
                    <rect
                      x={clampedX}
                      y={boxY}
                      width={boxW}
                      height={boxH}
                      rx={8}
                      fill={isDark ? "#171717" : "#0b1329"}
                      stroke={isDark ? "#333333" : "#166534"}
                      strokeWidth="1.5"
                    />

                    {/* Tooltip Header: Date */}
                    <text
                      x={clampedX + 12}
                      y={boxY + 20}
                      fill="#ffffff"
                      fontSize="12.5"
                      fontWeight="700"
                    >
                      {hoveredPoint.label || hoveredPoint.date}
                    </text>
                    <line
                      x1={clampedX + 10}
                      y1={boxY + 28}
                      x2={clampedX + boxW - 10}
                      y2={boxY + 28}
                      stroke="rgba(255, 255, 255, 0.12)"
                    />

                    {/* Critical Row */}
                    <circle cx={clampedX + 18} cy={boxY + 44} r={4} fill="#ef4444" />
                    <text x={clampedX + 28} y={boxY + 48} fill="#94a3b8" fontSize="11" fontWeight="600">
                      Critical:
                    </text>
                    <text x={clampedX + boxW - 14} y={boxY + 48} textAnchor="end" fill="#ef4444" fontSize="12" fontWeight="700">
                      {hoveredPoint.critVal}
                    </text>

                    {/* High Row */}
                    <circle cx={clampedX + 18} cy={boxY + 62} r={4} fill="#f97316" />
                    <text x={clampedX + 28} y={boxY + 66} fill="#94a3b8" fontSize="11" fontWeight="600">
                      High:
                    </text>
                    <text x={clampedX + boxW - 14} y={boxY + 66} textAnchor="end" fill="#f97316" fontSize="12" fontWeight="700">
                      {hoveredPoint.highVal}
                    </text>

                    {/* Medium Row */}
                    <circle cx={clampedX + 18} cy={boxY + 80} r={4} fill="#f59e0b" />
                    <text x={clampedX + 28} y={boxY + 84} fill="#94a3b8" fontSize="11" fontWeight="600">
                      Medium:
                    </text>
                    <text x={clampedX + boxW - 14} y={boxY + 84} textAnchor="end" fill="#f59e0b" fontSize="12" fontWeight="700">
                      {hoveredPoint.medVal}
                    </text>

                    {/* Low Row */}
                    <circle cx={clampedX + 18} cy={boxY + 98} r={4} fill={lowColor} />
                    <text x={clampedX + 28} y={boxY + 102} fill="#94a3b8" fontSize="11" fontWeight="600">
                      Low:
                    </text>
                    <text x={clampedX + boxW - 14} y={boxY + 102} textAnchor="end" fill={lowColor} fontSize="12" fontWeight="700">
                      {hoveredPoint.lowVal}
                    </text>

                    {/* Footer Hint */}
                    <line
                      x1={clampedX + 10}
                      y1={boxY + 110}
                      x2={clampedX + boxW - 10}
                      y2={boxY + 110}
                      stroke="rgba(255, 255, 255, 0.10)"
                    />
                    <text
                      x={clampedX + boxW / 2}
                      y={boxY + 124}
                      textAnchor="middle"
                      fill={isDark ? "#A3D62E" : "#16a34a"}
                      fontSize="10"
                      fontWeight="600"
                    >
                      Click point to view Security Monitoring
                    </text>
                  </g>
                );
              })()}
            </svg>
          </div>
        )}
      </div>

      {/* =========================================================================
          THREAT TYPE DISTRIBUTION SECTION (HORIZONTAL BAR CHART)
          ========================================================================= */}
      <div className="sv-threat-dist-card">
        <div className="sv-threat-dist-top">
          <div className="sv-threat-dist-heading">
            <h3>
              <BarChart3 size={18} style={{ color: isDark ? "#A3D62E" : "#16a34a" }} />
              Threat Type Distribution
            </h3>
          </div>

          <div className="sv-threat-dist-meta-badge">
            <span>{threatTypeDistribution.length} Detected {threatTypeDistribution.length === 1 ? "Category" : "Categories"}</span>
          </div>
        </div>

        {/* Loading State */}
        {isLoading && !backendData ? (
          <div className="sv-threat-chart-skeleton" style={{ height: 180 }} />
        ) : error && threatTypeDistribution.length === 0 ? (
          /* Error State */
          <div className="sv-threat-empty-chart">
            <div className="sv-threat-empty-icon" style={{ background: "rgba(239, 68, 68, 0.15)", color: "#ef4444" }}>
              <AlertTriangle size={24} />
            </div>
            <h4>Unable to Load Threat Type Distribution</h4>
            <p>{error}</p>
            <button className="sv-secondary-btn" onClick={() => fetchThreatDashboard(dateRange, true)}>
              <RefreshCw size={14} /> Retry
            </button>
          </div>
        ) : summaryCards.totalThreats === 0 || threatTypeDistribution.length === 0 ? (
          /* Empty State */
          <div className="sv-threat-empty-chart">
            <div className="sv-threat-empty-icon">
              <ShieldCheck size={28} />
            </div>
            <h4>No Security Threats Detected</h4>
            <p>
              All backend detection rules reported zero security anomalies across the selected{" "}
              {dateRange === "today" ? "day" : dateRange} timeframe.
            </p>
          </div>
        ) : (
          /* Horizontal Bar Chart List */
          <div className="sv-threat-dist-list" role="list" aria-label="Threat categories distribution list">
            {threatTypeDistribution.map((item, idx) => {
              const isTop = item.isTop || idx === 0;
              const isHovered = hoveredType === item.type;
              const count = Number(item.count || 0);
              const pct = Number(item.percentage || 0);

              return (
                <div
                  key={item.type || idx}
                  className={`sv-threat-dist-row ${isTop ? "is-top" : ""} ${isHovered ? "is-hovered" : ""}`}
                  role="listitem"
                  tabIndex={0}
                  onClick={() => handleThreatTypeClick(item)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      handleThreatTypeClick(item);
                    }
                  }}
                  onMouseEnter={() => setHoveredType(item.type)}
                  onMouseLeave={() => setHoveredType(null)}
                  title={`Click to view ${item.label} in Security Monitoring (${count} threats, ${pct.toFixed(1)}%)`}
                  aria-label={`${item.label}: ${count} threats, ${pct.toFixed(1)} percent`}
                >
                  {/* Category Name & Optional TOP THREAT Pill */}
                  <div className="sv-threat-dist-label-col">
                    <div className="sv-threat-dist-name-wrap">
                      <span className="sv-threat-dist-name">{item.label}</span>
                      {isTop && (
                        <span className="sv-threat-dist-top-pill">
                          TOP THREAT
                        </span>
                      )}
                    </div>
                    <span className="sv-threat-dist-code">{item.type}</span>
                  </div>

                  {/* Horizontal Bar Track & Animated Fill */}
                  <div className="sv-threat-dist-bar-col">
                    <div
                      className="sv-threat-dist-track"
                      role="progressbar"
                      aria-valuenow={pct}
                      aria-valuemin={0}
                      aria-valuemax={100}
                    >
                      <div
                        className={`sv-threat-dist-fill ${isTop ? "fill-top" : ""}`}
                        style={{ width: `${Math.min(Math.max(pct, 1), 100)}%` }}
                      />
                    </div>
                  </div>

                  {/* Count & Percentage Metrics */}
                  <div className="sv-threat-dist-meta-col">
                    <span className="sv-threat-dist-count">
                      <strong>{count.toLocaleString()}</strong>
                      <span className="sv-threat-dist-unit">{count === 1 ? "threat" : "threats"}</span>
                    </span>
                    <span className={`sv-threat-dist-pct ${isTop ? "is-top" : ""}`}>
                      {pct.toFixed(1)}%
                    </span>
                    <ArrowUpRight size={14} className="sv-threat-dist-arrow" />
                  </div>
                </div>
              );
            })}

            <div className="sv-threat-dist-footer">
              <span>Tip: Click any category to drill down in Security Monitoring.</span>
              <span>Sorted by highest-occurring threat</span>
            </div>
          </div>
        )}
      </div>

      {/* =========================================================================
          4. DEVICE & LOCATION ANALYSIS SECTION
          ========================================================================= */}
      <div className="sv-device-location-section">
        {/* Section Header */}
        <div className="sv-device-section-header">
          <div className="sv-device-section-title-wrap">
            <h3>
              <Cpu size={20} style={{ color: isDark ? "#A3D62E" : "#166534" }} />
              Device &amp; Location Analysis
            </h3>
          </div>
          <div className="sv-ip-count-badge">
            <Compass size={14} />
            <span>
              {deviceAndLocationData.totalThreats || 0} {deviceAndLocationData.totalThreats === 1 ? "Threat Analyzed" : "Threats Analyzed"} • {deviceAndLocationData.uniqueDevicesCount || (deviceAndLocationData.totalThreats > 0 ? 1 : 0)} Unique {(deviceAndLocationData.uniqueDevicesCount || (deviceAndLocationData.totalThreats > 0 ? 1 : 0)) === 1 ? "Device" : "Devices"}
            </span>
          </div>
        </div>

        {/* 2x2 Grid of Component Cards */}
        <div className="sv-device-location-grid">
          {/* Card A: Operating System Distribution */}
          <div className="sv-card sv-device-card">
            <div className="sv-device-card-header">
              <div className="sv-device-card-title-group">
                <h4>
                  <Laptop size={17} style={{ color: isDark ? "#A3D62E" : "#0284c7" }} />
                  Operating System Distribution
                </h4>
              </div>
              <span className="sv-device-card-badge">
                {deviceAndLocationData.operatingSystems?.length || 0} OS Categories
              </span>
            </div>

            <SvDonutChart
              data={deviceAndLocationData.operatingSystems}
              total={deviceAndLocationData.osTotal}
              emptyLabel="No Operating System Telemetry"
              onSegmentClick={(item) => handleDeviceAnalysisClick(item, "Operating System")}
            />
          </div>

          {/* Card B: Browser Distribution */}
          <div className="sv-card sv-device-card">
            <div className="sv-device-card-header">
              <div className="sv-device-card-title-group">
                <h4>
                  <Globe size={17} style={{ color: isDark ? "#A3D62E" : "#166534" }} />
                  Browser Distribution
                </h4>
              </div>
              <span className="sv-device-card-badge">
                {deviceAndLocationData.browsers?.length || 0} Browsers
              </span>
            </div>

            <SvDonutChart
              data={deviceAndLocationData.browsers}
              total={deviceAndLocationData.browserTotal}
              emptyLabel="No Browser Telemetry"
              onSegmentClick={(item) => handleDeviceAnalysisClick(item, "Browser")}
            />
          </div>

          {/* Card C: Location Analysis */}
          <div className="sv-card sv-device-card">
            <div className="sv-device-card-header">
              <div className="sv-device-card-title-group">
                <h4>
                  <MapPin size={17} style={{ color: "#ea580c" }} />
                  Location Analysis
                </h4>
              </div>
              <span className="sv-device-card-badge">
                {deviceAndLocationData.locations?.length || 0} Locations
              </span>
            </div>

            <SvLocationBarChart
              data={deviceAndLocationData.locations}
              total={deviceAndLocationData.locationTotal}
              onLocationClick={(item) => handleDeviceAnalysisClick(item, "Location")}
            />
          </div>

          {/* Card D: Device Familiarity Analysis */}
          <div className="sv-card sv-device-card">
            <div className="sv-device-card-header">
              <div className="sv-device-card-title-group">
                <h4>
                  <ShieldCheck size={17} style={{ color: isDark ? "#A3D62E" : "#166534" }} />
                  Device Familiarity Analysis
                </h4>
              </div>
              <span className="sv-device-card-badge">
                {deviceAndLocationData.deviceFamiliarity?.length || 0} Status Types
              </span>
            </div>

            <SvDonutChart
              data={deviceAndLocationData.deviceFamiliarity}
              total={deviceAndLocationData.deviceFamiliarityTotal}
              emptyLabel="No Device Familiarity Telemetry"
              onSegmentClick={(item) => handleDeviceAnalysisClick(item, "Device Familiarity")}
            />
          </div>
        </div>
      </div>

      {/* =========================================================================
          5. IP ADDRESS RISK ANALYSIS SECTION
          ========================================================================= */}
      <div className="sv-card sv-ip-risk-card">
        {/* Header */}
        <div className="sv-ip-risk-header">
          <div className="sv-ip-risk-title-area">
            <h3>
              <Network size={20} style={{ color: isDark ? "#A3D62E" : "#166534" }} />
              IP Address Risk Analysis
            </h3>
          </div>
          <div className="sv-ip-count-badge">
            <ShieldAlert size={14} />
            <span>
              {filteredIps.length} {filteredIps.length === 1 ? "Suspicious IP" : "Suspicious IPs"}
            </span>
          </div>
        </div>

        {/* Filter Controls Bar */}
        <div className="sv-ip-controls-bar">
          <div className="sv-ip-search-wrap">
            <Search size={15} className="sv-ip-search-icon" />
            <input
              type="text"
              className="sv-ip-search-input"
              placeholder="Search IP address or location..."
              value={ipSearch}
              onChange={(e) => setIpSearch(e.target.value)}
              aria-label="Search IP addresses"
            />
            {ipSearch && (
              <button
                type="button"
                onClick={() => setIpSearch("")}
                style={{
                  position: "absolute",
                  right: "10px",
                  top: "50%",
                  transform: "translateY(-50%)",
                  background: "none",
                  border: "none",
                  cursor: "pointer",
                  color: "var(--portal-text-muted)"
                }}
                title="Clear search"
              >
                <X size={14} />
              </button>
            )}
          </div>

          <div className="sv-ip-filters-group">
            <div className="sv-ip-filter-item">
              <Filter size={13} />
              <label htmlFor="risk-level-select">Risk:</label>
              <select
                id="risk-level-select"
                className="sv-ip-select"
                value={riskFilter}
                onChange={(e) => setRiskFilter(e.target.value)}
                aria-label="Filter by Risk Level"
              >
                <option value="ALL">All Risk Levels</option>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>
            </div>

            <div className="sv-ip-filter-item">
              <label htmlFor="status-select">Status:</label>
              <select
                id="status-select"
                className="sv-ip-select"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                aria-label="Filter by Status"
              >
                <option value="ALL">All Statuses</option>
                <option value="NOT_BLOCKED">Not Blocked</option>
                <option value="BLOCKED">Blocked</option>
              </select>
            </div>

            <div className="sv-ip-filter-item">
              <ArrowUpDown size={13} />
              <label htmlFor="sort-select">Sort:</label>
              <select
                id="sort-select"
                className="sv-ip-select"
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value)}
                aria-label="Sort IP Table"
              >
                <option value="threats_desc">Threats (High to Low)</option>
                <option value="threats_asc">Threats (Low to High)</option>
                <option value="last_seen_desc">Last Seen (Newest First)</option>
                <option value="last_seen_asc">Last Seen (Oldest First)</option>
              </select>
            </div>
          </div>
        </div>

        {/* IP Risk Data Table */}
        <div className="sv-ip-table-container">
          <table className="sv-ip-table" aria-label="IP Address Risk Analysis Table">
            <thead>
              <tr>
                <th scope="col">IP Address</th>
                <th scope="col">Location</th>
                <th scope="col">Total Threats</th>
                <th scope="col">Failed Logins</th>
                <th scope="col">Accounts Targeted</th>
                <th scope="col">Last Seen</th>
                <th scope="col">Risk Level</th>
                <th scope="col">Status</th>
                <th scope="col" className="sv-ip-actions-th" style={{ textAlign: "right" }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {isLoading && rawIpRiskAnalysis.length === 0 ? (
                <tr>
                  <td colSpan={9} style={{ textAlign: "center", padding: "40px" }}>
                    <div style={{ display: "inline-flex", alignItems: "center", gap: "8px", color: "var(--portal-text-muted)" }}>
                      <RefreshCw size={16} className="sv-spin" /> Loading IP risk telemetry...
                    </div>
                  </td>
                </tr>
              ) : paginatedIps.length === 0 ? (
                <tr>
                  <td colSpan={9}>
                    <div className="sv-ip-empty">
                      <ShieldCheck size={36} style={{ color: isDark ? "#A3D62E" : "#166534", marginBottom: "6px" }} />
                      <strong>No suspicious IP addresses found</strong>
                      <span>
                        {ipSearch || riskFilter !== "ALL" || statusFilter !== "ALL"
                          ? "Try adjusting your search query or filter options."
                          : "No security threats or suspicious activity detected in the selected period."}
                      </span>
                    </div>
                  </td>
                </tr>
              ) : (
                paginatedIps.map((ipItem) => {
                  const riskUpper = String(ipItem.riskLevel || "LOW").toUpperCase();
                  const isBlocked = ipItem.isBlocked || ipItem.status === "BLOCKED";

                  return (
                    <tr key={ipItem.ipAddress}>
                      {/* IP Address */}
                      <td>
                        <div style={{ display: "inline-flex", flexDirection: "column", gap: "3px" }}>
                          <span
                            className="sv-ip-col-ip"
                            onClick={() => openIpDrawer(ipItem)}
                            title="Click to view details and timeline"
                            role="button"
                            tabIndex={0}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                openIpDrawer(ipItem);
                              }
                            }}
                          >
                            <Globe size={14} style={{ opacity: 0.7 }} />
                            {ipItem.ipAddress}
                          </span>
                          {ipItem.isLocalhost && (
                            <span className="sv-ip-type-pill localhost" title="Local loopback development interface">
                              Localhost / Development Traffic
                            </span>
                          )}
                          {ipItem.isPrivate && (
                            <span className="sv-ip-type-pill private" title="Private Intranet IP">
                              Private Network
                            </span>
                          )}
                        </div>
                      </td>

                      {/* Location */}
                      <td>
                        {ipItem.isLocationAvailable ? (
                          <span className="sv-ip-location-wrap" title={`Geolocation: ${ipItem.location}`}>
                            <MapPin size={13} style={{ color: isDark ? "#A3D62E" : "#166534" }} />
                            <span>{ipItem.location}</span>
                          </span>
                        ) : (
                          <span className="sv-ip-location-wrap unavailable" title="No reliable geolocation data available">
                            <HelpCircle size={13} />
                            <span>Location unavailable</span>
                          </span>
                        )}
                      </td>

                      {/* Total Threats */}
                      <td>
                        <span className={`sv-ip-metric-num ${Number(ipItem.totalThreats) >= 3 ? "highlight" : ""}`}>
                          {Number(ipItem.totalThreats || 0).toLocaleString()}
                        </span>
                      </td>

                      {/* Failed Logins */}
                      <td>
                        <span className="sv-ip-metric-num">
                          {Number(ipItem.failedLogins || 0).toLocaleString()}
                        </span>
                      </td>

                      {/* Accounts Targeted */}
                      <td>
                        <span className="sv-ip-metric-num" style={{ gap: "4px" }}>
                          <User size={12} style={{ opacity: 0.6 }} />
                          {Number(ipItem.accountsTargeted || 0).toLocaleString()}
                        </span>
                      </td>

                      {/* Last Seen */}
                      <td>
                        <span className="sv-ip-timestamp">
                          {ipItem.lastSeen || "Just now"}
                        </span>
                      </td>

                      {/* Risk Level */}
                      <td>
                        <span className={`sv-risk-pill ${riskUpper.toLowerCase()}`}>
                          {riskUpper === "CRITICAL" && <AlertTriangle size={11} />}
                          {riskUpper === "HIGH" && <AlertOctagon size={11} />}
                          {riskUpper === "MEDIUM" && <Activity size={11} />}
                          {riskUpper === "LOW" && <ShieldCheck size={11} />}
                          {riskUpper}
                        </span>
                      </td>

                      {/* Status */}
                      <td>
                        <span className={`sv-status-pill ${isBlocked ? "blocked" : "not-blocked"}`}>
                          {isBlocked ? <Ban size={11} /> : <CheckCircle2 size={11} />}
                          {isBlocked ? "Blocked" : "Not Blocked"}
                        </span>
                      </td>

                      {/* Action */}
                      <td className="sv-ip-actions-td" style={{ textAlign: "right" }}>
                        <div className="sv-ip-actions-cell" style={{ justifyContent: "flex-end" }}>
                          <button
                            type="button"
                            className="sv-btn-action-view"
                            onClick={() => openIpDrawer(ipItem)}
                            title="View security details and timeline"
                          >
                            <Eye size={12} />
                            <span>Details</span>
                          </button>

                          {ipItem.isLocalhost ? (
                            <button
                              type="button"
                              className="sv-btn-action-protected"
                              disabled
                              title="Loopback and localhost traffic cannot be blocked to prevent administrator self-lockout."
                            >
                              <ShieldCheck size={12} />
                              <span>Protected</span>
                            </button>
                          ) : isBlocked ? (
                            <button
                              type="button"
                              className="sv-btn-action-unblock"
                              onClick={() => openUnblockModal(ipItem)}
                              title="Unblock this IP address"
                            >
                              <ShieldCheck size={12} />
                              <span>Unblock</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="sv-btn-action-block"
                              onClick={() => openBlockModal(ipItem)}
                              title="Block this IP address (Enforces HTTP 403)"
                            >
                              <Ban size={12} />
                              <span>Block</span>
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination Controls */}
        {filteredIps.length > 0 && (
          <div className="sv-ip-pagination">
            <span>
              Showing {Math.min((ipPage - 1) * ipPageSize + 1, filteredIps.length)} to{" "}
              {Math.min(ipPage * ipPageSize, filteredIps.length)} of {filteredIps.length} IP records
            </span>

            <div className="sv-ip-pagination-controls">
              <button
                type="button"
                className="sv-ip-page-btn"
                onClick={() => setIpPage((p) => Math.max(1, p - 1))}
                disabled={ipPage <= 1}
                title="Previous page"
              >
                <ChevronLeft size={13} />
                <span>Prev</span>
              </button>

              {Array.from({ length: totalIpPages }).map((_, idx) => {
                const pageNum = idx + 1;
                return (
                  <button
                    key={pageNum}
                    type="button"
                    className={`sv-ip-page-btn ${ipPage === pageNum ? "active" : ""}`}
                    onClick={() => setIpPage(pageNum)}
                  >
                    {pageNum}
                  </button>
                );
              })}

              <button
                type="button"
                className="sv-ip-page-btn"
                onClick={() => setIpPage((p) => Math.min(totalIpPages, p + 1))}
                disabled={ipPage >= totalIpPages}
                title="Next page"
              >
                <span>Next</span>
                <ChevronRight size={13} />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* =========================================================================
          SLIDE-OVER RIGHT DRAWER: IP DETAILS & TIMELINE
          ========================================================================= */}
      {isDrawerOpen && selectedIpRecord && (
        <div className="sv-drawer-backdrop" onClick={closeIpDrawer} role="presentation">
          <div
            className="sv-drawer"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-modal="true"
            aria-label={`IP Details for ${selectedIpRecord.ipAddress}`}
          >
            {/* Drawer Header */}
            <div className="sv-drawer-header">
              <div className="sv-drawer-title-area">
                <div className="sv-drawer-ip-heading">
                  <Globe size={18} style={{ color: isDark ? "#A3D62E" : "#166534" }} />
                  <span className="sv-drawer-ip-text">{selectedIpRecord.ipAddress}</span>
                </div>
                <div className="sv-drawer-badges">
                  <span className={`sv-ip-type-pill ${(selectedIpRecord.ipType || "public").toLowerCase()}`}>
                    {selectedIpRecord.isLocalhost
                      ? "Localhost / Development"
                      : selectedIpRecord.isPrivate
                      ? "Private Network"
                      : "Public"}
                  </span>
                  <span className={`sv-risk-pill ${String(selectedIpRecord.riskLevel || "LOW").toLowerCase()}`}>
                    {String(selectedIpRecord.riskLevel || "LOW").toUpperCase()} RISK
                  </span>
                  <span className={`sv-status-pill ${selectedIpRecord.isBlocked ? "blocked" : "not-blocked"}`}>
                    {selectedIpRecord.isBlocked ? "BLOCKED" : "NOT BLOCKED"}
                  </span>
                </div>
              </div>
              <button
                type="button"
                className="sv-drawer-close-btn"
                onClick={closeIpDrawer}
                title="Close drawer"
                aria-label="Close drawer"
              >
                <X size={16} />
              </button>
            </div>

            {/* Drawer Body */}
            <div className="sv-drawer-body">
              {/* Summary Section (Clean 8-metric grid) */}
              <div className="sv-drawer-summary-section">
                <h4 className="sv-drawer-section-title">
                  <ShieldCheck size={15} /> IP Summary
                </h4>
                <div className="sv-drawer-summary-grid">
                  <div className="sv-drawer-summary-card">
                    <span className="sv-drawer-summary-label">IP Address</span>
                    <span className="sv-drawer-summary-val mono">{selectedIpRecord.ipAddress}</span>
                  </div>

                  <div className="sv-drawer-summary-card">
                    <span className="sv-drawer-summary-label">IP Type</span>
                    <span className="sv-drawer-summary-val">
                      {selectedIpRecord.isLocalhost
                        ? "Localhost / Development"
                        : selectedIpRecord.isPrivate
                        ? "Private Network"
                        : "Public"}
                    </span>
                  </div>

                  <div className="sv-drawer-summary-card">
                    <span className="sv-drawer-summary-label">Risk Level</span>
                    <span className={`sv-drawer-summary-val risk ${String(selectedIpRecord.riskLevel || "LOW").toLowerCase()}`}>
                      {String(selectedIpRecord.riskLevel || "LOW").toUpperCase()}
                    </span>
                  </div>

                  <div className="sv-drawer-summary-card">
                    <span className="sv-drawer-summary-label">Enforcement Status</span>
                    <span className="sv-drawer-summary-val">
                      {selectedIpRecord.isBlocked
                        ? "Blocked"
                        : selectedIpRecord.isLocalhost
                        ? "Loopback Protected"
                        : "Not Blocked"}
                    </span>
                  </div>

                  <div className="sv-drawer-summary-card">
                    <span className="sv-drawer-summary-label">Accounts Targeted</span>
                    <span className="sv-drawer-summary-val">{selectedIpRecord.accountsTargeted || 0}</span>
                  </div>

                  <div className="sv-drawer-summary-card">
                    <span className="sv-drawer-summary-label">Failed Login Attempts</span>
                    <span className="sv-drawer-summary-val">{selectedIpRecord.failedLogins || 0}</span>
                  </div>

                  <div className="sv-drawer-summary-card">
                    <span className="sv-drawer-summary-label">Confirmed Unique Threats</span>
                    <span className={`sv-drawer-summary-val ${Number(selectedIpRecord.totalThreats) > 0 ? "highlight-danger" : ""}`}>
                      {selectedIpRecord.totalThreats || 0}
                    </span>
                  </div>

                  <div className="sv-drawer-summary-card">
                    <span className="sv-drawer-summary-label">Location</span>
                    <span className="sv-drawer-summary-val">
                      {selectedIpRecord.isLocationAvailable && selectedIpRecord.location && selectedIpRecord.location !== "Location unavailable" && selectedIpRecord.location !== "Unavailable" ? (
                        <span style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}>
                          <MapPin size={12} style={{ color: isDark ? "#A3D62E" : "#166534" }} />
                          {selectedIpRecord.location}
                        </span>
                      ) : (
                        <span style={{ color: "var(--portal-text-muted)", fontStyle: "italic" }}>
                          Unavailable
                        </span>
                      )}
                    </span>
                  </div>
                </div>
              </div>

              {/* Activity Timeline Section - Drastically Simplified */}
              <div className="sv-drawer-timeline-section">
                <div className="sv-drawer-timeline-header">
                  <h4 className="sv-drawer-section-title" style={{ margin: 0 }}>
                    <Clock size={15} /> Activity Timeline
                  </h4>
                  <span className="sv-timeline-count-badge">
                    {simplifiedTimeline.length} {simplifiedTimeline.length === 1 ? "activity" : "activities"}
                  </span>
                </div>

                {simplifiedTimeline.length > 0 ? (
                  <div className="sv-compact-timeline">
                    {simplifiedTimeline.map((item, idx) => (
                      <div key={item.id || idx} className="sv-compact-timeline-item">
                        <div className="sv-compact-timeline-user">{item.username}</div>
                        <div className="sv-compact-timeline-desc">{item.description}</div>
                        <div className="sv-compact-timeline-time">{item.time}</div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="sv-clean-timeline-empty">
                    <ShieldCheck size={24} style={{ color: isDark ? "#A3D62E" : "#166534", marginBottom: "6px" }} />
                    <span>No recorded activity in this period.</span>
                  </div>
                )}
              </div>
            </div>

            {/* Drawer Footer Actions */}
            <div className="sv-drawer-footer">
              <button
                type="button"
                className="sv-secondary-btn"
                onClick={closeIpDrawer}
              >
                Close
              </button>

              {selectedIpRecord.isLocalhost ? (
                <button
                  type="button"
                  className="sv-btn-action-protected"
                  disabled
                  title="Loopback addresses cannot be blocked to prevent administrator lockout."
                  style={{ padding: "8px 16px", fontSize: "13px" }}
                >
                  <ShieldCheck size={14} />
                  <span>Loopback Protected</span>
                </button>
              ) : selectedIpRecord.isBlocked ? (
                <button
                  type="button"
                  className="sv-btn-action-unblock"
                  style={{ padding: "8px 16px", fontSize: "13px" }}
                  onClick={() => openUnblockModal(selectedIpRecord)}
                >
                  <ShieldCheck size={14} />
                  <span>Unblock IP Address</span>
                </button>
              ) : (
                <button
                  type="button"
                  className="sv-btn-action-block"
                  style={{ padding: "8px 16px", fontSize: "13px" }}
                  onClick={() => openBlockModal(selectedIpRecord)}
                >
                  <Ban size={14} />
                  <span>Block IP Address</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* =========================================================================
          BLOCK IP CONFIRMATION MODAL
          ========================================================================= */}
      {ipToBlock && (
        <div className="sv-ip-modal-overlay" onClick={closeBlockModal} role="presentation">
          <div
            className="sv-ip-modal-box"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-modal="true"
            aria-label="Confirm Block IP Address"
          >
            <div className="sv-ip-modal-header">
              <h4>
                <Ban size={18} style={{ color: "#dc2626" }} />
                Confirm IP Address Block
              </h4>
              <button
                type="button"
                className="sv-drawer-close-btn"
                onClick={closeBlockModal}
                title="Cancel"
              >
                <X size={15} />
              </button>
            </div>

            <div className="sv-ip-modal-body">
              <p>
                Are you sure you want to block IP address:{" "}
                <span className="sv-ip-modal-ip-badge">{ipToBlock.ipAddress}</span>?
              </p>

              {isLoopbackIp(ipToBlock.ipAddress) ? (
                <div className="sv-ip-modal-warning">
                  <AlertTriangle size={18} style={{ flexShrink: 0 }} />
                  <div>
                    <strong>Action Forbidden:</strong> Loopback / localhost IP addresses cannot be blocked to prevent administrator self-lockout.
                  </div>
                </div>
              ) : (
                <>
                  <div className="sv-ip-modal-warning">
                    <ShieldOff size={18} style={{ flexShrink: 0 }} />
                    <div>
                      <strong>Enforcement Notice:</strong> Once blocked, all incoming API requests and login attempts originating from this IP address will be instantly rejected with <strong>HTTP 403 Forbidden</strong>.
                    </div>
                  </div>

                  <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                    <label htmlFor="block-reason-input" style={{ fontSize: "12.5px", fontWeight: "600", color: "var(--portal-text)" }}>
                      Reason for Blocking:
                    </label>
                    <input
                      id="block-reason-input"
                      type="text"
                      className="sv-ip-search-input"
                      style={{ paddingLeft: "12px" }}
                      value={blockReason}
                      onChange={(e) => setBlockReason(e.target.value)}
                      placeholder="e.g. Multiple failed logins / brute-force attempt"
                    />
                  </div>
                </>
              )}
            </div>

            <div className="sv-ip-modal-footer">
              <button
                type="button"
                className="sv-secondary-btn"
                onClick={closeBlockModal}
                disabled={isBlockingSubmitting}
              >
                Cancel
              </button>
              <button
                type="button"
                className="sv-btn-action-block"
                style={{ padding: "7px 16px", fontSize: "13px" }}
                onClick={handleConfirmBlock}
                disabled={isBlockingSubmitting || isLoopbackIp(ipToBlock.ipAddress)}
              >
                {isBlockingSubmitting ? (
                  <>
                    <RefreshCw size={13} className="sv-spin" /> Blocking...
                  </>
                ) : (
                  <>
                    <Ban size={13} /> Confirm Block
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* =========================================================================
          UNBLOCK IP CONFIRMATION MODAL
          ========================================================================= */}
      {ipToUnblock && (
        <div className="sv-ip-modal-overlay" onClick={closeUnblockModal} role="presentation">
          <div
            className="sv-ip-modal-box"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-modal="true"
            aria-label="Confirm Unblock IP Address"
          >
            <div className="sv-ip-modal-header">
              <h4>
                <ShieldCheck size={18} style={{ color: isDark ? "#A3D62E" : "#166534" }} />
                Confirm IP Address Unblock
              </h4>
              <button
                type="button"
                className="sv-drawer-close-btn"
                onClick={closeUnblockModal}
                title="Cancel"
              >
                <X size={15} />
              </button>
            </div>

            <div className="sv-ip-modal-body">
              <p>
                Are you sure you want to unblock IP address:{" "}
                <span className="sv-ip-modal-ip-badge">{ipToUnblock.ipAddress}</span>?
              </p>
              <p style={{ fontSize: "13px", color: "var(--portal-text-muted)", margin: 0 }}>
                Unblocking will immediately lift all HTTP 403 restrictions and allow normal traffic from this IP address to reach SecureVault services.
              </p>
            </div>

            <div className="sv-ip-modal-footer">
              <button
                type="button"
                className="sv-secondary-btn"
                onClick={closeUnblockModal}
                disabled={isUnblockingSubmitting}
              >
                Cancel
              </button>
              <button
                type="button"
                className="sv-btn-action-unblock"
                style={{ padding: "7px 16px", fontSize: "13px" }}
                onClick={handleConfirmUnblock}
                disabled={isUnblockingSubmitting}
              >
                {isUnblockingSubmitting ? (
                  <>
                    <RefreshCw size={13} className="sv-spin" /> Unblocking...
                  </>
                ) : (
                  <>
                    <ShieldCheck size={13} /> Confirm Unblock
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
