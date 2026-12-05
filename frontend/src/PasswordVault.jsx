import React, { useState, useEffect, useMemo, useRef } from "react";
import {
  Key,
  Lock,
  Eye,
  EyeOff,
  Copy,
  Check,
  Plus,
  Trash2,
  Star,
  RefreshCw,
  Search,
  X,
  Globe,
  Tag as TagIcon,
  Folder,
  FileText,
  ExternalLink,
  ShieldCheck,
  Share2,
  Mail,
  CreditCard,
  Layers,
  Sparkles,
  ShoppingBag,
  Film,
  List,
  LayoutGrid,
  ArrowDownAZ,
  Filter,
  RotateCcw,
  ChevronDown,
  ChevronRight,
  ChevronLeft,
  FolderMinus,
  Pencil,
  Upload,
  UserCheck,
  UserPlus,
  Users,
  ShieldAlert,
  AlertTriangle,
  AlertCircle,
  Info,
  Clock,
  MoreHorizontal,
  Ban,
  Calendar,
  SlidersHorizontal,
  CheckCircle
} from "lucide-react";
import AddCredentialModal from "./components/AddCredentialModal";

// Zoho Vault Categories with icons
const CATEGORY_ITEMS = [
  { name: "Social Media", icon: Share2 },
  { name: "Email", icon: Mail },
  { name: "Banking & Finance", icon: CreditCard },
  { name: "Shopping & E-commerce", icon: ShoppingBag },
  { name: "Entertainment", icon: Film },
  { name: "Other Websites", icon: Globe }
];

// Helper to evaluate password entropy
function evaluateStrength(pwd) {
  if (!pwd) return { label: "Empty", color: "#64748b" };
  let score = 0;
  if (pwd.length >= 8) score++;
  if (pwd.length >= 12) score++;
  if (/[A-Z]/.test(pwd)) score++;
  if (/[a-z]/.test(pwd)) score++;
  if (/[0-9]/.test(pwd)) score++;
  if (/[^A-Za-z0-9]/.test(pwd)) score++;

  if (score <= 2) return { label: "Weak", color: "#ef4444" };
  if (score <= 4) return { label: "Medium", color: "#f59e0b" };
  return { label: "Strong", color: "var(--portal-accent, #10b981)" };
}

function formatShortDate(value) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

function formatDateTime(value) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit"
  });
}

function formatDurationLabel(durationType) {
  switch (durationType) {
    case "1_HOUR":
      return "1 Hour";
    case "24_HOURS":
      return "24 Hours";
    case "7_DAYS":
      return "7 Days";
    case "30_DAYS":
      return "30 Days";
    case "UNTIL_REVOKED":
    default:
      return "Until Manually Revoked";
  }
}

export default function PasswordVault({
  currentUser,
  onShowToast,
  activeCategory = "",
  onSelectCategory,
  onItemsChange,
  onFoldersChange,
  vaultNavRequest = null,
  secondarySidebarOpen = true,
  onToggleSecondarySidebar,
  onRefreshTelemetry,
  theme,
  isVaultLocked = false
}) {
  // Navigation: "ALL" | "FAVORITES" | "FOLDERS" | "SHARED_WITH_ME" | "SHARED_BY_ME" | "TRASH"
  const [secondaryNav, setSecondaryNav] = useState("ALL");
  const [sharedVaultExpanded, setSharedVaultExpanded] = useState(true);

  const [items, setItems] = useState([]);
  const [folders, setFolders] = useState([]);
  const [selectedFolderFilter, setSelectedFolderFilter] = useState(null);
  const [sharedWithMe, setSharedWithMe] = useState([]);
  const [sharedByMe, setSharedByMe] = useState([]);
  const [loading, setLoading] = useState(true);

  // Toolbar & Filtering
  const [selectedFilter, setSelectedFilter] = useState(activeCategory || "");
  const [isFilterDropdownOpen, setIsFilterDropdownOpen] = useState(false);
  const [isCategorySubmenuOpen, setIsCategorySubmenuOpen] = useState(false);
  const [isTagSubmenuOpen, setIsTagSubmenuOpen] = useState(false);
  const filterDropdownRef = useRef(null);

  // Search
  const [isSearchOpen, setIsSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const searchInputRef = useRef(null);

  // Pagination & Sorting
  const [pageSize, setPageSize] = useState(10);
  const [currentPage, setCurrentPage] = useState(1);
  const [sortBy, setSortBy] = useState("A-Z");
  const [viewMode, setViewMode] = useState("list");

  // Selection
  const [selectedRowIds, setSelectedRowIds] = useState(new Set());

  // Password Security & On-Demand Retrieval
  const [revealedIds, setRevealedIds] = useState({});
  const [decryptedPasswords, setDecryptedPasswords] = useState({});
  const [copiedField, setCopiedField] = useState("");

  // Modals
  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [editingItem, setEditingItem] = useState(null);
  const [detailsItem, setDetailsItem] = useState(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [detailsRevealPwd, setDetailsRevealPwd] = useState(false);

  // Breach Monitoring State (passive summary only)
  const [breachSummary, setBreachSummary] = useState(null);
  const [breachBannerDismissed, setBreachBannerDismissed] = useState(false);

  const [isNewFolderModalOpen, setIsNewFolderModalOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState("");
  const [shareModalItem, setShareModalItem] = useState(null);
  const [shareRecipient, setShareRecipient] = useState("");
  const [shareCanView, setShareCanView] = useState(true);
  const [shareCanCopy, setShareCanCopy] = useState(false);
  const [shareCanEdit, setShareCanEdit] = useState(false);
  const [shareDuration, setShareDuration] = useState("1_DAY");
  const [shareMessage, setShareMessage] = useState("");
  const [shareModalError, setShareModalError] = useState("");
  const [isSharingSubmitting, setIsSharingSubmitting] = useState(false);
  const [validatedRecipient, setValidatedRecipient] = useState(null);
  const [isValidatingRecipient, setIsValidatingRecipient] = useState(false);
  const [recipientError, setRecipientError] = useState("");
  const [isPermissionsDropdownOpen, setIsPermissionsDropdownOpen] = useState(false);

  const [managePermShare, setManagePermShare] = useState(null);

  // Immediately wipe all decrypted passwords, revealed states, and sensitive details from memory on vault lock
  useEffect(() => {
    if (isVaultLocked) {
      setRevealedIds({});
      setDecryptedPasswords({});
      setCopiedField("");
      setDetailsRevealPwd(false);
      setEditingItem(null);
      setShareModalItem(null);
      setIsAddModalOpen(false);
      setDetailsItem((prev) => {
        if (!prev) return null;
        return {
          ...prev,
          password: "",
          notes: "",
          apiKey: ""
        };
      });
    }
  }, [isVaultLocked]);
  const [permForm, setPermForm] = useState({ canView: true, canCopy: true, canEdit: false });
  const [isPermSaving, setIsPermSaving] = useState(false);
  const [permModalError, setPermModalError] = useState("");

  const [extendShareItem, setExtendShareItem] = useState(null);
  const [extendDuration, setExtendDuration] = useState("7_DAYS");
  const [isExtendSaving, setIsExtendSaving] = useState(false);
  const [extendModalError, setExtendModalError] = useState("");

  // Hidden File Input for CSV / JSON Import
  const fileInputRef = useRef(null);

  // Trash & Usage Stats
  const [trashItems, setTrashItems] = useState(() => {
    try {
      const stored = localStorage.getItem(`sv_trash_${currentUser?.id || "guest"}`);
      return stored ? JSON.parse(stored) : [];
    } catch {
      return [];
    }
  });

  const [usageStats, setUsageStats] = useState(() => {
    try {
      const stored = localStorage.getItem(`sv_usage_${currentUser?.id || "guest"}`);
      return stored ? JSON.parse(stored) : {};
    } catch {
      return {};
    }
  });

  // Keep usage and trash stats in sync with currentUser
  useEffect(() => {
    if (currentUser?.id) {
      try {
        const storedTrash = localStorage.getItem(`sv_trash_${currentUser.id}`);
        if (storedTrash) setTrashItems(JSON.parse(storedTrash));
        const storedUsage = localStorage.getItem(`sv_usage_${currentUser.id}`);
        if (storedUsage) setUsageStats(JSON.parse(storedUsage));
      } catch {}
    }
  }, [currentUser?.id]);

  // Close filter dropdown on click outside
  useEffect(() => {
    function handleClickOutside(e) {
      if (filterDropdownRef.current && !filterDropdownRef.current.contains(e.target)) {
        setIsFilterDropdownOpen(false);
        setIsCategorySubmenuOpen(false);
        setIsTagSubmenuOpen(false);
      }
    }
    if (isFilterDropdownOpen) {
      document.addEventListener("mousedown", handleClickOutside);
    }
    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
    };
  }, [isFilterDropdownOpen]);

  // Sync category prop if updated from outside
  useEffect(() => {
    if (activeCategory) {
      setSelectedFilter(activeCategory);
    }
  }, [activeCategory]);

  // Sync external navigation requests from Dashboard cards or Notifications
  useEffect(() => {
    if (!vaultNavRequest) return;
    if (vaultNavRequest.nav) {
      setSecondaryNav(vaultNavRequest.nav);
      if (vaultNavRequest.nav === "SHARED_WITH_ME" || vaultNavRequest.nav === "SHARED_BY_ME") {
        setSharedVaultExpanded(true);
        loadShares();
      }
    }
    setSelectedFolderFilter(null);
    setSelectedFilter(vaultNavRequest.filter || "");
    setCurrentPage(1);
  }, [vaultNavRequest]);

  // Keep parent Portal folder count synchronized when folders load or change
  useEffect(() => {
    if (onFoldersChange) {
      onFoldersChange(folders);
    }
  }, [folders, onFoldersChange]);

  // Auto focus search input when expanded
  useEffect(() => {
    if (isSearchOpen && searchInputRef.current) {
      searchInputRef.current.focus();
    }
  }, [isSearchOpen]);

  // Load vault items, folders, shares, and breach summary from backend
  useEffect(() => {
    loadVaultItems();
    loadFolders();
    loadShares();
    loadBreachSummary();
  }, [currentUser?.id]);

  async function loadBreachSummary() {
    const token = localStorage.getItem("sv_token");
    if (!token) return;
    try {
      const res = await fetch("/api/breach/summary", {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setBreachSummary(data);
      }
    } catch {
      // Non-fatal fallback
    }
  }

  async function handleOpenDetails(item) {
    setDetailsItem(item);
    setDetailsRevealPwd(false);
    const token = localStorage.getItem("sv_token");
    if (!token || !item?.id) return;
    setDetailsLoading(true);
    try {
      const res = await fetch(`/api/credentials/${item.id}`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const full = await res.json();
        setDetailsItem(full);
      }
    } catch {
      // Keep summary item fallback
    } finally {
      setDetailsLoading(false);
    }
  }

  async function loadVaultItems() {
    setLoading(true);
    const token = localStorage.getItem("sv_token");
    let loadedItems = [];

    // 1. Try modern /api/credentials endpoint with AES-256-GCM
    try {
      const res = await fetch("/api/credentials", {
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) {
          loadedItems = data;
        }
      }
    } catch {
      // Ignore network error and attempt fallback
    }

    // 2. If modern API returned no items, check legacy /api/vault for backward compatibility
    if (loadedItems.length === 0) {
      try {
        const userIdParam = currentUser?.id ? `?userId=${encodeURIComponent(currentUser.id)}` : "";
        const res = await fetch(`/api/vault${userIdParam}`, {
          headers: token ? { Authorization: `Bearer ${token}` } : {}
        });
        if (res.ok) {
          const legacyData = await res.json();
          if (Array.isArray(legacyData) && legacyData.length > 0) {
            loadedItems = legacyData;
          }
        }
      } catch {
        // Fallback failed
      }
    }

    // Filter out items that are currently moved to Trash
    const storedTrash = localStorage.getItem(`sv_trash_${currentUser?.id || "guest"}`);
    const trashList = storedTrash ? JSON.parse(storedTrash) : [];
    const trashedIds = new Set(trashList.map((t) => t.id));
    const activeLoaded = loadedItems.filter((it) => !trashedIds.has(it.id));

    setItems(activeLoaded);
    if (onItemsChange) {
      onItemsChange(activeLoaded);
    }
    setLoading(false);
  }

  async function loadFolders() {
    const token = localStorage.getItem("sv_token");
    try {
      const res = await fetch("/api/folders", {
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) setFolders(data);
      }
    } catch {
      setFolders([]);
    }
  }

  async function loadShares() {
    const token = localStorage.getItem("sv_token");
    const headers = token ? { Authorization: `Bearer ${token}` } : {};
    try {
      const [withMeRes, byMeRes] = await Promise.all([
        fetch("/api/credentials/shares/with-me", { headers }),
        fetch("/api/credentials/shares/by-me", { headers })
      ]);
      if (withMeRes.ok) {
        const d = await withMeRes.json();
        if (Array.isArray(d)) setSharedWithMe(d);
      }
      if (byMeRes.ok) {
        const d = await byMeRes.json();
        if (Array.isArray(d)) setSharedByMe(d);
      }
    } catch {
      // Ignored
    }
  }

  // Create New Folder
  async function handleCreateFolderSubmit(e) {
    e.preventDefault();
    const cleanName = newFolderName.trim();
    if (!cleanName) return;
    const token = localStorage.getItem("sv_token");
    try {
      const res = await fetch("/api/folders", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        },
        body: JSON.stringify({ name: cleanName, folderName: cleanName })
      });
      if (res.ok) {
        const created = await res.json();
        setFolders((prev) => {
          const exists = prev.some((f) => f.id === created.id || f.name.toLowerCase() === created.name.toLowerCase());
          return exists ? prev : [...prev, created];
        });
        setNewFolderName("");
        setIsNewFolderModalOpen(false);
        if (onShowToast) onShowToast(`Folder "${created.name}" created!`, "success");
        await loadFolders();
      } else {
        const err = await res.json().catch(() => ({}));
        if (onShowToast) onShowToast(err.message || "Failed to create folder", "error");
      }
    } catch {
      if (onShowToast) onShowToast("Network error creating folder", "error");
    }
  }

  // Debounced recipient validation against active registered SecureVault users
  useEffect(() => {
    if (!shareModalItem) {
      setValidatedRecipient(null);
      setIsValidatingRecipient(false);
      setRecipientError("");
      return;
    }
    const query = shareRecipient.trim();
    if (!query) {
      setValidatedRecipient(null);
      setIsValidatingRecipient(false);
      setRecipientError("");
      return;
    }

    setIsValidatingRecipient(true);
    setRecipientError("");

    const timer = setTimeout(async () => {
      const token = localStorage.getItem("sv_token");
      try {
        let res;
        try {
          res = await fetch(`/api/credentials/shares/validate-recipient?query=${encodeURIComponent(query)}`, {
            headers: token ? { Authorization: `Bearer ${token}` } : {}
          });
        } catch {
          res = null;
        }

        // If GET returned 405 Method Not Allowed or failed, try POST
        if (!res || res.status === 405) {
          try {
            res = await fetch("/api/credentials/shares/validate-recipient", {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                ...(token ? { Authorization: `Bearer ${token}` } : {})
              },
              body: JSON.stringify({ query })
            });
          } catch {
            res = null;
          }
        }

        if (res && res.ok) {
          const data = await res.json();
          if (data && data.valid) {
            // Strict exact case check: if email/username differs by case (e.g. TEST01 vs test01), reject
            const matchedExact = (data.email && data.email === query) || (data.username && data.username === query);
            if (!matchedExact) {
              setValidatedRecipient(null);
              setRecipientError("User account not found");
            } else {
              setValidatedRecipient(data);
              setRecipientError("");
            }
          } else {
            setValidatedRecipient(null);
            const msg = data?.message || "";
            if (msg.includes("yourself")) {
              setRecipientError("You cannot share a credential with yourself.");
            } else {
              setRecipientError("User account not found");
            }
          }
        } else {
          const err = res ? await res.json().catch(() => ({})) : {};
          const errMsg = err.message || "";
          if (errMsg.includes("yourself")) {
            setValidatedRecipient(null);
            setRecipientError("You cannot share a credential with yourself.");
          } else {
            setValidatedRecipient(null);
            setRecipientError("User account not found");
          }
        }
      } catch {
        setValidatedRecipient(null);
        setRecipientError("User account not found");
      } finally {
        setIsValidatingRecipient(false);
      }
    }, 350);

    return () => clearTimeout(timer);
  }, [shareRecipient, shareModalItem]);

  function openShareModal(item) {
    setShareModalItem(item);
    setShareRecipient("");
    setValidatedRecipient(null);
    setIsValidatingRecipient(false);
    setRecipientError("");
    setShareCanView(true);
    setShareCanCopy(true);
    setShareCanEdit(false);
    setIsPermissionsDropdownOpen(false);
    setShareDuration("1_DAY");
    setShareMessage("");
    setShareModalError("");
  }

  // Share Credential
  async function handleShareSubmit(e) {
    e.preventDefault();
    const recipientClean = shareRecipient.trim();
    if (!shareModalItem || !recipientClean) return;
    if (isValidatingRecipient) return;
    if (recipientError === "You cannot share a credential with yourself.") {
      setShareModalError("You cannot share a credential with yourself.");
      return;
    }
    setShareModalError("");
    setRecipientError("");
    setIsSharingSubmitting(true);
    const token = localStorage.getItem("sv_token");
    try {
      const res = await fetch(`/api/credentials/${shareModalItem.id}/share`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        },
        body: JSON.stringify({
          recipient: recipientClean,
          canView: true,
          canCopy: true,
          canEdit: shareCanEdit,
          durationType: shareDuration,
          personalMessage: shareMessage.trim() || null
        })
      });
      if (res.ok) {
        const createdShare = await res.json();
        setSharedByMe((prev) => [createdShare, ...prev.filter((s) => s.id !== createdShare.id)]);
        setShareModalItem(null);
        setShareRecipient("");
        setValidatedRecipient(null);
        setRecipientError("");
        setShareMessage("");
        setShareModalError("");
        if (onRefreshTelemetry) onRefreshTelemetry();
      } else {
        const err = await res.json().catch(() => ({}));
        const rawMsg = err.message || "";
        let displayError = "Failed to share credential.";
        if (rawMsg.includes("not registered") || rawMsg.includes("not found")) {
          displayError = "User account not found";
          setRecipientError("User account not found");
        } else if (rawMsg.includes("yourself")) {
          displayError = "You cannot share a credential with yourself.";
          setRecipientError("You cannot share a credential with yourself.");
        } else if (rawMsg.includes("already")) {
          // If already shared was previously reported, supersede cleanly
          displayError = "Updating credential share...";
        } else if (rawMsg) {
          displayError = rawMsg;
        }
        setShareModalError(displayError);
        if (onShowToast) onShowToast(displayError, "error");
      }
    } catch {
      setShareModalError("Network error while sharing credential.");
      if (onShowToast) onShowToast("Network error while sharing credential.", "error");
    } finally {
      setIsSharingSubmitting(false);
    }
  }

  // Revoke Share
  async function handleRevokeShare(shareItem) {
    const displayName = shareItem.recipientFullName || shareItem.recipientUsername || "recipient";
    if (!window.confirm(`Revoke sharing of "${shareItem.credentialTitle}" with ${displayName}? Recipient access will end immediately.`)) {
      return;
    }
    const token = localStorage.getItem("sv_token");
    try {
      const res = await fetch(`/api/credentials/shares/${shareItem.id}/revoke`, {
        method: "POST",
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (res.ok) {
        const updatedShare = await res.json();
        setSharedByMe((prev) => prev.map((s) => (s.id === shareItem.id ? updatedShare : s)));
        if (onRefreshTelemetry) onRefreshTelemetry();
      } else {
        const err = await res.json().catch(() => ({}));
        if (onShowToast) onShowToast(err.message || "Failed to revoke share.", "error");
        loadShares();
      }
    } catch {
      if (onShowToast) onShowToast("Network error revoking share.", "error");
    }
  }

  // Delete / Trash Share
  async function handleDeleteShare(shareItem) {
    if (!shareItem) return;
    const shareId = shareItem.id || shareItem.shareId;
    if (!shareId) {
      if (onShowToast) onShowToast("Share identifier not found.", "error");
      return;
    }
    const displayName = shareItem.recipientFullName || shareItem.recipientUsername || "recipient";
    if (!window.confirm(`Delete share record of "${shareItem.credentialTitle || "credential"}" with ${displayName}? This will permanently remove this share.`)) {
      return;
    }
    const token = localStorage.getItem("sv_token");
    // Optimistically update UI so user immediately sees row removed
    setSharedByMe((prev) => prev.filter((s) => (s.id || s.shareId) !== shareId));

    try {
      let res = await fetch(`/api/credentials/shares/${shareId}`, {
        method: "DELETE",
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      // Fallback to POST /delete if DELETE method is blocked by browser/proxy
      if (!res.ok && res.status !== 401 && res.status !== 403) {
        res = await fetch(`/api/credentials/shares/${shareId}/delete`, {
          method: "POST",
          headers: token ? { Authorization: `Bearer ${token}` } : {}
        });
      }
      if (res.ok) {
        if (onRefreshTelemetry) onRefreshTelemetry();
        if (onShowToast) onShowToast(`Share record for "${shareItem.credentialTitle || "credential"}" deleted.`);
        loadShares();
      } else {
        const err = await res.json().catch(() => ({}));
        if (onShowToast) onShowToast(err.message || "Failed to delete share record.", "error");
        loadShares();
      }
    } catch {
      if (onShowToast) onShowToast("Network error deleting share record.", "error");
      loadShares();
    }
  }

  function openManagePermModal(shareItem) {
    setManagePermShare(shareItem);
    setPermForm({
      canView: Boolean(shareItem.canView),
      canCopy: Boolean(shareItem.canCopy),
      canEdit: Boolean(shareItem.canEdit)
    });
    setPermModalError("");
  }

  async function handleUpdatePermissions(e) {
    e.preventDefault();
    if (!managePermShare) return;
    if (!permForm.canView && !permForm.canCopy && !permForm.canEdit) {
      setPermModalError("At least one permission must remain enabled.");
      return;
    }
    setPermModalError("");
    setIsPermSaving(true);
    const token = localStorage.getItem("sv_token");
    try {
      const res = await fetch(`/api/credentials/shares/${managePermShare.id}/permissions`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        },
        body: JSON.stringify(permForm)
      });
      if (res.ok) {
        const updated = await res.json();
        setSharedByMe((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
        setManagePermShare(null);
        if (onRefreshTelemetry) onRefreshTelemetry();
        if (onShowToast) onShowToast(`Permissions updated for "${updated.credentialTitle}".`);
      } else {
        const err = await res.json().catch(() => ({}));
        setPermModalError(err.message || "Failed to update permissions.");
        loadShares();
      }
    } catch {
      setPermModalError("Network error updating permissions.");
    } finally {
      setIsPermSaving(false);
    }
  }

  function openExtendExpiryModal(shareItem) {
    setExtendShareItem(shareItem);
    setExtendDuration(shareItem.durationType && shareItem.durationType !== "UNTIL_REVOKED" ? shareItem.durationType : "7_DAYS");
    setExtendModalError("");
  }

  async function handleExtendExpiry(e) {
    e.preventDefault();
    if (!extendShareItem) return;
    setExtendModalError("");
    setIsExtendSaving(true);
    const token = localStorage.getItem("sv_token");
    try {
      const res = await fetch(`/api/credentials/shares/${extendShareItem.id}/extend`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        },
        body: JSON.stringify({ durationType: extendDuration })
      });
      if (res.ok) {
        const updated = await res.json();
        setSharedByMe((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
        setExtendShareItem(null);
        if (onRefreshTelemetry) onRefreshTelemetry();
        if (onShowToast) onShowToast(`Expiry updated for "${updated.credentialTitle}".`);
      } else {
        const err = await res.json().catch(() => ({}));
        setExtendModalError(err.message || "Failed to extend expiry.");
        loadShares();
      }
    } catch {
      setExtendModalError("Network error extending share expiry.");
    } finally {
      setIsExtendSaving(false);
    }
  }

  async function handleViewSharedDetails(sh) {
    if (!sh || sh.status !== "ACTIVE" || !sh.canView) return;
    const token = localStorage.getItem("sv_token");
    if (!token) return;
    setDetailsItem({
      id: sh.credentialId,
      title: sh.credentialTitle,
      _sharedShare: sh,
      personalMessage: sh.personalMessage
    });
    setDetailsRevealPwd(false);
    setDetailsLoading(true);
    try {
      const res = await fetch(`/api/credentials/shares/${sh.id}/credential`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const full = await res.json();
        setDetailsItem({
          ...full,
          _sharedShare: sh,
          personalMessage: sh.personalMessage || full.personalMessage
        });
        if (onRefreshTelemetry) onRefreshTelemetry();
      } else {
        const err = await res.json().catch(() => ({}));
        setDetailsItem(null);
        if (onShowToast) onShowToast(err.message || "Unable to access shared credential.", "error");
        loadShares();
      }
    } catch {
      setDetailsItem(null);
      if (onShowToast) onShowToast("Network error loading shared credential.", "error");
    } finally {
      setDetailsLoading(false);
    }
  }

  async function handleCopySharedPassword(sh) {
    if (!sh || sh.status !== "ACTIVE" || !sh.canCopy) return;
    const token = localStorage.getItem("sv_token");
    try {
      const res = await fetch(`/api/credentials/shares/${sh.id}/password?action=COPY`, {
        method: "POST",
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (res.ok) {
        const data = await res.json();
        if (data.password) {
          navigator.clipboard.writeText(data.password);
          setCopiedField("Password");
          setTimeout(() => setCopiedField(""), 2000);
        }
        if (onRefreshTelemetry) onRefreshTelemetry();
        if (onShowToast) onShowToast(`Copied password for "${sh.credentialTitle}" to clipboard!`);
      } else {
        const err = await res.json().catch(() => ({}));
        if (onShowToast) onShowToast(err.message || "Copy permission denied or share expired.", "error");
        loadShares();
      }
    } catch {
      if (onShowToast) onShowToast("Network error copying shared password.", "error");
    }
  }

  function handleEditSharedCredential(sh) {
    if (!sh || sh.status !== "ACTIVE" || !sh.canEdit) return;
    setEditingItem({
      id: sh.credentialId,
      title: sh.credentialTitle,
      category: sh.categoryName || "Other Websites",
      _sharedShare: sh
    });
  }

  async function handleToggleDetailsPassword() {
    if (!detailsItem) return;
    if (detailsRevealPwd) {
      setDetailsRevealPwd(false);
      return;
    }
    if (detailsItem._sharedShare) {
      if (detailsItem.password) {
        setDetailsRevealPwd(true);
        return;
      }
      const sh = detailsItem._sharedShare;
      if (!sh.canView) {
        if (onShowToast) onShowToast("View permission is disabled for this shared credential.", "error");
        return;
      }
      const token = localStorage.getItem("sv_token");
      try {
        const res = await fetch(`/api/credentials/shares/${sh.id}/password?action=VIEW`, {
          method: "POST",
          headers: token ? { Authorization: `Bearer ${token}` } : {}
        });
        if (res.ok) {
          const data = await res.json();
          setDetailsItem((prev) => (prev ? { ...prev, password: data.password || "" } : prev));
          setDetailsRevealPwd(true);
          if (onRefreshTelemetry) onRefreshTelemetry();
        } else {
          const err = await res.json().catch(() => ({}));
          if (onShowToast) onShowToast(err.message || "Failed to view shared password.", "error");
          loadShares();
        }
      } catch {
        if (onShowToast) onShowToast("Network error revealing shared password.", "error");
      }
      return;
    }
    setDetailsRevealPwd(true);
  }

  // File Import (CSV / JSON)
  async function handleFileImport(e) {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = async (evt) => {
      const content = evt.target.result;
      let importedCredentials = [];

      try {
        if (file.name.endsWith(".json")) {
          const parsed = JSON.parse(content);
          importedCredentials = Array.isArray(parsed) ? parsed : [parsed];
        } else if (file.name.endsWith(".csv")) {
          const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
          if (lines.length > 1) {
            const header = lines[0].split(",").map((h) => h.trim().toLowerCase());
            for (let i = 1; i < lines.length; i++) {
              const cols = lines[i].split(",").map((c) => c.trim().replace(/^"|"$/g, ""));
              const row = {};
              header.forEach((h, idx) => {
                row[h] = cols[idx] || "";
              });
              if ((row.title || row.name || row.username) && row.password) {
                importedCredentials.push({
                  title: row.title || row.name || "Imported Credential",
                  username: row.username || row.email || "",
                  password: row.password,
                  websiteUrl: row.websiteurl || row.url || row.website || "",
                  category: row.category || "Other Websites",
                  notes: row.notes || ""
                });
              }
            }
          }
        }

        if (importedCredentials.length === 0) {
          if (onShowToast) onShowToast("No valid credentials found in selected file.", "error");
          return;
        }

        const token = localStorage.getItem("sv_token");
        let successCount = 0;

        for (const cred of importedCredentials) {
          if (!cred.password) continue;
          try {
            const res = await fetch("/api/credentials", {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                ...(token ? { Authorization: `Bearer ${token}` } : {})
              },
              body: JSON.stringify({
                title: cred.title || "Imported Credential",
                username: cred.username || "",
                password: cred.password,
                category: cred.category || "Other Websites",
                websiteUrl: cred.websiteUrl || null,
                notes: cred.notes || null,
                isFavorite: false
              })
            });
            if (res.ok) successCount++;
          } catch {}
        }

        await loadVaultItems();
        await loadBreachSummary();
        if (onShowToast) onShowToast(`Successfully imported ${successCount} credential(s) into your vault!`);
      } catch (err) {
        if (onShowToast) onShowToast("Error parsing import file: " + err.message, "error");
      }
    };

    reader.readAsText(file);
    e.target.value = "";
  }

  // Record item access
  function recordUsage(itemId) {
    if (!itemId) return;
    setUsageStats((prev) => {
      const cur = prev[itemId] || { count: 0, lastAccessed: 0 };
      const next = {
        ...prev,
        [itemId]: {
          count: cur.count + 1,
          lastAccessed: Date.now()
        }
      };
      try {
        localStorage.setItem(`sv_usage_${currentUser?.id || "guest"}`, JSON.stringify(next));
      } catch {}
      return next;
    });
  }

  // Move to Trash
  function handleMoveToTrash(item) {
    if (!window.confirm(`Move "${item.title}" to Trash?`)) return;
    const trashedItem = {
      ...item,
      trashedAt: new Date().toISOString()
    };
    const nextTrash = [trashedItem, ...trashItems.filter((t) => t.id !== item.id)];
    setTrashItems(nextTrash);
    try {
      localStorage.setItem(`sv_trash_${currentUser?.id || "guest"}`, JSON.stringify(nextTrash));
    } catch {}

    setItems((prev) => {
      const next = prev.filter((it) => it.id !== item.id);
      if (onItemsChange) onItemsChange(next);
      return next;
    });

    const token = localStorage.getItem("sv_token");
    fetch(`/api/credentials/${item.id}/trash`, {
      method: "POST",
      headers: token ? { Authorization: `Bearer ${token}` } : {}
    }).then(() => {
      if (onRefreshTelemetry) onRefreshTelemetry();
    }).catch(() => {
      if (onRefreshTelemetry) onRefreshTelemetry();
    });

    if (onShowToast) onShowToast(`Moved "${item.title}" to Trash.`);
  }

  // Restore from Trash
  function handleRestoreFromTrash(item) {
    const nextTrash = trashItems.filter((t) => t.id !== item.id);
    setTrashItems(nextTrash);
    try {
      localStorage.setItem(`sv_trash_${currentUser?.id || "guest"}`, JSON.stringify(nextTrash));
    } catch {}

    const restoredItem = { ...item };
    delete restoredItem.trashedAt;

    setItems((prev) => {
      const next = [restoredItem, ...prev];
      if (onItemsChange) onItemsChange(next);
      return next;
    });

    const token = localStorage.getItem("sv_token");
    fetch(`/api/credentials/${item.id}/restore`, {
      method: "POST",
      headers: token ? { Authorization: `Bearer ${token}` } : {}
    }).then(() => {
      if (onRefreshTelemetry) onRefreshTelemetry();
    }).catch(() => {
      if (onRefreshTelemetry) onRefreshTelemetry();
    });

    if (onShowToast) onShowToast(`Restored "${item.title}" to All Passwords.`);
  }

  // Delete Permanently
  async function handleDeletePermanently(item) {
    if (!window.confirm(`Permanently delete "${item.title}"? This cannot be undone.`)) return;

    const token = localStorage.getItem("sv_token");
    try {
      let res = await fetch(`/api/credentials/${item.id}`, {
        method: "DELETE",
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (!res.ok) {
        await fetch(`/api/vault/${item.id}`, {
          method: "DELETE",
          headers: token ? { Authorization: `Bearer ${token}` } : {}
        });
      }
    } catch {}

    const nextTrash = trashItems.filter((t) => t.id !== item.id);
    setTrashItems(nextTrash);
    try {
      localStorage.setItem(`sv_trash_${currentUser?.id || "guest"}`, JSON.stringify(nextTrash));
    } catch {}

    loadBreachSummary();
    if (onRefreshTelemetry) onRefreshTelemetry();
    if (onShowToast) onShowToast(`Permanently deleted "${item.title}".`);
  }

  // Empty Trash
  async function handleEmptyTrash() {
    if (trashItems.length === 0) return;
    if (!window.confirm(`Empty entire trash (${trashItems.length} items)? This cannot be undone.`)) return;

    const token = localStorage.getItem("sv_token");
    for (const item of trashItems) {
      try {
        fetch(`/api/credentials/${item.id}`, {
          method: "DELETE",
          headers: token ? { Authorization: `Bearer ${token}` } : {}
        });
      } catch {}
    }

    setTrashItems([]);
    try {
      localStorage.setItem(`sv_trash_${currentUser?.id || "guest"}`, JSON.stringify([]));
    } catch {}

    loadBreachSummary();
    if (onShowToast) onShowToast("Trash has been emptied.");
  }

  // Toggle favorite
  async function handleToggleFavorite(item) {
    const token = localStorage.getItem("sv_token");
    try {
      let res = await fetch(`/api/credentials/${item.id}/favorite`, {
        method: "PATCH",
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });

      if (!res.ok) {
        res = await fetch(`/api/vault/${item.id}/favorite`, {
          method: "PATCH",
          headers: token ? { Authorization: `Bearer ${token}` } : {}
        });
      }

      if (res.ok) {
        const updated = await res.json();
        setItems((prev) => {
          const next = prev.map((it) => (it.id === item.id ? { ...it, isFavorite: updated.isFavorite } : it));
          if (onItemsChange) onItemsChange(next);
          return next;
        });
        if (onShowToast) {
          onShowToast(updated.isFavorite ? `Starred "${item.title}"` : `Removed "${item.title}" from favourites`);
        }
      } else {
        setItems((prev) => {
          const next = prev.map((it) => (it.id === item.id ? { ...it, isFavorite: !it.isFavorite } : it));
          if (onItemsChange) onItemsChange(next);
          return next;
        });
      }
    } catch {
      setItems((prev) => {
        const next = prev.map((it) => (it.id === item.id ? { ...it, isFavorite: !it.isFavorite } : it));
        if (onItemsChange) onItemsChange(next);
        return next;
      });
    }
  }

  // Copy helper
  function handleCopy(text, fieldName, itemId) {
    if (!text) return;
    navigator.clipboard.writeText(text);
    setCopiedField(fieldName);
    if (itemId) recordUsage(itemId);
    if (onShowToast) onShowToast(`Copied ${fieldName} to clipboard!`);
    setTimeout(() => setCopiedField(""), 2000);
  }

  // On-demand Password Retrieval: Eye button
  async function handleTogglePasswordReveal(item) {
    if (!item || !item.id) return;
    const isCurrentlyRevealed = Boolean(revealedIds[item.id]);
    if (isCurrentlyRevealed) {
      setRevealedIds((prev) => ({ ...prev, [item.id]: false }));
      return;
    }

    const token = localStorage.getItem("sv_token");

    // Ping backend to ensure PASSWORD_VIEWED & PASSWORD_ACCESSED audit logs are recorded
    fetch(`/api/credentials/${item.id}/password?action=VIEW`, {
      method: "POST",
      headers: token ? { Authorization: `Bearer ${token}` } : {}
    }).catch(() => {});

    // If already decrypted in cache or present in item, reveal immediately
    const cached = decryptedPasswords[item.id] || item.password;
    if (cached) {
      setDecryptedPasswords((prev) => ({ ...prev, [item.id]: cached }));
      setRevealedIds((prev) => ({ ...prev, [item.id]: true }));
      recordUsage(item.id);
      return;
    }

    // Retrieve and decrypt on-demand from backend
    try {
      const res = await fetch(`/api/credentials/${item.id}/password?action=VIEW`, {
        method: "POST",
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (res.ok) {
        const data = await res.json();
        const pwd = data.password || item.password || "";
        setDecryptedPasswords((prev) => ({ ...prev, [item.id]: pwd }));
        setRevealedIds((prev) => ({ ...prev, [item.id]: true }));
        recordUsage(item.id);
      } else {
        if (item.password) {
          setDecryptedPasswords((prev) => ({ ...prev, [item.id]: item.password }));
          setRevealedIds((prev) => ({ ...prev, [item.id]: true }));
        } else {
          if (onShowToast) onShowToast("Failed to decrypt password.", "error");
        }
      }
    } catch {
      if (item.password) {
        setDecryptedPasswords((prev) => ({ ...prev, [item.id]: item.password }));
        setRevealedIds((prev) => ({ ...prev, [item.id]: true }));
      }
    }
  }

  // On-demand Password Copy
  async function handleCopyPassword(item) {
    if (!item || !item.id) return;
    const token = localStorage.getItem("sv_token");

    // Ping backend to ensure PASSWORD_COPIED & PASSWORD_ACCESSED audit logs are recorded
    fetch(`/api/credentials/${item.id}/password?action=COPY`, {
      method: "POST",
      headers: token ? { Authorization: `Bearer ${token}` } : {}
    }).catch(() => {});

    const cached = decryptedPasswords[item.id] || item.password;
    if (cached) {
      handleCopy(cached, `Password`, item.id);
      return;
    }

    try {
      const res = await fetch(`/api/credentials/${item.id}/password?action=COPY`, {
        method: "POST",
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (res.ok) {
        const data = await res.json();
        const pwd = data.password || "";
        setDecryptedPasswords((prev) => ({ ...prev, [item.id]: pwd }));
        handleCopy(pwd, `Password`, item.id);
      } else {
        if (onShowToast) onShowToast("Failed to retrieve password for copy.", "error");
      }
    } catch {
      if (onShowToast) onShowToast("Network error copying password.", "error");
    }
  }

  // Multi-selection
  function handleToggleSelectRow(id) {
    setSelectedRowIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function handleToggleSelectAll() {
    if (selectedRowIds.size === paginatedItems.length && paginatedItems.length > 0) {
      setSelectedRowIds(new Set());
    } else {
      setSelectedRowIds(new Set(paginatedItems.map((i) => i.id)));
    }
  }

  // Filter Selection
  function handleFilterSelect(val) {
    if (selectedFilter === val) {
      setSelectedFilter("");
      if (onSelectCategory) onSelectCategory("");
    } else {
      setSelectedFilter(val);
      if (onSelectCategory) onSelectCategory(val);
    }
    setCurrentPage(1);
    setIsFilterDropdownOpen(false);
    setIsCategorySubmenuOpen(false);
    setIsTagSubmenuOpen(false);
  }

  const isCategorySelected = useMemo(() => {
    return CATEGORY_ITEMS.some((c) => c.name.toLowerCase() === (selectedFilter || "").toLowerCase());
  }, [selectedFilter]);

  const isTagSelected = useMemo(() => {
    return typeof selectedFilter === "string" && selectedFilter.startsWith("TAG:");
  }, [selectedFilter]);

  const selectedTagFilterName = useMemo(() => {
    return isTagSelected ? selectedFilter.slice(4) : "";
  }, [isTagSelected, selectedFilter]);

  const selectedFilterLabel = useMemo(() => {
    if (!selectedFilter || selectedFilter === "ALL") return "Filter";
    if (secondaryNav === "SHARED_BY_ME" || secondaryNav === "SHARED_WITH_ME") {
      if (selectedFilter === "RECENTLY_SHARED") return "Recently Shared";
      if (selectedFilter === "ACTIVE") return "Active";
      if (selectedFilter === "EXPIRED") return "Expired";
    }
    if (secondaryNav?.toUpperCase() === "FOLDERS") {
      if (selectedFilter === "RECENTLY_CREATED" || selectedFilter === "RECENTLY_ADDED") return "Recently Created";
      if (selectedFilter === "MOST_USED") return "Most Used";
    }
    if (selectedFilter === "FAVORITES") return "Favourites";
    if (selectedFilter === "MOST_USED") return "Most Used";
    if (selectedFilter === "RECENTLY_USED") return "Recently Used";
    if (selectedFilter === "RECENTLY_ADDED" || selectedFilter === "RECENTLY_CREATED") return "Recently Created";
    if (selectedFilter === "BREACHED") return "Breached";
    if (selectedFilter === "NO_FOLDER") return "No Folder";
    if (selectedFilter.startsWith("TAG:")) return `Tag: ${selectedFilter.slice(4)}`;
    return selectedFilter;
  }, [selectedFilter, secondaryNav]);

  // Source list determination by active secondaryNav
  const sourceList = useMemo(() => {
    if (secondaryNav === "TRASH") return trashItems;
    if (secondaryNav === "FAVORITES") return items.filter((i) => i.isFavorite);
    if (secondaryNav === "FOLDERS" && selectedFolderFilter) {
      return items.filter((i) => i.folderId === selectedFolderFilter || i.folderName === selectedFolderFilter);
    }
    return items;
  }, [secondaryNav, items, trashItems, selectedFolderFilter]);

  // Collect all unique tags across the active source list for the Tags filter
  const availableFilterTags = useMemo(() => {
    const tagMap = new Map();
    for (const item of sourceList) {
      if (!Array.isArray(item.tags)) continue;
      for (const rawTag of item.tags) {
        const clean = String(rawTag || "").trim();
        if (!clean) continue;
        const key = clean.toLowerCase();
        if (!tagMap.has(key)) {
          tagMap.set(key, clean);
        }
      }
    }
    return Array.from(tagMap.values()).sort((a, b) =>
      a.localeCompare(b, undefined, { sensitivity: "base" })
    );
  }, [sourceList]);

  // Filter & Sort
  const filteredItems = useMemo(() => {
    let result = sourceList.filter((item) => {
      // 1. Filter dropdown
      if (selectedFilter === "FAVORITES") {
        if (!item.isFavorite) return false;
      } else if (selectedFilter === "BREACHED") {
        const isItemBreached = Boolean(item.breached || item.isBreached || item.breachTimesSeen > 0 || item.siteBreachName);
        if (!isItemBreached) return false;
      } else if (selectedFilter === "NO_FOLDER") {
        const f = (item.folder || "").trim();
        const fId = (item.folderId || "").trim();
        const hasFolder = (f && f !== "No folder - root" && f !== "(No folder - root)") || Boolean(fId);
        if (hasFolder) return false;
      } else if (selectedFilter && selectedFilter.startsWith("TAG:")) {
        const targetTag = selectedFilter.slice(4).trim().toLowerCase();
        const itemTags = Array.isArray(item.tags) ? item.tags : [];
        if (!itemTags.some((t) => String(t || "").trim().toLowerCase() === targetTag)) {
          return false;
        }
      } else if (
        selectedFilter &&
        selectedFilter !== "ALL" &&
        selectedFilter !== "MOST_USED" &&
        selectedFilter !== "RECENTLY_USED" &&
        selectedFilter !== "RECENTLY_ADDED" &&
        selectedFilter !== "RECENTLY_CREATED"
      ) {
        const itemCat = (item.category || "").toLowerCase();
        const targetCat = selectedFilter.toLowerCase();
        if (itemCat !== targetCat) {
          if (targetCat === "banking & finance" && (itemCat === "banking" || itemCat === "banking & finance")) {
            // Match
          } else if (
            targetCat === "other websites" &&
            (itemCat === "website login" || itemCat === "application" || itemCat === "general" || itemCat === "other")
          ) {
            // Match
          } else if (targetCat === "social media" && (itemCat === "social media" || itemCat === "social_media")) {
            // Match
          } else {
            return false;
          }
        }
      }

      // 2. Search query
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchTitle = item.title?.toLowerCase().includes(q);
        const matchUser = item.username?.toLowerCase().includes(q);
        const matchUrl = item.websiteUrl?.toLowerCase().includes(q);
        const matchNotes = item.notes?.toLowerCase().includes(q);
        const matchCat = item.category?.toLowerCase().includes(q);
        const matchTags = Array.isArray(item.tags) && item.tags.some((t) => t.toLowerCase().includes(q));
        return matchTitle || matchUser || matchUrl || matchNotes || matchCat || matchTags;
      }

      return true;
    });

    // 3. Sorting
    if (selectedFilter === "MOST_USED") {
      return [...result].sort((a, b) => {
        const countA = usageStats[a.id]?.count || 0;
        const countB = usageStats[b.id]?.count || 0;
        if (countB !== countA) return countB - countA;
        return (a.title || "").localeCompare(b.title || "");
      });
    }

    if (selectedFilter === "RECENTLY_USED") {
      return [...result].sort((a, b) => {
        const timeA = usageStats[a.id]?.lastAccessed || 0;
        const timeB = usageStats[b.id]?.lastAccessed || 0;
        if (timeB !== timeA) return timeB - timeA;
        return (a.title || "").localeCompare(b.title || "");
      });
    }

    if (selectedFilter === "RECENTLY_ADDED" || selectedFilter === "RECENTLY_CREATED") {
      return [...result].sort((a, b) => {
        const timeA = new Date(a.createdAt || 0).getTime();
        const timeB = new Date(b.createdAt || 0).getTime();
        return timeB - timeA;
      });
    }

    return [...result].sort((a, b) => {
      if (sortBy === "Z-A") {
        return (b.title || "").localeCompare(a.title || "");
      }
      return (a.title || "").localeCompare(b.title || "");
    });
  }, [sourceList, selectedFilter, searchQuery, sortBy, usageStats]);

  // Filter & sort for Shared by Me
  const filteredSharedByMe = useMemo(() => {
    let result = [...sharedByMe];

    // Search query filter
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      result = result.filter((sh) => {
        const matchTitle = (sh.credentialTitle || "").toLowerCase().includes(q);
        const matchRecipient = (sh.recipientFullName || sh.recipientUsername || sh.recipientEmail || "").toLowerCase().includes(q);
        const matchNotes = (sh.personalMessage || "").toLowerCase().includes(q);
        return matchTitle || matchRecipient || matchNotes;
      });
    }

    // Filter dropdown for Shared by Me: "RECENTLY_SHARED", "ACTIVE", "EXPIRED"
    if (selectedFilter === "ACTIVE") {
      result = result.filter((sh) => String(sh.status || "").toUpperCase() === "ACTIVE");
    } else if (selectedFilter === "EXPIRED") {
      result = result.filter((sh) => {
        const status = String(sh.status || "").toUpperCase();
        return status === "EXPIRED" || status === "REVOKED";
      });
    }

    // Sort
    if (selectedFilter === "RECENTLY_SHARED") {
      result.sort((a, b) => new Date(b.sharedAt || 0).getTime() - new Date(a.sharedAt || 0).getTime());
    } else if (sortBy === "Z-A") {
      result.sort((a, b) => (b.credentialTitle || "").localeCompare(a.credentialTitle || ""));
    } else {
      result.sort((a, b) => (a.credentialTitle || "").localeCompare(b.credentialTitle || ""));
    }

    return result;
  }, [sharedByMe, searchQuery, selectedFilter, sortBy]);

  // Filter & sort for Shared with Me
  const filteredSharedWithMe = useMemo(() => {
    let result = [...sharedWithMe];
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      result = result.filter((sh) => {
        const matchTitle = (sh.credentialTitle || "").toLowerCase().includes(q);
        const matchOwner = (sh.ownerFullName || sh.ownerUsername || sh.ownerEmail || "").toLowerCase().includes(q);
        const matchNotes = (sh.personalMessage || "").toLowerCase().includes(q);
        return matchTitle || matchOwner || matchNotes;
      });
    }

    // Filter dropdown for Shared with Me: "RECENTLY_SHARED", "ACTIVE", "EXPIRED"
    if (selectedFilter === "ACTIVE") {
      result = result.filter((sh) => String(sh.status || "").toUpperCase() === "ACTIVE");
    } else if (selectedFilter === "EXPIRED") {
      result = result.filter((sh) => {
        const status = String(sh.status || "").toUpperCase();
        return status === "EXPIRED" || status === "REVOKED";
      });
    }

    // Sort
    if (selectedFilter === "RECENTLY_SHARED") {
      result.sort((a, b) => new Date(b.sharedAt || 0).getTime() - new Date(a.sharedAt || 0).getTime());
    } else if (sortBy === "Z-A") {
      result.sort((a, b) => (b.credentialTitle || "").localeCompare(a.credentialTitle || ""));
    } else {
      result.sort((a, b) => (a.credentialTitle || "").localeCompare(b.credentialTitle || ""));
    }

    return result;
  }, [sharedWithMe, searchQuery, selectedFilter, sortBy]);

  // Filter & sort for Folders
  const filteredFolders = useMemo(() => {
    let result = [...folders];
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      result = result.filter((f) => (f.name || "").toLowerCase().includes(q));
    }
    if (selectedFilter === "RECENTLY_CREATED" || selectedFilter === "RECENTLY_ADDED") {
      result.sort((a, b) => {
        const timeA = new Date(a.createdAt || 0).getTime();
        const timeB = new Date(b.createdAt || 0).getTime();
        return (timeB - timeA) || (a.name || "").localeCompare(b.name || "");
      });
    } else if (selectedFilter === "MOST_USED") {
      result.sort((a, b) => {
        const countA = items.filter((it) => it.folderId === a.id || it.folderName === a.name).length;
        const countB = items.filter((it) => it.folderId === b.id || it.folderName === b.name).length;
        if (countB !== countA) return countB - countA;
        return (a.name || "").localeCompare(b.name || "");
      });
    } else if (sortBy === "Z-A") {
      result.sort((a, b) => (b.name || "").localeCompare(a.name || ""));
    } else {
      result.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
    }
    return result;
  }, [folders, searchQuery, sortBy, selectedFilter, items]);

  // Pagination calculation
  const totalEntries =
    secondaryNav === "SHARED_BY_ME"
      ? filteredSharedByMe.length
      : secondaryNav === "SHARED_WITH_ME"
      ? filteredSharedWithMe.length
      : secondaryNav === "FOLDERS" && !selectedFolderFilter
      ? filteredFolders.length
      : filteredItems.length;
  const totalPages = Math.max(1, Math.ceil(totalEntries / pageSize));
  const validCurrentPage = Math.min(Math.max(1, currentPage), totalPages);
  const startIndex = totalEntries === 0 ? 0 : (validCurrentPage - 1) * pageSize + 1;
  const endIndex = Math.min(validCurrentPage * pageSize, totalEntries);
  const paginatedItems = useMemo(() => {
    return filteredItems.slice((validCurrentPage - 1) * pageSize, validCurrentPage * pageSize);
  }, [filteredItems, validCurrentPage, pageSize]);
  const paginatedSharedByMe = useMemo(() => {
    return filteredSharedByMe.slice((validCurrentPage - 1) * pageSize, validCurrentPage * pageSize);
  }, [filteredSharedByMe, validCurrentPage, pageSize]);
  const paginatedSharedWithMe = useMemo(() => {
    return filteredSharedWithMe.slice((validCurrentPage - 1) * pageSize, validCurrentPage * pageSize);
  }, [filteredSharedWithMe, validCurrentPage, pageSize]);
  const paginatedFolders = useMemo(() => {
    return filteredFolders.slice((validCurrentPage - 1) * pageSize, validCurrentPage * pageSize);
  }, [filteredFolders, validCurrentPage, pageSize]);

  // Dynamic View Titles and Subtitles
  const currentViewTitle = useMemo(() => {
    switch (secondaryNav) {
      case "FAVORITES":
        return "Favourites";
      case "FOLDERS": {
        if (!selectedFolderFilter) return "Folders";
        const fldObj = folders.find((f) => f.id === selectedFolderFilter || f.name === selectedFolderFilter);
        const folderName = fldObj ? fldObj.name : selectedFolderFilter;
        return `Folder : ${folderName}`;
      }
      case "SHARED_WITH_ME":
        return "Shared with Me";
      case "SHARED_BY_ME":
        return "Shared by Me";
      case "TRASH":
        return "Trash";
      case "ALL":
      default:
        return "All Passwords";
    }
  }, [secondaryNav, selectedFolderFilter, folders]);

  const currentViewSubtitle = useMemo(() => {
    switch (secondaryNav) {
      case "FAVORITES":
        return null;
      case "FOLDERS":
        return null;
      case "SHARED_WITH_ME":
        return null;
      case "SHARED_BY_ME":
        return null;
      case "TRASH":
        return null;
      case "ALL":
      default:
        return null;
    }
  }, [secondaryNav]);

  // When Add or Edit Password is open, render AddCredentialModal in-place
  if (isAddModalOpen || editingItem) {
    return (
      <AddCredentialModal
        isOpen={true}
        currentUser={currentUser}
        editItem={editingItem}
        initialFolderId={
          secondaryNav === "FOLDERS" && selectedFolderFilter
            ? (folders.find((f) => f.id === selectedFolderFilter || f.name === selectedFolderFilter)?.id || selectedFolderFilter)
            : ""
        }
        onClose={() => {
          setIsAddModalOpen(false);
          setEditingItem(null);
          loadFolders();
        }}
        onSuccess={() => {
          loadVaultItems();
          loadFolders();
          loadShares();
          loadBreachSummary();
          if (onRefreshTelemetry) onRefreshTelemetry();
          setTimeout(() => {
            loadVaultItems();
            loadFolders();
            loadShares();
            loadBreachSummary();
          }, 1200);
          setIsAddModalOpen(false);
          setEditingItem(null);
        }}
        onShowToast={onShowToast}
      />
    );
  }

  const allVisibleSelected =
    paginatedItems.length > 0 && paginatedItems.every((i) => selectedRowIds.has(i.id));

  return (
    <div className="sv-vault-two-col-layout">
      {/* Hidden File Input for CSV / JSON Import */}
      <input
        type="file"
        ref={fileInputRef}
        accept=".json,.csv"
        style={{ display: "none" }}
        onChange={handleFileImport}
      />

      {/* 1. EXPANDABLE SECONDARY MY PASSWORDS SIDEBAR */}
      {secondarySidebarOpen && (
        <aside className="sv-secondary-sidebar" aria-label="Secondary Navigation">
          <div className="sv-sec-sidebar-header">
            <span className="sv-sec-sidebar-label">
              MY PASSWORDS
            </span>
            {onToggleSecondarySidebar && (
              <button
                type="button"
                className="sv-sec-collapse-btn"
                onClick={onToggleSecondarySidebar}
                title="Collapse sidebar"
              >
                <ChevronLeft size={15} />
              </button>
            )}
          </div>

          <nav className="sv-sec-sidebar-menu">
            {/* 1. All Passwords */}
            <button
              type="button"
              className={`sv-sec-menu-item ${secondaryNav === "ALL" ? "active" : ""}`}
              onClick={() => {
                setSecondaryNav("ALL");
                setSelectedFolderFilter(null);
                setCurrentPage(1);
              }}
            >
              <div className="sv-sec-item-main">
                <Key size={18} />
                <span>All Passwords</span>
              </div>
            </button>

            {/* 2. Favorites */}
            <button
              type="button"
              className={`sv-sec-menu-item ${secondaryNav === "FAVORITES" ? "active" : ""}`}
              onClick={() => {
                setSecondaryNav("FAVORITES");
                setSelectedFolderFilter(null);
                setCurrentPage(1);
              }}
            >
              <div className="sv-sec-item-main">
                <Star size={18} fill={secondaryNav === "FAVORITES" ? "#eab308" : "none"} color="#eab308" />
                <span>Favourites</span>
              </div>
              <span className="sv-sec-count-badge">{items.filter((i) => i.isFavorite).length}</span>
            </button>

            {/* 3. Folders */}
            <button
              type="button"
              className={`sv-sec-menu-item ${secondaryNav === "FOLDERS" ? "active" : ""}`}
              onClick={() => {
                setSecondaryNav("FOLDERS");
                setSelectedFolderFilter(null);
                setCurrentPage(1);
              }}
            >
              <div className="sv-sec-item-main">
                <Folder size={18} />
                <span>Folders</span>
              </div>
              <span className="sv-sec-count-badge">{folders.length}</span>
            </button>

            {/* 4. Shared Vault (Accordion) */}
            <div className="sv-sec-accordion-group">
              <button
                type="button"
                className={`sv-sec-menu-item sv-sec-accordion-trigger ${
                  secondaryNav.startsWith("SHARED") ? "active-parent" : ""
                }`}
                onClick={() => setSharedVaultExpanded((prev) => !prev)}
              >
                <div className="sv-sec-item-main">
                  <Share2 size={18} />
                  <span>Shared Vault</span>
                </div>
                <span className="sv-sec-chevron-wrap">
                  {sharedVaultExpanded ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
                </span>
              </button>

              {sharedVaultExpanded && (
                <div className="sv-sec-sub-menu">
                  {/* Shared with Me */}
                  <button
                    type="button"
                    className={`sv-sec-sub-item ${secondaryNav === "SHARED_WITH_ME" ? "active" : ""}`}
                    onClick={() => {
                      setSecondaryNav("SHARED_WITH_ME");
                      setSelectedFolderFilter(null);
                      setSelectedFilter("");
                      setSearchQuery("");
                      setCurrentPage(1);
                      loadShares();
                    }}
                  >
                    <UserCheck size={16} />
                    <span>Shared with Me</span>
                    {sharedWithMe.length > 0 && (
                      <span className="sv-sec-count-badge sub">{sharedWithMe.length}</span>
                    )}
                  </button>

                  {/* Shared by Me */}
                  <button
                    type="button"
                    className={`sv-sec-sub-item ${secondaryNav === "SHARED_BY_ME" ? "active" : ""}`}
                    onClick={() => {
                      setSecondaryNav("SHARED_BY_ME");
                      setSelectedFolderFilter(null);
                      setSelectedFilter("");
                      setSearchQuery("");
                      setCurrentPage(1);
                      loadShares();
                    }}
                  >
                    <UserPlus size={16} />
                    <span>Shared by Me</span>
                    {sharedByMe.length > 0 && (
                      <span className="sv-sec-count-badge sub">{sharedByMe.length}</span>
                    )}
                  </button>
                </div>
              )}
            </div>

            {/* 5. Trash */}
            <button
              type="button"
              className={`sv-sec-menu-item ${secondaryNav === "TRASH" ? "active" : ""}`}
              onClick={() => {
                setSecondaryNav("TRASH");
                setSelectedFolderFilter(null);
                setCurrentPage(1);
              }}
            >
              <div className="sv-sec-item-main">
                <Trash2 size={18} />
                <span>Trash</span>
              </div>
              {trashItems.length > 0 && (
                <span className="sv-sec-count-badge trash">{trashItems.length}</span>
              )}
            </button>
          </nav>
        </aside>
      )}

      {/* 2. MAIN DASHBOARD CONTENT AREA */}
      <main className="sv-vault-main-pane">
        {/* View Heading & Action Topbar */}
        <div className="sv-view-head-row">
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            {!secondarySidebarOpen && onToggleSecondarySidebar && (
              <button
                type="button"
                className="sv-btn-expand-sec-sidebar"
                onClick={onToggleSecondarySidebar}
                title="Expand secondary sidebar"
              >
                <ChevronRight size={16} />
              </button>
            )}
            <div>
              <h1 className="sv-view-main-title">{currentViewTitle}</h1>
              {currentViewSubtitle && <p className="sv-view-meta-sub">{currentViewSubtitle}</p>}
            </div>
          </div>

          <div className="sv-view-head-right-actions">
            {secondaryNav !== "TRASH" && secondaryNav !== "SHARED_BY_ME" && secondaryNav !== "SHARED_WITH_ME" && secondaryNav !== "FAVORITES" && secondaryNav !== "FOLDERS" && (
              <button
                type="button"
                className="sv-btn-add-password-header"
                onClick={() => setIsAddModalOpen(true)}
                title="Create a new encrypted password entry"
              >
                <Plus size={16} />
                <span>Add Password</span>
              </button>
            )}

            {secondaryNav === "TRASH" && trashItems.length > 0 && (
              <button
                type="button"
                className="sv-btn-empty-trash"
                onClick={handleEmptyTrash}
                title="Empty entire trash"
              >
                <Trash2 size={15} />
                <span>Empty Trash</span>
              </button>
            )}

            {selectedFolderFilter && (
              <button
                type="button"
                className="sv-btn-back-folders"
                onClick={() => setSelectedFolderFilter(null)}
              >
                ← Back to All Folders
              </button>
            )}
          </div>
        </div>

        {/* 2B. ADMIN-APPROVED BREACH NOTICE BANNER (Only shown when admin explicitly sent a notice) */}
        {secondaryNav !== "TRASH" && !breachBannerDismissed && (breachSummary?.alerts?.length || 0) > 0 && (
          <div className="sv-breach-inapp-banner" role="alert">
            <div className="sv-breach-banner-left">
              <AlertTriangle size={18} className="sv-breach-banner-ico" />
              <div>
                <strong>Security Notice from Administrator</strong>
                <p>
                  {breachSummary.alerts[0].message}
                </p>
              </div>
            </div>
            <div className="sv-breach-banner-actions">
              <button
                type="button"
                className="sv-breach-filter-pill"
                onClick={() => {
                  setSecondaryNav("ALL");
                  setSelectedFilter(selectedFilter === "BREACHED" ? "" : "BREACHED");
                  setCurrentPage(1);
                }}
              >
                {selectedFilter === "BREACHED" ? "Show All" : "View Affected"}
              </button>
              <button
                type="button"
                className="sv-breach-dismiss-btn"
                onClick={() => setBreachBannerDismissed(true)}
                title="Dismiss notice"
                aria-label="Dismiss notice"
              >
                <X size={15} />
              </button>
            </div>
          </div>
        )}

        {/* 3. DASHBOARD TOOLBAR */}
        {/* Exact Order: Search Icon -> Filter -> Entries Per Page -> Sort -> List/Grid View */}
        <div className="sv-dash-toolbar-card">
          <div className="sv-dash-toolbar-left">
            {/* Quick Add Button near search bar */}
            {secondaryNav !== "TRASH" && secondaryNav !== "SHARED_BY_ME" && secondaryNav !== "SHARED_WITH_ME" && secondaryNav !== "FAVORITES" && (
              <button
                type="button"
                className="sv-btn-toolbar-add"
                onClick={() => {
                  if (secondaryNav === "FOLDERS" && !selectedFolderFilter) {
                    setIsNewFolderModalOpen(true);
                  } else {
                    setIsAddModalOpen(true);
                  }
                }}
                title={secondaryNav === "FOLDERS" && !selectedFolderFilter ? "Create or add folder" : "Add Password"}
              >
                <Plus size={16} />
                <span>{secondaryNav === "FOLDERS" && !selectedFolderFilter ? "Add Folder" : "Add Password"}</span>
              </button>
            )}

            {/* 2. Expandable Search Icon */}
            <div className={`sv-expandable-search-wrapper ${isSearchOpen ? "open" : ""}`}>
              {!isSearchOpen ? (
                <button
                  type="button"
                  className="sv-toolbar-icon-action-btn"
                  onClick={() => setIsSearchOpen(true)}
                  title="Search passwords"
                >
                  <Search size={16} />
                </button>
              ) : (
                <div className="sv-search-active-pill">
                  <Search size={14} className="sv-search-lens" />
                  <input
                    ref={searchInputRef}
                    type="text"
                    placeholder="Search passwords, websites..."
                    value={searchQuery}
                    onChange={(e) => {
                      setSearchQuery(e.target.value);
                      setCurrentPage(1);
                    }}
                  />
                  <button
                    type="button"
                    className="sv-search-close-x"
                    onClick={() => {
                      setIsSearchOpen(false);
                      setSearchQuery("");
                    }}
                    title="Close search"
                  >
                    <X size={14} />
                  </button>
                </div>
              )}
            </div>

            {/* 3. Filter Dropdown (Hidden in Trash) */}
            {secondaryNav !== "TRASH" && (
              <div className="sv-vault-filter-dropdown-container" ref={filterDropdownRef}>
                <button
                  type="button"
                  className={`sv-toolbar-icon-action-btn sv-filter-trigger-btn ${selectedFilter ? "is-filtered" : ""}`}
                  onClick={() => {
                    setIsFilterDropdownOpen((prev) => !prev);
                    setIsCategorySubmenuOpen(false);
                    setIsTagSubmenuOpen(false);
                  }}
                  aria-expanded={isFilterDropdownOpen}
                  title={selectedFilter ? `Filter: ${selectedFilterLabel}` : (secondaryNav?.toUpperCase() === "FOLDERS" && !selectedFolderFilter ? "Filter folders" : "Filter passwords")}
                >
                  <Filter size={15} />
                  {selectedFilter && <span className="sv-filter-badge-dot"></span>}
                </button>

                {isFilterDropdownOpen && (
                  (secondaryNav === "SHARED_BY_ME" || secondaryNav === "SHARED_WITH_ME") ? (
                  <div className="sv-vault-filter-menu" role="menu">
                    <button
                      type="button"
                      className={`sv-filter-menu-item ${selectedFilter === "RECENTLY_SHARED" ? "active" : ""}`}
                      onClick={() => handleFilterSelect("RECENTLY_SHARED")}
                    >
                      <div className="sv-filter-item-left">
                        <Clock size={14} color={theme === "dark" ? "#A3D62E" : "#15803d"} />
                        <span>Recently Shared</span>
                      </div>
                      {selectedFilter === "RECENTLY_SHARED" && <Check size={14} className="sv-filter-check" />}
                    </button>

                    <button
                      type="button"
                      className={`sv-filter-menu-item ${selectedFilter === "ACTIVE" ? "active" : ""}`}
                      onClick={() => handleFilterSelect("ACTIVE")}
                    >
                      <div className="sv-filter-item-left">
                        <CheckCircle size={14} color={theme === "dark" ? "#A3D62E" : "#15803d"} />
                        <span>Active</span>
                      </div>
                      {selectedFilter === "ACTIVE" && <Check size={14} className="sv-filter-check" />}
                    </button>

                    <button
                      type="button"
                      className={`sv-filter-menu-item ${selectedFilter === "EXPIRED" ? "active" : ""}`}
                      onClick={() => handleFilterSelect("EXPIRED")}
                    >
                      <div className="sv-filter-item-left">
                        <Ban size={14} color="#ef4444" />
                        <span>Expired</span>
                      </div>
                      {selectedFilter === "EXPIRED" && <Check size={14} className="sv-filter-check" />}
                    </button>

                    {selectedFilter && (
                      <>
                        <div className="sv-filter-menu-divider" />
                        <button
                          type="button"
                          className="sv-filter-menu-item sv-filter-clear-item"
                          onClick={() => handleFilterSelect("")}
                        >
                          <div className="sv-filter-item-left">
                            <RotateCcw size={14} color="#dc2626" />
                            <span style={{ color: "#dc2626", fontWeight: 600 }}>Clear Filter (Show All)</span>
                          </div>
                        </button>
                      </>
                    )}
                  </div>
                ) : (secondaryNav?.toUpperCase() === "FOLDERS" || secondaryNav === "FOLDERS") ? (
                  <div className="sv-vault-filter-menu" role="menu">
                    <button
                      type="button"
                      className={`sv-filter-menu-item ${selectedFilter === "RECENTLY_CREATED" ? "active" : ""}`}
                      onClick={() => handleFilterSelect("RECENTLY_CREATED")}
                    >
                      <div className="sv-filter-item-left">
                        <Clock size={14} color={theme === "dark" ? "#A3D62E" : "#15803d"} />
                        <span>Recently Created</span>
                      </div>
                      {selectedFilter === "RECENTLY_CREATED" && <Check size={14} className="sv-filter-check" />}
                    </button>

                    <button
                      type="button"
                      className={`sv-filter-menu-item ${selectedFilter === "MOST_USED" ? "active" : ""}`}
                      onClick={() => handleFilterSelect("MOST_USED")}
                    >
                      <div className="sv-filter-item-left">
                        <Sparkles size={14} color="#2563eb" />
                        <span>Most Used</span>
                      </div>
                      {selectedFilter === "MOST_USED" && <Check size={14} className="sv-filter-check" />}
                    </button>

                    {selectedFilter && (
                      <>
                        <div className="sv-filter-menu-divider" />
                        <button
                          type="button"
                          className="sv-filter-menu-item sv-filter-clear-item"
                          onClick={() => handleFilterSelect("")}
                        >
                          <div className="sv-filter-item-left">
                            <RotateCcw size={14} color="#dc2626" />
                            <span style={{ color: "#dc2626", fontWeight: 600 }}>Clear Filter (Show All)</span>
                          </div>
                        </button>
                      </>
                    )}
                  </div>
                ) : (
                  <div className="sv-vault-filter-menu" role="menu">
                  <button
                    type="button"
                    className={`sv-filter-menu-item ${selectedFilter === "FAVORITES" ? "active" : ""}`}
                    onMouseEnter={() => {
                      setIsCategorySubmenuOpen(false);
                      setIsTagSubmenuOpen(false);
                    }}
                    onClick={() => handleFilterSelect("FAVORITES")}
                  >
                    <div className="sv-filter-item-left">
                      <Star size={14} fill={selectedFilter === "FAVORITES" ? "#eab308" : "none"} color="#eab308" />
                      <span>Favourites</span>
                    </div>
                    {selectedFilter === "FAVORITES" && <Check size={14} className="sv-filter-check" />}
                  </button>

                  <button
                    type="button"
                    className={`sv-filter-menu-item ${selectedFilter === "MOST_USED" ? "active" : ""}`}
                    onMouseEnter={() => {
                      setIsCategorySubmenuOpen(false);
                      setIsTagSubmenuOpen(false);
                    }}
                    onClick={() => handleFilterSelect("MOST_USED")}
                  >
                    <div className="sv-filter-item-left">
                      <Sparkles size={14} color="#2563eb" />
                      <span>Most Used</span>
                    </div>
                    {selectedFilter === "MOST_USED" && <Check size={14} className="sv-filter-check" />}
                  </button>

                  <button
                    type="button"
                    className={`sv-filter-menu-item ${selectedFilter === "RECENTLY_USED" ? "active" : ""}`}
                    onMouseEnter={() => {
                      setIsCategorySubmenuOpen(false);
                      setIsTagSubmenuOpen(false);
                    }}
                    onClick={() => handleFilterSelect("RECENTLY_USED")}
                  >
                    <div className="sv-filter-item-left">
                      <RefreshCw size={14} color="#7c3aed" />
                      <span>Recently Used</span>
                    </div>
                    {selectedFilter === "RECENTLY_USED" && <Check size={14} className="sv-filter-check" />}
                  </button>

                  <button
                    type="button"
                    className={`sv-filter-menu-item ${selectedFilter === "RECENTLY_ADDED" ? "active" : ""}`}
                    onMouseEnter={() => {
                      setIsCategorySubmenuOpen(false);
                      setIsTagSubmenuOpen(false);
                    }}
                    onClick={() => handleFilterSelect("RECENTLY_ADDED")}
                  >
                    <div className="sv-filter-item-left">
                      <Plus size={14} color={theme === "dark" ? "#A3D62E" : "#10b981"} />
                      <span>Recently Added</span>
                    </div>
                    {selectedFilter === "RECENTLY_ADDED" && <Check size={14} className="sv-filter-check" />}
                  </button>

                  <div
                    className="sv-filter-category-trigger-wrap"
                    onMouseEnter={() => {
                      setIsCategorySubmenuOpen(true);
                      setIsTagSubmenuOpen(false);
                    }}
                  >
                    <button
                      type="button"
                      className={`sv-filter-menu-item sv-filter-item-has-flyout ${
                        isCategorySubmenuOpen || isCategorySelected ? "active" : ""
                      }`}
                      onClick={(e) => {
                        e.stopPropagation();
                        setIsCategorySubmenuOpen((prev) => !prev);
                        setIsTagSubmenuOpen(false);
                      }}
                    >
                      <div className="sv-filter-item-left">
                        <Layers size={14} color="#f59e0b" />
                        <span>Password Category</span>
                        {isCategorySelected && (
                          <span className="sv-filter-selected-cat-pill">{selectedFilter}</span>
                        )}
                      </div>
                      <ChevronRight size={14} className="sv-cat-chevron-right" />
                    </button>
                  </div>

                  <div
                    className="sv-filter-category-trigger-wrap"
                    onMouseEnter={() => {
                      setIsTagSubmenuOpen(true);
                      setIsCategorySubmenuOpen(false);
                    }}
                  >
                    <button
                      type="button"
                      className={`sv-filter-menu-item sv-filter-item-has-flyout ${
                        isTagSubmenuOpen || isTagSelected ? "active" : ""
                      }`}
                      onClick={(e) => {
                        e.stopPropagation();
                        setIsTagSubmenuOpen((prev) => !prev);
                        setIsCategorySubmenuOpen(false);
                      }}
                    >
                      <div className="sv-filter-item-left">
                        <TagIcon size={14} color={theme === "dark" ? "#A3D62E" : "#16a34a"} />
                        <span>Tags</span>
                        {isTagSelected && (
                          <span className="sv-filter-selected-cat-pill">{selectedTagFilterName}</span>
                        )}
                      </div>
                      <ChevronRight size={14} className="sv-cat-chevron-right" />
                    </button>
                  </div>

                  <button
                    type="button"
                    className={`sv-filter-menu-item ${selectedFilter === "BREACHED" ? "active" : ""}`}
                    onMouseEnter={() => {
                      setIsCategorySubmenuOpen(false);
                      setIsTagSubmenuOpen(false);
                    }}
                    onClick={() => handleFilterSelect("BREACHED")}
                  >
                    <div className="sv-filter-item-left">
                      <AlertTriangle size={14} color="#ef4444" />
                      <span>Breached Credentials</span>
                    </div>
                    {selectedFilter === "BREACHED" && <Check size={14} className="sv-filter-check" />}
                  </button>

                  <button
                    type="button"
                    className={`sv-filter-menu-item ${selectedFilter === "NO_FOLDER" ? "active" : ""}`}
                    onMouseEnter={() => {
                      setIsCategorySubmenuOpen(false);
                      setIsTagSubmenuOpen(false);
                    }}
                    onClick={() => handleFilterSelect("NO_FOLDER")}
                  >
                    <div className="sv-filter-item-left">
                      <FolderMinus size={14} color="#64748b" />
                      <span>Passwords not in any Folder</span>
                    </div>
                    {selectedFilter === "NO_FOLDER" && <Check size={14} className="sv-filter-check" />}
                  </button>

                  {selectedFilter && (
                    <>
                      <div className="sv-filter-menu-divider" />
                      <button
                        type="button"
                        className="sv-filter-menu-item sv-filter-clear-item"
                        onMouseEnter={() => {
                          setIsCategorySubmenuOpen(false);
                          setIsTagSubmenuOpen(false);
                        }}
                        onClick={() => handleFilterSelect("")}
                      >
                        <div className="sv-filter-item-left">
                          <RotateCcw size={14} color="#dc2626" />
                          <span style={{ color: "#dc2626", fontWeight: 600 }}>Clear Filter (Show All)</span>
                        </div>
                      </button>
                    </>
                  )}

                  {/* Submenu for categories */}
                  {isCategorySubmenuOpen && (
                    <div
                      className="sv-filter-side-submenu"
                      role="menu"
                      onMouseEnter={() => setIsCategorySubmenuOpen(true)}
                    >
                      <div className="sv-filter-submenu-header">Password Categories</div>
                      {CATEGORY_ITEMS.map((cat) => {
                        const Icon = cat.icon;
                        const isCatActive =
                          (selectedFilter || "").toLowerCase() === cat.name.toLowerCase();
                        return (
                          <button
                            key={cat.name}
                            type="button"
                            className={`sv-filter-submenu-item ${isCatActive ? "active" : ""}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              handleFilterSelect(cat.name);
                            }}
                          >
                            <div className="sv-filter-item-left">
                              <Icon size={14} className="sv-cat-icon" />
                              <span>{cat.name}</span>
                            </div>
                            {isCatActive && <Check size={13} className="sv-filter-check" />}
                          </button>
                        );
                      })}
                    </div>
                  )}

                  {/* Submenu for tags */}
                  {isTagSubmenuOpen && (
                    <div
                      className="sv-filter-side-submenu"
                      role="menu"
                      onMouseEnter={() => setIsTagSubmenuOpen(true)}
                    >
                      <div className="sv-filter-submenu-header">Filter by Tag</div>
                      {availableFilterTags.length === 0 ? (
                        <div className="sv-filter-submenu-empty">No tags assigned yet</div>
                      ) : (
                        availableFilterTags.map((tagName) => {
                          const tagFilterVal = `TAG:${tagName}`;
                          const isTagActive =
                            isTagSelected &&
                            selectedTagFilterName.toLowerCase() === tagName.toLowerCase();
                          return (
                            <button
                              key={tagName}
                              type="button"
                              className={`sv-filter-submenu-item ${isTagActive ? "active" : ""}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                handleFilterSelect(tagFilterVal);
                              }}
                            >
                              <div className="sv-filter-item-left">
                                <TagIcon size={13} color={theme === "dark" ? "#A3D62E" : "#16a34a"} />
                                <span>{tagName}</span>
                              </div>
                              {isTagActive && <Check size={13} className="sv-filter-check" />}
                            </button>
                          );
                        })
                      )}
                    </div>
                  )}
                </div>
              )
            )}
          </div>
          )}
        </div>

          <div className="sv-dash-toolbar-right">
            {/* Pagination Range & Controls */}
            <div className="sv-pagination-cluster">
              <span className="sv-page-range-txt">
                {startIndex}-{endIndex} of {totalEntries}
              </span>
              <button
                type="button"
                className="sv-page-arrow-btn"
                disabled={validCurrentPage <= 1}
                onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                title="Previous page"
              >
                <ChevronLeft size={16} />
              </button>
              <button
                type="button"
                className="sv-page-arrow-btn"
                disabled={validCurrentPage >= totalPages}
                onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                title="Next page"
              >
                <ChevronRight size={16} />
              </button>
            </div>

            {/* 4. Entries Per Page */}
            <div className="sv-entries-selector-wrap" title="Entries per page">
              <select
                value={pageSize}
                onChange={(e) => {
                  setPageSize(Number(e.target.value));
                  setCurrentPage(1);
                }}
                className="sv-entries-select"
              >
                <option value={10}>10</option>
                <option value={25}>25</option>
                <option value={50}>50</option>
                <option value={100}>100</option>
              </select>
            </div>

            {/* 5. Sort Dropdown (A to Z and Z to A only) */}
            <div className="sv-sort-pill-wrap" title="Sort passwords">
              <ArrowDownAZ size={15} className="sv-sort-icon-art" />
              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value)}
                className="sv-sort-select"
              >
                <option value="A-Z">A to Z</option>
                <option value="Z-A">Z to A</option>
              </select>
            </div>

            {/* 6. List / Grid View Toggles */}
            <div className="sv-view-toggle-pill">
              <button
                type="button"
                className={`sv-view-btn ${viewMode === "list" ? "active" : ""}`}
                onClick={() => setViewMode("list")}
                title="List View"
              >
                <List size={16} />
              </button>
              <button
                type="button"
                className={`sv-view-btn ${viewMode === "grid" ? "active" : ""}`}
                onClick={() => setViewMode("grid")}
                title="Grid View"
              >
                <LayoutGrid size={16} />
              </button>
            </div>
          </div>
        </div>

        {/* 4. VIEW CONTENT */}
        {loading ? (
          <div className="sv-vault-loading-clean">
            <RefreshCw className="sv-spin" size={24} />
            <span>Decrypting and loading vault...</span>
          </div>
        ) : secondaryNav === "FOLDERS" && !selectedFolderFilter ? (
          /* FOLDERS VIEW (GRID OR LIST) */
          filteredFolders.length === 0 ? (
            <div className="sv-empty-folders-card">
              <Folder size={48} className="sv-muted-folder-icon" />
              {searchQuery.trim() ? (
                <>
                  <h3>No folders found</h3>
                  <p>No folders match &ldquo;{searchQuery}&rdquo;.</p>
                </>
              ) : (
                <>
                  <h3>No folders created yet</h3>
                  <p>Organize passwords into folders such as Work, Personal, or Finance.</p>
                  <button
                    type="button"
                    className="sv-btn-create-folder"
                    onClick={() => setIsNewFolderModalOpen(true)}
                  >
                    <Plus size={15} />
                    <span>Create First Folder</span>
                  </button>
                </>
              )}
            </div>
          ) : viewMode === "list" ? (
            /* FOLDERS LIST / TABLE VIEW */
            <div className="sv-vault-table-container">
              <table className="sv-vault-table sv-folders-table">
                <thead>
                  <tr>
                    <th>Folder Name</th>
                    <th>Passwords Count</th>
                    <th>Created Date</th>
                    <th style={{ textAlign: "right" }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {paginatedFolders.map((fld) => {
                    const count = items.filter((it) => it.folderId === fld.id || it.folderName === fld.name).length;
                    return (
                      <tr
                        key={fld.id}
                        className="sv-vault-table-row sv-folder-table-row"
                        onClick={() => setSelectedFolderFilter(fld.id || fld.name)}
                        style={{ cursor: "pointer" }}
                      >
                        <td>
                          <div className="sv-tbl-user-cell" style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                            <div className="sv-fld-icon-wrap-sm">
                              <Folder size={18} />
                            </div>
                            <span className="sv-tbl-title" style={{ fontWeight: 600 }}>{fld.name}</span>
                          </div>
                        </td>
                        <td>
                          <span className="sv-tbl-cell-text">{count} {count === 1 ? "password" : "passwords"}</span>
                        </td>
                        <td>
                          <span className="sv-tbl-cell-text">{fld.createdAt ? formatShortDate(fld.createdAt) : "—"}</span>
                        </td>
                        <td style={{ textAlign: "right" }}>
                          <button
                            type="button"
                            className="sv-btn-open-folder"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedFolderFilter(fld.id || fld.name);
                            }}
                          >
                            <span>Open</span>
                            <ChevronRight size={14} />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            /* FOLDERS GRID VIEW */
            <div className="sv-folders-dashboard-grid">
              {paginatedFolders.map((fld) => {
                const count = items.filter((it) => it.folderId === fld.id || it.folderName === fld.name).length;
                return (
                  <div
                    key={fld.id}
                    className="sv-folder-box-card"
                    onClick={() => setSelectedFolderFilter(fld.id || fld.name)}
                  >
                    <div className="sv-fld-icon-wrap">
                      <Folder size={30} />
                    </div>
                    <div className="sv-fld-info">
                      <h4 className="sv-fld-title">{fld.name}</h4>
                      <span className="sv-fld-count">{count} {count === 1 ? "password" : "passwords"}</span>
                    </div>
                    <ChevronRight size={22} className="sv-fld-arrow" />
                  </div>
                );
              })}
            </div>
          )
        ) : secondaryNav === "SHARED_WITH_ME" ? (
          /* SHARED WITH ME (GRID OR LIST) */
          filteredSharedWithMe.length === 0 ? (
            <div className="sv-empty-state-notice">
              <UserCheck size={42} className="sv-muted-icon" />
              <h3>{searchQuery || selectedFilter ? "No matching shared credentials found" : "No credentials shared with you"}</h3>
              <p>
                {searchQuery || selectedFilter
                  ? "Try adjusting your search query or clearing active filters."
                  : "When colleagues or teammates share credentials with your account, they will appear here."}
              </p>
              {selectedFilter && (
                <button
                  type="button"
                  className="sv-btn-create-folder"
                  style={{ marginTop: "12px" }}
                  onClick={() => handleFilterSelect("")}
                >
                  Clear Filter
                </button>
              )}
            </div>
          ) : viewMode === "grid" ? (
            /* SHARED WITH ME GRID VIEW */
            <div className="sv-shared-cards-grid">
              {paginatedSharedWithMe.map((sh) => {
                const status = String(sh.status || "ACTIVE").toUpperCase();
                const isActive = status === "ACTIVE";
                const statusClass = status.toLowerCase();
                const initial = (sh.credentialTitle || "").trim().charAt(0).toUpperCase() || "?";

                return (
                  <div key={sh.id} className={`sv-shared-card ${!isActive ? "is-inactive" : ""}`}>
                    <div className="sv-shared-card-top">
                      <div className="sv-shared-card-identity">
                        <div className="sv-vcard-icon-avatar" aria-hidden="true">
                          {initial}
                        </div>
                        <div>
                          <h4 className="sv-shared-card-title">{sh.credentialTitle}</h4>
                          <div className="sv-card-meta-row">
                            <span className={`sv-share-status-pill ${statusClass}`}>
                              {status === "ACTIVE" ? "Active" : status === "EXPIRED" ? "Expired" : "Revoked"}
                            </span>
                          </div>
                        </div>
                      </div>
                    </div>

                    <div className="sv-shared-meta-grid">
                      <div className="sv-shared-meta-item">
                        <span className="sv-shared-meta-lbl">Shared By</span>
                        <span className="sv-tbl-user-pill">@{sh.ownerUsername}</span>
                      </div>
                      <div className="sv-shared-meta-item">
                        <span className="sv-shared-meta-lbl">Shared Date</span>
                        <span className="sv-shared-meta-val">{formatShortDate(sh.sharedAt)}</span>
                      </div>
                      <div className="sv-shared-meta-item">
                        <span className="sv-shared-meta-lbl">Access Expiry</span>
                        <span className="sv-shared-meta-val">
                          {sh.expiresAt ? formatDateTime(sh.expiresAt) : "Until Manually Revoked"}
                        </span>
                      </div>
                      <div className="sv-shared-meta-item">
                        <span className="sv-shared-meta-lbl">Permissions</span>
                        <div className="sv-share-perm-chips">
                          {sh.canEdit ? (
                            <span className="sv-share-perm-chip edit">Edit</span>
                          ) : (
                            <span className="sv-share-perm-chip">View</span>
                          )}
                        </div>
                      </div>
                    </div>

                    {sh.personalMessage && (
                      <div className="sv-shared-personal-msg" title="Message from owner">
                        <span>&ldquo;{sh.personalMessage}&rdquo;</span>
                      </div>
                    )}

                    <div className="sv-shared-card-actions">
                      {!isActive ? (
                        <span className="sv-shared-unavailable-note">
                          <Ban size={14} />
                          <span>
                            {status === "EXPIRED"
                              ? "This share has expired. Access is disabled."
                              : "Access was revoked by the owner."}
                          </span>
                        </span>
                      ) : (
                        <>
                          {sh.canView && (
                            <button
                              type="button"
                              className="sv-shared-act-btn"
                              onClick={() => handleViewSharedDetails(sh)}
                              title="View shared credential details"
                            >
                              <Eye size={14} />
                              <span>View</span>
                            </button>
                          )}
                          {sh.canCopy && (
                            <button
                              type="button"
                              className="sv-shared-act-btn"
                              onClick={() => handleCopySharedPassword(sh)}
                              title="Copy shared password"
                            >
                              <Copy size={14} />
                              <span>Copy</span>
                            </button>
                          )}
                          {sh.canEdit && (
                            <button
                              type="button"
                              className="sv-shared-act-btn primary"
                              onClick={() => handleEditSharedCredential(sh)}
                              title="Edit original shared credential"
                            >
                              <Pencil size={14} />
                              <span>Edit</span>
                            </button>
                          )}
                        </>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            /* SHARED WITH ME LIST/TABLE VIEW */
            <div className="sv-vault-table-container">
              <table className="sv-vault-table sv-shared-with-table">
                <thead>
                  <tr>
                    <th>Credential</th>
                    <th>Shared By</th>
                    <th>Shared Date</th>
                    <th>Permissions</th>
                    <th>Expiry</th>
                    <th>Status</th>
                    <th style={{ textAlign: "right" }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {paginatedSharedWithMe.map((sh) => {
                    const status = String(sh.status || "ACTIVE").toUpperCase();
                    const isActive = status === "ACTIVE";
                    const statusClass = status.toLowerCase();
                    const initial = (sh.credentialTitle || "").trim().charAt(0).toUpperCase() || "?";

                    return (
                      <tr key={sh.id} className="sv-vault-table-row">
                        <td>
                          <div className="sv-tbl-user-cell" style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                            <div className="sv-vcard-icon-avatar" style={{ width: "28px", height: "28px", fontSize: "12px", minWidth: "28px" }} aria-hidden="true">
                              {initial}
                            </div>
                            <span className="sv-tbl-title" style={{ fontWeight: 600 }}>{sh.credentialTitle}</span>
                          </div>
                        </td>
                        <td>
                          <span className="sv-tbl-user-pill">@{sh.ownerUsername}</span>
                        </td>
                        <td>
                          <span className="sv-tbl-cell-text">{formatShortDate(sh.sharedAt)}</span>
                        </td>
                        <td>
                          <div className="sv-share-perm-chips">
                            {sh.canEdit ? (
                              <span className="sv-share-perm-chip edit">Edit</span>
                            ) : (
                              <span className="sv-share-perm-chip">View</span>
                            )}
                          </div>
                        </td>
                        <td>
                          <span className="sv-tbl-cell-text">
                            {sh.expiresAt ? formatDateTime(sh.expiresAt) : "Until Manually Revoked"}
                          </span>
                        </td>
                        <td>
                          <span className={`sv-share-status-pill ${statusClass}`}>
                            {status === "ACTIVE" ? "Active" : status === "EXPIRED" ? "Expired" : "Revoked"}
                          </span>
                        </td>
                        <td style={{ textAlign: "right" }}>
                          <div className="sv-share-owner-actions" style={{ display: "inline-flex", gap: "6px", alignItems: "center", justifyContent: "flex-end" }}>
                            {!isActive ? (
                              <span className="sv-text-muted" style={{ fontSize: "12px" }}>Access Disabled</span>
                            ) : (
                              <>
                                {sh.canView && (
                                  <button
                                    type="button"
                                    className="sv-btn-icon-action"
                                    onClick={() => handleViewSharedDetails(sh)}
                                    title="View shared credential details"
                                  >
                                    <Eye size={15} />
                                  </button>
                                )}
                                {sh.canCopy && (
                                  <button
                                    type="button"
                                    className="sv-btn-icon-action"
                                    onClick={() => handleCopySharedPassword(sh)}
                                    title="Copy shared password"
                                  >
                                    <Copy size={15} />
                                  </button>
                                )}
                                {sh.canEdit && (
                                  <button
                                    type="button"
                                    className="sv-btn-icon-action"
                                    onClick={() => handleEditSharedCredential(sh)}
                                    title="Edit original shared credential"
                                  >
                                    <Pencil size={15} />
                                  </button>
                                )}
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )
        ) : secondaryNav === "SHARED_BY_ME" ? (
          /* SHARED BY ME (GRID OR LIST) */
          filteredSharedByMe.length === 0 ? (
            <div className="sv-empty-state-notice">
              {searchQuery.trim() || selectedFilter ? (
                <>
                  <Search size={42} className="sv-muted-icon" />
                  <h3>No shared credentials found</h3>
                  <p>No results match your search or filter criteria.</p>
                </>
              ) : (
                <>
                  <UserPlus size={42} className="sv-muted-icon" />
                  <h3>You haven't shared any credentials</h3>
                  <p>Click the Share icon next to any password in All Passwords to share access with another registered user.</p>
                </>
              )}
            </div>
          ) : viewMode === "grid" ? (
            /* SHARED BY ME GRID VIEW */
            <div className="sv-shared-cards-grid sv-shared-by-me-grid">
              {paginatedSharedByMe.map((sh) => {
                const status = String(sh.status || "ACTIVE").toUpperCase();
                const isActive = status === "ACTIVE";
                const statusClass = status.toLowerCase();
                const initial = (sh.credentialTitle || "").trim().charAt(0).toUpperCase() || "?";

                return (
                  <div key={sh.id} className={`sv-shared-card sv-shared-by-me-card ${!isActive ? "is-inactive" : ""}`}>
                    <div className="sv-shared-card-top">
                      <div className="sv-shared-card-identity">
                        <div className="sv-vcard-icon-avatar" aria-hidden="true">
                          {initial}
                        </div>
                        <div>
                          <h4 className="sv-shared-card-title">{sh.credentialTitle}</h4>
                          <div className="sv-card-meta-row">
                            <span className={`sv-share-status-pill ${statusClass}`}>
                              {status === "ACTIVE" ? "Active" : status === "EXPIRED" ? "Expired" : "Revoked"}
                            </span>
                          </div>
                        </div>
                      </div>
                    </div>

                    <div className="sv-shared-meta-grid">
                      <div className="sv-shared-meta-item">
                        <span className="sv-shared-meta-lbl">Recipient</span>
                        <span className="sv-tbl-user-pill">@{sh.recipientUsername || sh.recipientFullName}</span>
                      </div>
                      <div className="sv-shared-meta-item">
                        <span className="sv-shared-meta-lbl">Shared Date</span>
                        <span className="sv-shared-meta-val">{formatShortDate(sh.sharedAt)}</span>
                      </div>
                      <div className="sv-shared-meta-item">
                        <span className="sv-shared-meta-lbl">Access Expiry</span>
                        <span className="sv-shared-meta-val">
                          {sh.expiresAt ? formatDateTime(sh.expiresAt) : "Until Revoked"}
                        </span>
                      </div>
                      <div className="sv-shared-meta-item">
                        <span className="sv-shared-meta-lbl">Permissions</span>
                        <div className="sv-share-perm-chips">
                          {sh.canEdit ? (
                            <span className="sv-share-perm-chip edit">Edit</span>
                          ) : (
                            <span className="sv-share-perm-chip">View</span>
                          )}
                        </div>
                      </div>
                    </div>

                    {sh.personalMessage && (
                      <div className="sv-shared-personal-msg" title="Message to recipient">
                        <span>&ldquo;{sh.personalMessage}&rdquo;</span>
                      </div>
                    )}

                    <div className="sv-shared-card-actions">
                      {isActive && (
                        <button
                          type="button"
                          className="sv-tbl-del-btn"
                          onClick={() => handleRevokeShare(sh)}
                          title="Revoke shared access"
                        >
                          <Ban size={13} strokeWidth={2.5} />
                          <span className="sv-revoke-txt">Revoke</span>
                        </button>
                      )}
                      <button
                        type="button"
                        className="sv-tbl-del-btn sv-share-trash-btn"
                        onClick={() => handleDeleteShare(sh)}
                        title="Delete share record"
                      >
                        <Trash2 size={13} strokeWidth={2.5} />
                        <span className="sv-trash-txt">Delete</span>
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            /* SHARED BY ME LIST/TABLE VIEW */
            <div className="sv-vault-table-container">
              <table className="sv-vault-table sv-shared-by-table">
                <thead>
                  <tr>
                    <th>Credential</th>
                    <th>Recipient</th>
                    <th>Shared Date</th>
                    <th>Permissions</th>
                    <th>Expiry</th>
                    <th>Status</th>
                    <th style={{ textAlign: "right" }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {paginatedSharedByMe.map((sh) => {
                    const status = String(sh.status || "ACTIVE").toUpperCase();
                    const isActive = status === "ACTIVE";
                    const statusClass = status.toLowerCase();

                    return (
                      <tr key={sh.id} className="sv-vault-table-row">
                        <td>
                          <div className="sv-tbl-user-cell">
                            <span className="sv-tbl-title">{sh.credentialTitle}</span>
                          </div>
                        </td>
                        <td>
                          <div className="sv-tbl-user-cell">
                            <span className="sv-tbl-cell-text" style={{ fontWeight: 600 }}>
                              {sh.recipientFullName || sh.recipientUsername}
                            </span>
                          </div>
                        </td>
                        <td>
                          <span className="sv-tbl-cell-text">{formatShortDate(sh.sharedAt)}</span>
                        </td>
                        <td>
                          <div className="sv-share-perm-chips">
                            {sh.canEdit ? (
                              <span className="sv-share-perm-chip edit">Edit</span>
                            ) : (
                              <span className="sv-share-perm-chip">View</span>
                            )}
                          </div>
                        </td>
                        <td>
                          <span className="sv-tbl-cell-text">
                            {sh.expiresAt ? formatDateTime(sh.expiresAt) : "Until Revoked"}
                          </span>
                        </td>
                        <td>
                          <span className={`sv-share-status-pill ${statusClass}`}>
                            {status === "ACTIVE" ? "Active" : status === "EXPIRED" ? "Expired" : "Revoked"}
                          </span>
                        </td>
                        <td style={{ textAlign: "right" }}>
                          <div className="sv-share-owner-actions">
                            {isActive ? (
                              <button
                                type="button"
                                className="sv-tbl-del-btn"
                                onClick={() => handleRevokeShare(sh)}
                                title="Revoke shared access"
                              >
                                <Ban size={13} strokeWidth={2.5} />
                                <span className="sv-revoke-txt">Revoke</span>
                              </button>
                            ) : null}
                            <button
                              type="button"
                              className="sv-tbl-del-btn sv-share-trash-btn"
                              onClick={() => handleDeleteShare(sh)}
                              title="Delete share record"
                            >
                              <Trash2 size={13} strokeWidth={2.5} />
                              <span className="sv-trash-txt">Delete</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )
        ) : paginatedItems.length === 0 ? (
          /* EMPTY STATE */
          <div className="sv-vault-empty-zoho">
            <div className="sv-zoho-illustration-wrap">
              <svg
                className="sv-zoho-illustration-svg"
                viewBox="0 0 240 180"
                fill="none"
                xmlns="http://www.w3.org/2000/svg"
              >
                <circle cx="190" cy="40" r="3" fill="#60A5FA" opacity="0.6" />
                <circle cx="35" cy="90" r="2.5" fill={theme === "dark" ? "#A3D62E" : "#10B981"} opacity="0.7" />
                <polygon points="175,98 178,92 181,98 187,101 181,104 178,110 175,104 169,101" fill="#FBBF24" opacity="0.8" />
                <polygon points="62,48 64,44 66,48 70,50 66,52 64,56 62,52 58,50" fill={theme === "dark" ? "#A3D62E" : "#34D399"} opacity="0.8" />
                <polygon points="152,32 153,28 155,32 159,33 155,35 153,39 152,35 148,33" fill="#60A5FA" opacity="0.7" />

                <g transform="translate(38, 70) rotate(-35)">
                  <circle cx="16" cy="16" r="14" fill="#FBBF24" stroke="#D97706" strokeWidth="2.5" />
                  <circle cx="16" cy="16" r="5.5" fill="#FEF3C7" />
                  <rect x="27" y="13" width="22" height="6" rx="2" fill="#FBBF24" stroke="#D97706" strokeWidth="2" />
                  <rect x="41" y="19" width="4" height="6" rx="1" fill="#D97706" />
                  <rect x="46" y="19" width="4" height="4" rx="1" fill="#D97706" />
                </g>

                <g transform="translate(155, 30)">
                  <rect x="0" y="0" width="28" height="36" rx="4" fill="#93C5FD" stroke="#3B82F6" strokeWidth="2" />
                  <line x1="6" y1="8" x2="22" y2="8" stroke="#1D4ED8" strokeWidth="2" strokeLinecap="round" />
                  <line x1="6" y1="14" x2="22" y2="14" stroke="#1D4ED8" strokeWidth="2" strokeLinecap="round" />
                  <line x1="6" y1="20" x2="16" y2="20" stroke="#1D4ED8" strokeWidth="2" strokeLinecap="round" />
                </g>

                <path
                  d="M88 78 V52 C88 34.3 102.3 20 120 20 C137.7 20 152 34.3 152 52 V78"
                  fill="none"
                  stroke="#6B7280"
                  strokeWidth="11"
                  strokeLinecap="round"
                />
                <rect
                  x="72"
                  y="74"
                  width="96"
                  height="82"
                  rx="18"
                  fill="#8B5CF6"
                  stroke="#6D28D9"
                  strokeWidth="4"
                />
                <circle cx="120" cy="106" r="6.5" fill="#FFFFFF" />
                <polygon points="117,108 123,108 124,124 116,124" fill="#FFFFFF" />

                <g transform="translate(150, 118)">
                  <rect x="0" y="0" width="42" height="18" rx="5" fill="#FEF3C7" stroke="#F59E0B" strokeWidth="2" />
                  <circle cx="9" cy="9" r="2.2" fill="#D97706" />
                  <circle cx="16" cy="9" r="2.2" fill="#D97706" />
                  <circle cx="23" cy="9" r="2.2" fill="#D97706" />
                  <circle cx="30" cy="9" r="2.2" fill="#D97706" />
                  <circle cx="37" cy="9" r="2.2" fill="#D97706" />
                </g>
              </svg>
            </div>

            <h3>
              {secondaryNav === "TRASH"
                ? "Trash is empty"
                : secondaryNav === "FAVORITES"
                ? "No favourites yet"
                : "No passwords found"}
            </h3>
            <p>
              {secondaryNav === "TRASH"
                ? "Deleted credentials will be safely retained here until permanently removed."
                : secondaryNav === "FAVORITES"
                ? "Click the star icon on any password in All Passwords to add it to your favourites."
                : searchQuery
                ? `No passwords match "${searchQuery}".`
                : "Add your website, email, or application logins with AES-256-GCM encryption."}
            </p>
            {secondaryNav !== "TRASH" && secondaryNav !== "FAVORITES" && (
              <button
                type="button"
                className="sv-btn-add-vault sv-empty-cta-btn"
                onClick={() => setIsAddModalOpen(true)}
              >
                <Plus size={16} />
                <span>Add Password</span>
              </button>
            )}
          </div>
        ) : viewMode === "list" ? (
          /* 5. TABLE / LIST VIEW */
          <div className="sv-vault-table-container">
            <table className="sv-vault-table">
              <thead>
                <tr>
                  <th style={{ width: "80px", textAlign: "center" }}>Favourite</th>
                  <th>Service</th>
                  <th>Username</th>
                  <th>Website</th>
                  <th>Last Updated</th>
                  <th style={{ textAlign: "right" }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {paginatedItems.map((item) => {
                  const isChecked = selectedRowIds.has(item.id);
                  const isItemBreached = Boolean(
                    item.breached || item.isBreached || item.breachTimesSeen > 0 || item.siteBreachName
                  );
                  const breachTooltip =
                    item.breachTimesSeen > 0
                      ? `Breached: seen ${Number(item.breachTimesSeen).toLocaleString()} times in breaches, change this password`
                      : item.siteBreachName
                      ? `Site breach (${item.siteBreachName}) detected, change this password`
                      : "Compromised credential detected";

                  return (
                    <tr key={item.id} className={`sv-vault-table-row ${isChecked ? "row-selected" : ""} ${isItemBreached ? "row-breached" : ""}`}>
                      {/* Favorite Star */}
                      <td style={{ textAlign: "center" }}>
                        {secondaryNav !== "TRASH" ? (
                          <button
                            type="button"
                            className="sv-tbl-fav-btn"
                            onClick={() => handleToggleFavorite(item)}
                            title={item.isFavorite ? "Remove favourite" : "Mark as favourite"}
                          >
                            <Star
                              size={16}
                              fill={item.isFavorite ? "#eab308" : "none"}
                              color={item.isFavorite ? "#eab308" : "#94a3b8"}
                            />
                          </button>
                        ) : (
                          <span style={{ color: "#94a3b8", fontSize: "13px" }}>🗑</span>
                        )}
                      </td>

                      {/* Service */}
                      <td>
                        <div className="sv-tbl-name-cell">
                          {isItemBreached && (
                            <div className="sv-tbl-service-badge is-breached">
                              <AlertTriangle size={14} />
                            </div>
                          )}
                          <div className="sv-tbl-name-texts">
                            <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                              <button
                                type="button"
                                className="sv-tbl-title-btn"
                                onClick={() => handleOpenDetails(item)}
                                title="View credential details"
                              >
                                {item.title}
                              </button>
                              {isItemBreached && (
                                <span
                                  className="sv-breach-row-warn"
                                  title={breachTooltip}
                                  onClick={() => handleOpenDetails(item)}
                                >
                                  <AlertTriangle size={13} />
                                  <span>Breached</span>
                                </span>
                              )}
                            </div>
                          </div>
                        </div>
                      </td>

                      {/* Username */}
                      <td>
                        <div className="sv-tbl-user-cell">
                          <span className="sv-tbl-cell-text">{item.username || "—"}</span>
                          {item.username && (
                            <button
                              type="button"
                              className="sv-tbl-icon-btn"
                              onClick={() => handleCopy(item.username, `Username`, item.id)}
                              title="Copy Username"
                            >
                              {copiedField === `Username` ? (
                                <Check size={16} strokeWidth={2.5} className="sv-text-green" />
                              ) : (
                                <Copy size={16} strokeWidth={2.5} />
                              )}
                            </button>
                          )}
                        </div>
                      </td>

                      {/* Website */}
                      <td>
                        {item.websiteUrl ? (
                          <a
                            href={item.websiteUrl.startsWith("http") ? item.websiteUrl : `https://${item.websiteUrl}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="sv-tbl-url-link"
                            title={item.websiteUrl}
                            onClick={() => recordUsage(item.id)}
                          >
                            <Globe size={16} strokeWidth={2.5} className="sv-url-globe-icon" />
                            <span>{item.websiteUrl.replace(/^https?:\/\/(www\.)?/, "")}</span>
                            <ExternalLink size={14} strokeWidth={2.5} />
                          </a>
                        ) : (
                          <span className="sv-tbl-muted">—</span>
                        )}
                      </td>

                      {/* Last Updated */}
                      <td>
                        <span className="sv-tbl-muted">
                          {formatShortDate(item.updatedAt || item.createdAt)}
                        </span>
                      </td>

                      {/* Action: Eye (View Credential Details) + Share + Edit + Trash */}
                      <td style={{ textAlign: "right" }}>
                        <div className="sv-tbl-actions">
                          {secondaryNav === "TRASH" ? (
                            <>
                              <button
                                type="button"
                                className="sv-tbl-restore-btn"
                                onClick={() => handleRestoreFromTrash(item)}
                                title="Restore to All Passwords"
                              >
                                <RotateCcw size={14} strokeWidth={2.5} />
                                <span>Restore</span>
                              </button>
                              <button
                                type="button"
                                className="sv-tbl-del-perm-btn"
                                onClick={() => handleDeletePermanently(item)}
                                title="Permanently Delete"
                              >
                                <Trash2 size={15} strokeWidth={2.5} />
                              </button>
                            </>
                          ) : (
                            <>
                              {/* Eye button -> displays full Credential Details Modal */}
                              <button
                                type="button"
                                className={`sv-tbl-action-btn ${isItemBreached ? "sv-action-breach" : ""}`}
                                onClick={() => handleOpenDetails(item)}
                                title={isItemBreached ? breachTooltip : "View Credential Details"}
                              >
                                <Eye size={17} strokeWidth={2.5} />
                              </button>
                              {/* Share button */}
                              <button
                                type="button"
                                className="sv-tbl-action-btn"
                                onClick={() => openShareModal(item)}
                                title="Share credential"
                              >
                                <Share2 size={17} strokeWidth={2.5} />
                              </button>
                              {/* Edit button */}
                              <button
                                type="button"
                                className="sv-tbl-action-btn"
                                onClick={() => setEditingItem(item)}
                                title="Edit Password"
                              >
                                <Pencil size={17} strokeWidth={2.5} />
                              </button>
                              {/* Trash button */}
                              <button
                                type="button"
                                className="sv-tbl-action-btn sv-action-delete"
                                onClick={() => handleMoveToTrash(item)}
                                title="Move to Trash"
                              >
                                <Trash2 size={17} strokeWidth={2.5} />
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          /* 6. GRID VIEW */
          <div className="sv-vault-cards-grid">
            {paginatedItems.map((item) => {
              const isItemBreached = Boolean(
                item.breached || item.isBreached || item.breachTimesSeen > 0 || item.siteBreachName
              );
              const serviceInitial = (item.title || "").trim().charAt(0).toUpperCase() || "?";
              const itemTags = Array.isArray(item.tags)
                ? item.tags.map((t) => String(t).trim()).filter(Boolean)
                : [];
              const visibleTags = itemTags.slice(0, 2);
              const extraTagCount = itemTags.length > 2 ? itemTags.length - 2 : 0;

              return (
                <div key={item.id} className={`sv-vcard ${isItemBreached ? "sv-vcard-breached" : ""}`}>
                  <div className="sv-vcard-top">
                    <div className="sv-vcard-branding">
                      <div
                        className={`sv-vcard-icon-avatar ${isItemBreached ? "is-breached" : ""}`}
                        aria-hidden="true"
                      >
                        {serviceInitial}
                      </div>
                      <div className="sv-vcard-title-group">
                        <div className="sv-vcard-title-row">
                          <h4
                            className="sv-vcard-title"
                            title={item.title}
                            onClick={() => handleOpenDetails(item)}
                          >
                            {item.title}
                          </h4>
                          {isItemBreached && (
                            <span
                              className="sv-breach-row-warn"
                              title={
                                item.breachTimesSeen > 0
                                  ? `Seen ${Number(item.breachTimesSeen).toLocaleString()} times in breaches, change this password`
                                  : `Site breach: ${item.siteBreachName}`
                              }
                              onClick={() => handleOpenDetails(item)}
                            >
                              <AlertTriangle size={12} />
                            </span>
                          )}
                        </div>
                        <div className="sv-card-meta-row">
                          <span className="sv-badge-item">{item.category || "Website"}</span>
                        </div>
                      </div>
                    </div>
                    {secondaryNav !== "TRASH" && (
                      <button
                        type="button"
                        className="sv-vcard-star-btn"
                        onClick={() => handleToggleFavorite(item)}
                        title={item.isFavorite ? "Remove favourite" : "Star favourite"}
                      >
                        <Star
                          size={16}
                          fill={item.isFavorite ? "#eab308" : "none"}
                          color={item.isFavorite ? "#eab308" : "#94a3b8"}
                        />
                      </button>
                    )}
                  </div>

                  {itemTags.length > 0 && (
                    <div className="sv-vcard-tags-row" aria-label="Tags">
                      {visibleTags.map((tag) => (
                        <span key={tag} className="sv-vcard-tag-chip" title={tag}>
                          {tag}
                        </span>
                      ))}
                      {extraTagCount > 0 && (
                        <span
                          className="sv-vcard-tag-more"
                          title={itemTags.slice(2).join(", ")}
                        >
                          +{extraTagCount}
                        </span>
                      )}
                    </div>
                  )}

                  <div className="sv-vcard-fields">
                    <div className="sv-vcard-field">
                      <label className="sv-vcard-label">Username</label>
                      <div className="sv-vcard-val-row">
                        <span className="sv-vcard-val" title={item.username || ""}>
                          {item.username || "—"}
                        </span>
                        {item.username && (
                          <button
                            type="button"
                            className="sv-vcard-mini-btn"
                            onClick={() => handleCopy(item.username, "Username", item.id)}
                            title="Copy Username"
                          >
                            <Copy size={13} />
                          </button>
                        )}
                      </div>
                    </div>

                    {item.websiteUrl && (
                      <div className="sv-vcard-field">
                        <label className="sv-vcard-label">Website</label>
                        <a
                          href={item.websiteUrl.startsWith("http") ? item.websiteUrl : `https://${item.websiteUrl}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="sv-vcard-link"
                          title={item.websiteUrl}
                          onClick={() => recordUsage(item.id)}
                        >
                          <span className="sv-vcard-link-text">
                            {item.websiteUrl.replace(/^https?:\/\/(www\.)?/, "")}
                          </span>
                          <ExternalLink size={12} />
                        </a>
                      </div>
                    )}
                  </div>

                  <div className="sv-vcard-footer">
                    <span className="sv-vcard-date">
                      {formatDateTime(item.updatedAt || item.createdAt)}
                    </span>
                    <div className="sv-vcard-actions">
                      {secondaryNav === "TRASH" ? (
                        <>
                          <button
                            type="button"
                            className="sv-tbl-restore-btn"
                            onClick={() => handleRestoreFromTrash(item)}
                            title="Restore"
                          >
                            <RotateCcw size={14} strokeWidth={2.5} />
                            <span>Restore</span>
                          </button>
                          <button
                            type="button"
                            className="sv-tbl-del-perm-btn"
                            onClick={() => handleDeletePermanently(item)}
                            title="Delete Permanently"
                          >
                            <Trash2 size={14} strokeWidth={2.5} />
                          </button>
                        </>
                      ) : (
                        <>
                          <button
                            type="button"
                            className={`sv-vcard-icon-action ${isItemBreached ? "sv-action-breach" : ""}`}
                            onClick={() => handleOpenDetails(item)}
                            title="View Credential Details"
                          >
                            <Eye size={17} strokeWidth={2.5} />
                          </button>
                          <button
                            type="button"
                            className="sv-vcard-icon-action"
                            onClick={() => openShareModal(item)}
                            title="Share"
                          >
                            <Share2 size={17} strokeWidth={2.5} />
                          </button>
                          <button
                            type="button"
                            className="sv-vcard-icon-action"
                            onClick={() => setEditingItem(item)}
                            title="Edit"
                          >
                            <Pencil size={17} strokeWidth={2.5} />
                          </button>
                          <button
                            type="button"
                            className="sv-vcard-icon-action del"
                            onClick={() => handleMoveToTrash(item)}
                            title="Move to Trash"
                          >
                            <Trash2 size={17} strokeWidth={2.5} />
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </main>

      {/* SHARE CREDENTIAL DRAWER (Right-side slide-in drawer) */}
      {shareModalItem && (
        <div className="sv-modal-backdrop sv-drawer-backdrop" onClick={() => setShareModalItem(null)}>
          <div className="sv-modal-dialog sv-share-dialog sv-share-drawer" onClick={(e) => e.stopPropagation()}>
            <div className="sv-modal-header sv-drawer-header">
              <div className="sv-modal-title-wrap">
                <Share2 size={18} className="sv-modal-icon-accent" />
                <h3>Share Credential</h3>
              </div>
              <button
                type="button"
                className="sv-modal-close-btn sv-drawer-close-btn"
                onClick={() => setShareModalItem(null)}
                aria-label="Close"
                title="Close"
              >
                <X size={18} />
              </button>
            </div>

            <form onSubmit={handleShareSubmit} className="sv-share-drawer-form">
              <div className="sv-modal-body sv-share-drawer-body">
                {shareModalError && (
                  <div className="sv-share-error-alert" role="alert">
                    <AlertCircle size={16} />
                    <span>{shareModalError}</span>
                  </div>
                )}

                {/* Recipient Input */}
                <div className="sv-share-field">
                  <label className="sv-share-field-label">Recipient Email *</label>
                  <div className="sv-share-input-wrap">
                    <input
                      type="email"
                      required
                      placeholder="e.g. colleague@example.com"
                      value={shareRecipient}
                      onChange={(e) => {
                        setShareRecipient(e.target.value);
                        if (shareModalError) setShareModalError("");
                        if (recipientError) setRecipientError("");
                      }}
                      className={`sv-share-input ${recipientError ? "has-error" : validatedRecipient ? "is-valid" : ""}`}
                      autoFocus
                    />
                    {isValidatingRecipient && (
                      <div className="sv-share-input-spinner" title="Validating user...">
                        <RefreshCw size={14} className="sv-spin" />
                      </div>
                    )}
                  </div>

                  {/* Unregistered / Error Display */}
                  {recipientError && !isValidatingRecipient && (
                    <div className="sv-share-recipient-unregistered">
                      <AlertCircle size={15} className="sv-share-invalid-icon" />
                      <span>{recipientError}</span>
                    </div>
                  )}
                </div>

                {/* Permission Settings: Expandable Dropdown / Accordion */}
                <div className="sv-share-field">
                  <label className="sv-share-field-label">Permission Settings</label>
                  <div className="sv-share-perm-accordion">
                    <button
                      type="button"
                      className={`sv-share-perm-trigger ${isPermissionsDropdownOpen ? "expanded" : ""}`}
                      onClick={() => setIsPermissionsDropdownOpen((prev) => !prev)}
                      aria-expanded={isPermissionsDropdownOpen}
                    >
                      <div className="sv-share-perm-trigger-left">
                        <SlidersHorizontal size={15} className="sv-share-perm-icon" />
                        <span className="sv-share-perm-trigger-title">Permissions</span>
                      </div>
                      <div className="sv-share-perm-trigger-right">
                        <span className="sv-share-perm-badge">
                          {shareCanEdit ? "Edit Password" : "View Password"}
                        </span>
                        <ChevronDown
                          size={16}
                          className={`sv-share-perm-chevron ${isPermissionsDropdownOpen ? "open" : ""}`}
                        />
                      </div>
                    </button>

                    {isPermissionsDropdownOpen && (
                      <div className="sv-share-perm-dropdown-content">
                        <label className={`sv-share-perm-row ${!shareCanEdit ? "checked" : ""}`} style={{ alignItems: "center" }}>
                          <input
                            type="radio"
                            name="sv_share_permission"
                            checked={!shareCanEdit}
                            onChange={() => setShareCanEdit(false)}
                            className="sv-share-radio"
                          />
                          <span className="sv-share-perm-title">View Password</span>
                        </label>

                        <label className={`sv-share-perm-row ${shareCanEdit ? "checked" : ""}`} style={{ alignItems: "center" }}>
                          <input
                            type="radio"
                            name="sv_share_permission"
                            checked={shareCanEdit}
                            onChange={() => setShareCanEdit(true)}
                            className="sv-share-radio"
                          />
                          <span className="sv-share-perm-title">Edit Password</span>
                        </label>
                      </div>
                    )}
                  </div>
                </div>

                {/* Access Duration: Separate Dropdown */}
                <div className="sv-share-field">
                  <label className="sv-share-field-label">Access Duration</label>
                  <select
                    value={shareDuration}
                    onChange={(e) => setShareDuration(e.target.value)}
                    className="sv-share-select"
                  >
                    <option value="1_DAY">1 Day</option>
                    <option value="7_DAYS">7 Days</option>
                    <option value="30_DAYS">30 Days</option>
                    <option value="UNTIL_REVOKED">Until Manually Revoked</option>
                  </select>
                </div>

                {/* Optional Personal Message */}
                <div className="sv-share-field">
                  <label className="sv-share-field-label">
                    <span>Optional  Message</span>
                    <span className="sv-share-char-count">{shareMessage.length}/500</span>
                  </label>
                  <textarea
                    rows={3}
                    maxLength={500}
                    placeholder="Add an optional note for the recipient "
                    value={shareMessage}
                    onChange={(e) => setShareMessage(e.target.value)}
                    className="sv-share-textarea"
                  />
                </div>
              </div>

              {/* Fixed Footer */}
              <div className="sv-modal-footer sv-share-drawer-footer">
                <button
                  type="button"
                  className="sv-modal-btn-cancel sv-share-btn-cancel"
                  onClick={() => setShareModalItem(null)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={
                    isSharingSubmitting ||
                    !shareRecipient.trim() ||
                    isValidatingRecipient ||
                    recipientError === "You cannot share a credential with yourself."
                  }
                  className="sv-modal-btn-submit sv-share-btn-submit"
                >
                  {isSharingSubmitting ? "Sharing..." : "Share"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MANAGE SHARE PERMISSIONS MODAL */}
      {managePermShare && (
        <div className="sv-modal-backdrop" onClick={() => setManagePermShare(null)}>
          <div className="sv-modal-dialog sv-share-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="sv-modal-header">
              <div className="sv-modal-title-wrap">
                <SlidersHorizontal size={20} className="sv-modal-icon-accent" />
                <h3>Manage Permissions</h3>
              </div>
              <button
                type="button"
                className="sv-modal-close-btn"
                onClick={() => setManagePermShare(null)}
                aria-label="Close"
              >
                <X size={20} />
              </button>
            </div>
            <form onSubmit={handleUpdatePermissions} className="sv-share-form">
              <div className="sv-modal-body sv-share-modal-body">
                <p className="sv-share-desc">
                  Update permissions for <strong>{managePermShare.credentialTitle}</strong> shared with <strong>@{managePermShare.recipientUsername}</strong>.
                </p>
                {permModalError && (
                  <div className="sv-share-error-alert" role="alert">
                    <AlertCircle size={17} />
                    <span>{permModalError}</span>
                  </div>
                )}
                <div className="sv-share-field">
                  <label className="sv-share-field-label">Permission Settings</label>
                  <div className="sv-share-perm-options">
                    <label className={`sv-share-perm-row ${permForm.canView ? "checked" : ""}`}>
                      <input
                        type="checkbox"
                        checked={permForm.canView}
                        onChange={(e) => setPermForm((p) => ({ ...p, canView: e.target.checked }))}
                        className="sv-share-checkbox"
                      />
                      <div className="sv-share-perm-text">
                        <span className="sv-share-perm-title">View Permission</span>
                        <span className="sv-share-perm-desc">Recipient can view shared credential details.</span>
                      </div>
                    </label>
                    <label className={`sv-share-perm-row ${permForm.canCopy ? "checked" : ""}`}>
                      <input
                        type="checkbox"
                        checked={permForm.canCopy}
                        onChange={(e) => setPermForm((p) => ({ ...p, canCopy: e.target.checked }))}
                        className="sv-share-checkbox"
                      />
                      <div className="sv-share-perm-text">
                        <span className="sv-share-perm-title">Copy Password Permission</span>
                        <span className="sv-share-perm-desc">Recipient can copy the saved password.</span>
                      </div>
                    </label>
                    <label className={`sv-share-perm-row ${permForm.canEdit ? "checked" : ""}`}>
                      <input
                        type="checkbox"
                        checked={permForm.canEdit}
                        onChange={(e) => setPermForm((p) => ({ ...p, canEdit: e.target.checked }))}
                        className="sv-share-checkbox"
                      />
                      <div className="sv-share-perm-text">
                        <span className="sv-share-perm-title">Edit Permission</span>
                        <span className="sv-share-perm-desc">Recipient changes update your original credential.</span>
                      </div>
                    </label>
                  </div>
                  <div className={`sv-share-edit-explain ${permForm.canEdit ? "active" : ""}`}>
                    <AlertTriangle size={17} className="sv-share-warn-icon" />
                    <div className="sv-share-warn-text">
                      <strong>Important:</strong> Edits made by the recipient immediately modify the original credential record.
                    </div>
                  </div>
                </div>
              </div>
              <div className="sv-modal-footer sv-share-modal-footer">
                <button type="button" className="sv-modal-btn-cancel sv-share-btn-cancel" onClick={() => setManagePermShare(null)}>
                  Cancel
                </button>
                <button type="submit" disabled={isPermSaving} className="sv-modal-btn-submit sv-share-btn-submit">
                  {isPermSaving ? "Saving..." : "Save Permissions"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* EXTEND SHARE EXPIRY MODAL */}
      {extendShareItem && (
        <div className="sv-modal-backdrop" onClick={() => setExtendShareItem(null)}>
          <div className="sv-modal-dialog sv-share-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="sv-modal-header">
              <div className="sv-modal-title-wrap">
                <Calendar size={20} className="sv-modal-icon-accent" />
                <h3>Extend Access Expiry</h3>
              </div>
              <button
                type="button"
                className="sv-modal-close-btn"
                onClick={() => setExtendShareItem(null)}
                aria-label="Close"
              >
                <X size={20} />
              </button>
            </div>
            <form onSubmit={handleExtendExpiry} className="sv-share-form">
              <div className="sv-modal-body sv-share-modal-body">
                <p className="sv-share-desc">
                  Extend access duration for <strong>{extendShareItem.credentialTitle}</strong> shared with <strong>@{extendShareItem.recipientUsername}</strong>.
                </p>
                <div className="sv-share-info-card">
                  <span className="sv-share-info-lbl">Current Expiry:</span>
                  <strong className="sv-share-info-val">
                    {extendShareItem.expiresAt ? formatDateTime(extendShareItem.expiresAt) : "Until Manually Revoked"}
                  </strong>
                </div>
                {extendModalError && (
                  <div className="sv-share-error-alert" role="alert">
                    <AlertCircle size={17} />
                    <span>{extendModalError}</span>
                  </div>
                )}
                <div className="sv-share-field">
                  <label className="sv-share-field-label">Extend By / Set Access Duration</label>
                  <select
                    value={extendDuration}
                    onChange={(e) => setExtendDuration(e.target.value)}
                    className="sv-share-select"
                  >
                    <option value="1_HOUR">+ 1 Hour</option>
                    <option value="24_HOURS">+ 24 Hours</option>
                    <option value="7_DAYS">+ 7 Days</option>
                    <option value="30_DAYS">+ 30 Days</option>
                    <option value="UNTIL_REVOKED">Until Manually Revoked</option>
                  </select>
                </div>
              </div>
              <div className="sv-modal-footer sv-share-modal-footer">
                <button type="button" className="sv-modal-btn-cancel sv-share-btn-cancel" onClick={() => setExtendShareItem(null)}>
                  Cancel
                </button>
                <button type="submit" disabled={isExtendSaving} className="sv-modal-btn-submit sv-share-btn-submit">
                  {isExtendSaving ? "Updating..." : "Update Expiry"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* CREATE NEW FOLDER MODAL */}
      {isNewFolderModalOpen && (
        <div className="sv-modal-backdrop">
          <div className="sv-modal-dialog">
            <div className="sv-modal-header">
              <div className="sv-modal-title-wrap">
                <Folder size={18} className="sv-modal-icon-accent" />
                <h3>Create New Folder</h3>
              </div>
              <button
                type="button"
                className="sv-modal-close-btn"
                onClick={() => setIsNewFolderModalOpen(false)}
              >
                <X size={18} />
              </button>
            </div>
            <form onSubmit={handleCreateFolderSubmit} className="sv-modal-body">
              <div className="sv-modal-field">
                <label>Folder Name *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Work, Finance, Social"
                  value={newFolderName}
                  onChange={(e) => setNewFolderName(e.target.value)}
                  className="sv-modal-input"
                  autoFocus
                />
              </div>
              <div className="sv-modal-footer">
                <button
                  type="button"
                  className="sv-modal-btn-cancel"
                  onClick={() => setIsNewFolderModalOpen(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={!newFolderName.trim()}
                  className="sv-modal-btn-submit"
                >
                  Create Folder
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* CREDENTIAL DETAILS DRAWER (Slides in from right side) */}
      {detailsItem && (
        <div className="sv-modal-backdrop sv-drawer-backdrop" onClick={() => setDetailsItem(null)}>
          <div className="sv-modal-dialog sv-details-dialog sv-details-drawer" onClick={(e) => e.stopPropagation()}>
            <div className="sv-modal-header sv-drawer-header">
              <div className="sv-modal-title-wrap">
                {detailsItem.breached || detailsItem.isBreached || detailsItem.breachTimesSeen > 0 || detailsItem.siteBreachName ? (
                  <AlertTriangle size={18} color="#ef4444" />
                ) : (
                  <ShieldCheck size={18} className="sv-modal-icon-accent" />
                )}
                <h3>{detailsItem.title}</h3>
              </div>
              <button
                type="button"
                className="sv-modal-close-btn sv-drawer-close-btn"
                onClick={() => setDetailsItem(null)}
                title="Close drawer"
              >
                <X size={18} />
              </button>
            </div>

            <div className="sv-modal-body">
              {detailsLoading ? (
                <div style={{ display: "flex", alignItems: "center", gap: "10px", padding: "12px 0" }}>
                  <RefreshCw size={16} className="sv-spin" />
                  <span>Loading credential details...</span>
                </div>
              ) : (
                <>
                  {/* Prominent Breach Notice inside Credential Details (only for owner) */}
                  {!detailsItem._sharedShare && (detailsItem.breached || detailsItem.isBreached || detailsItem.breachTimesSeen > 0 || detailsItem.siteBreachName) && (
                    <div className="sv-breach-detail-notice" role="alert">
                      <AlertTriangle size={18} />
                      <div>
                        <strong>Security Alert: Credential Compromised</strong>
                        {detailsItem.breachTimesSeen > 0 && (
                          <p>
                            Seen <strong>{Number(detailsItem.breachTimesSeen).toLocaleString()}</strong> times in breaches, change this password.
                          </p>
                        )}
                        {detailsItem.siteBreachName && (
                          <p>
                            Website matched known breach: <strong>{detailsItem.siteBreachName}</strong> — change this password.
                          </p>
                        )}
                      </div>
                    </div>
                  )}

                  {!detailsItem._sharedShare && detailsItem.breachLastError && (
                    <div className="sv-breach-error-inline" style={{ marginBottom: "12px" }}>
                      <AlertTriangle size={14} />
                      <span>Last breach check failed (will retry next scan): {detailsItem.breachLastError}</span>
                    </div>
                  )}

                  {detailsItem._sharedShare ? (
                    /* RECIPIENT VIEW: ONLY USERNAME, PASSWORD, AND MESSAGE (NO CATEGORY, FOLDER, TAGS, NOTES, URL) */
                    <div className="sv-details-grid">
                      <div className="sv-details-row">
                        <span className="sv-details-lbl">Username / Email</span>
                        <div className="sv-details-val-flex">
                          <span>{detailsItem.username || "—"}</span>
                          {detailsItem.username && (
                            <button
                              type="button"
                              className="sv-tbl-icon-btn"
                              onClick={() => handleCopy(detailsItem.username, "Username", detailsItem.id)}
                              title="Copy Username"
                            >
                              <Copy size={14} />
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="sv-details-row">
                        <span className="sv-details-lbl">Password</span>
                        <div className="sv-details-val-flex">
                          <span className={detailsRevealPwd ? "mono" : "dots-eight"}>
                            {detailsRevealPwd ? (detailsItem.password || decryptedPasswords[detailsItem.id] || "••••••••") : "••••••••"}
                          </span>
                          <button
                            type="button"
                            className="sv-tbl-icon-btn"
                            onClick={handleToggleDetailsPassword}
                            title={detailsRevealPwd ? "Hide Password" : "Show Password"}
                          >
                            {detailsRevealPwd ? <EyeOff size={14} /> : <Eye size={14} />}
                          </button>
                          {detailsItem._sharedShare.canCopy && (
                            <button
                              type="button"
                              className="sv-tbl-icon-btn"
                              onClick={() => handleCopySharedPassword(detailsItem._sharedShare)}
                              title="Copy Password"
                            >
                              <Copy size={14} />
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="sv-details-row">
                        <span className="sv-details-lbl">Message</span>
                        <span className="sv-details-val sv-details-notes-val">
                          {(detailsItem._sharedShare.personalMessage || detailsItem.personalMessage || "").trim() || "—"}
                        </span>
                      </div>
                    </div>
                  ) : (
                    /* OWNER VIEW: FULL DETAILS (CATEGORY, FOLDER, TAGS, USERNAME, PASSWORD, URL, NOTES, LAST UPDATED) */
                    <div className="sv-details-grid">
                      <div className="sv-details-row">
                        <span className="sv-details-lbl">Category</span>
                        <span className="sv-details-val">{detailsItem.category || "Other Websites"}</span>
                      </div>
                      <div className="sv-details-row">
                        <span className="sv-details-lbl">Folder</span>
                        <span className="sv-details-val">{detailsItem.folderName || "No folder"}</span>
                      </div>
                      <div className="sv-details-row">
                        <span className="sv-details-lbl">Tags</span>
                        <div className="sv-details-tags-list">
                          {Array.isArray(detailsItem.tags) && detailsItem.tags.length > 0 ? (
                            detailsItem.tags.map((tag) => (
                              <span key={tag} className="sv-details-tag-chip">
                                {tag}
                              </span>
                            ))
                          ) : (
                            <span className="sv-details-val">—</span>
                          )}
                        </div>
                      </div>
                      <div className="sv-details-row">
                        <span className="sv-details-lbl">Username / Email</span>
                        <div className="sv-details-val-flex">
                          <span>{detailsItem.username || "—"}</span>
                          {detailsItem.username && (
                            <button
                              type="button"
                              className="sv-tbl-icon-btn"
                              onClick={() => handleCopy(detailsItem.username, "Username", detailsItem.id)}
                              title="Copy Username"
                            >
                              <Copy size={14} />
                            </button>
                          )}
                        </div>
                      </div>
                      <div className="sv-details-row">
                        <span className="sv-details-lbl">Password</span>
                        <div className="sv-details-val-flex">
                          <span className={detailsRevealPwd ? "mono" : "dots-eight"}>
                            {detailsRevealPwd ? (detailsItem.password || decryptedPasswords[detailsItem.id] || "••••••••") : "••••••••"}
                          </span>
                          <button
                            type="button"
                            className="sv-tbl-icon-btn"
                            onClick={handleToggleDetailsPassword}
                            title={detailsRevealPwd ? "Hide Password" : "Show Password"}
                          >
                            {detailsRevealPwd ? <EyeOff size={14} /> : <Eye size={14} />}
                          </button>
                          <button
                            type="button"
                            className="sv-tbl-icon-btn"
                            onClick={() => handleCopyPassword(detailsItem)}
                            title="Copy Password"
                          >
                            <Copy size={14} />
                          </button>
                        </div>
                      </div>
                      <div className="sv-details-row">
                        <span className="sv-details-lbl">Website URL</span>
                        <span className="sv-details-val">{detailsItem.websiteUrl || "—"}</span>
                      </div>
                      <div className="sv-details-row">
                        <span className="sv-details-lbl">Notes</span>
                        <span className="sv-details-val sv-details-notes-val">{detailsItem.notes || "—"}</span>
                      </div>
                      <div className="sv-details-row">
                        <span className="sv-details-lbl">Last Updated</span>
                        <span className="sv-details-val">{formatDateTime(detailsItem.updatedAt || detailsItem.createdAt)}</span>
                      </div>
                    </div>
                  )}
                </>
              )}

              <div className="sv-modal-footer">
                <button
                  type="button"
                  className="sv-modal-btn-cancel"
                  onClick={() => setDetailsItem(null)}
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
