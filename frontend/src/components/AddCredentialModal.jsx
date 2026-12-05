import React, { useState, useEffect, useMemo } from "react";
import {
  Lock,
  Key,
  Globe,
  Folder,
  Tag as TagIcon,
  Star,
  Eye,
  EyeOff,
  Copy,
  Check,
  RefreshCw,
  Plus,
  X,
  AlertCircle,
  AlertTriangle,
  FileText,
  ShieldCheck,
  Sparkles,
  PlusCircle,
  MinusCircle
} from "lucide-react";

/**
 * Cryptographically Secure Password Generator matching Zoho Vault Flyout
 * Exactly minimum 8 characters, maximum 14 characters.
 * Guarantees: one upper, one lower, one special character, and number
 */
export function generateSecurePassword({
  length = 14,
  useUpper = true,
  useLower = true,
  useNumbers = true,
  useSpecial = true
} = {}) {
  const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const LOWER = "abcdefghijklmnopqrstuvwxyz";
  const DIGITS = "0123456789";
  const SYMBOLS = "!@#$%^&*()_+~|}{[]:;?><,./-=";

  // Enforce strictly minimum 8 and maximum 14 characters
  const targetLen = Math.min(14, Math.max(8, length || 14));

  let pool = "";
  if (useUpper) pool += UPPER;
  if (useLower) pool += LOWER;
  if (useNumbers) pool += DIGITS;
  if (useSpecial) pool += SYMBOLS;
  if (!pool) pool = UPPER + LOWER + DIGITS;

  const getCryptoRandomChar = (charSet) => {
    const arr = new Uint32Array(1);
    window.crypto.getRandomValues(arr);
    return charSet[arr[0] % charSet.length];
  };

  // Guarantee: one upper, one lower, number, and one special character
  const requiredChars = [];
  if (useUpper) requiredChars.push(getCryptoRandomChar(UPPER));
  if (useLower) requiredChars.push(getCryptoRandomChar(LOWER));
  if (useNumbers) requiredChars.push(getCryptoRandomChar(DIGITS));
  if (useSpecial) requiredChars.push(getCryptoRandomChar(SYMBOLS));

  const remainingCount = Math.max(0, targetLen - requiredChars.length);
  const remainingChars = [];
  for (let i = 0; i < remainingCount; i++) {
    remainingChars.push(getCryptoRandomChar(pool));
  }

  const combined = [...requiredChars, ...remainingChars];
  for (let i = combined.length - 1; i > 0; i--) {
    const rand = new Uint32Array(1);
    window.crypto.getRandomValues(rand);
    const j = rand[0] % (i + 1);
    const temp = combined[i];
    combined[i] = combined[j];
    combined[j] = temp;
  }

  return combined.slice(0, targetLen).join("");
}

/**
 * Renders characters with Zoho Vault syntax coloring
 */
function renderColoredPassword(pwd) {
  if (!pwd) return null;
  return pwd.split("").map((ch, idx) => {
    let color = "#1e293b";
    if (/[0-9]/.test(ch)) color = "#d97706"; // amber for numbers
    else if (/[A-Z]/.test(ch)) color = "#2563eb"; // blue for uppercase
    else if (/[a-z]/.test(ch)) color = "#059669"; // green for lowercase
    else color = "#dc2626"; // red for symbols
    return (
      <span key={idx} style={{ color, fontWeight: 700 }}>
        {ch}
      </span>
    );
  });
}

/**
 * Live Password Strength Evaluator: Weak, Medium, Strong
 */
export function evaluateLiveStrength(pwd) {
  if (!pwd) {
    return { score: 0, label: "Empty", color: "#64748b", percent: 0 };
  }

  const hasLength8 = pwd.length >= 8;
  const hasLength12 = pwd.length >= 12;
  const hasUpper = /[A-Z]/.test(pwd);
  const hasLower = /[a-z]/.test(pwd);
  const hasNumber = /[0-9]/.test(pwd);
  const hasSpecial = /[^A-Za-z0-9]/.test(pwd);

  let passed = 0;
  if (hasLength8) passed++;
  if (hasLength12) passed++;
  if (hasUpper) passed++;
  if (hasLower) passed++;
  if (hasNumber) passed++;
  if (hasSpecial) passed++;

  if (passed <= 2 || pwd.length < 8) {
    return { score: 1, label: "Weak", color: "#ef4444", percent: 33 };
  } else if (passed <= 4 || pwd.length < 12) {
    return { score: 2, label: "Medium", color: "#f59e0b", percent: 66 };
  } else {
    return { score: 3, label: "Strong", color: "var(--portal-accent, #10b981)", percent: 100 };
  }
}

// Allowed password management categories
const PASSWORD_CATEGORIES = [
  "Social Media",
  "Email",
  "Banking & Finance",
  "Shopping & E-commerce",
  "Entertainment",
  "Other Websites"
];

export default function AddCredentialModal({
  isOpen,
  onClose,
  onSuccess,
  onShowToast,
  currentUser: propUser,
  editItem = null,
  initialFolderId = ""
}) {
  if (!isOpen) return null;

  const token = localStorage.getItem("sv_token") || "";

  const currentUser = useMemo(() => {
    if (propUser) return propUser;
    try {
      const stored = localStorage.getItem("sv_user");
      return stored ? JSON.parse(stored) : null;
    } catch {
      return null;
    }
  }, [propUser]);

  // Dropdown options
  const [vaults, setVaults] = useState([]);
  const [folders, setFolders] = useState([]);
  const [categories, setCategories] = useState([]);
  const [availableTags, setAvailableTags] = useState([]);

  // Form states (pre-populated with editItem if editing)
  const [formData, setFormData] = useState(() => ({
    title: editItem?.title || "",
    vaultId: editItem?.vaultId || "",
    folderId: editItem?.folderId || initialFolderId || "",
    categoryId: editItem?.categoryId || "",
    category: editItem?.category || editItem?.categoryName || "Social Media",
    websiteUrl: editItem?.websiteUrl || "",
    username: editItem?.username || "",
    password: editItem?.password || "",
    notes: editItem?.notes || "",
    tags: Array.isArray(editItem?.tags) ? editItem.tags : [],
    isFavorite: Boolean(editItem?.isFavorite)
  }));

  // UI helpers
  const [errors, setErrors] = useState({});
  const [backendError, setBackendError] = useState("");
  const [saving, setSaving] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [copiedField, setCopiedField] = useState("");
  const [showGenerator, setShowGenerator] = useState(false);

  // Quick Folder creation
  const [showNewFolder, setShowNewFolder] = useState(false);
  const [newFolderName, setNewFolderName] = useState("");
  const [creatingFolder, setCreatingFolder] = useState(false);

  // Tag creation input
  const [tagInput, setTagInput] = useState("");
  const [tagError, setTagError] = useState("");

  // Password Generator options (Min 8, Max 14: one upper, one lower, number, one special)
  const [genConfig, setGenConfig] = useState({
    length: 14,
    useUpper: true,
    useLower: true,
    useNumbers: true,
    useSpecial: true
  });
  const [previewPassword, setPreviewPassword] = useState("");

  const headers = useMemo(() => ({
    "Content-Type": "application/json",
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  }), [token]);

  const isSharedEdit = Boolean(editItem?._sharedShare?.id);
  const canViewShared = Boolean(editItem?._sharedShare?.canView);

  // When editing, fetch full decrypted details from backend
  useEffect(() => {
    if (isSharedEdit) {
      (async () => {
        try {
          const shareId = editItem._sharedShare.id;
          const res = await fetch(`/api/credentials/shares/${shareId}/credential?forEdit=true`, { headers });
          if (res.ok) {
            const data = await res.json();
            let pwd = "";
            if (canViewShared) {
              const pwdRes = await fetch(`/api/credentials/shares/${shareId}/password?action=VIEW`, {
                method: "POST",
                headers
              });
              if (pwdRes.ok) {
                const pwdJson = await pwdRes.json();
                pwd = pwdJson.password || "";
              }
            }
            setFormData(prev => ({
              ...prev,
              title: data.title || prev.title,
              category: data.category || data.categoryName || prev.category,
              categoryId: data.categoryId || prev.categoryId,
              websiteUrl: data.websiteUrl || prev.websiteUrl,
              username: data.username || prev.username,
              password: pwd || prev.password,
              notes: data.notes || prev.notes,
              tags: Array.isArray(data.tags) ? data.tags : prev.tags
            }));
          } else {
            const err = await res.json().catch(() => ({}));
            setBackendError(err.message || "Cannot load shared credential for editing.");
          }
        } catch {}
      })();
      return;
    }

    if (editItem?.id) {
      (async () => {
        try {
          const res = await fetch(`/api/credentials/${editItem.id}`, { headers });
          if (res.ok) {
            const data = await res.json();
            setFormData(prev => ({
              ...prev,
              title: data.title || prev.title,
              category: data.category || data.categoryName || prev.category,
              categoryId: data.categoryId || prev.categoryId,
              websiteUrl: data.websiteUrl || prev.websiteUrl,
              username: data.username || prev.username,
              password: data.password || prev.password,
              notes: data.notes || prev.notes,
              tags: Array.isArray(data.tags) ? data.tags : prev.tags,
              isFavorite: data.isFavorite !== undefined ? data.isFavorite : prev.isFavorite,
              vaultId: data.vaultId || prev.vaultId,
              folderId: data.folderId || prev.folderId
            }));
            if (data.vaultId) {
              fetchFoldersForVault(data.vaultId);
            }
          }
        } catch {}
      })();
    }
  }, [editItem?.id, editItem?._sharedShare?.id]);

  // Load initial dropdown data
  useEffect(() => {
    fetchMetadata();
  }, []);

  async function fetchMetadata() {
    try {
      // 1. Vaults
      const vRes = await fetch("/api/vaults", { headers });
      if (vRes.ok) {
        const vData = await vRes.json();
        setVaults(vData);
        // Preselect default vault if not editing
        const defaultVault = vData.find(v => v.isDefault) || vData[0];
        if (!editItem && defaultVault) {
          setFormData(prev => ({ ...prev, vaultId: defaultVault.id }));
          fetchFoldersForVault(defaultVault.id);
        } else if (editItem?.vaultId) {
          fetchFoldersForVault(editItem.vaultId);
        }
      }

      // 2. Categories - Filter and order by Zoho Vault sequence
      const cRes = await fetch("/api/categories", { headers });
      if (cRes.ok) {
        const cData = await cRes.json();
        const filtered = cData
          .filter(c => PASSWORD_CATEGORIES.includes(c.name))
          .sort((a, b) => PASSWORD_CATEGORIES.indexOf(a.name) - PASSWORD_CATEGORIES.indexOf(b.name));
        const finalCats = filtered.length > 0 ? filtered : cData;
        setCategories(finalCats);
        if (!editItem && finalCats.length > 0) {
          const initialCat = finalCats[0];
          setFormData(prev => ({
            ...prev,
            categoryId: initialCat.id,
            category: initialCat.name
          }));
        }
      }

      // 3. Tags
      const tRes = await fetch("/api/tags", { headers });
      if (tRes.ok) {
        const tData = await tRes.json();
        setAvailableTags(tData);
      }
    } catch {
      // Fallback defaults
      setCategories(PASSWORD_CATEGORIES.map(n => ({ id: n, name: n })));
    }
  }

  // Fetch folders when vault changes
  async function fetchFoldersForVault(vaultId) {
    if (!vaultId) {
      setFolders([]);
      return;
    }
    try {
      const res = await fetch(`/api/folders?vaultId=${encodeURIComponent(vaultId)}`, { headers });
      if (res.ok) {
        const data = await res.json();
        setFolders(data);
      }
    } catch {
      setFolders([]);
    }
  }

  function handleVaultChange(vaultId) {
    setFormData(prev => ({ ...prev, vaultId, folderId: "" }));
    fetchFoldersForVault(vaultId);
  }

  // Quick Folder creation handler
  async function handleCreateFolder() {
    const cleanName = newFolderName.trim();
    if (!cleanName) return;
    setCreatingFolder(true);
    const currentToken = localStorage.getItem("sv_token") || token;
    const authHeaders = {
      "Content-Type": "application/json",
      ...(currentToken ? { Authorization: `Bearer ${currentToken}` } : {})
    };
    try {
      const effectiveVaultId = formData.vaultId || (vaults.find(v => v.isDefault) || vaults[0])?.id || null;
      const res = await fetch("/api/folders", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          vaultId: effectiveVaultId,
          name: cleanName,
          folderName: cleanName
        })
      });
      if (res.ok) {
        const newFolder = await res.json();
        setFolders(prev => {
          const exists = prev.some(f => f.id === newFolder.id || f.name.toLowerCase() === newFolder.name.toLowerCase());
          return exists ? prev : [...prev, newFolder];
        });
        setFormData(prev => ({
          ...prev,
          folderId: newFolder.id,
          vaultId: prev.vaultId || newFolder.vaultId
        }));
        setNewFolderName("");
        setShowNewFolder(false);
        if (onShowToast) onShowToast(`Folder "${newFolder.name}" created!`, "success");
      } else {
        const err = await res.json().catch(() => ({}));
        if (onShowToast) onShowToast(err.message || "Failed to create folder", "error");
      }
    } catch {
      if (onShowToast) onShowToast("Failed to create folder", "error");
    } finally {
      setCreatingFolder(false);
    }
  }

  // Tag Management
  const DEFAULT_SUGGESTED_TAGS = [
    "Personal",
    "Work",
    "Banking",
    "Shopping",
    "Social Media",
    "Entertainment",
    "Important"
  ];

  const suggestedTagOptions = useMemo(() => {
    const merged = [];
    const seen = new Set();
    for (const candidate of [...availableTags.map((t) => t.name), ...DEFAULT_SUGGESTED_TAGS]) {
      const clean = (candidate || "").trim().replace(/\s+/g, " ");
      if (!clean) continue;
      const key = clean.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        merged.push(clean);
      }
    }
    return merged.filter(
      (tagName) => !formData.tags.some((selected) => selected.toLowerCase() === tagName.toLowerCase())
    );
  }, [availableTags, formData.tags]);

  function handleAddTag(name, { warnOnInvalid = false } = {}) {
    const rawParts = String(name || "").split(",");
    const normalizedParts = rawParts
      .map((s) => s.trim().replace(/\s+/g, " "))
      .filter(Boolean);

    if (normalizedParts.length === 0) {
      if (warnOnInvalid) {
        setTagError("Enter a non-empty tag name.");
      }
      setTagInput("");
      return;
    }

    const tooLong = normalizedParts.find((p) => p.length > 50);
    if (tooLong) {
      setTagError("Tag name cannot exceed 50 characters.");
      return;
    }

    let duplicateTag = null;
    setFormData((prev) => {
      const nextTags = [...prev.tags];
      for (const clean of normalizedParts) {
        if (nextTags.some((t) => t.toLowerCase() === clean.toLowerCase())) {
          duplicateTag = clean;
          continue;
        }
        nextTags.push(clean);
      }
      return { ...prev, tags: nextTags };
    });

    if (duplicateTag && normalizedParts.length === 1) {
      setTagError(`Tag "${duplicateTag}" is already added.`);
      return;
    }

    setTagError("");
    setTagInput("");
  }

  function handleRemoveTag(name) {
    setTagError("");
    setFormData(prev => ({ ...prev, tags: prev.tags.filter(t => t !== name) }));
  }

  // Copy helper
  function copyToClipboard(text, fieldName) {
    if (!text) return;
    navigator.clipboard.writeText(text);
    setCopiedField(fieldName);
    if (onShowToast) onShowToast(`Copied ${fieldName} to clipboard!`);
    setTimeout(() => setCopiedField(""), 2000);
  }

  // Password Generator triggers & regenerator
  function handleOpenGenerator() {
    setShowGenerator(true);
    const pwd = generateSecurePassword(genConfig);
    setPreviewPassword(pwd);
  }

  function regeneratePasswordValue(cfg = genConfig) {
    const pwd = generateSecurePassword(cfg);
    setPreviewPassword(pwd);
  }

  // Validation (Enforces exactly min 8, max 14 characters for password)
  function validate() {
    const errs = {};

    if (!formData.title.trim()) {
      errs.title = "Name is mandatory.";
    } else if (formData.title.trim().length > 150) {
      errs.title = "Name cannot exceed 150 characters.";
    }

    // Default to first/default vault if not yet assigned
    let effectiveVaultId = formData.vaultId;
    if (!effectiveVaultId && vaults.length > 0) {
      const defaultVault = vaults.find(v => v.isDefault) || vaults[0];
      if (defaultVault) {
        effectiveVaultId = defaultVault.id;
        formData.vaultId = defaultVault.id;
      }
    }

    if (!formData.category) {
      errs.category = "Category is required.";
    }

    if (!isSharedEdit || canViewShared) {
      if (!formData.username.trim()) {
        errs.username = "Username / Email is required.";
      }

      if (!formData.password) {
        errs.password = "Password is required.";
      } else if (formData.password.length < 8) {
        errs.password = "Password must be at least 8 characters.";
      } else if (formData.password.length > 14) {
        errs.password = "Password cannot exceed 14 characters.";
      }
    } else if (formData.password) {
      if (formData.password.length < 8) {
        errs.password = "Password must be at least 8 characters.";
      } else if (formData.password.length > 14) {
        errs.password = "Password cannot exceed 14 characters.";
      }
    }

    if (formData.websiteUrl && formData.websiteUrl.length > 255) {
      errs.websiteUrl = "Website URL cannot exceed 255 characters.";
    }

    setErrors(errs);
    return Object.keys(errs).length === 0;
  }

  // Submit Handler
  async function handleSubmit(e) {
    e.preventDefault();
    setBackendError("");

    if (!validate()) return;

    setSaving(true);
    try {
      const effectiveVaultId = formData.vaultId || (vaults.find(v => v.isDefault) || vaults[0])?.id || "";
      const pendingTags = tagInput
        .split(",")
        .map((s) => s.trim().replace(/\s+/g, " "))
        .filter(Boolean);
      const tooLongPending = pendingTags.find((pt) => pt.length > 50);
      if (tooLongPending) {
        setTagError("Tag name cannot exceed 50 characters.");
        setSaving(false);
        return;
      }
      const finalTags = [];
      const seenFinal = new Set();
      for (const candidate of [...formData.tags, ...pendingTags]) {
        const clean = String(candidate || "").trim().replace(/\s+/g, " ");
        if (!clean) continue;
        const key = clean.toLowerCase();
        if (seenFinal.has(key)) continue;
        seenFinal.add(key);
        finalTags.push(clean);
      }
      let effectiveFolderId = formData.folderId || null;
      if (!effectiveFolderId && newFolderName.trim()) {
        try {
          const folderRes = await fetch("/api/folders", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              ...(localStorage.getItem("sv_token") ? { Authorization: `Bearer ${localStorage.getItem("sv_token")}` } : {})
            },
            body: JSON.stringify({
              vaultId: effectiveVaultId || null,
              name: newFolderName.trim(),
              folderName: newFolderName.trim()
            })
          });
          if (folderRes.ok) {
            const createdFld = await folderRes.json();
            effectiveFolderId = createdFld.id;
          }
        } catch {
          // Proceed with current folderId
        }
      }

      const payload = {
        title: formData.title.trim(),
        vaultId: effectiveVaultId,
        folderId: effectiveFolderId,
        category: formData.categoryId || formData.category,
        websiteUrl: formData.websiteUrl ? formData.websiteUrl.trim() : null,
        username: formData.username.trim(),
        password: formData.password,
        notes: formData.notes ? formData.notes.trim() : null,
        tags: finalTags,
        isFavorite: formData.isFavorite
      };

      const url = isSharedEdit
        ? `/api/credentials/shares/${editItem._sharedShare.id}/credential`
        : editItem?.id
        ? `/api/credentials/${editItem.id}`
        : "/api/credentials";
      const method = editItem?.id || isSharedEdit ? "PUT" : "POST";

      const currentToken = localStorage.getItem("sv_token") || token;
      const submitHeaders = {
        "Content-Type": "application/json",
        ...(currentToken ? { Authorization: `Bearer ${currentToken}` } : {})
      };

      let res = await fetch(url, {
        method,
        headers: submitHeaders,
        body: JSON.stringify(payload)
      });

      // Seamless fallback to legacy /api/vault if the currently running server hasn't restarted yet
      if (res.status === 404) {
        const userId = currentUser?.id || "default-user";
        const legacyPayload = {
          userId,
          title: payload.title,
          category: payload.category,
          serviceType: payload.category,
          username: payload.username,
          password: payload.password,
          websiteUrl: payload.websiteUrl,
          notes: payload.notes,
          isFavorite: payload.isFavorite
        };

        try {
          const legacyUrl = editItem?.id ? `/api/vault/${editItem.id}` : `/api/vault?userId=${encodeURIComponent(userId)}`;
          const legacyMethod = editItem?.id ? "PUT" : "POST";
          const legacyRes = await fetch(legacyUrl, {
            method: legacyMethod,
            headers: {
              "Content-Type": "application/json",
              ...(token ? { Authorization: `Bearer ${token}` } : {})
            },
            body: JSON.stringify(legacyPayload)
          });

          if (legacyRes.ok) {
            const result = await legacyRes.json();
            if (onShowToast) {
              onShowToast(editItem ? `Updated "${formData.title}" successfully!` : `Encrypted and saved "${formData.title}" successfully!`);
            }
            if (onSuccess) {
              onSuccess(result);
            }
            onClose();
            return;
          } else {
            const legacyErr = await legacyRes.json().catch(() => ({}));
            const msg = legacyErr.message || "Failed to update credential on legacy endpoint.";
            setBackendError(msg);
            if (onShowToast) onShowToast(msg, "error");
            return;
          }
        } catch {
          const msg = "Backend connection error.";
          setBackendError(msg);
          if (onShowToast) onShowToast(msg, "error");
          return;
        }
      }

      if (res.ok) {
        const result = await res.json();
        if (onShowToast) {
          onShowToast(editItem ? `Updated "${formData.title}" successfully!` : `Encrypted and saved "${formData.title}" successfully!`);
        }
        if (onSuccess) {
          onSuccess(result);
        }
        onClose();
      } else {
        const errorData = await res.json().catch(() => ({}));
        let msg = errorData.message;
        if (res.status === 401) {
          msg = "Session expired or unauthorized. Please sign out and sign in again.";
        } else if (res.status === 403 && !msg) {
          msg = "Unauthorized or insufficient permissions.";
        } else if (!msg) {
          msg = `Failed to save credential (HTTP ${res.status})`;
        }
        setBackendError(msg);
        if (onShowToast) onShowToast(msg, "error");
      }
    } catch {
      setBackendError("Network connection failure. Please check your backend server.");
      if (onShowToast) {
        onShowToast("Network error while connecting to vault server.", "error");
      }
    } finally {
      setSaving(false);
    }
  }

  const strength = evaluateLiveStrength(formData.password);

  return (
    <div className="sv-zoho-add-page">
      {/* Header */}
      <div className="sv-zoho-add-header">
        <h2 className="sv-zoho-add-title">
          <span style={{ color: "var(--portal-text, #0f172a)" }}>{editItem ? "Edit " : "Add "}</span>
          <span style={{ color: "var(--portal-accent, #16a34a)" }}>Password</span>
        </h2>
        <button
          type="button"
          className="sv-zoho-add-close-btn"
          onClick={onClose}
          title="Close"
        >
          <X size={20} />
        </button>
      </div>

      {/* Shared Credential Edit Notice */}
      {isSharedEdit && (
        <div className="sv-shared-edit-notice" role="status">
          <AlertCircle size={17} />
          <span>
            Editing shared credential owned by <strong>@{editItem._sharedShare.ownerUsername}</strong>. Changes will update the original credential record.
          </span>
        </div>
      )}

      {/* Breach Warning Notice when editing a compromised credential */}
      {editItem && (editItem.breached || editItem.isBreached || (editItem.breachTimesSeen > 0) || editItem.siteBreachName) && (
        <div className="sv-breach-detail-notice" style={{ margin: "16px 48px 0" }} role="alert">
          <AlertTriangle size={18} />
          <div>
            <strong>Compromised Credential Warning</strong>
            <p>
              {editItem.breachTimesSeen > 0
                ? `Seen ${Number(editItem.breachTimesSeen).toLocaleString()} times in breaches, change this password.`
                : `Website matched known breach (${editItem.siteBreachName}), change this password.`}
            </p>
          </div>
        </div>
      )}

      {/* Backend Error Banner */}
      {backendError && (
        <div className="sv-zoho-error-banner">
          <AlertCircle size={16} />
          <span>{backendError}</span>
        </div>
      )}

      {/* Form Body */}
      <form onSubmit={handleSubmit} className="sv-zoho-add-body" noValidate>
        {/* Row 1: Category – Social Media / Email / Banking / Application / Website Login */}
        <div className="sv-zoho-form-row">
          <label className="sv-zoho-form-label">
            Category <span className="sv-required">*</span>
          </label>
          <div className="sv-zoho-form-field">
            <select
              value={formData.categoryId || formData.category}
              onChange={(e) => {
                const val = e.target.value;
                const found = categories.find((c) => c.id === val || c.name === val);
                setFormData({
                  ...formData,
                  categoryId: found ? found.id : val,
                  category: found ? found.name : val
                });
              }}
              className={`sv-zoho-underline-select ${errors.category ? "has-error" : ""}`}
            >
              {(categories.length > 0 ? categories : PASSWORD_CATEGORIES.map(n => ({ id: n, name: n }))).map((cat) => (
                <option key={cat.id || cat.name} value={cat.id || cat.name}>
                  {cat.name}
                </option>
              ))}
            </select>
            {errors.category && <span className="sv-zoho-field-error">{errors.category}</span>}
          </div>
        </div>

        {/* Row 2: Name */}
        <div className="sv-zoho-form-row">
          <label className="sv-zoho-form-label">
            Name <span className="sv-required">*</span>
          </label>
          <div className="sv-zoho-form-field">
            <input
              type="text"
              maxLength={150}
              value={formData.title}
              onChange={(e) => setFormData({ ...formData, title: e.target.value })}
              className={`sv-zoho-underline-input ${errors.title ? "has-error" : ""}`}
              required
            />
            {errors.title && <span className="sv-zoho-field-error">{errors.title}</span>}
          </div>
        </div>

        {/* Row 3: Username / Email */}
        <div className="sv-zoho-form-row">
          <label className="sv-zoho-form-label">
            Username / Email <span className="sv-required">*</span>
          </label>
          <div className="sv-zoho-form-field">
            <input
              type="text"
              value={formData.username}
              onChange={(e) => setFormData({ ...formData, username: e.target.value })}
              className={`sv-zoho-underline-input ${errors.username ? "has-error" : ""}`}
              required
            />
            {formData.username && (
              <div className="sv-zoho-field-icons">
                <button
                  type="button"
                  className="sv-zoho-icon-btn"
                  onClick={() => copyToClipboard(formData.username, "Username")}
                  title="Copy Username"
                >
                  {copiedField === "Username" ? <Check size={16} className="sv-text-green" /> : <Copy size={16} />}
                </button>
              </div>
            )}
            {errors.username && <span className="sv-zoho-field-error">{errors.username}</span>}
          </div>
        </div>

        {/* Row 4: Password */}
        <div className="sv-zoho-form-row">
          <label className="sv-zoho-form-label">
            Password <span className="sv-required">*</span>
          </label>
          <div className="sv-zoho-form-field">
            <input
              type={showPassword ? "text" : "password"}
              minLength={8}
              maxLength={14}
              value={formData.password}
              onChange={(e) => setFormData({ ...formData, password: e.target.value.slice(0, 14) })}
              className={`sv-zoho-underline-input ${errors.password ? "has-error" : ""}`}
              required
            />
            <div className="sv-zoho-field-icons">
              <button
                type="button"
                className="sv-zoho-icon-btn"
                onClick={() => setShowPassword(!showPassword)}
                title={showPassword ? "Hide password" : "Show password"}
              >
                {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
              </button>
              <button
                type="button"
                className="sv-zoho-icon-btn"
                onClick={handleOpenGenerator}
                title="Open Password Generator (8-14 chars)"
              >
                <RefreshCw size={17} />
              </button>
            </div>
            {errors.password && <span className="sv-zoho-field-error">{errors.password}</span>}

            {/* Live Password Strength Meter */}
            {formData.password && (
              <div className="sv-zoho-strength-row">
                <div className="sv-zoho-strength-track">
                  <div
                    className="sv-zoho-strength-bar"
                    style={{
                      width: `${strength.percent}%`,
                      backgroundColor: strength.color
                    }}
                  />
                </div>
                <span className="sv-zoho-strength-label" style={{ color: strength.color }}>
                  {strength.label} ({formData.password.length}/14 chars)
                </span>
              </div>
            )}

            {/* Zoho Vault Password Generator Flyout Card (min 8, max 14) */}
            {showGenerator && (
              <div className="sv-zoho-gen-card">
                {/* Header Title & Close */}
                <div className="sv-zoho-gen-card-header">
                  <span className="sv-zoho-gen-title">Generate Password</span>
                  <button
                    type="button"
                    className="sv-zoho-gen-close-btn"
                    onClick={() => setShowGenerator(false)}
                    title="Close"
                  >
                    <X size={16} />
                  </button>
                </div>

                {/* Display Box */}
                <div className="sv-zoho-gen-display-box">
                  <div className="sv-zoho-gen-pass-text">
                    {renderColoredPassword(previewPassword)}
                  </div>
                  <div className="sv-zoho-gen-strength-line" />
                  <div className="sv-zoho-gen-display-actions">
                    <button
                      type="button"
                      className="sv-zoho-gen-mini-btn"
                      onClick={() => copyToClipboard(previewPassword, "Generated Password")}
                      title="Copy"
                    >
                      <Copy size={15} />
                    </button>
                    <button
                      type="button"
                      className="sv-zoho-gen-mini-btn"
                      onClick={() => regeneratePasswordValue(genConfig)}
                      title="Regenerate"
                    >
                      <RefreshCw size={15} />
                    </button>
                  </div>
                </div>

                {/* Slider (min 8, max 14) */}
                <div className="sv-zoho-gen-slider-group">
                  <div className="sv-zoho-gen-slider-label">
                    Password Length: <strong>{genConfig.length}</strong>
                  </div>
                  <div className="sv-zoho-gen-slider-track-wrap">
                    <input
                      type="range"
                      min={8}
                      max={14}
                      value={genConfig.length}
                      onChange={(e) => {
                        const nextLen = Number(e.target.value);
                        const nextCfg = { ...genConfig, length: nextLen };
                        setGenConfig(nextCfg);
                        regeneratePasswordValue(nextCfg);
                      }}
                      className="sv-zoho-gen-range"
                    />
                    <div className="sv-zoho-gen-slider-limits">
                      <span>8</span>
                      <span>14</span>
                    </div>
                  </div>
                </div>

                {/* Options Checkboxes (One Upper, One Lower, One Special, Number) */}
                <div className="sv-zoho-gen-options-grid">
                  <label className="sv-zoho-gen-checkbox-label">
                    <input
                      type="checkbox"
                      checked={genConfig.useUpper}
                      onChange={(e) => {
                        const nextCfg = { ...genConfig, useUpper: e.target.checked };
                        setGenConfig(nextCfg);
                        regeneratePasswordValue(nextCfg);
                      }}
                    />
                    <span>One uppercase</span>
                  </label>

                  <label className="sv-zoho-gen-checkbox-label">
                    <input
                      type="checkbox"
                      checked={genConfig.useLower}
                      onChange={(e) => {
                        const nextCfg = { ...genConfig, useLower: e.target.checked };
                        setGenConfig(nextCfg);
                        regeneratePasswordValue(nextCfg);
                      }}
                    />
                    <span>One lowercase</span>
                  </label>

                  <label className="sv-zoho-gen-checkbox-label">
                    <input
                      type="checkbox"
                      checked={genConfig.useNumbers}
                      onChange={(e) => {
                        const nextCfg = { ...genConfig, useNumbers: e.target.checked };
                        setGenConfig(nextCfg);
                        regeneratePasswordValue(nextCfg);
                      }}
                    />
                    <span>Number</span>
                  </label>

                  <label className="sv-zoho-gen-checkbox-label">
                    <input
                      type="checkbox"
                      checked={genConfig.useSpecial}
                      onChange={(e) => {
                        const nextCfg = { ...genConfig, useSpecial: e.target.checked };
                        setGenConfig(nextCfg);
                        regeneratePasswordValue(nextCfg);
                      }}
                    />
                    <span>One special character</span>
                  </label>
                </div>

                {/* Footer Buttons: Use and Cancel */}
                <div className="sv-zoho-gen-footer-btns">
                  <button
                    type="button"
                    className="sv-zoho-gen-btn-use"
                    onClick={() => {
                      setFormData((prev) => ({ ...prev, password: previewPassword }));
                      setShowGenerator(false);
                      if (onShowToast) onShowToast("Applied generated password!");
                    }}
                  >
                    Use
                  </button>
                  <button
                    type="button"
                    className="sv-zoho-gen-btn-cancel"
                    onClick={() => setShowGenerator(false)}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Row 5: Website URL */}
        <div className="sv-zoho-form-row">
          <label className="sv-zoho-form-label">Website URL</label>
          <div className="sv-zoho-form-field">
            <input
              type="url"
              maxLength={255}
              value={formData.websiteUrl}
              onChange={(e) => setFormData({ ...formData, websiteUrl: e.target.value })}
              className={`sv-zoho-underline-input ${errors.websiteUrl ? "has-error" : ""}`}
            />
            <div className="sv-zoho-field-icons">
              <button
                type="button"
                className="sv-zoho-icon-btn"
                onClick={() => {
                  if (formData.websiteUrl) {
                    copyToClipboard(formData.websiteUrl, "URL");
                  }
                }}
                title="Duplicate / Copy URL"
              >
                <PlusCircle size={18} />
              </button>
              {formData.websiteUrl && (
                <button
                  type="button"
                  className="sv-zoho-icon-btn"
                  onClick={() => setFormData({ ...formData, websiteUrl: "" })}
                  title="Clear URL"
                >
                  <MinusCircle size={18} />
                </button>
              )}
            </div>
            {errors.websiteUrl && <span className="sv-zoho-field-error">{errors.websiteUrl}</span>}
          </div>
        </div>

        {/* Row 6: Folder (hidden when editing someone else's shared credential) */}
        {!isSharedEdit && (
        <div className="sv-zoho-form-row">
          <label className="sv-zoho-form-label">Folder</label>
          <div className="sv-zoho-form-field">
            <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
              <select
                value={formData.folderId}
                onChange={(e) => setFormData({ ...formData, folderId: e.target.value })}
                className="sv-zoho-underline-select"
                style={{ flex: 1 }}
              >
                <option value="">(No folder - root)</option>
                {folders.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="sv-zoho-add-folder-btn"
                onClick={() => setShowNewFolder(!showNewFolder)}
                title="Add Folder"
              >
                <Plus size={14} /> {showNewFolder ? "Cancel" : "New Folder"}
              </button>
            </div>
            {showNewFolder && (
              <div className="sv-zoho-folder-create-row">
                <input
                  type="text"
                  value={newFolderName}
                  onChange={(e) => setNewFolderName(e.target.value)}
                  className="sv-zoho-underline-input"
                />
                <button
                  type="button"
                  className="sv-zoho-btn-save"
                  style={{ padding: "4px 12px", fontSize: "12px" }}
                  onClick={handleCreateFolder}
                  disabled={creatingFolder || !newFolderName.trim()}
                >
                  Create
                </button>
              </div>
            )}
          </div>
        </div>
        )}

        {/* Row 7: Notes */}
        <div className="sv-zoho-form-row">
          <label className="sv-zoho-form-label">Notes</label>
          <div className="sv-zoho-form-field">
            <textarea
              rows={3}
              value={formData.notes}
              onChange={(e) => setFormData({ ...formData, notes: e.target.value })}
              className={`sv-zoho-underline-textarea ${errors.notes ? "has-error" : ""}`}
            />
            {errors.notes && <span className="sv-zoho-field-error">{errors.notes}</span>}
          </div>
        </div>

        {/* Row 8: Tags */}
        <div className="sv-zoho-form-row">
          <label className="sv-zoho-form-label">Tags</label>
          <div className="sv-zoho-form-field">
            <div className="sv-zoho-tags-wrap">
              {formData.tags.map((tag) => (
                <span key={tag} className="sv-zoho-tag-chip">
                  <span>{tag}</span>
                  <button type="button" onClick={() => handleRemoveTag(tag)} title="Remove tag">
                    <X size={11} />
                  </button>
                </span>
              ))}
              <input
                type="text"
                value={tagInput}
                maxLength={50}
                placeholder="Type a tag (e.g. Personal, Work) and press Enter"
                onChange={(e) => {
                  setTagInput(e.target.value);
                  if (tagError) setTagError("");
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === ",") {
                    e.preventDefault();
                    handleAddTag(tagInput, { warnOnInvalid: true });
                  }
                }}
                className="sv-zoho-tag-input"
              />
              <button
                type="button"
                className="sv-zoho-tag-add-btn"
                onClick={() => handleAddTag(tagInput, { warnOnInvalid: true })}
              >
                Add
              </button>
            </div>
            {tagError && <span className="sv-zoho-tag-error">{tagError}</span>}

            {suggestedTagOptions.length > 0 && (
              <div className="sv-zoho-suggested-tags">
                <span className="sv-zoho-suggest-lbl">Suggested:</span>
                {suggestedTagOptions.map((tagName) => (
                  <button
                    key={tagName}
                    type="button"
                    className="sv-zoho-tag-suggest-btn"
                    onClick={() => handleAddTag(tagName)}
                  >
                    + {tagName}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Row 9: Favorite (owner only) */}
        {!isSharedEdit && (
        <div className="sv-zoho-form-row">
          <label className="sv-zoho-form-label">Favorite</label>
          <div className="sv-zoho-form-field">
            <label className="sv-zoho-fav-label">
              <input
                type="checkbox"
                checked={formData.isFavorite}
                onChange={(e) => setFormData({ ...formData, isFavorite: e.target.checked })}
              />
              <Star
                size={16}
                className={formData.isFavorite ? "sv-star-filled" : "sv-star-outline"}
              />
              <span>Mark as favorite for quick access</span>
            </label>
          </div>
        </div>
        )}

        {/* Action Buttons: Save Password & Cancel */}
        <div className="sv-zoho-actions-row">
          <button
            type="submit"
            className="sv-zoho-btn-save"
            disabled={saving}
          >
            {saving ? (
              <>
                <RefreshCw size={14} className="sv-spin" />
                <span>{editItem ? "Updating Password..." : "Saving Password..."}</span>
              </>
            ) : (
              <span>{editItem ? "Update Password" : "Save Password"}</span>
            )}
          </button>
          <button
            type="button"
            className="sv-zoho-btn-cancel"
            onClick={onClose}
            disabled={saving}
          >
            Cancel
          </button>
        </div>
      </form>
    </div>
  );
}
