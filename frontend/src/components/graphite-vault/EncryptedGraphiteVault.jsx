import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { X, Check, AlertCircle } from 'lucide-react';
import VaultSidebar from './VaultSidebar';
import VaultItemList from './VaultItemList';
import VaultInspector from './VaultInspector';
import VaultLockModal from './VaultLockModal';
import VaultItemModal from './VaultItemModal';
import { vaultApi } from '../../services/vaultApi';
import { strengthToMeta } from './vaultData';

const AUTO_LOCK_INITIAL_SECONDS = 299; // 4:59

function formatTimer(totalSeconds) {
  const mins = Math.floor(totalSeconds / 60);
  const secs = totalSeconds % 60;
  return `${mins}:${String(secs).padStart(2, '0')}`;
}

export default function EncryptedGraphiteVault() {
  const [items, setItems] = useState([]);
  const [categories, setCategories] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [activeFilter, setActiveFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedId, setSelectedId] = useState(null);
  const [decryptedById, setDecryptedById] = useState({});
  const [decrypting, setDecrypting] = useState(false);

  const [breachById, setBreachById] = useState({});
  const [checkingBreach, setCheckingBreach] = useState(false);

  const [isLocked, setIsLocked] = useState(false);
  const [autoLockSeconds, setAutoLockSeconds] = useState(AUTO_LOCK_INITIAL_SECONDS);
  const [autoLockEnabled, setAutoLockEnabled] = useState(true);

  const [clipboardCountdown, setClipboardCountdown] = useState(0);
  const [copiedField, setCopiedField] = useState(null);
  const [copiedRowId, setCopiedRowId] = useState(null);

  const [itemModalOpen, setItemModalOpen] = useState(false);
  const [editingItem, setEditingItem] = useState(null);
  const [modalBusy, setModalBusy] = useState(false);
  const [modalError, setModalError] = useState('');
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [toastMessage, setToastMessage] = useState('');

  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [mobileShowDetail, setMobileShowDetail] = useState(false);

  const searchInputRef = useRef(null);

  const refreshVault = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [rows, cats] = await Promise.all([
        vaultApi.list({ sort: 'NEWEST' }),
        vaultApi.categories(),
      ]);
      const safeRows = Array.isArray(rows) ? rows : [];
      const safeCats = Array.isArray(cats) ? cats : [];
      setItems(safeRows);
      setCategories(safeCats);
      setSelectedId((prev) =>
        prev && safeRows.some((r) => r.id === prev) ? prev : safeRows[0]?.id || null
      );
    } catch (e) {
      setError(e.message || 'Unable to load encrypted vault.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshVault();
  }, [refreshVault]);

  // Global Cmd+K / Ctrl+K shortcut
  useEffect(() => {
    const handleKeyDown = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (!isLocked) searchInputRef.current?.focus();
      } else if (e.key === 'Escape') {
        setMobileNavOpen(false);
        setSettingsOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isLocked]);

  // Auto-lock countdown timer
  useEffect(() => {
    if (isLocked || !autoLockEnabled) return undefined;
    const timer = setInterval(() => {
      setAutoLockSeconds((prev) => {
        if (prev <= 1) {
          setIsLocked(true);
          setDecryptedById({});
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(timer);
  }, [isLocked, autoLockEnabled]);

  // Clipboard 30s auto-clear countdown
  useEffect(() => {
    if (clipboardCountdown <= 0) return undefined;
    const timer = setInterval(() => {
      setClipboardCountdown((prev) => {
        if (prev <= 1) {
          navigator.clipboard?.writeText?.('').catch(() => {});
          setCopiedField(null);
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(timer);
  }, [clipboardCountdown]);

  useEffect(() => {
    if (!toastMessage) return undefined;
    const timer = setTimeout(() => setToastMessage(''), 2800);
    return () => clearTimeout(timer);
  }, [toastMessage]);

  const resetAutoLock = () => setAutoLockSeconds(AUTO_LOCK_INITIAL_SECONDS);

  const counts = useMemo(() => {
    const now = Date.now();
    const sevenDaysMs = 7 * 24 * 60 * 60 * 1000;
    const map = {
      all: items.length,
      favorites: items.filter((i) => i.favorite).length,
      recent: items.filter(
        (i) => i.updatedAt && now - new Date(i.updatedAt).getTime() <= sevenDaysMs
      ).length,
      audit: items.filter((i) => strengthToMeta(i.strength).isWeak).length,
    };
    categories.forEach((c) => {
      map[`category:${c.id}`] = items.filter((i) => i.categoryId === c.id).length;
    });
    return map;
  }, [items, categories]);

  const filteredItems = useMemo(() => {
    const now = Date.now();
    const sevenDaysMs = 7 * 24 * 60 * 60 * 1000;
    const query = searchQuery.trim().toLowerCase();

    return items.filter((item) => {
      if (activeFilter === 'favorites' && !item.favorite) return false;
      if (
        activeFilter === 'recent' &&
        (!item.updatedAt || now - new Date(item.updatedAt).getTime() > sevenDaysMs)
      ) {
        return false;
      }
      if (activeFilter === 'audit' && !strengthToMeta(item.strength).isWeak) {
        return false;
      }
      if (activeFilter.startsWith('category:')) {
        const target = activeFilter.slice('category:'.length);
        if (String(item.categoryId) !== target) return false;
      }

      if (!query) return true;
      return (
        (item.title || '').toLowerCase().includes(query) ||
        (item.username || '').toLowerCase().includes(query) ||
        (item.category || '').toLowerCase().includes(query) ||
        (item.url || '').toLowerCase().includes(query)
      );
    });
  }, [items, activeFilter, searchQuery]);

  const selectedItem = useMemo(
    () => items.find((i) => i.id === selectedId) || filteredItems[0] || null,
    [items, selectedId, filteredItems]
  );

  const filterLabel = useMemo(() => {
    if (activeFilter === 'all') return 'All Items';
    if (activeFilter === 'favorites') return 'Favorites';
    if (activeFilter === 'recent') return 'Recent (7d)';
    if (activeFilter === 'audit') return 'Security Audit';
    if (activeFilter.startsWith('category:')) {
      const id = activeFilter.slice('category:'.length);
      return categories.find((c) => String(c.id) === id)?.name || 'Category';
    }
    return 'All Items';
  }, [activeFilter, categories]);

  const loadDecryptedDetail = async (id) => {
    if (decryptedById[id]?.password !== undefined) {
      return decryptedById[id];
    }
    setDecrypting(true);
    try {
      const detail = await vaultApi.read(id);
      setDecryptedById((prev) => ({ ...prev, [id]: detail }));
      return detail;
    } catch (e) {
      setError(e.message || 'Unable to decrypt credential.');
      return null;
    } finally {
      setDecrypting(false);
    }
  };

  const handleCopyUsername = async (username) => {
    resetAutoLock();
    try {
      await navigator.clipboard?.writeText?.(username || '');
    } catch {
      // Clipboard may be restricted
    }
    setCopiedField('username');
    setTimeout(() => setCopiedField((c) => (c === 'username' ? null : c)), 2000);
  };

  const handleCopyPassword = async (id, rowOnly = false) => {
    resetAutoLock();
    const detail = await loadDecryptedDetail(id);
    if (!detail) return;
    try {
      await navigator.clipboard?.writeText?.(detail.password || '');
    } catch {
      // Clipboard may be restricted
    }
    if (rowOnly) {
      setCopiedRowId(id);
      setTimeout(() => setCopiedRowId((c) => (c === id ? null : c)), 1800);
    } else {
      setCopiedField('password');
      setTimeout(() => setCopiedField((c) => (c === 'password' ? null : c)), 2000);
    }
    setClipboardCountdown(30);
  };

  const handleCheckBreach = async (id) => {
    resetAutoLock();
    const detail = await loadDecryptedDetail(id);
    if (!detail?.password) return;
    setCheckingBreach(true);
    try {
      const res = await vaultApi.checkBreach(detail.password);
      setBreachById((prev) => ({ ...prev, [id]: res }));
    } catch (e) {
      setError(e.message || 'Breach check failed.');
    } finally {
      setCheckingBreach(false);
    }
  };

  const handleToggleFavorite = async (item) => {
    resetAutoLock();
    try {
      await vaultApi.favorite(item.id, !item.favorite);
      await refreshVault();
    } catch (e) {
      setError(e.message || 'Could not update favorite.');
    }
  };

  const handleOpenEdit = async (item) => {
    resetAutoLock();
    const detail = await loadDecryptedDetail(item.id);
    if (!detail) return;
    setEditingItem(detail);
    setModalError('');
    setItemModalOpen(true);
  };

  const handleDeleteItem = async (id) => {
    resetAutoLock();
    if (!window.confirm('Delete this credential? It will no longer be accessible.')) {
      return;
    }
    try {
      await vaultApi.remove(id);
      setDecryptedById((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      setMobileShowDetail(false);
      setToastMessage('Credential deleted');
      await refreshVault();
    } catch (e) {
      setError(e.message || 'Could not delete credential.');
    }
  };

  const handleSaveItem = async (payload) => {
    resetAutoLock();
    setModalBusy(true);
    setModalError('');
    try {
      const { id, ...body } = payload;
      await vaultApi.save(id, body);
      setItemModalOpen(false);
      setEditingItem(null);
      if (id) {
        setDecryptedById((prev) => {
          const next = { ...prev };
          delete next[id];
          return next;
        });
      }
      setToastMessage(id ? 'Credential updated' : 'Credential stored securely');
      await refreshVault();
    } catch (e) {
      setModalError(e.message || 'Could not save credential.');
    } finally {
      setModalBusy(false);
    }
  };

  const handleExportVault = () => {
    resetAutoLock();
    const payload = JSON.stringify(
      {
        exportedAt: new Date().toISOString(),
        format: 'SecureVault-Metadata-v1',
        itemCount: items.length,
        items,
      },
      null,
      2
    );
    const blob = new Blob([payload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `securevault-metadata-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setToastMessage('Vault metadata exported');
  };

  return (
    <div
      className="relative flex h-[calc(100vh-64px)] min-h-[620px] w-full overflow-hidden bg-[#0B0D10] font-sans text-[#F3F4F6] antialiased"
      onMouseDown={resetAutoLock}
    >
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-20 bg-black/60 backdrop-blur-xs lg:hidden"
          onClick={() => setMobileNavOpen(false)}
          aria-hidden="true"
        />
      )}

      <VaultSidebar
        activeFilter={activeFilter}
        onSelectFilter={(filter) => {
          resetAutoLock();
          setActiveFilter(filter);
          setMobileShowDetail(false);
        }}
        categories={categories}
        counts={counts}
        autoLockFormatted={formatTimer(autoLockSeconds)}
        onLockVault={() => {
          setDecryptedById({});
          setIsLocked(true);
        }}
        onOpenSettings={() => setSettingsOpen(true)}
        onExportVault={handleExportVault}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      <div className={`${mobileShowDetail ? 'hidden md:flex' : 'flex'} w-full md:w-auto`}>
        <VaultItemList
          items={filteredItems}
          loading={loading}
          selectedId={selectedItem?.id}
          onSelect={(id) => {
            resetAutoLock();
            setSelectedId(id);
            setMobileShowDetail(true);
          }}
          searchQuery={searchQuery}
          onSearchChange={(val) => {
            resetAutoLock();
            setSearchQuery(val);
          }}
          searchInputRef={searchInputRef}
          onNewItem={() => {
            resetAutoLock();
            setEditingItem(null);
            setModalError('');
            setItemModalOpen(true);
          }}
          onQuickCopy={(item) => handleCopyPassword(item.id, true)}
          copiedRowId={copiedRowId}
          filterLabel={filterLabel}
          onOpenMobileNav={() => setMobileNavOpen(true)}
        />
      </div>

      <div className={`${mobileShowDetail ? 'flex' : 'hidden md:flex'} min-w-0 flex-1 flex-col`}>
        {error && (
          <div
            role="alert"
            className="flex items-center justify-between gap-2 border-b border-[#EF4444]/30 bg-[#EF4444]/10 px-6 py-2.5 text-xs text-[#EF4444]"
          >
            <span className="flex items-center gap-2">
              <AlertCircle className="h-4 w-4 shrink-0" />
              {error}
            </span>
            <button
              type="button"
              onClick={refreshVault}
              className="font-medium underline underline-offset-2"
            >
              Retry
            </button>
          </div>
        )}

        <VaultInspector
          item={selectedItem}
          decryptedDetail={selectedItem ? decryptedById[selectedItem.id] : null}
          decrypting={decrypting}
          onRevealToggle={async (id) => Boolean(await loadDecryptedDetail(id))}
          onToggleFavorite={handleToggleFavorite}
          onEdit={handleOpenEdit}
          onDelete={handleDeleteItem}
          onCopyUsername={handleCopyUsername}
          onCopyPassword={(id) => handleCopyPassword(id, false)}
          onCheckBreach={handleCheckBreach}
          breachResult={selectedItem ? breachById[selectedItem.id] : null}
          checkingBreach={checkingBreach}
          clipboardCountdown={clipboardCountdown}
          copiedField={copiedField}
          onBackMobile={() => setMobileShowDetail(false)}
        />
      </div>

      {toastMessage && (
        <div
          role="status"
          className="fixed bottom-5 right-5 z-30 flex items-center gap-2 rounded-lg border border-[#232833] bg-[#1A1E26] px-3.5 py-2 text-xs font-medium text-[#F3F4F6]"
        >
          <Check className="h-3.5 w-3.5 text-[#10B981]" />
          <span>{toastMessage}</span>
        </div>
      )}

      {settingsOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="vault-settings-title"
          className="fixed inset-0 z-40 flex items-center justify-center bg-[#0B0D10]/80 p-4 backdrop-blur-sm"
        >
          <div className="w-full max-w-sm rounded-xl border border-[#232833] bg-[#12151B] p-5">
            <div className="flex items-center justify-between border-b border-[#232833] pb-3">
              <h2 id="vault-settings-title" className="text-sm font-semibold text-[#F3F4F6]">
                Vault Security Settings
              </h2>
              <button
                type="button"
                onClick={() => setSettingsOpen(false)}
                aria-label="Close settings"
                className="rounded p-1 text-[#8B949E] hover:bg-[#1A1E26] hover:text-[#F3F4F6]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="mt-4 space-y-3 text-xs">
              <label className="flex items-center justify-between rounded-lg border border-[#232833] bg-[#0B0D10] p-3">
                <div>
                  <p className="font-medium text-[#F3F4F6]">Auto-lock after 5 minutes</p>
                  <p className="text-[11px] text-[#8B949E]">
                    Clears decrypted keys on inactivity
                  </p>
                </div>
                <input
                  type="checkbox"
                  checked={autoLockEnabled}
                  onChange={(e) => setAutoLockEnabled(e.target.checked)}
                  className="h-4 w-4 accent-[#10B981]"
                />
              </label>
              <div className="rounded-lg border border-[#232833] bg-[#0B0D10] p-3">
                <p className="font-medium text-[#F3F4F6]">Clipboard auto-clear</p>
                <p className="mt-0.5 text-[11px] text-[#8B949E]">
                  Copied secrets are wiped automatically after 30 seconds.
                </p>
              </div>
            </div>
          </div>
        </div>
      )}

      <VaultItemModal
        isOpen={itemModalOpen}
        initialItem={editingItem}
        categories={categories}
        busy={modalBusy}
        error={modalError}
        onClose={() => {
          setItemModalOpen(false);
          setEditingItem(null);
          setModalError('');
        }}
        onSave={handleSaveItem}
      />

      <VaultLockModal
        isOpen={isLocked}
        onUnlock={() => {
          setIsLocked(false);
          resetAutoLock();
        }}
      />
    </div>
  );
}
