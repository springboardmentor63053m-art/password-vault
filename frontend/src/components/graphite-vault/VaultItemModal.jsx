import React, { useEffect, useState } from 'react';
import { X, RefreshCw, Eye, EyeOff } from 'lucide-react';
import { generatePassword } from '../../services/passwords';

export default function VaultItemModal({
  isOpen,
  initialItem,
  categories,
  busy,
  error,
  onClose,
  onSave,
}) {
  const [title, setTitle] = useState('');
  const [categoryId, setCategoryId] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [url, setUrl] = useState('');
  const [notes, setNotes] = useState('');
  const [favorite, setFavorite] = useState(false);
  const [showPassword, setShowPassword] = useState(false);

  useEffect(() => {
    if (!isOpen) return;
    if (initialItem) {
      setTitle(initialItem.title || '');
      setCategoryId(initialItem.categoryId || categories[0]?.id || '');
      setUsername(initialItem.username || '');
      setPassword(initialItem.password || '');
      setUrl(initialItem.url || '');
      setNotes(initialItem.notes || '');
      setFavorite(Boolean(initialItem.favorite));
    } else {
      setTitle('');
      setCategoryId(categories[0]?.id || '');
      setUsername('');
      setPassword(generatePassword(20));
      setUrl('');
      setNotes('');
      setFavorite(false);
    }
    setShowPassword(false);
  }, [isOpen, initialItem, categories]);

  if (!isOpen) return null;

  const handleSubmit = (e) => {
    e.preventDefault();
    onSave({
      id: initialItem?.id || null,
      title: title.trim(),
      categoryId,
      username: username.trim(),
      password,
      url: url.trim(),
      notes: notes.trim(),
      favorite,
    });
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="vault-item-modal-title"
      className="fixed inset-0 z-40 flex items-center justify-center bg-[#0B0D10]/80 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-lg rounded-xl border border-[#232833] bg-[#12151B]">
        <div className="flex items-center justify-between border-b border-[#232833] px-5 py-3.5">
          <h2
            id="vault-item-modal-title"
            className="text-sm font-semibold text-[#F3F4F6]"
          >
            {initialItem ? 'Edit Vault Item' : 'New Vault Item'}
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close item dialog"
            className="rounded-md p-1 text-[#8B949E] hover:bg-[#1A1E26] hover:text-[#F3F4F6] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3.5 p-5">
          {error && (
            <p role="alert" className="rounded-md border border-[#EF4444]/30 bg-[#EF4444]/10 px-3 py-2 text-xs text-[#EF4444]">
              {error}
            </p>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="block text-[11px] font-medium uppercase tracking-wider text-[#8B949E]">
                Title
              </label>
              <input
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. GitHub Enterprise"
                className="mt-1 h-8 w-full rounded-md border border-[#232833] bg-[#0B0D10] px-2.5 text-xs text-[#F3F4F6] focus:border-[#10B981]/60 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium uppercase tracking-wider text-[#8B949E]">
                Category
              </label>
              <select
                value={categoryId}
                onChange={(e) => setCategoryId(e.target.value)}
                className="mt-1 h-8 w-full rounded-md border border-[#232833] bg-[#0B0D10] px-2.5 text-xs text-[#F3F4F6] focus:border-[#10B981]/60 focus:outline-none"
              >
                {categories.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="block text-[11px] font-medium uppercase tracking-wider text-[#8B949E]">
                Username / Key ID
              </label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="user@domain.com"
                className="mt-1 h-8 w-full rounded-md border border-[#232833] bg-[#0B0D10] px-2.5 font-mono text-xs text-[#F3F4F6] focus:border-[#10B981]/60 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium uppercase tracking-wider text-[#8B949E]">
                Website URL
              </label>
              <input
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://..."
                className="mt-1 h-8 w-full rounded-md border border-[#232833] bg-[#0B0D10] px-2.5 font-mono text-xs text-[#F3F4F6] focus:border-[#10B981]/60 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between">
              <label className="block text-[11px] font-medium uppercase tracking-wider text-[#8B949E]">
                Password / Secret
              </label>
              <button
                type="button"
                onClick={() => setPassword(generatePassword(20))}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-[#10B981] hover:underline"
              >
                <RefreshCw className="h-3 w-3" />
                Generate strong password
              </button>
            </div>
            <div className="relative mt-1">
              <input
                type={showPassword ? 'text' : 'password'}
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="h-8 w-full rounded-md border border-[#232833] bg-[#0B0D10] pl-2.5 pr-8 font-mono text-xs text-[#F3F4F6] focus:border-[#10B981]/60 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPassword((p) => !p)}
                aria-label={showPassword ? 'Hide secret' : 'Show secret'}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[#8B949E] hover:text-[#F3F4F6]"
              >
                {showPassword ? (
                  <EyeOff className="h-3.5 w-3.5" />
                ) : (
                  <Eye className="h-3.5 w-3.5" />
                )}
              </button>
            </div>
          </div>

          <div>
            <label className="block text-[11px] font-medium uppercase tracking-wider text-[#8B949E]">
              Notes
            </label>
            <textarea
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Encrypted notes..."
              className="mt-1 w-full rounded-md border border-[#232833] bg-[#0B0D10] p-2.5 text-xs text-[#F3F4F6] focus:border-[#10B981]/60 focus:outline-none"
            />
          </div>

          <label className="flex items-center gap-2 text-xs text-[#F3F4F6]">
            <input
              type="checkbox"
              checked={favorite}
              onChange={(e) => setFavorite(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-[#232833] bg-[#0B0D10] accent-[#10B981]"
            />
            Mark as favorite
          </label>

          <div className="flex items-center justify-end gap-2 border-t border-[#232833] pt-3.5">
            <button
              type="button"
              disabled={busy}
              onClick={onClose}
              className="h-8 rounded-md border border-[#232833] bg-[#1A1E26] px-3 text-xs font-medium text-[#8B949E] hover:text-[#F3F4F6]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy}
              className="h-8 rounded-md bg-[#F3F4F6] px-3.5 text-xs font-semibold text-[#0B0D10] hover:bg-white disabled:opacity-60"
            >
              {busy ? 'Saving...' : initialItem ? 'Save Changes' : 'Create Item'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
