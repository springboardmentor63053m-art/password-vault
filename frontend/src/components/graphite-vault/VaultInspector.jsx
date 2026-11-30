import React, { useEffect, useState } from 'react';
import {
  Star,
  Pencil,
  Trash2,
  Copy,
  Check,
  Eye,
  EyeOff,
  ExternalLink,
  ShieldAlert,
  ShieldCheck,
  Clock,
  KeyRound,
  ArrowLeft,
  Shield,
} from 'lucide-react';
import { formatRelativeTimestamp, strengthToMeta } from './vaultData';

export default function VaultInspector({
  item,
  decryptedDetail,
  decrypting,
  onRevealToggle,
  onToggleFavorite,
  onEdit,
  onDelete,
  onCopyUsername,
  onCopyPassword,
  onCheckBreach,
  breachResult,
  checkingBreach,
  clipboardCountdown,
  copiedField,
  onBackMobile,
}) {
  const [revealed, setRevealed] = useState(false);

  useEffect(() => {
    setRevealed(false);
  }, [item?.id]);

  if (!item) {
    return (
      <main className="hidden flex-1 flex-col items-center justify-center bg-[#0B0D10] p-8 text-center md:flex">
        <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-[#232833] bg-[#12151B] text-[#8B949E]">
          <KeyRound className="h-5 w-5" />
        </div>
        <h2 className="mt-4 text-sm font-semibold text-[#F3F4F6]">
          Select an item to inspect
        </h2>
        <p className="mt-1 max-w-xs text-xs text-[#8B949E]">
          Choose a credential from the list or press{' '}
          <kbd className="rounded border border-[#232833] bg-[#12151B] px-1.5 py-0.5 font-mono text-[10px] text-[#F3F4F6]">
            ⌘K
          </kbd>{' '}
          to search your encrypted vault.
        </p>
      </main>
    );
  }

  const strength = strengthToMeta(item.strength);
  const strengthColor =
    strength.score <= 2
      ? 'bg-[#EF4444]'
      : strength.score === 3
      ? 'bg-[#F59E0B]'
      : 'bg-[#10B981]';
  const strengthTextColor =
    strength.score <= 2
      ? 'text-[#EF4444]'
      : strength.score === 3
      ? 'text-[#F59E0B]'
      : 'text-[#10B981]';

  const handleToggleReveal = async () => {
    if (revealed) {
      setRevealed(false);
      return;
    }
    const ok = await onRevealToggle(item.id);
    if (ok) setRevealed(true);
  };

  return (
    <main
      aria-label="Item inspector"
      className="flex flex-1 flex-col overflow-y-auto bg-[#0B0D10]"
    >
      {/* Inspector Header */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-[#232833] bg-[#0B0D10] px-6 py-4">
        <div className="flex min-w-0 items-center gap-3">
          {onBackMobile && (
            <button
              type="button"
              onClick={onBackMobile}
              aria-label="Back to list"
              className="flex h-8 w-8 items-center justify-center rounded-md border border-[#232833] bg-[#12151B] text-[#8B949E] hover:bg-[#1A1E26] hover:text-[#F3F4F6] md:hidden"
            >
              <ArrowLeft className="h-4 w-4" />
            </button>
          )}
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="truncate text-lg font-semibold tracking-tight text-[#F3F4F6]">
                {item.title}
              </h2>
              {item.category && (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-[#232833] bg-[#12151B] px-2.5 py-0.5 text-[11px] font-medium text-[#8B949E]">
                  <span className="h-1.5 w-1.5 rounded-full bg-[#10B981]" />
                  {item.category}
                </span>
              )}
            </div>
            {item.url && (
              <a
                href={item.url}
                target="_blank"
                rel="noreferrer"
                className="mt-1 inline-flex items-center gap-1 font-mono text-xs text-[#8B949E] transition-colors hover:text-[#F3F4F6]"
              >
                <span className="truncate">{item.url}</span>
                <ExternalLink className="h-3 w-3 shrink-0" />
              </a>
            )}
          </div>
        </div>

        {/* Favorite / Edit / Delete Actions */}
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => onToggleFavorite(item)}
            aria-label={item.favorite ? 'Remove from favorites' : 'Add to favorites'}
            aria-pressed={item.favorite}
            className={`flex h-8 w-8 items-center justify-center rounded-md border border-[#232833] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] ${
              item.favorite
                ? 'bg-[#1A1E26] text-[#F59E0B]'
                : 'bg-[#12151B] text-[#8B949E] hover:bg-[#1A1E26] hover:text-[#F3F4F6]'
            }`}
          >
            <Star className={`h-4 w-4 ${item.favorite ? 'fill-[#F59E0B]' : ''}`} />
          </button>
          <button
            type="button"
            onClick={() => onEdit(item)}
            className="flex h-8 items-center gap-1.5 rounded-md border border-[#232833] bg-[#12151B] px-3 text-xs font-medium text-[#F3F4F6] transition-colors hover:bg-[#1A1E26] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981]"
          >
            <Pencil className="h-3.5 w-3.5 text-[#8B949E]" />
            Edit
          </button>
          <button
            type="button"
            onClick={() => onDelete(item.id)}
            aria-label={`Delete ${item.title}`}
            className="flex h-8 items-center gap-1.5 rounded-md border border-[#232833] bg-[#12151B] px-3 text-xs font-medium text-[#8B949E] transition-colors hover:border-[#EF4444]/50 hover:bg-[#EF4444]/10 hover:text-[#EF4444] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#EF4444]"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Delete
          </button>
        </div>
      </header>

      {/* Inspector Body */}
      <div className="mx-auto w-full max-w-3xl space-y-5 p-6">
        {strength.isWeak && (
          <div
            role="status"
            className="flex items-center justify-between gap-3 rounded-lg border border-[#EF4444]/30 bg-[#EF4444]/10 px-4 py-2.5 text-xs text-[#F3F4F6]"
          >
            <span className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 shrink-0 text-[#EF4444]" />
              <span>
                <strong className="font-semibold text-[#EF4444]">
                  Security Audit:
                </strong>{' '}
                This password is rated weak and should be rotated.
              </span>
            </span>
            <button
              type="button"
              onClick={() => onEdit(item)}
              className="shrink-0 font-medium text-[#EF4444] underline underline-offset-2 hover:text-red-300"
            >
              Rotate now
            </button>
          </div>
        )}

        {/* Key-Value Credential Card */}
        <section className="divide-y divide-[#232833] rounded-lg border border-[#232833] bg-[#12151B]">
          {/* Username / Key ID */}
          <div className="flex items-center justify-between gap-4 px-4 py-3.5">
            <div className="min-w-0 flex-1">
              <p className="text-[11px] font-medium uppercase tracking-wider text-[#8B949E]">
                Username / Key ID
              </p>
              <p className="mt-1 truncate font-mono text-sm text-[#F3F4F6] select-all">
                {item.username || '—'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onCopyUsername(item.username)}
              aria-label="Copy username"
              className={`flex h-8 shrink-0 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] ${
                copiedField === 'username'
                  ? 'border-[#10B981]/40 bg-[#10B981]/15 text-[#10B981]'
                  : 'border-[#232833] bg-[#1A1E26] text-[#F3F4F6] hover:border-[#8B949E]/40'
              }`}
            >
              {copiedField === 'username' ? (
                <>
                  <Check className="h-3.5 w-3.5" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5 text-[#8B949E]" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>

          {/* Masked Password / Secret */}
          <div className="px-4 py-3.5">
            <div className="flex items-center justify-between gap-4">
              <div className="min-w-0 flex-1">
                <p className="text-[11px] font-medium uppercase tracking-wider text-[#8B949E]">
                  Password / Secret
                </p>
                <p
                  aria-label="Secret value"
                  className="mt-1 break-all font-mono text-sm tracking-wide text-[#F3F4F6] select-all"
                >
                  {decrypting
                    ? 'Decrypting...'
                    : revealed && decryptedDetail?.password
                    ? decryptedDetail.password
                    : '••••••••••••••••••••••••'}
                </p>
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                <button
                  type="button"
                  onClick={handleToggleReveal}
                  disabled={decrypting}
                  aria-label={revealed ? 'Hide password' : 'Reveal password'}
                  className="flex h-8 w-8 items-center justify-center rounded-md border border-[#232833] bg-[#1A1E26] text-[#8B949E] transition-colors hover:text-[#F3F4F6] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981]"
                >
                  {revealed ? (
                    <EyeOff className="h-3.5 w-3.5" />
                  ) : (
                    <Eye className="h-3.5 w-3.5" />
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => onCopyPassword(item.id)}
                  aria-label="Copy password"
                  className={`flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] ${
                    copiedField === 'password'
                      ? 'border-[#10B981]/40 bg-[#10B981]/15 text-[#10B981]'
                      : 'border-[#232833] bg-[#1A1E26] text-[#F3F4F6] hover:border-[#8B949E]/40'
                  }`}
                >
                  {copiedField === 'password' ? (
                    <>
                      <Check className="h-3.5 w-3.5" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5 text-[#8B949E]" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
            </div>

            {/* Strength Meter Bar */}
            <div className="mt-3 flex items-center justify-between gap-3">
              <div className="grid flex-1 grid-cols-4 gap-1.5" aria-hidden="true">
                {[1, 2, 3, 4].map((seg) => (
                  <div
                    key={seg}
                    className={`h-1 rounded-full transition-colors ${
                      seg <= strength.score ? strengthColor : 'bg-[#232833]'
                    }`}
                  />
                ))}
              </div>
              <span className={`flex items-center gap-1 text-[11px] font-medium ${strengthTextColor}`}>
                {strength.score >= 3 && <ShieldCheck className="h-3 w-3" />}
                {strength.label}
              </span>
            </div>

            {/* Inline Clipboard Auto-Clear Toast */}
            {clipboardCountdown > 0 && (
              <div
                role="status"
                aria-live="polite"
                className="mt-3 flex items-center justify-between rounded-md border border-[#10B981]/30 bg-[#10B981]/10 px-3 py-1.5 text-xs text-[#10B981]"
              >
                <span className="flex items-center gap-1.5 font-medium">
                  <Check className="h-3.5 w-3.5" />
                  Copied • Clipboard clears in{' '}
                  <span className="font-mono tabular-nums">{clipboardCountdown}s</span>
                </span>
              </div>
            )}
          </div>

          {/* Breach Check Row */}
          <div className="flex items-center justify-between gap-4 px-4 py-3">
            <div>
              <p className="text-[11px] font-medium uppercase tracking-wider text-[#8B949E]">
                Breach Exposure Check
              </p>
              <p className="mt-0.5 text-xs text-[#8B949E]">
                {breachResult
                  ? breachResult.breached
                    ? `Found in ${breachResult.count || 'known'} data breaches — rotate immediately.`
                    : 'No known breach exposure detected.'
                  : 'Check this secret against known breach datasets.'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onCheckBreach(item.id)}
              disabled={checkingBreach}
              className="flex h-8 shrink-0 items-center gap-1.5 rounded-md border border-[#232833] bg-[#1A1E26] px-3 text-xs font-medium text-[#F3F4F6] transition-colors hover:border-[#8B949E]/40 disabled:opacity-60"
            >
              <Shield className="h-3.5 w-3.5 text-[#10B981]" />
              {checkingBreach ? 'Checking...' : 'Check Breach'}
            </button>
          </div>
        </section>

        {/* Notes */}
        <section className="rounded-lg border border-[#232833] bg-[#12151B] p-4">
          <p className="text-[11px] font-medium uppercase tracking-wider text-[#8B949E]">
            Notes
          </p>
          <p className="mt-1.5 whitespace-pre-wrap text-[13px] leading-relaxed text-[#F3F4F6]/90">
            {decryptedDetail?.notes
              ? decryptedDetail.notes
              : 'Reveal the credential or click Edit to view encrypted notes.'}
          </p>
        </section>

        {/* Audit Footer */}
        <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-[#232833] pt-3 text-[11px] text-[#8B949E]">
          <span className="flex items-center gap-1.5">
            <Clock className="h-3 w-3" />
            Last updated:{' '}
            <span className="font-mono text-[#F3F4F6]/80">
              {formatRelativeTimestamp(item.updatedAt)}
            </span>
          </span>
          <span className="font-mono text-[#8B949E]">AES-GCM Encrypted</span>
        </footer>
      </div>
    </main>
  );
}
