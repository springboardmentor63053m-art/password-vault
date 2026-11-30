import React from 'react';
import {
  Search,
  Plus,
  Copy,
  Check,
  KeyRound,
  Globe,
  Database,
  CreditCard,
  ShieldCheck,
  Star,
  Menu,
} from 'lucide-react';
import { strengthToMeta } from './vaultData';

function getCategoryIcon(category) {
  const lower = (category || '').toLowerCase();
  if (lower.includes('database')) return Database;
  if (lower.includes('payment') || lower.includes('card')) return CreditCard;
  if (lower.includes('recovery')) return ShieldCheck;
  if (lower.includes('api') || lower.includes('token') || lower.includes('key')) return KeyRound;
  return Globe;
}

export default function VaultItemList({
  items,
  loading,
  selectedId,
  onSelect,
  searchQuery,
  onSearchChange,
  searchInputRef,
  onNewItem,
  onQuickCopy,
  copiedRowId,
  filterLabel,
  onOpenMobileNav,
}) {
  return (
    <section
      aria-label="Vault items"
      className="flex w-full shrink-0 flex-col border-r border-[#232833] bg-[#0B0D10] md:w-[340px]"
    >
      {/* Sticky Top Search Bar + New Item */}
      <div className="sticky top-0 z-10 border-b border-[#232833] bg-[#0B0D10]/95 p-3 backdrop-blur-sm">
        <div className="flex items-center gap-2">
          {onOpenMobileNav && (
            <button
              type="button"
              onClick={onOpenMobileNav}
              aria-label="Open vault navigation"
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#232833] bg-[#12151B] text-[#8B949E] hover:bg-[#1A1E26] hover:text-[#F3F4F6] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
          )}
          <div className="relative flex-1">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#8B949E]"
              aria-hidden="true"
            />
            <input
              ref={searchInputRef}
              type="text"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search vault..."
              aria-label="Search vault items"
              className="h-8 w-full rounded-md border border-[#232833] bg-[#12151B] pl-8 pr-12 text-[13px] text-[#F3F4F6] placeholder-[#8B949E] transition-colors focus:border-[#10B981]/60 focus:outline-none focus:ring-2 focus:ring-[#10B981]/25"
            />
            <kbd className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 rounded border border-[#232833] bg-[#1A1E26] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#8B949E]">
              ⌘K
            </kbd>
          </div>
          <button
            type="button"
            onClick={onNewItem}
            className="flex h-8 shrink-0 items-center gap-1 rounded-md bg-[#F3F4F6] px-2.5 text-xs font-semibold text-[#0B0D10] transition-colors hover:bg-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981]"
          >
            <Plus className="h-3.5 w-3.5" strokeWidth={2.5} />
            <span>New Item</span>
          </button>
        </div>

        <div className="mt-2.5 flex items-center justify-between px-0.5 text-[11px] text-[#8B949E]">
          <span className="font-medium">{filterLabel}</span>
          <span className="font-mono tabular-nums">
            {loading ? 'Loading...' : `${items.length} ${items.length === 1 ? 'item' : 'items'}`}
          </span>
        </div>
      </div>

      {/* Scannable List Rows */}
      <div className="flex-1 divide-y divide-[#232833]/70 overflow-y-auto">
        {loading ? (
          <div className="p-6 text-center text-xs text-[#8B949E]" role="status">
            Decrypting vault index...
          </div>
        ) : items.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-[#232833] bg-[#12151B] text-[#8B949E]">
              <KeyRound className="h-4 w-4" />
            </div>
            <p className="mt-3 text-sm font-medium text-[#F3F4F6]">
              No matching secrets
            </p>
            <p className="mt-1 text-xs text-[#8B949E]">
              Try adjusting your search or create a new item.
            </p>
          </div>
        ) : (
          items.map((item) => {
            const Icon = getCategoryIcon(item.category);
            const isSelected = item.id === selectedId;
            const isCopied = copiedRowId === item.id;
            const strength = strengthToMeta(item.strength);

            return (
              <div
                key={item.id}
                role="button"
                tabIndex={0}
                onClick={() => onSelect(item.id)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelect(item.id);
                  }
                }}
                aria-selected={isSelected}
                className={`group relative flex cursor-pointer items-center gap-3 px-3 py-2.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#10B981] ${
                  isSelected
                    ? 'bg-[#1A1E26]'
                    : 'bg-transparent hover:bg-[#12151B]'
                }`}
              >
                {isSelected && (
                  <span
                    className="absolute inset-y-1.5 left-0 w-0.5 rounded-r bg-[#10B981]"
                    aria-hidden="true"
                  />
                )}

                <div
                  className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#232833] ${
                    isSelected
                      ? 'bg-[#0B0D10] text-[#F3F4F6]'
                      : 'bg-[#12151B] text-[#8B949E] group-hover:text-[#F3F4F6]'
                  }`}
                >
                  <Icon className="h-4 w-4" />
                </div>

                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5">
                    <p className="truncate text-[13px] font-medium text-[#F3F4F6]">
                      {item.title}
                    </p>
                    {item.favorite && (
                      <Star
                        className="h-3 w-3 shrink-0 fill-[#F59E0B] text-[#F59E0B]"
                        aria-label="Favorite"
                      />
                    )}
                    {strength.isWeak && (
                      <span
                        title="Weak password flagged by Security Audit"
                        className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#EF4444]"
                      />
                    )}
                  </div>
                  <div className="mt-0.5 flex items-center gap-1.5">
                    {item.category && (
                      <span className="inline-flex shrink-0 items-center rounded border border-[#232833] bg-[#12151B] px-1 py-px font-mono text-[10px] font-medium text-[#8B949E]">
                        {item.category}
                      </span>
                    )}
                    <span className="truncate font-mono text-[11px] text-[#8B949E]">
                      {item.username || 'No username'}
                    </span>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    onQuickCopy(item);
                  }}
                  aria-label={`Copy secret for ${item.title}`}
                  className={`flex h-7 shrink-0 items-center gap-1 rounded border px-2 text-[11px] font-medium transition-all focus-visible:opacity-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] ${
                    isCopied
                      ? 'border-[#10B981]/40 bg-[#10B981]/15 text-[#10B981] opacity-100'
                      : 'border-[#232833] bg-[#12151B] text-[#8B949E] opacity-0 hover:bg-[#1A1E26] hover:text-[#F3F4F6] group-hover:opacity-100'
                  }`}
                >
                  {isCopied ? (
                    <>
                      <Check className="h-3 w-3" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
