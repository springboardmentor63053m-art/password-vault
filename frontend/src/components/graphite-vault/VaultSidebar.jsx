import React from 'react';
import {
  Shield,
  Lock,
  Layers,
  Star,
  Clock,
  ShieldAlert,
  Settings,
  Download,
  X,
} from 'lucide-react';
import { getCategoryDotClass } from './vaultData';

const PRIMARY_FILTERS = [
  { id: 'all', label: 'All Items', icon: Layers },
  { id: 'favorites', label: 'Favorites', icon: Star },
  { id: 'recent', label: 'Recent', icon: Clock },
  { id: 'audit', label: 'Security Audit', icon: ShieldAlert },
];

export default function VaultSidebar({
  activeFilter,
  onSelectFilter,
  categories,
  counts,
  autoLockFormatted,
  onLockVault,
  onOpenSettings,
  onExportVault,
  mobileOpen,
  onCloseMobile,
}) {
  return (
    <aside
      aria-label="Vault navigation"
      className={`fixed inset-y-0 left-0 z-30 flex w-[240px] shrink-0 flex-col border-r border-[#232833] bg-[#12151B] transition-transform duration-200 lg:static lg:translate-x-0 ${
        mobileOpen ? 'translate-x-0' : '-translate-x-full'
      }`}
    >
      {/* Top Brand & Lock Status */}
      <div className="border-b border-[#232833] p-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#232833] bg-[#1A1E26] text-[#10B981]">
              <Shield className="h-4 w-4" strokeWidth={2} />
            </div>
            <div>
              <h1 className="text-sm font-semibold tracking-tight text-[#F3F4F6]">
                SecureVault
              </h1>
              <p className="text-[11px] font-medium text-[#8B949E]">
                Encrypted Graphite
              </p>
            </div>
          </div>
          {onCloseMobile && (
            <button
              type="button"
              onClick={onCloseMobile}
              aria-label="Close navigation"
              className="rounded-md p-1 text-[#8B949E] hover:bg-[#1A1E26] hover:text-[#F3F4F6] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] lg:hidden"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>

        {/* Unlocked Pill Indicator */}
        <div className="mt-3.5 flex items-center justify-between rounded-md border border-[#232833] bg-[#0B0D10] px-2.5 py-1.5">
          <span className="flex items-center gap-1.5 text-[11px] font-medium text-[#F3F4F6]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#10B981]" aria-hidden="true" />
            <span className="text-[#10B981]">Unlocked</span>
            <span className="text-[#8B949E]">•</span>
            <span className="font-mono text-[11px] tabular-nums text-[#8B949E]">
              Auto-locks in {autoLockFormatted}
            </span>
          </span>
        </div>

        {/* Quick Lock Vault Button */}
        <button
          type="button"
          onClick={onLockVault}
          className="mt-2.5 flex w-full items-center justify-center gap-2 rounded-md border border-[#232833] bg-[#1A1E26] px-3 py-1.5 text-xs font-medium text-[#F3F4F6] transition-colors hover:border-[#EF4444]/50 hover:bg-[#EF4444]/10 hover:text-[#EF4444] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#EF4444]"
        >
          <Lock className="h-3.5 w-3.5" />
          Lock Vault
        </button>
      </div>

      {/* Navigation Sections */}
      <div className="flex-1 overflow-y-auto px-2.5 py-3">
        <div>
          <p className="px-2.5 pb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#8B949E]">
            Views
          </p>
          <nav className="space-y-0.5" aria-label="Primary filters">
            {PRIMARY_FILTERS.map((filter) => {
              const Icon = filter.icon;
              const isActive = activeFilter === filter.id;
              const count = counts[filter.id] ?? 0;
              const isAudit = filter.id === 'audit';

              return (
                <button
                  key={filter.id}
                  type="button"
                  onClick={() => {
                    onSelectFilter(filter.id);
                    onCloseMobile?.();
                  }}
                  aria-current={isActive ? 'page' : undefined}
                  className={`flex w-full items-center justify-between rounded-md px-2.5 py-1.5 text-[13px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F3F4F6]/40 ${
                    isActive
                      ? 'bg-[#1A1E26] text-[#F3F4F6]'
                      : 'text-[#8B949E] hover:bg-[#1A1E26]/60 hover:text-[#F3F4F6]'
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon
                      className={`h-4 w-4 ${
                        isAudit && count > 0
                          ? 'text-[#EF4444]'
                          : isActive
                          ? 'text-[#F3F4F6]'
                          : 'text-[#8B949E]'
                      }`}
                    />
                    <span>{filter.label}</span>
                  </span>
                  <span
                    className={`font-mono text-[11px] tabular-nums ${
                      isAudit && count > 0
                        ? 'rounded bg-[#EF4444]/15 px-1.5 py-0.5 text-[#EF4444]'
                        : 'text-[#8B949E]'
                    }`}
                  >
                    {count}
                  </span>
                </button>
              );
            })}
          </nav>
        </div>

        {/* Color-coded Vault Categories */}
        <div className="mt-5">
          <p className="px-2.5 pb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#8B949E]">
            Categories
          </p>
          <nav className="space-y-0.5" aria-label="Vault categories">
            {categories.map((cat, idx) => {
              const filterId = `category:${cat.id}`;
              const isActive = activeFilter === filterId;
              const count = counts[filterId] ?? 0;

              return (
                <button
                  key={cat.id}
                  type="button"
                  onClick={() => {
                    onSelectFilter(filterId);
                    onCloseMobile?.();
                  }}
                  aria-current={isActive ? 'page' : undefined}
                  className={`flex w-full items-center justify-between rounded-md px-2.5 py-1.5 text-[13px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F3F4F6]/40 ${
                    isActive
                      ? 'bg-[#1A1E26] text-[#F3F4F6]'
                      : 'text-[#8B949E] hover:bg-[#1A1E26]/60 hover:text-[#F3F4F6]'
                  }`}
                >
                  <span className="flex min-w-0 items-center gap-2.5">
                    <span
                      className={`h-2 w-2 shrink-0 rounded-full ${getCategoryDotClass(idx)}`}
                      aria-hidden="true"
                    />
                    <span className="truncate">{cat.name}</span>
                  </span>
                  <span className="font-mono text-[11px] tabular-nums text-[#8B949E]">
                    {count}
                  </span>
                </button>
              );
            })}
          </nav>
        </div>
      </div>

      {/* Bottom Settings & Export Trigger */}
      <div className="border-t border-[#232833] p-2.5">
        <div className="grid grid-cols-2 gap-1.5">
          <button
            type="button"
            onClick={onOpenSettings}
            className="flex items-center justify-center gap-1.5 rounded-md border border-[#232833] bg-[#0B0D10] px-2.5 py-1.5 text-xs font-medium text-[#8B949E] transition-colors hover:bg-[#1A1E26] hover:text-[#F3F4F6] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F3F4F6]/40"
          >
            <Settings className="h-3.5 w-3.5" />
            Settings
          </button>
          <button
            type="button"
            onClick={onExportVault}
            className="flex items-center justify-center gap-1.5 rounded-md border border-[#232833] bg-[#0B0D10] px-2.5 py-1.5 text-xs font-medium text-[#8B949E] transition-colors hover:bg-[#1A1E26] hover:text-[#F3F4F6] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F3F4F6]/40"
          >
            <Download className="h-3.5 w-3.5" />
            Export
          </button>
        </div>
      </div>
    </aside>
  );
}
