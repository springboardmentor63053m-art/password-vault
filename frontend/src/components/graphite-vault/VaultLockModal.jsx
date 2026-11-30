import React, { useEffect, useRef, useState } from 'react';
import { Lock, Fingerprint, Eye, EyeOff, ArrowRight, ShieldCheck } from 'lucide-react';

export default function VaultLockModal({ isOpen, onUnlock }) {
  const [masterPassword, setMasterPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [biometricPending, setBiometricPending] = useState(false);
  const inputRef = useRef(null);

  useEffect(() => {
    if (isOpen) {
      setMasterPassword('');
      setError('');
      setBiometricPending(false);
      setTimeout(() => inputRef.current?.focus(), 40);
    }
  }, [isOpen]);

  if (!isOpen) return null;

  const handleSubmit = (e) => {
    e.preventDefault();
    if (!masterPassword.trim()) {
      setError('Enter your master password to decrypt the vault.');
      return;
    }
    onUnlock();
  };

  const handleBiometric = () => {
    setBiometricPending(true);
    setError('');
    setTimeout(() => {
      setBiometricPending(false);
      onUnlock();
    }, 350);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="vault-lock-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#0B0D10]/75 p-4 backdrop-blur-md"
    >
      <div className="w-full max-w-sm rounded-xl border border-[#232833] bg-[#12151B] p-6">
        <div className="flex flex-col items-center text-center">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[#232833] bg-[#1A1E26] text-[#EF4444]">
            <Lock className="h-5 w-5" />
          </div>
          <h2
            id="vault-lock-title"
            className="mt-4 text-base font-semibold tracking-tight text-[#F3F4F6]"
          >
            Vault Locked
          </h2>
          <p className="mt-1 text-xs text-[#8B949E]">
            Session keys cleared from memory. Authenticate to resume.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-3">
          <div>
            <label
              htmlFor="master-password-input"
              className="block text-[11px] font-medium uppercase tracking-wider text-[#8B949E]"
            >
              Master Password
            </label>
            <div className="relative mt-1.5">
              <input
                ref={inputRef}
                id="master-password-input"
                type={showPassword ? 'text' : 'password'}
                value={masterPassword}
                onChange={(e) => {
                  setMasterPassword(e.target.value);
                  if (error) setError('');
                }}
                placeholder="Enter master password"
                className="h-9 w-full rounded-md border border-[#232833] bg-[#0B0D10] pl-3 pr-9 font-mono text-sm text-[#F3F4F6] placeholder-[#8B949E]/70 focus:border-[#10B981]/60 focus:outline-none focus:ring-2 focus:ring-[#10B981]/25"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Hide master password' : 'Show master password'}
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-[#8B949E] hover:text-[#F3F4F6] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981]"
              >
                {showPassword ? (
                  <EyeOff className="h-3.5 w-3.5" />
                ) : (
                  <Eye className="h-3.5 w-3.5" />
                )}
              </button>
            </div>
            {error && (
              <p role="alert" className="mt-1.5 text-xs text-[#EF4444]">
                {error}
              </p>
            )}
          </div>

          <button
            type="submit"
            className="flex h-9 w-full items-center justify-center gap-2 rounded-md bg-[#F3F4F6] text-xs font-semibold text-[#0B0D10] transition-colors hover:bg-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981]"
          >
            <span>Unlock Vault</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </form>

        <div className="my-4 flex items-center gap-2">
          <div className="h-px flex-1 bg-[#232833]" />
          <span className="text-[10px] font-medium uppercase tracking-wider text-[#8B949E]">
            or
          </span>
          <div className="h-px flex-1 bg-[#232833]" />
        </div>

        <button
          type="button"
          onClick={handleBiometric}
          disabled={biometricPending}
          className="flex h-9 w-full items-center justify-center gap-2 rounded-md border border-[#232833] bg-[#1A1E26] text-xs font-medium text-[#F3F4F6] transition-colors hover:border-[#10B981]/50 hover:text-[#10B981] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] disabled:opacity-60"
        >
          {biometricPending ? (
            <>
              <ShieldCheck className="h-4 w-4 text-[#10B981]" />
              <span>Verifying Passkey...</span>
            </>
          ) : (
            <>
              <Fingerprint className="h-4 w-4 text-[#10B981]" />
              <span>Unlock with Biometrics</span>
            </>
          )}
        </button>
      </div>
    </div>
  );
}

