const RAW_API_BASE = (import.meta.env.VITE_API_BASE_URL || "").trim().replace(/\/+$/, "");

/**
 * Resolves an API path against VITE_API_BASE_URL when configured.
 * Uses relative paths in local dev (Vite proxy) and same-origin deployments.
 */
export function apiUrl(path) {
  if (!RAW_API_BASE) return path;
  if (typeof path === "string" && path.startsWith("/api")) {
    return `${RAW_API_BASE}${path}`;
  }
  return path;
}

/**
 * Intercepts relative `/api` fetch calls in production when VITE_API_BASE_URL is set.
 */
export function installApiBaseUrl() {
  if (!RAW_API_BASE || typeof window === "undefined" || window.__svApiPatched) return;
  const nativeFetch = window.fetch.bind(window);
  window.fetch = (input, init) => {
    if (typeof input === "string" && input.startsWith("/api")) {
      return nativeFetch(apiUrl(input), init);
    }
    return nativeFetch(input, init);
  };
  window.__svApiPatched = true;
}
