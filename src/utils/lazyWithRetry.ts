import { ComponentType, LazyExoticComponent, lazy } from 'react';

const RELOAD_STORAGE_KEY = 'aegiscore_chunk_reload_ts';
const RELOAD_COOLDOWN_MS = 15_000;

function isDynamicImportError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  const msg = error.message || '';
  return (
    msg.includes('Failed to fetch dynamically imported module') ||
    msg.includes('Importing a module script failed') ||
    msg.includes('error loading dynamically imported module') ||
    msg.includes('Loading chunk') ||
    msg.includes('Outdated Optimize Dep')
  );
}

/**
 * Resilient wrapper around React.lazy that retries transient Vite dev-server
 * optimizeDeps / network chunk fetch failures before surfacing an error.
 */
export function lazyWithRetry<T extends ComponentType<any>>(
  importer: () => Promise<{ default: T }>,
  maxRetries = 3
): LazyExoticComponent<T> {
  return lazy(async () => {
    let lastError: unknown;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      try {
        return await importer();
      } catch (err) {
        lastError = err;
        if (!isDynamicImportError(err) || attempt === maxRetries) {
          break;
        }
        const delayMs = 350 * (attempt + 1);
        await new Promise((resolve) => window.setTimeout(resolve, delayMs));
      }
    }

    // If all retries failed due to a stale module graph or chunk hash, attempt one safe reload
    if (typeof window !== 'undefined' && isDynamicImportError(lastError)) {
      try {
        const lastReload = Number(window.sessionStorage.getItem(RELOAD_STORAGE_KEY) || '0');
        const now = Date.now();
        if (now - lastReload > RELOAD_COOLDOWN_MS) {
          window.sessionStorage.setItem(RELOAD_STORAGE_KEY, String(now));
          window.location.reload();
          // Keep Suspense pending while browser reloads
          return await new Promise<{ default: T }>(() => {});
        }
      } catch {
        // Ignore sessionStorage restrictions in sandboxed iframes
      }
    }

    throw lastError;
  });
}
