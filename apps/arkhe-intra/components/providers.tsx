'use client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { registerRootServiceWorker } from '@/lib/service-worker';
import {
  resolveShellConnectivityTauState,
  type ShellConnectivityTauState,
} from '@/lib/usf-studio';

type AnnounceFn = (message: string) => void;

const LiveAnnouncerContext = createContext<AnnounceFn>(() => {});
const ConnectivityContext = createContext<ShellConnectivityTauState>(
  resolveShellConnectivityTauState({ online: null, serviceWorkerReady: false }),
);

const QUEUE_INTERVAL_MS = 200;

export function LiveAnnouncerProvider({ children }: { children: React.ReactNode }) {
  const [announcement, setAnnouncement] = useState('');
  const queueRef = useRef<string[]>([]);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const repeatTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const activeMessageRef = useRef('');

  const flushNext = useCallback(() => {
    const next = queueRef.current.shift();
    if (!next) {
      timerRef.current = null;
      return;
    }

    if (next === activeMessageRef.current) {
      setAnnouncement('');
      if (repeatTimerRef.current) clearTimeout(repeatTimerRef.current);
      repeatTimerRef.current = setTimeout(() => {
        setAnnouncement(next);
        repeatTimerRef.current = null;
      }, 20);
    } else {
      activeMessageRef.current = next;
      setAnnouncement(next);
    }

    timerRef.current = setTimeout(flushNext, QUEUE_INTERVAL_MS);
  }, []);

  const announce = useCallback<AnnounceFn>(
    raw => {
      const message = raw.trim();
      if (!message) return;
      const queue = queueRef.current;
      if (queue[queue.length - 1] === message) return;
      queue.push(message);
      if (!timerRef.current) {
        flushNext();
      }
    },
    [flushNext],
  );

  useEffect(() => {
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
      if (repeatTimerRef.current) clearTimeout(repeatTimerRef.current);
    };
  }, []);

  return (
    <LiveAnnouncerContext.Provider value={announce}>
      {children}
      <div
        role="status"
        aria-live="polite"
        aria-atomic="true"
        className="arkhe-live-announcer"
        data-testid="live-announcer"
      >
        {announcement}
      </div>
    </LiveAnnouncerContext.Provider>
  );
}

export function useAnnounce(): AnnounceFn {
  return useContext(LiveAnnouncerContext);
}

function ConnectivityProvider({ children }: { children: React.ReactNode }) {
  const [online, setOnline] = useState<boolean | null>(null);
  const [serviceWorkerReady, setServiceWorkerReady] = useState(false);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof navigator === 'undefined') return;
    let active = true;
    const syncOnline = () => {
      setOnline(navigator.onLine);
    };
    syncOnline();
    window.addEventListener('online', syncOnline);
    window.addEventListener('offline', syncOnline);

    void registerRootServiceWorker()
      .then(registration => {
        if (active && registration) {
          setServiceWorkerReady(true);
        }
      })
      .catch(() => {
        // Fail-closed: mantém serviceWorkerReady=false em caso de erro de registro
      });

    return () => {
      active = false;
      window.removeEventListener('online', syncOnline);
      window.removeEventListener('offline', syncOnline);
    };
  }, []);

  const connectivityState = useMemo(
    () => resolveShellConnectivityTauState({ online, serviceWorkerReady }),
    [online, serviceWorkerReady],
  );

  return (
    <ConnectivityContext.Provider value={connectivityState}>
      {children}
    </ConnectivityContext.Provider>
  );
}

export function useConnectivityState(): ShellConnectivityTauState {
  return useContext(ConnectivityContext);
}

export function Providers({ children }: { children: React.ReactNode }) {
  const [client] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: { retry: false, staleTime: 10000, refetchOnWindowFocus: false },
          mutations: { retry: false },
        },
      }),
  );
  return (
    <QueryClientProvider client={client}>
      <ConnectivityProvider>
        <LiveAnnouncerProvider>{children}</LiveAnnouncerProvider>
      </ConnectivityProvider>
    </QueryClientProvider>
  );
}

