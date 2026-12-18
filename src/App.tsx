import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Ban,
  BrushCleaning,
  ClipboardList,
  FolderOpen,
  Gauge,
  Home,
  Info,
  Key,
  Layers,
  LogIn,
  Power,
  Radio,
  Send,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Upload,
  UserCog,
  UserPlus,
  Users,
} from 'lucide-react';
import {
  ActiveSessionsPage,
  AdminAuthLogsPage,
  AdminDashboardPage,
  BlockedIpsPage,
  CleanupLogsPage,
  KeyManagementPage,
  ManageUsersPage,
  SecurityCenterPage,
  SystemReportsPage,
} from './components/AdminPages';
import type { ConfirmDialogState, ToastState } from './components/Overlays';
import { ConfirmDialog, Toast } from './components/Overlays';
import {
  AboutPage,
  AdminLoginPage,
  HomePage,
  RegisterPage,
  UserForgotPage,
  UserLoginPage,
} from './components/PublicPages';
import {
  GenerateKeyPage,
  KeyHistoryPage,
  KgcVaultPage,
  ProfilePage,
  SharedByMePage,
  SharedFilesPage,
  UploadFilePage,
  UserAuthLogsPage,
  UserDashboardPage,
} from './components/UserPages';
import type { AdminSession, PageId, PortalSession, UserSession } from './lib/portal';
import { ADMIN_PAGES, USER_PAGES } from './lib/portal';

interface NavItem {
  id: PageId;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

const PUBLIC_NAV: NavItem[] = [
  { id: 'home', label: 'Home', icon: Home },
  { id: 'about', label: 'About', icon: Info },
  { id: 'register', label: 'Register', icon: UserPlus },
  { id: 'alogin', label: 'Admin Login', icon: ShieldCheck },
  { id: 'ulogin', label: 'User Login', icon: LogIn },
];

const USER_NAV: NavItem[] = [
  { id: 'userdashboard', label: 'Dashboard', icon: Gauge },
  { id: 'kgcVault', label: 'KGC Vault', icon: Layers },
  { id: 'uploadFile', label: 'Share File', icon: Upload },
  { id: 'sharedFiles', label: 'Shared With Me', icon: Share2 },
  { id: 'sharedByMe', label: 'Shared By Me', icon: Send },
  { id: 'profile', label: 'Profile', icon: UserCog },
];

const ADMIN_NAV: NavItem[] = [
  { id: 'admindashboard', label: 'Console', icon: Gauge },
  { id: 'manageUsers', label: 'Users', icon: Users },
  { id: 'adminAuthLogs', label: 'Auth Logs', icon: ClipboardList },
  { id: 'keyManagement', label: 'Keys', icon: Key },
  { id: 'securityCenter', label: 'Security IDS', icon: ShieldAlert },
  { id: 'systemReports', label: 'Reports', icon: FolderOpen },
  { id: 'activeSessions', label: 'Sessions', icon: Radio },
  { id: 'blockedIps', label: 'Blocked IPs', icon: Ban },
  { id: 'cleanupLogs', label: 'Cleanup', icon: BrushCleaning },
];

const ALL_PAGES: PageId[] = [
  'home',
  'about',
  'register',
  'ulogin',
  'uforgot',
  'alogin',
  ...USER_PAGES,
  ...ADMIN_PAGES,
];

function isValidPageId(value: string): value is PageId {
  return (ALL_PAGES as string[]).includes(value);
}

export default function App() {
  const [session, setSession] = useState<PortalSession>(null);
  const sessionRef = useRef<PortalSession>(null);
  const [page, setPage] = useState<PageId>('home');
  const [toast, setToast] = useState<ToastState>({ message: '', isError: false, visible: false });
  const [confirmDialog, setConfirmDialog] = useState<ConfirmDialogState | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const setActiveSession = useCallback((next: PortalSession) => {
    sessionRef.current = next;
    setSession(next);
  }, []);

  const showToast = useCallback((message: string, isError = false) => {
    setToast({ message, isError, visible: true });
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast((prev) => ({ ...prev, visible: false }));
    }, 3200);
  }, []);

  const go = useCallback(
    (requested: PageId, activeSession?: PortalSession) => {
      const currentSession = activeSession === undefined ? sessionRef.current : activeSession;
      let target = requested;
      if (USER_PAGES.includes(target) && !(currentSession && currentSession.role === 'user')) {
        showToast('Unauthorized access restricted — please log in first.', true);
        target = 'ulogin';
      } else if (ADMIN_PAGES.includes(target) && !(currentSession && currentSession.role === 'admin')) {
        showToast('Unauthorized access restricted — admin login required.', true);
        target = 'alogin';
      }
      setPage(target);
      window.scrollTo({ top: 0, behavior: 'smooth' });
      window.history.replaceState(null, '', `#${target}`);
    },
    [showToast],
  );

  // Guard initial hash route and live hashchange navigation against unauthorized entry
  useEffect(() => {
    const syncFromHash = () => {
      const hash = window.location.hash.replace('#', '');
      if (!hash || !isValidPageId(hash)) return;
      const current = sessionRef.current;
      if (USER_PAGES.includes(hash) && !(current && current.role === 'user')) {
        showToast('Unauthorized access restricted — please log in first.', true);
        setPage('ulogin');
        window.history.replaceState(null, '', '#ulogin');
        return;
      }
      if (ADMIN_PAGES.includes(hash) && !(current && current.role === 'admin')) {
        showToast('Unauthorized access restricted — admin login required.', true);
        setPage('alogin');
        window.history.replaceState(null, '', '#alogin');
        return;
      }
      setPage(hash);
    };

    syncFromHash();
    window.addEventListener('hashchange', syncFromHash);
    return () => window.removeEventListener('hashchange', syncFromHash);
  }, [showToast]);

  const handleUserLogin = useCallback(
    (userSession: UserSession) => {
      setActiveSession(userSession);
    },
    [setActiveSession],
  );

  const handleUpdateUserSession = useCallback(
    (userSession: UserSession) => {
      setActiveSession(userSession);
    },
    [setActiveSession],
  );

  const handleAdminLogin = useCallback(
    (adminSession: AdminSession) => {
      setActiveSession(adminSession);
    },
    [setActiveSession],
  );

  const handleUserSessionExpired = useCallback(() => {
    setActiveSession(null);
    showToast('Session expired or revoked. Please log in again.', true);
    go('ulogin', null);
  }, [setActiveSession, showToast, go]);

  const handleUserPasswordChanged = useCallback(() => {
    setActiveSession(null);
    showToast('Password updated! Please log in with your new password.');
    go('ulogin', null);
  }, [setActiveSession, showToast, go]);

  const handleAdminSessionExpired = useCallback(() => {
    setActiveSession(null);
    showToast('Admin session expired. Please log in again.', true);
    go('alogin', null);
  }, [setActiveSession, showToast, go]);

  const handleLogout = useCallback(
    async (target: PageId) => {
      const current = sessionRef.current;
      if (current?.role === 'admin') {
        try {
          await fetch('/api/admin/logout', {
            method: 'POST',
            headers: { Authorization: `Bearer ${current.token}` },
          });
        } catch {
          // ignore network errors on logout
        }
      } else if (current?.role === 'user') {
        try {
          await fetch('/api/user/logout', {
            method: 'POST',
            headers: { Authorization: `Bearer ${current.token}` },
          });
        } catch {
          // ignore network errors on logout
        }
      }
      setActiveSession(null);
      showToast('Logged out.');
      go(target, null);
    },
    [setActiveSession, showToast, go],
  );

  // Verify admin or user Bearer token remains valid on protected route navigation
  useEffect(() => {
    if (!session) return;
    if (session.role === 'admin' && ADMIN_PAGES.includes(page)) {
      let active = true;
      fetch('/api/admin/me', {
        headers: { Authorization: `Bearer ${session.token}` },
      })
        .then((res) => {
          if (active && res.status === 401) {
            handleAdminSessionExpired();
          }
        })
        .catch(() => {
          // ignore transient connectivity hiccup
        });
      return () => {
        active = false;
      };
    }
    if (session.role === 'user' && USER_PAGES.includes(page)) {
      let active = true;
      fetch('/api/user/me', {
        headers: { Authorization: `Bearer ${session.token}` },
      })
        .then((res) => {
          if (active && res.status === 401) {
            handleUserSessionExpired();
          }
        })
        .catch(() => {
          // ignore transient connectivity hiccup
        });
      return () => {
        active = false;
      };
    }
  }, [page, session, handleAdminSessionExpired, handleUserSessionExpired]);

  const navItems = session?.role === 'user' ? USER_NAV : session?.role === 'admin' ? ADMIN_NAV : PUBLIC_NAV;
  const logoutTarget: PageId = session?.role === 'admin' ? 'alogin' : 'ulogin';

  return (
    <div className="flex min-h-screen flex-col">
      <Toast toast={toast} />
      <ConfirmDialog dialog={confirmDialog} onClose={() => setConfirmDialog(null)} />

      <header className="site-header-bg border-b border-white/12 px-7 pb-[18px] pt-[22px] text-center">
        <h1 className="m-0 flex items-center justify-center gap-2 font-serif text-[clamp(20px,3vw,30px)] font-bold tracking-[0.5px] text-ink">
          <ShieldCheck className="h-7 w-7 text-teal-glow" />
          <span>
            <span className="text-teal-glow">CRYPTO</span> Portal
          </span>
        </h1>
        <div className="mt-1.5 font-mono text-[13px] uppercase tracking-[1.5px] text-ink-dim">
          Cryptographic Key Exchange Authentication Portal
        </div>
      </header>

      <nav className="flex flex-wrap justify-center gap-1.5 border-b border-white/12 bg-white/[0.02] px-4 py-3">
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = page === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => go(item.id)}
              className={`inline-flex cursor-pointer items-center gap-1.5 rounded-full border px-3 py-2 text-[13px] font-semibold transition sm:px-4 sm:py-[9px] sm:text-sm ${
                active
                  ? 'border-teal-glow bg-teal-glow text-navy-900'
                  : 'border-transparent bg-transparent text-ink-dim hover:border-white/12 hover:bg-white/[0.06] hover:text-teal-glow'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {item.label}
            </button>
          );
        })}
        {session && (
          <button
            type="button"
            onClick={() => handleLogout(logoutTarget)}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-transparent bg-transparent px-3 py-2 text-[13px] font-semibold text-ink-dim transition hover:border-white/12 hover:bg-white/[0.06] hover:text-teal-glow sm:px-4 sm:py-[9px] sm:text-sm"
          >
            <Power className="h-3.5 w-3.5" />
            Logout
          </button>
        )}
      </nav>

      <main className="flex flex-1 flex-col">
        {page === 'home' && <HomePage />}
        {page === 'about' && <AboutPage />}
        {page === 'register' && <RegisterPage go={go} showToast={showToast} />}
        {page === 'ulogin' && <UserLoginPage onLogin={handleUserLogin} go={go} showToast={showToast} />}
        {page === 'uforgot' && <UserForgotPage go={go} showToast={showToast} />}
        {page === 'alogin' && <AdminLoginPage onAdminLogin={handleAdminLogin} go={go} showToast={showToast} />}

        {session?.role === 'user' && page === 'userdashboard' && <UserDashboardPage session={session} go={go} />}
        {session?.role === 'user' && page === 'generateKey' && (
          <GenerateKeyPage
            session={session}
            onSessionExpired={handleUserSessionExpired}
            go={go}
            showToast={showToast}
          />
        )}
        {session?.role === 'user' && page === 'keyHistory' && (
          <KeyHistoryPage
            session={session}
            onSessionExpired={handleUserSessionExpired}
            go={go}
            showToast={showToast}
          />
        )}
        {session?.role === 'user' && page === 'kgcVault' && (
          <KgcVaultPage
            session={session}
            onSessionExpired={handleUserSessionExpired}
            go={go}
            showToast={showToast}
          />
        )}
        {session?.role === 'user' && page === 'authLogs' && (
          <UserAuthLogsPage session={session} onSessionExpired={handleUserSessionExpired} go={go} />
        )}
        {session?.role === 'user' && page === 'uploadFile' && (
          <UploadFilePage
            session={session}
            onSessionExpired={handleUserSessionExpired}
            go={go}
            showToast={showToast}
          />
        )}
        {session?.role === 'user' && page === 'sharedFiles' && (
          <SharedFilesPage
            session={session}
            onSessionExpired={handleUserSessionExpired}
            go={go}
            showToast={showToast}
          />
        )}
        {session?.role === 'user' && page === 'sharedByMe' && (
          <SharedByMePage
            session={session}
            onSessionExpired={handleUserSessionExpired}
            go={go}
            showToast={showToast}
          />
        )}
        {session?.role === 'user' && page === 'profile' && (
          <ProfilePage
            session={session}
            onUpdateSession={handleUpdateUserSession}
            onPasswordChanged={handleUserPasswordChanged}
            onSessionExpired={handleUserSessionExpired}
            go={go}
            showToast={showToast}
          />
        )}

        {session?.role === 'admin' && page === 'admindashboard' && <AdminDashboardPage session={session} go={go} />}
        {session?.role === 'admin' && page === 'manageUsers' && (
          <ManageUsersPage
            session={session}
            onForceLogout={handleAdminSessionExpired}
            go={go}
            showToast={showToast}
            confirmAction={setConfirmDialog}
          />
        )}
        {session?.role === 'admin' && page === 'adminAuthLogs' && (
          <AdminAuthLogsPage session={session} onForceLogout={handleAdminSessionExpired} go={go} />
        )}
        {session?.role === 'admin' && page === 'keyManagement' && (
          <KeyManagementPage
            session={session}
            onForceLogout={handleAdminSessionExpired}
            go={go}
            showToast={showToast}
          />
        )}
        {session?.role === 'admin' && page === 'securityCenter' && (
          <SecurityCenterPage
            session={session}
            onForceLogout={handleAdminSessionExpired}
            go={go}
            showToast={showToast}
          />
        )}
        {session?.role === 'admin' && page === 'systemReports' && (
          <SystemReportsPage session={session} onForceLogout={handleAdminSessionExpired} go={go} />
        )}
        {session?.role === 'admin' && page === 'activeSessions' && (
          <ActiveSessionsPage
            session={session}
            onForceLogout={handleAdminSessionExpired}
            go={go}
            showToast={showToast}
          />
        )}
        {session?.role === 'admin' && page === 'blockedIps' && (
          <BlockedIpsPage
            session={session}
            onForceLogout={handleAdminSessionExpired}
            go={go}
            showToast={showToast}
          />
        )}
        {session?.role === 'admin' && page === 'cleanupLogs' && (
          <CleanupLogsPage
            session={session}
            onForceLogout={handleAdminSessionExpired}
            go={go}
            showToast={showToast}
            confirmAction={setConfirmDialog}
          />
        )}
      </main>

      <footer className="mt-auto border-t border-white/12 p-[18px] text-center text-[13px] text-ink-dim">
        &copy; 2026 CRYPTO. All rights reserved. — Cryptographic Key Exchange Portal.
      </footer>
    </div>
  );
}
