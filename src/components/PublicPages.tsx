import { useEffect, useState } from 'react';
import {
  Key,
  Lock,
  UserCheck,
  ShieldCheck,
  Share2,
  User,
  Phone,
  Mail,
  UserPlus,
  LogIn,
  RotateCw,
  Eye,
  EyeOff,
  Loader2,
  ShieldAlert,
  Layers,
  Shield,
  FileCheck2,
  Activity,
  Clock,
} from 'lucide-react';
import { Carousel } from './Carousel';
import { PasswordStrengthMeter } from './Overlays';
import type { AdminSession, PageId, PasswordChangeStatus, UserSession } from '../lib/portal';

const inputClasses =
  'w-full rounded-lg border border-white/12 bg-white/5 px-3 py-[11px] text-sm text-ink outline-none transition placeholder:text-ink-dim/50 focus:border-teal-glow focus:shadow-[0_0_0_3px_rgba(0,255,213,0.12)]';

const submitBtnClasses =
  'btn-teal-gradient inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border-0 p-3 text-[15px] font-bold text-[#001b16] transition hover:-translate-y-[1px] hover:shadow-[0_8px_22px_rgba(0,255,213,0.25)] disabled:cursor-not-allowed disabled:opacity-60';

export function HomePage() {
  return (
    <>
      <Carousel seedOffset={0} />
      <div className="mx-auto w-full max-w-[980px] px-[22px] py-[34px]">
        <div className="mb-[22px] rounded-2xl border border-white/12 bg-white/[0.06] p-7 backdrop-blur-md">
          <h2 className="mt-0 font-serif text-2xl font-bold text-ink">Welcome to CRYPTO</h2>
          <p className="leading-[1.7] text-ink-dim">
            This portal presents a working demonstration of Cryptographic Key Exchange Authentication, built to protect files, keys, and sessions over untrusted networks. It combines client-side AES-256-GCM encryption, optional Zero-Knowledge key wrapping, distributed KGC/KPA Shamir&apos;s Secret Sharing, full key lifecycle management, granular sharing controls, and tamper-evident hash-chained auditing.
          </p>
          <div className="mt-[18px] grid grid-cols-1 gap-[18px] sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
              <Key className="mb-2 h-5 w-5 text-teal-glow" />
              <h4 className="mb-1.5 mt-0 text-sm font-semibold text-ink">Key Exchange &amp; Lifecycle</h4>
              <p className="m-0 text-[13px] text-ink-dim">
                Generate AES-256 keys with optional TTL expiry, versioned rotation, validation, revocation, and access logs.
              </p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
              <Lock className="mb-2 h-5 w-5 text-teal-glow" />
              <h4 className="mb-1.5 mt-0 text-sm font-semibold text-ink">Encrypted Vault</h4>
              <p className="m-0 text-[13px] text-ink-dim">
                Files are hashed with SHA-256 and encrypted client-side with AES-256-GCM before storage.
              </p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
              <Shield className="mb-2 h-5 w-5 text-teal-glow" />
              <h4 className="mb-1.5 mt-0 text-sm font-semibold text-ink">Zero-Knowledge Mode</h4>
              <p className="m-0 text-[13px] text-ink-dim">
                Optionally wrap file keys with a passphrase (PBKDF2 + AES-GCM) so the server never stores raw keys.
              </p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
              <Layers className="mb-2 h-5 w-5 text-teal-glow" />
              <h4 className="mb-1.5 mt-0 text-sm font-semibold text-ink">KGC &amp; KPA Shamir</h4>
              <p className="m-0 text-[13px] text-ink-dim">
                Split secrets into t-of-n shares across Key Pairing Authorities over GF(256) with tamper checks.
              </p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
              <ShieldCheck className="mb-2 h-5 w-5 text-teal-glow" />
              <h4 className="mb-1.5 mt-0 text-sm font-semibold text-ink">Authenticated Access</h4>
              <p className="m-0 text-[13px] text-ink-dim">
                Separate user and admin flows, approval gates, password-change approvals, and login rate limiting.
              </p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
              <Share2 className="mb-2 h-5 w-5 text-teal-glow" />
              <h4 className="mb-1.5 mt-0 text-sm font-semibold text-ink">Controlled Sharing</h4>
              <p className="m-0 text-[13px] text-ink-dim">
                Share with authorized users using View-Only mode, link expiration, instant revoke, and download history.
              </p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
              <FileCheck2 className="mb-2 h-5 w-5 text-teal-glow" />
              <h4 className="mb-1.5 mt-0 text-sm font-semibold text-ink">Hash-Chained Logs</h4>
              <p className="m-0 text-[13px] text-ink-dim">
                Tamper-evident SHA-256 chained audit trail with one-click integrity verification for admins.
              </p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
              <Activity className="mb-2 h-5 w-5 text-teal-glow" />
              <h4 className="mb-1.5 mt-0 text-sm font-semibold text-ink">Security Center</h4>
              <p className="m-0 text-[13px] text-ink-dim">
                Real-time IDS alerts, IP reputation scoring &amp; blocking, file integrity scans, and JSON backups.
              </p>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}

export function AboutPage() {
  return (
    <>
      <Carousel seedOffset={1} />
      <div className="mx-auto w-full max-w-[980px] px-[22px] py-[34px]">
        <div className="mb-[22px] rounded-2xl border border-white/12 bg-white/[0.06] p-7 backdrop-blur-md">
          <h2 className="mt-0 font-serif text-2xl font-bold text-ink">About CRYPTO</h2>
          <p className="leading-[1.7] text-ink-dim">
            Cryptographic Key Exchange Authentication enables secure communication by allowing authorized parties to generate, distribute, protect, and verify cryptographic keys without exposing sensitive material over insecure channels. This portal pairs browser-based authenticated encryption (AES-256-GCM) with role-separated user and administrator workflows, encrypted file vaulting, and verifiable security auditing.
          </p>
          <p className="mb-0 leading-[1.7] text-ink-dim">
            Unlike legacy systems that depend on static shared secrets or weak access controls, this architecture emphasizes unique per-file and per-session keys, distributed threshold custody, optional zero-knowledge protection, strict expiration and revocation policies, and tamper-evident logging across every critical action.
          </p>
        </div>

        <div className="rounded-2xl border border-white/12 bg-white/[0.06] p-7 backdrop-blur-md">
          <h3 className="mt-0 font-serif text-xl font-bold text-ink">Core Architecture</h3>
          <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.04] p-4">
              <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-teal-glow">
                <Layers className="h-4 w-4" /> KGC, KPAs &amp; Shamir&apos;s Secret Sharing
              </div>
              <p className="m-0 text-[13px] leading-[1.6] text-ink-dim">
                Master secrets are split by the Key Generation Centre (KGC) into t-of-n shares across independent Key Pairing Authorities (KPAs) over GF(256). Reconstruction succeeds whenever at least t valid online authorities respond, while offline simulation, SHA-256 share digest checks, and duplicate-share rejection protect against authority failure and tampering.
              </p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.04] p-4">
              <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-teal-glow">
                <Shield className="h-4 w-4" /> Optional Zero-Knowledge File Protection
              </div>
              <p className="m-0 text-[13px] leading-[1.6] text-ink-dim">
                Standard Vault Mode keeps one-click sharing active by default. Enabling Zero-Knowledge Mode wraps each file&apos;s unique AES-256 key in the browser using PBKDF2-SHA-256 (100,000 iterations) and AES-256-GCM; the server stores only ciphertext and a zeroed key field, requiring the sender&apos;s passphrase to decrypt.
              </p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.04] p-4">
              <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-teal-glow">
                <Clock className="h-4 w-4" /> Key Lifecycle &amp; Granular Sharing Controls
              </div>
              <p className="m-0 text-[13px] leading-[1.6] text-ink-dim">
                Manage keys across their full lifecycle with optional TTL expiration, versioned rotation (v1 to v2), one-click validation, user or admin revocation, and key access logs. Shared files support Download vs. View-Only enforcement, link expiration (HTTP 410), instant recipient revocation, and per-file download and review history.
              </p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.04] p-4">
              <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-teal-glow">
                <Activity className="h-4 w-4" /> Tamper-Evident Audit &amp; Security Center
              </div>
              <p className="m-0 text-[13px] leading-[1.6] text-ink-dim">
                Authentication and key-management events are linked into a SHA-256 hash chain so retroactive database edits are immediately detected. The Admin Security Center adds real-time IDS alerts, IP reputation scoring with one-click blocking, File Integrity Monitoring (FIM), login rate limiting, runtime health stats, and JSON backup export.
              </p>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}

interface RegisterPageProps {
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}

export function RegisterPage({ go, showToast }: RegisterPageProps) {
  const [name, setName] = useState('');
  const [mobile, setMobile] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [requiresApproval, setRequiresApproval] = useState(true);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<{ text: string; isErr: boolean }>({ text: '', isErr: false });

  useEffect(() => {
    let active = true;
    fetch('/api/user/policy')
      .then((res) => res.json())
      .then((data: { requireAdminApproval?: boolean }) => {
        if (active && typeof data.requireAdminApproval === 'boolean') {
          setRequiresApproval(data.requireAdminApproval);
        }
      })
      .catch(() => {
        // default to strict approval
      });
    return () => {
      active = false;
    };
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatus({ text: '', isErr: false });
    if (password.length < 8) {
      setStatus({ text: 'Password must be at least 8 characters long.', isErr: true });
      return;
    }

    setBusy(true);
    try {
      const res = await fetch('/api/user/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: name.trim(),
          mobile: mobile.trim(),
          email: email.trim().toLowerCase(),
          password,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        error?: string;
        message?: string;
        requiresApproval?: boolean;
      };

      if (!res.ok) {
        setStatus({ text: data.error || 'Registration failed.', isErr: true });
        return;
      }

      setStatus({
        text: data.message || 'Registration submitted!',
        isErr: false,
      });
      setName('');
      setMobile('');
      setEmail('');
      setPassword('');
      showToast(data.requiresApproval ? 'Submitted — awaiting admin authorization.' : 'Account created — please log in.');
      if (!data.requiresApproval) {
        window.setTimeout(() => go('ulogin'), 900);
      }
    } catch {
      setStatus({ text: 'Unable to reach authentication server.', isErr: true });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-1 items-start justify-center px-5 py-[46px]">
      <div className="w-full max-w-[430px] rounded-[18px] border border-white/12 bg-navy-800 p-[34px] shadow-[0_20px_60px_rgba(0,0,0,0.45)]">
        <h2 className="mb-[14px] mt-0 flex items-center justify-center gap-2 text-center font-serif text-2xl font-bold text-ink">
          <UserPlus className="animate-icon-float h-6 w-6 text-teal-glow" />
          Create Your Account
        </h2>
        {requiresApproval && (
          <p className="mb-5 mt-0 flex items-center justify-center gap-1.5 rounded-lg border border-teal-glow/25 bg-teal-glow/[0.06] px-3 py-2 text-center text-xs text-ink-dim">
            <ShieldAlert className="h-4 w-4 shrink-0 text-teal-glow" />
            New accounts require administrator authorization before login is permitted.
          </p>
        )}
        <form onSubmit={handleSubmit}>
          <div className="mb-[18px]">
            <label htmlFor="regName" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
              <User className="h-3.5 w-3.5 text-teal-glow" /> Full Name
            </label>
            <input id="regName" type="text" required minLength={2} value={name} onChange={(e) => setName(e.target.value)} className={inputClasses} />
          </div>
          <div className="mb-[18px]">
            <label htmlFor="regMobile" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
              <Phone className="h-3.5 w-3.5 text-teal-glow" /> Mobile
            </label>
            <input id="regMobile" type="text" required placeholder="e.g. 9876543210" value={mobile} onChange={(e) => setMobile(e.target.value)} className={inputClasses} />
          </div>
          <div className="mb-[18px]">
            <label htmlFor="regEmail" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
              <Mail className="h-3.5 w-3.5 text-teal-glow" /> Email Address
            </label>
            <input id="regEmail" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} className={inputClasses} />
          </div>
          <div className="mb-[18px]">
            <label htmlFor="regPassword" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
              <Lock className="h-3.5 w-3.5 text-teal-glow" /> Password
            </label>
            <div className="relative">
              <input
                id="regPassword"
                type={showPassword ? 'text' : 'password'}
                required
                minLength={8}
                placeholder="Minimum 8 characters"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className={`${inputClasses} pr-10`}
              />
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer border-0 bg-transparent p-1 text-ink-dim hover:text-teal-glow"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
            <PasswordStrengthMeter password={password} />
          </div>
          <button type="submit" disabled={busy} className={submitBtnClasses}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <UserCheck className="h-4 w-4" />}
            Register
          </button>
          <p className={`mt-2 min-h-[18px] text-center text-[13px] ${status.isErr ? 'text-danger' : 'text-ok'}`}>
            {status.text}
          </p>
          <p className="mt-2.5 text-center text-[13px] text-ink-dim">
            Already registered?{' '}
            <button type="button" onClick={() => go('ulogin')} className="cursor-pointer border-0 bg-transparent p-0 font-semibold text-teal-glow hover:underline">
              Login here
            </button>
          </p>
        </form>
      </div>
    </div>
  );
}

interface UserLoginPageProps {
  onLogin: (session: UserSession) => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}

export function UserLoginPage({ onLogin, go, showToast }: UserLoginPageProps) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const res = await fetch('/api/user/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email.trim().toLowerCase(), password }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        token?: string;
        id?: string;
        email?: string;
        name?: string;
        mobile?: string;
        passwordChangeStatus?: PasswordChangeStatus;
        error?: string;
      };

      if (!res.ok || !data.token || !data.id || !data.email || !data.name) {
        setError(data.error || 'Access denied: Unauthorized email or password.');
        return;
      }

      onLogin({
        role: 'user',
        id: data.id,
        email: data.email,
        name: data.name,
        mobile: data.mobile || '',
        passwordChangeStatus: data.passwordChangeStatus || 'none',
        token: data.token,
      });
      showToast(`Login successful — welcome back, ${data.name}.`);
      go('userdashboard');
      setEmail('');
      setPassword('');
    } catch {
      setError('Unable to reach authentication server.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-1 items-start justify-center px-5 py-[46px]">
      <div className="w-full max-w-[430px] rounded-[18px] border border-white/12 bg-navy-800 p-[34px] shadow-[0_20px_60px_rgba(0,0,0,0.45)]">
        <h2 className="mb-[22px] mt-0 flex items-center justify-center gap-2 text-center font-serif text-2xl font-bold text-ink">
          <User className="animate-icon-float h-6 w-6 text-teal-glow" />
          User Login
        </h2>
        <form onSubmit={handleSubmit}>
          <div className="mb-[18px]">
            <label htmlFor="uloginEmail" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
              <Mail className="h-3.5 w-3.5 text-teal-glow" /> Email Address
            </label>
            <input
              id="uloginEmail"
              type="email"
              required
              autoComplete="email"
              placeholder="Enter registered email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className={inputClasses}
            />
          </div>
          <div className="mb-[18px]">
            <label htmlFor="uloginPassword" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
              <Lock className="h-3.5 w-3.5 text-teal-glow" /> Password
            </label>
            <div className="relative">
              <input
                id="uloginPassword"
                type={showPassword ? 'text' : 'password'}
                required
                autoComplete="current-password"
                placeholder="Enter password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className={`${inputClasses} pr-10`}
              />
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer border-0 bg-transparent p-1 text-ink-dim hover:text-teal-glow"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>
          <button type="submit" disabled={busy} className={submitBtnClasses}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <LogIn className="h-4 w-4" />}
            Login
          </button>
          <p className="mt-2 min-h-[18px] text-center text-[13px] text-danger">{error}</p>
          <p className="mt-2 text-center text-[12px] text-ink-dim">
            Restricted to authorized accounts. Unauthorized attempts are logged and rate-limited.
          </p>
          <p className="mt-2.5 flex items-center justify-center gap-1.5 text-center text-[13px] text-ink-dim">
            <Key className="h-3.5 w-3.5 text-teal-glow" />
            <button type="button" onClick={() => go('uforgot')} className="cursor-pointer border-0 bg-transparent p-0 font-semibold text-teal-glow hover:underline">
              Forgot Password?
            </button>
          </p>
          <p className="mt-2.5 flex items-center justify-center gap-1.5 text-center text-[13px] text-ink-dim">
            <UserPlus className="h-3.5 w-3.5 text-teal-glow" />
            New user?{' '}
            <button type="button" onClick={() => go('register')} className="cursor-pointer border-0 bg-transparent p-0 font-semibold text-teal-glow hover:underline">
              Register here
            </button>
          </p>
        </form>
      </div>
    </div>
  );
}

export function UserForgotPage({ go, showToast }: RegisterPageProps) {
  const [email, setEmail] = useState('');
  const [mobile, setMobile] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [approvalStatus, setApprovalStatus] = useState<PasswordChangeStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<{ text: string; isErr: boolean }>({ text: '', isErr: false });

  const checkOrRequestApproval = async () => {
    setStatus({ text: '', isErr: false });
    if (!email.trim() || !mobile.trim()) {
      setStatus({ text: 'Enter your registered email and mobile number first.', isErr: true });
      return;
    }
    setBusy(true);
    try {
      const checkRes = await fetch('/api/user/forgot-password/status', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: email.trim().toLowerCase(),
          mobile: mobile.trim(),
        }),
      });
      const checkData = (await checkRes.json().catch(() => ({}))) as {
        passwordChangeStatus?: PasswordChangeStatus;
        error?: string;
      };
      if (!checkRes.ok) {
        setApprovalStatus(null);
        setStatus({ text: checkData.error || 'Verification failed.', isErr: true });
        return;
      }

      if (checkData.passwordChangeStatus === 'approved') {
        setApprovalStatus('approved');
        setStatus({ text: 'Approved by Admin! You may now set your new password.', isErr: false });
        return;
      }

      if (checkData.passwordChangeStatus === 'pending') {
        setApprovalStatus('pending');
        setStatus({
          text: 'Still pending administrator approval. Ask an admin to approve your request in Manage Users.',
          isErr: false,
        });
        return;
      }

      const reqRes = await fetch('/api/user/forgot-password/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: email.trim().toLowerCase(),
          mobile: mobile.trim(),
        }),
      });
      const reqData = (await reqRes.json().catch(() => ({}))) as {
        passwordChangeStatus?: PasswordChangeStatus;
        message?: string;
        error?: string;
      };
      if (!reqRes.ok) {
        setStatus({ text: reqData.error || 'Could not submit approval request.', isErr: true });
        return;
      }
      setApprovalStatus(reqData.passwordChangeStatus || 'pending');
      setStatus({
        text: reqData.message || 'Password change request submitted! Wait for admin approval.',
        isErr: false,
      });
      showToast('Password change request sent to Admin.');
    } catch {
      setStatus({ text: 'Unable to reach authentication server.', isErr: true });
    } finally {
      setBusy(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (approvalStatus !== 'approved') {
      await checkOrRequestApproval();
      return;
    }
    setStatus({ text: '', isErr: false });
    if (password.length < 8) {
      setStatus({ text: 'New password must be at least 8 characters long.', isErr: true });
      return;
    }
    setBusy(true);
    try {
      const res = await fetch('/api/user/forgot-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: email.trim().toLowerCase(),
          mobile: mobile.trim(),
          password,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as { message?: string; error?: string };

      if (!res.ok) {
        setStatus({ text: data.error || 'Verification failed.', isErr: true });
        return;
      }

      setStatus({ text: data.message || 'Password updated! You can now log in.', isErr: false });
      showToast('Password reset successfully — please log in.');
      window.setTimeout(() => go('ulogin'), 900);
    } catch {
      setStatus({ text: 'Unable to reach authentication server.', isErr: true });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-1 items-start justify-center px-5 py-[46px]">
      <div className="w-full max-w-[430px] rounded-[18px] border border-white/12 bg-navy-800 p-[34px] shadow-[0_20px_60px_rgba(0,0,0,0.45)]">
        <h2 className="mb-[14px] mt-0 flex items-center justify-center gap-2 text-center font-serif text-2xl font-bold text-ink">
          <Key className="animate-icon-float h-6 w-6 text-teal-glow" />
          Reset Password
        </h2>
        <p className="mb-5 mt-0 flex items-center justify-center gap-1.5 rounded-lg border border-teal-glow/25 bg-teal-glow/[0.06] px-3 py-2 text-center text-xs text-ink-dim">
          <ShieldAlert className="h-4 w-4 shrink-0 text-teal-glow" />
          Administrator approval is required before changing your password.
        </p>
        <form onSubmit={handleSubmit}>
          <div className="mb-[18px]">
            <label htmlFor="ufEmail" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
              <Mail className="h-3.5 w-3.5 text-teal-glow" /> Registered Email
            </label>
            <input
              id="ufEmail"
              type="email"
              required
              value={email}
              onChange={(e) => {
                setEmail(e.target.value);
                setApprovalStatus(null);
              }}
              className={inputClasses}
            />
          </div>
          <div className="mb-[18px]">
            <label htmlFor="ufMobile" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
              <Phone className="h-3.5 w-3.5 text-teal-glow" /> Registered Mobile Number
            </label>
            <input
              id="ufMobile"
              type="text"
              required
              placeholder="Verify registered mobile"
              value={mobile}
              onChange={(e) => {
                setMobile(e.target.value);
                setApprovalStatus(null);
              }}
              className={inputClasses}
            />
          </div>

          {approvalStatus === 'approved' && (
            <div className="mb-[18px]">
              <label htmlFor="ufPassword" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
                <Lock className="h-3.5 w-3.5 text-teal-glow" /> New Password
              </label>
              <div className="relative">
                <input
                  id="ufPassword"
                  type={showPassword ? 'text' : 'password'}
                  required
                  minLength={8}
                  placeholder="Minimum 8 characters"
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className={`${inputClasses} pr-10`}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer border-0 bg-transparent p-1 text-ink-dim hover:text-teal-glow"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              <PasswordStrengthMeter password={password} />
            </div>
          )}

          <button type="submit" disabled={busy} className={submitBtnClasses}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <RotateCw className="h-4 w-4" />}
            {approvalStatus === 'approved'
              ? 'Update Password & Login'
              : approvalStatus === 'pending'
                ? 'Check Approval Status'
                : 'Request Admin Approval'}
          </button>
          <p className={`mt-2 min-h-[18px] text-center text-[13px] ${status.isErr ? 'text-danger' : 'text-ok'}`}>
            {status.text}
          </p>
          <p className="mt-2.5 text-center text-[13px] text-ink-dim">
            <button type="button" onClick={() => go('ulogin')} className="cursor-pointer border-0 bg-transparent p-0 font-semibold text-teal-glow hover:underline">
              &larr; Back to Login
            </button>
          </p>
        </form>
      </div>
    </div>
  );
}

interface AdminLoginPageProps {
  onAdminLogin: (session: AdminSession) => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}

export function AdminLoginPage({ onAdminLogin, go, showToast }: AdminLoginPageProps) {
  const [checking, setChecking] = useState(true);
  const [needsSetup, setNeedsSetup] = useState(false);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    fetch('/api/admin/status')
      .then((res) => res.json())
      .then((data: { needsSetup?: boolean }) => {
        if (active) {
          setNeedsSetup(Boolean(data.needsSetup));
        }
      })
      .catch(() => {
        if (active) {
          setError('Unable to reach authentication server.');
        }
      })
      .finally(() => {
        if (active) {
          setChecking(false);
        }
      });
    return () => {
      active = false;
    };
  }, []);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const res = await fetch('/api/admin/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: username.trim(), password }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        token?: string;
        username?: string;
        since?: string;
        error?: string;
        needsSetup?: boolean;
      };

      if (data.needsSetup) {
        setNeedsSetup(true);
        setError('');
        return;
      }

      if (!res.ok || !data.token || !data.username) {
        setError(data.error || 'Access denied: Invalid username or password.');
        return;
      }

      onAdminLogin({
        role: 'admin',
        username: data.username,
        since: data.since || new Date().toISOString(),
        token: data.token,
      });
      setUsername('');
      setPassword('');
      showToast('Admin login successful.');
      go('admindashboard');
    } catch {
      setError('Unable to reach authentication server.');
    } finally {
      setBusy(false);
    }
  };

  const handleSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    const trimmed = username.trim();
    if (trimmed.length < 3) {
      setError('Admin username must be at least 3 characters.');
      return;
    }
    if (password.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setBusy(true);
    try {
      const res = await fetch('/api/admin/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: trimmed, password }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        token?: string;
        username?: string;
        since?: string;
        error?: string;
      };

      if (!res.ok || !data.token || !data.username) {
        if (res.status === 409) {
          setNeedsSetup(false);
        }
        setError(data.error || 'Could not configure admin account.');
        return;
      }

      onAdminLogin({
        role: 'admin',
        username: data.username,
        since: data.since || new Date().toISOString(),
        token: data.token,
      });
      setNeedsSetup(false);
      setUsername('');
      setPassword('');
      setConfirmPassword('');
      showToast('Admin account configured securely.');
      go('admindashboard');
    } catch {
      setError('Unable to reach authentication server.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-1 items-start justify-center px-5 py-[46px]">
      <div className="w-full max-w-[430px] rounded-[18px] border border-white/12 bg-navy-800 p-[34px] shadow-[0_20px_60px_rgba(0,0,0,0.45)]">
        <h2 className="mb-[22px] mt-0 flex items-center justify-center gap-2 text-center font-serif text-2xl font-bold text-ink">
          <ShieldCheck className="animate-icon-float h-6 w-6 text-teal-glow" />
          {needsSetup ? 'Admin First-Run Setup' : 'Admin Login'}
        </h2>

        {checking ? (
          <div className="flex items-center justify-center gap-2 py-8 text-sm text-ink-dim">
            <Loader2 className="h-4 w-4 animate-spin text-teal-glow" />
            Checking server status…
          </div>
        ) : needsSetup ? (
          <form onSubmit={handleSetup}>
            <p className="mb-5 mt-0 text-center text-[13px] leading-relaxed text-ink-dim">
              No admin credentials have been configured yet. Create your private administrator username and password below — this setup form locks immediately after submission.
            </p>
            <div className="mb-[18px]">
              <label htmlFor="asetupUser" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
                <User className="h-3.5 w-3.5 text-teal-glow" /> Admin Username
              </label>
              <input
                id="asetupUser"
                type="text"
                required
                autoComplete="username"
                placeholder="Choose admin username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className={inputClasses}
              />
            </div>
            <div className="mb-[18px]">
              <label htmlFor="asetupPass" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
                <Lock className="h-3.5 w-3.5 text-teal-glow" /> Password
              </label>
              <div className="relative">
                <input
                  id="asetupPass"
                  type={showPassword ? 'text' : 'password'}
                  required
                  minLength={8}
                  autoComplete="new-password"
                  placeholder="Minimum 8 characters"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className={`${inputClasses} pr-10`}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer border-0 bg-transparent p-1 text-ink-dim hover:text-teal-glow"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <div className="mb-[18px]">
              <label htmlFor="asetupConfirm" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
                <Lock className="h-3.5 w-3.5 text-teal-glow" /> Confirm Password
              </label>
              <input
                id="asetupConfirm"
                type={showPassword ? 'text' : 'password'}
                required
                minLength={8}
                autoComplete="new-password"
                placeholder="Re-enter password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className={inputClasses}
              />
            </div>
            <button type="submit" disabled={busy} className={submitBtnClasses}>
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
              Save Admin Account
            </button>
            <p className="mt-2 min-h-[18px] text-center text-[13px] text-danger">{error}</p>
          </form>
        ) : (
          <form onSubmit={handleLogin}>
            <div className="mb-[18px]">
              <label htmlFor="aloginUsername" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
                <User className="h-3.5 w-3.5 text-teal-glow" /> Admin Username
              </label>
              <input
                id="aloginUsername"
                type="text"
                required
                autoComplete="username"
                placeholder="Enter admin username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className={inputClasses}
              />
            </div>
            <div className="mb-[18px]">
              <label htmlFor="aloginPassword" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
                <Lock className="h-3.5 w-3.5 text-teal-glow" /> Password
              </label>
              <div className="relative">
                <input
                  id="aloginPassword"
                  type={showPassword ? 'text' : 'password'}
                  required
                  autoComplete="current-password"
                  placeholder="Enter password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className={`${inputClasses} pr-10`}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer border-0 bg-transparent p-1 text-ink-dim hover:text-teal-glow"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <button type="submit" disabled={busy} className={submitBtnClasses}>
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <LogIn className="h-4 w-4" />}
              Login
            </button>
            <p className="mt-2 min-h-[18px] text-center text-[13px] text-danger">{error}</p>
            <p className="mt-2.5 text-center text-[13px] text-ink-dim">
              Authorized administrators only. Credentials are verified on the server.
            </p>
          </form>
        )}
      </div>
    </div>
  );
}
