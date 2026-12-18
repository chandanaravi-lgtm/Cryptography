import { AlertCircle, CheckCircle2, AlertTriangle } from 'lucide-react';

export interface ToastState {
  message: string;
  isError: boolean;
  visible: boolean;
}

export function Toast({ toast }: { toast: ToastState }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className={`fixed top-[18px] right-[18px] z-[999] flex items-center gap-2.5 rounded-[10px] border bg-navy-800 px-[18px] py-3 text-[13px] text-ink shadow-[0_10px_30px_rgba(0,0,0,0.5)] transition-transform duration-350 ease-out ${
        toast.isError ? 'border-danger' : 'border-teal-glow'
      } ${toast.visible ? 'translate-x-0' : 'translate-x-[130%]'}`}
    >
      {toast.isError ? (
        <AlertCircle className="h-4 w-4 shrink-0 text-danger" />
      ) : (
        <CheckCircle2 className="h-4 w-4 shrink-0 text-teal-glow" />
      )}
      <span>{toast.message}</span>
    </div>
  );
}

export interface ConfirmDialogState {
  title: string;
  message: string;
  confirmLabel: string;
  onConfirm: () => void;
}

export function ConfirmDialog({
  dialog,
  onClose,
}: {
  dialog: ConfirmDialogState | null;
  onClose: () => void;
}) {
  if (!dialog) return null;

  return (
    <div
      className="fixed inset-0 z-[1000] flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
    >
      <div className="w-full max-w-[400px] rounded-2xl border border-white/12 bg-navy-800 p-6 shadow-[0_20px_60px_rgba(0,0,0,0.6)]">
        <div className="mb-3 flex items-center gap-2.5 text-ink">
          <AlertTriangle className="h-5 w-5 shrink-0 text-danger" />
          <h3 id="confirm-dialog-title" className="m-0 font-serif text-lg font-semibold">
            {dialog.title}
          </h3>
        </div>
        <p className="mb-6 text-sm leading-relaxed text-ink-dim">{dialog.message}</p>
        <div className="flex justify-end gap-2.5">
          <button
            type="button"
            onClick={onClose}
            className="cursor-pointer rounded-lg border border-white/12 bg-white/5 px-4 py-2 text-[13px] font-semibold text-ink-dim transition hover:border-white/25 hover:text-ink"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={() => {
              dialog.onConfirm();
              onClose();
            }}
            className="btn-danger-gradient cursor-pointer rounded-lg border-0 px-4 py-2 text-[13px] font-bold text-white transition hover:opacity-90"
          >
            {dialog.confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export function EmptyState({ icon: Icon, message }: { icon: React.ComponentType<{ className?: string }>; message: string }) {
  return (
    <div className="px-2.5 py-[30px] text-center text-sm text-ink-dim">
      <Icon className="mx-auto mb-2.5 h-[30px] w-[30px] text-ink-dim" />
      <p className="m-0">{message}</p>
    </div>
  );
}

export function ActionBadge({ action }: { action: string }) {
  if (/success/i.test(action)) {
    return (
      <span className="inline-block rounded-full bg-ok/15 px-2.5 py-[3px] text-[11px] font-bold text-ok">
        {action}
      </span>
    );
  }
  if (/fail|blocked|denied|unauthorized/i.test(action)) {
    return (
      <span className="inline-block rounded-full bg-danger/15 px-2.5 py-[3px] text-[11px] font-bold text-danger">
        {action}
      </span>
    );
  }
  return (
    <span className="inline-block rounded-full bg-teal-glow/15 px-2.5 py-[3px] text-[11px] font-bold text-teal-glow">
      {action}
    </span>
  );
}

export function PasswordStrengthMeter({ password }: { password: string }) {
  if (!password) return null;

  let score = 0;
  if (password.length >= 8) score += 1;
  if (password.length >= 12) score += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
  if (/\d/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password)) score += 1;

  const label = score <= 2 ? 'Weak' : score <= 3 ? 'Fair' : 'Strong';
  const barColor =
    score <= 2 ? 'bg-danger' : score <= 3 ? 'bg-amber-400' : 'bg-ok';
  const textColor =
    score <= 2 ? 'text-danger' : score <= 3 ? 'text-amber-300' : 'text-ok';
  const widthPct = Math.max(20, Math.min(100, Math.round((score / 5) * 100)));

  return (
    <div className="mt-2">
      <div className="mb-1 flex items-center justify-between text-[11px]">
        <span className="text-ink-dim">Password strength</span>
        <span className={`font-semibold ${textColor}`}>{label}</span>
      </div>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/10">
        <div
          className={`h-full rounded-full transition-all duration-300 ${barColor}`}
          style={{ width: `${widthPct}%` }}
        />
      </div>
    </div>
  );
}
