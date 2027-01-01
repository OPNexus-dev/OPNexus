import { X } from "lucide-react";
import { ReactNode, useCallback, useEffect, useId, useRef, useState } from "react";
import { Button } from "@/components/ui/Button";
import { useLanguage } from "@/components/LanguageProvider";

/** The dialogs that are open, the last one on top: Escape belongs to the top one only (a confirmation over a form must not close the form too). */
const openDialogs: symbol[] = [];

interface ModalProps {
  title: string;
  onClose: () => void;
  children: ReactNode;
  /** Wider dialog for lists and tables. */
  wide?: boolean;
  /** Even wider (forms with a row of many fields, detail views with tables). */
  extraWide?: boolean;
  /** Below 640 px the dialog sits at the bottom edge as a sheet (filters, short choices on a phone). */
  sheet?: boolean;
  /**
   * Closing (Escape, the X button or a click on the dark area outside) while something was typed or changed in the dialog first asks "Discard your changes?"; a dialog
   * nothing was entered in closes at once. Set false for a dialog whose fields are only a filter (a search box counts as no input anyway).
   */
  confirmDiscard?: boolean;
}

export function Modal({ title, onClose, children, wide = false, extraWide = false, sheet = false, confirmDiscard = true }: ModalProps) {
  const titleId = useId();
  const { t } = useLanguage();
  const dialogRef = useRef<HTMLDivElement>(null);
  const [dirty, setDirty] = useState(false);
  const [asking, setAsking] = useState(false);
  const idRef = useRef<symbol>(Symbol("modal"));
  // A click on the dark area closes the dialog like Escape does (a clean one at once, a dirty one after "Discard your changes?"). Only when the button went down AND came up
  // on the backdrop itself: selecting text in a field and letting go outside the dialog must not close it.
  const downOnBackdrop = useRef(false);

  const requestClose = useCallback(() => {
    if (confirmDiscard && dirty) setAsking(true);
    else onClose();
  }, [confirmDiscard, dirty, onClose]);

  function noteInput(e: { target: EventTarget }) {
    const el = e.target;
    if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement)) return;
    if (el instanceof HTMLInputElement && el.type === "search") return;
    if (el.closest("[data-modal-clean]")) return;
    setDirty(true);
  }

  // Keyboard users must not tab out into the page behind the dialog, and
  // focus should return to the trigger afterwards so they keep their place.
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    const dialog = dialogRef.current;
    const firstField = () => dialog?.querySelector<HTMLElement>("input:not([type=hidden]):not([disabled]), textarea:not([disabled]), select:not([disabled])") ?? null;
    let watcher: MutationObserver | null = null;
    if (dialog && !dialog.contains(document.activeElement)) {
      const field = firstField();
      // Without `preventScroll` the browser scrolls the first field into view, and on a phone that hides the intro and the warning above it: the dialog must open at its top (RV18a, F-6).
      (field ?? dialog).focus({ preventScroll: true });
      // A dialog whose form is read from the server first (Add VLAN, Add cron job) has no field yet: focus the first one as soon as it appears,
      // unless the user has already moved the focus somewhere inside by then.
      if (!field && typeof MutationObserver !== "undefined") {
        watcher = new MutationObserver(() => {
          if (document.activeElement !== dialog) { watcher?.disconnect(); watcher = null; return; }
          const later = firstField();
          if (later) { later.focus({ preventScroll: true }); watcher?.disconnect(); watcher = null; }
        });
        watcher.observe(dialog, { childList: true, subtree: true });
      }
    }
    function trap(e: KeyboardEvent) {
      if (e.key !== "Tab" || !dialog) return;
      const items = Array.from(dialog.querySelectorAll<HTMLElement>("a[href], button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex='-1'])"));
      if (items.length === 0) return;
      const first = items[0];
      const last = items[items.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
    document.addEventListener("keydown", trap);
    return () => {
      watcher?.disconnect();
      document.removeEventListener("keydown", trap);
      previous?.focus?.();
    };
  }, []);

  useEffect(() => {
    const id = idRef.current;
    openDialogs.push(id);
    return () => {
      const at = openDialogs.indexOf(id);
      if (at >= 0) openDialogs.splice(at, 1);
    };
  }, []);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.key !== "Escape" || openDialogs[openDialogs.length - 1] !== idRef.current) return;
      requestClose();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [requestClose]);

  return (
    <>
    <div
      onMouseDown={(e) => { downOnBackdrop.current = e.target === e.currentTarget; }}
      onClick={(e) => {
        const wasDown = downOnBackdrop.current;
        downOnBackdrop.current = false;
        if (e.target === e.currentTarget && wasDown && openDialogs[openDialogs.length - 1] === idRef.current) requestClose();
      }}
      className={`fixed inset-0 z-50 flex justify-center bg-black/50 ${sheet ? "items-end p-0 sm:items-center sm:p-4" : "items-center p-4"}`}>
      <div
        ref={dialogRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={`flex max-h-[90vh] outline-none w-full ${extraWide ? "max-w-5xl" : wide ? "max-w-2xl" : "max-w-lg"} flex-col border border-slate-200 bg-white p-5 shadow-xl sm:p-6 ${sheet ? "max-w-none rounded-t-2xl sm:max-w-lg sm:rounded-2xl" : "rounded-2xl"}`}
      >
        <div className="mb-4 flex shrink-0 items-center justify-between">
          {/* First in the DOM (so it is not the last stop of the Tab cycle after Cancel/Save), shown at the right by `order`. */}
          <button
            onClick={requestClose}
            className="order-2 rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600"
            aria-label={t("common.close")} title={t("common.close")}
          >
            <X size={18} />
          </button>
          <h2 id={titleId} className="order-1 text-lg font-semibold text-slate-900">
            {title}
          </h2>
        </div>
        <div className="overflow-y-auto" onInput={noteInput} onChange={noteInput}>{children}</div>
      </div>
    </div>
    {asking && (
      <Modal title={t("common.discardTitle")} onClose={() => setAsking(false)} confirmDiscard={false}>
        <p className="mb-5 text-sm text-slate-700">{t("common.discardText")}</p>
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="ghost" autoFocus onClick={() => setAsking(false)}>{t("common.keepEditing")}</Button>
          <Button variant="danger" onClick={() => { setAsking(false); onClose(); }}>{t("common.discard")}</Button>
        </div>
      </Modal>
    )}
    </>
  );
}
