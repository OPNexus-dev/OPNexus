"use client";

import { CommandPalette } from "@/components/CommandPalette";
import { LoginInfoBanner } from "@/components/LoginInfoBanner";
import { PendingConfirmBar } from "@/components/PendingConfirmBar";
import { ServerDownBanner } from "@/components/ServerDownBanner";
import { ProxyPendingBanner } from "@/components/ProxyPendingBanner";
import { UpdateBanner } from "@/components/UpdateBanner";
import { Nav } from "@/components/Nav";
import { PresentationBanner, PresentationShortcut } from "@/components/Presentation";
import { Button } from "@/components/ui/Button";
import { api, ApiError } from "@/lib/api";
import { SECOND_FACTOR_EVENT, SESSION_ENDED_EVENT } from "@/lib/activity";
import { forgetPresentationMap } from "@/lib/presentation";
import { rememberAfterLogin } from "@/lib/wallboard";
import { useLanguage } from "@/components/LanguageProvider";
import { subPageTitleKey } from "@/lib/networkSubpages";
import { areaTitleKey } from "@/lib/subpages";
import { settingsTitleKey } from "@/lib/settingsPages";
import { hostTitleKey } from "@/lib/hostSubpages";
import { useLegacyAddress } from "@/lib/useLegacyAddress";
import { APP_CODENAME, APP_VERSION } from "@/lib/version";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { Fragment, ReactNode, useCallback, useEffect, useState } from "react";
import { useDiscardResetKey } from "@/lib/unsavedGuard";
import { approvalsNavItem, blueprintsNavItem, isActiveNav, matchesNav, navGroups, navLabelKey, guardedChangeNavItem } from "@/components/Nav";
import { navPermission } from "@/lib/navPermission";
import { PageLocked } from "@/components/PageLocked";
import { UnsavedLinkGuard } from "@/components/UnsavedGuard";

/**
 * Single-role auth guard — there's exactly one protected "area" (everything
 * except /login) and one user, so this checks GET /api/auth/me once on
 * mount and redirects if it isn't authenticated. Also owns the Nav/main
 * chrome, since /login deliberately renders standalone without it.
 */
export const UNREACHABLE_RETRY_MS = 5000;
export const SECOND_FACTOR_SETUP_PATH = "/two-factor-setup";
/** Pages without the frame that check the sign-in themselves. */
const STANDALONE = new Set(["/login", "/standby", SECOND_FACTOR_SETUP_PATH]);

export function AuthGate({ children }: { children: ReactNode }) {
  const { t } = useLanguage();
  const pathname = usePathname();
  const router = useRouter();
  const formResetKey = useDiscardResetKey();        // changes when input was discarded on the same page: the forms below start from what is saved (R8)
  const movingOn = useLegacyAddress(pathname);      // an address of an earlier release: nothing of the old page is mounted while the browser moves on
  const [checked, setChecked] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  // What the account holds, from the same answer (null: the server did not say, then no page is locked, as in the menu) and the key of its role.
  const [rights, setRights] = useState<{ permissions: ReadonlySet<string>; role: string; roleName: string } | null>(null);
  // The check could not be made (network change, proxy restart, a 5xx): that says nothing about the session, so the browser stays where it is.
  const [unreachable, setUnreachable] = useState(false);
  // What the failed check looked like: the server answers but its application does not ("backend"), or no connection at all ("network").
  const [unreachableKind, setUnreachableKind] = useState<"backend" | "network" | "other">("other");
  const [attempt, setAttempt] = useState(0);
  const [reloads, setReloads] = useState(0);      // raised by "reload" after the server was away: the page is mounted anew and reads again
  const [mustSetUp, setMustSetUp] = useState(false);      // a mandatory second factor is missing: nothing but the set-up page

  // Signed out (or never signed in): the stand-ins of presentation mode go with the session, and the wallboard comes back after the sign-in.
  const toLogin = useCallback(() => {
    forgetPresentationMap();
    rememberAfterLogin(pathname);
    router.replace("/login");
  }, [pathname, router]);

  useEffect(() => {
    if (STANDALONE.has(pathname ?? "")) return;
    let active = true;
    api
      .me()
      .then((state) => {
        if (!active) return;
        setUnreachable(false);
        setAuthenticated(state.authenticated);
        setRights(state.permissions ? { permissions: new Set(state.permissions), role: state.role ?? "", roleName: state.role_name ?? state.role ?? "" } : null);
        if (!state.authenticated) toLogin();
        setMustSetUp(!!state.second_factor_setup_required);
        if (state.second_factor_setup_required) router.replace(SECOND_FACTOR_SETUP_PATH);
      })
      .catch((err) => {
        if (!active) return;
        if (err instanceof ApiError && err.code === "NODE_STANDBY") return;                      // a standby sends the browser to /standby by itself
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) toLogin();         // only the server's "no" ends the session
        else {                                                                                    // anything else (network error, 5xx): keep the session, ask again
          setUnreachableKind(err instanceof ApiError && err.code === "BACKEND_UNAVAILABLE" ? "backend" : err instanceof ApiError && err.code === "NETWORK_UNREACHABLE" ? "network" : "other");
          setUnreachable(true);
        }
      })
      .finally(() => { if (active) setChecked(true); });
    return () => { active = false; };
  }, [pathname, toLogin, attempt, router]);

  // Told by any request of the open page: the session ran idle, or the second factor became mandatory.
  useEffect(() => {
    if (STANDALONE.has(pathname ?? "")) return;
    const ended = () => { setAuthenticated(false); toLogin(); };
    const setUp = () => { setMustSetUp(true); router.replace(SECOND_FACTOR_SETUP_PATH); };
    window.addEventListener(SESSION_ENDED_EVENT, ended);
    window.addEventListener(SECOND_FACTOR_EVENT, setUp);
    return () => { window.removeEventListener(SESSION_ENDED_EVENT, ended); window.removeEventListener(SECOND_FACTOR_EVENT, setUp); };
  }, [pathname, toLogin, router]);

  // While the check cannot be made, ask again by itself (a short network change heals without a click).
  useEffect(() => {
    if (!unreachable) return;
    const timer = setTimeout(() => setAttempt((n) => n + 1), UNREACHABLE_RETRY_MS);
    return () => clearTimeout(timer);
  }, [unreachable, attempt]);

  // The app is a client-rendered SPA with one static metadata title; screen reader users rely on
  // the title (and its change) to know a navigation happened and where they are. A rendered
  // <title> is hoisted into <head> by React 19 and wins over the static metadata one.
  // Its own entry first, then the entry whose area it belongs to (the title is the name of the page, not the menu's word: "Gateways", not "Routing").
  const entries = [...navGroups.flatMap((g) => g.items), approvalsNavItem, blueprintsNavItem, guardedChangeNavItem];
  const item = entries.find((i) => matchesNav(pathname, i.href)) ?? entries.find((i) => isActiveNav(pathname, i));
  const pageName = item ? t(navLabelKey(item.href)) : pathname === SECOND_FACTOR_SETUP_PATH ? t("accountSecurity.setupTitle") : pathname === "/login" ? t("login.signIn") : pathname === "/standby" ? t("standby.title") : pathname?.startsWith("/about") ? t("settings.about") : pathname === "/wallboard" ? t("wallboard.title") : null;
  // A page with sub-pages names the sub-page first ("Diagnostics · DNS · OPNexus"): the title is how a screen reader announces a step between them.
  // A page of an area that has no menu entry of its own ("/rules/live") is named before the entry it belongs to.
  const hasEntry = navGroups.some((g) => g.items.some((i) => i.href === pathname));
  const subKey = subPageTitleKey(pathname) ?? settingsTitleKey(pathname) ?? hostTitleKey(pathname) ?? (hasEntry ? null : areaTitleKey(pathname));
  const fullName = pageName && subKey ? `${t(subKey)} · ${pageName}` : pageName;
  const titleText = fullName ? (fullName.includes("OPNexus") ? fullName : `${fullName} · OPNexus`) : "OPNexus";
  const title = <title>{titleText}</title>;
  // document.title reads the FIRST <title> of the document, which is the static one of the metadata; the one rendered above is the second. Without this the browser
  // (and a test that reads document.title) keeps showing "OPNexus" after a step to another page; it is set here as well, whenever the text changes.
  useEffect(() => { document.title = titleText; }, [titleText]);

  if (STANDALONE.has(pathname ?? "")) return <>{title}{children}</>;
  if (checked && unreachable && !authenticated) {
    return (
      <>
        {title}
        <main id="main-content" tabIndex={-1} className="mx-auto flex max-w-md flex-col items-center gap-4 px-4 py-24 text-center outline-none" role="alert">
          <h1 className="text-lg font-semibold text-slate-900">{t(unreachableKind === "backend" ? "common.authUnreachableBackendTitle" : unreachableKind === "network" ? "common.authUnreachableNetworkTitle" : "common.authUnreachableTitle")}</h1>
          <p className="text-sm text-slate-600">{t(unreachableKind === "backend" ? "common.authUnreachableBackend" : unreachableKind === "network" ? "common.authUnreachableNetwork" : "common.authUnreachable")}</p>
          <Button onClick={() => setAttempt((n) => n + 1)}>{t("common.authRetry")}</Button>
        </main>
      </>
    );
  }
  if (!checked || !authenticated || mustSetUp) return null;
  const need = navPermission(pathname ?? "");
  const lockedBy = need && rights && !rights.permissions.has(need) ? need : null;

  // The wallboard (A14) is a full-screen page of its own: no menu, no search, no banners that could cover a tile. Signing in stays
  // required (the check above); only the frame is left away. Presentation mode still shows its band, and its shortcut works.
  if (pathname === "/wallboard") {
    return (
      <>
        {title}
        <PresentationShortcut />
        {/* From lg up the page is exactly the screen high (no scrolling on a wall display; the presentation band takes its share); below that it scrolls as before. */}
        <div className="lg:flex lg:h-dvh lg:flex-col lg:overflow-hidden">
          <PresentationBanner />
          <main id="main-content" tabIndex={-1} className="min-h-screen outline-none lg:flex lg:min-h-0 lg:flex-1 lg:flex-col">{children}</main>
        </div>
      </>
    );
  }

  return (
    <>
      {title}
      <PresentationBanner />
      <PresentationShortcut />
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-[60] focus:rounded-lg focus:bg-white focus:px-4 focus:py-2 focus:text-sm focus:font-medium focus:text-slate-900 focus:shadow-lg"
      >
        {t("common.skipToContent")}
      </a>
      <Nav />
      <PendingConfirmBar />
      <UnsavedLinkGuard />
      <CommandPalette />
      <main id="main-content" tabIndex={-1} className="mx-auto max-w-[120rem] px-4 py-6 outline-none sm:px-6 sm:py-8">
        <ServerDownBanner onReload={() => setReloads((n) => n + 1)} />
        <LoginInfoBanner />
        <ProxyPendingBanner />
        <UpdateBanner />
        {/* A page the account may not open is not mounted at all: it asks the server for nothing (the menu hides it as well). */}
        {movingOn ? null : lockedBy ? <PageLocked page={pageName ?? pathname ?? ""} permission={lockedBy} role={rights?.role ?? ""} roleName={rights?.roleName} held={rights?.permissions ?? new Set()} /> : <Fragment key={`${formResetKey}-${reloads}`}>{children}</Fragment>}
      </main>
      <footer className="mx-auto max-w-[120rem] px-4 pb-6 text-center text-xs text-slate-400 sm:px-6 print:hidden">
        <Link href="/about" className="touch-link hover:text-slate-500">
          {t("common.versionLabel", { version: APP_VERSION, codename: APP_CODENAME })}
        </Link>
      </footer>
    </>
  );
}
