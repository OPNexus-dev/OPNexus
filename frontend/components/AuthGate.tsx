"use client";

import { CommandPalette } from "@/components/CommandPalette";
import { LoginInfoBanner } from "@/components/LoginInfoBanner";
import { UpdateBanner } from "@/components/UpdateBanner";
import { Nav } from "@/components/Nav";
import { PresentationBanner, PresentationShortcut } from "@/components/Presentation";
import { Button } from "@/components/ui/Button";
import { api, ApiError } from "@/lib/api";
import { forgetPresentationMap } from "@/lib/presentation";
import { rememberAfterLogin } from "@/lib/wallboard";
import { useLanguage } from "@/components/LanguageProvider";
import { APP_CODENAME, APP_VERSION } from "@/lib/version";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { ReactNode, useCallback, useEffect, useState } from "react";
import { approvalsNavItem, blueprintsNavItem, matchesNav, navGroups, navLabelKey } from "@/components/Nav";

/**
 * Single-role auth guard — there's exactly one protected "area" (everything
 * except /login) and one user, so this checks GET /api/auth/me once on
 * mount and redirects if it isn't authenticated. Also owns the Nav/main
 * chrome, since /login deliberately renders standalone without it.
 */
export const UNREACHABLE_RETRY_MS = 5000;

export function AuthGate({ children }: { children: ReactNode }) {
  const { t } = useLanguage();
  const pathname = usePathname();
  const router = useRouter();
  const [checked, setChecked] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  // The check could not be made (network change, proxy restart, a 5xx): that says nothing about the session, so the browser stays where it is.
  const [unreachable, setUnreachable] = useState(false);
  const [attempt, setAttempt] = useState(0);

  // Signed out (or never signed in): the stand-ins of presentation mode go with the session, and the wallboard comes back after the sign-in.
  const toLogin = useCallback(() => {
    forgetPresentationMap();
    rememberAfterLogin(pathname);
    router.replace("/login");
  }, [pathname, router]);

  useEffect(() => {
    if (pathname === "/login" || pathname === "/standby") return;
    let active = true;
    api
      .me()
      .then((state) => {
        if (!active) return;
        setUnreachable(false);
        setAuthenticated(state.authenticated);
        if (!state.authenticated) toLogin();
      })
      .catch((err) => {
        if (!active) return;
        if (err instanceof ApiError && err.code === "NODE_STANDBY") return;                      // a standby sends the browser to /standby by itself
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) toLogin();   // only the server's "no" ends the session
        else setUnreachable(true);                                                                // anything else (network error, 5xx): keep the session, ask again
      })
      .finally(() => { if (active) setChecked(true); });
    return () => { active = false; };
  }, [pathname, toLogin, attempt]);

  // While the check cannot be made, ask again by itself (a short network change heals without a click).
  useEffect(() => {
    if (!unreachable) return;
    const timer = setTimeout(() => setAttempt((n) => n + 1), UNREACHABLE_RETRY_MS);
    return () => clearTimeout(timer);
  }, [unreachable, attempt]);

  // The app is a client-rendered SPA with one static metadata title; screen reader users rely on
  // the title (and its change) to know a navigation happened and where they are. A rendered
  // <title> is hoisted into <head> by React 19 and wins over the static metadata one.
  const item = [...navGroups.flatMap((g) => g.items), approvalsNavItem, blueprintsNavItem].find((i) => matchesNav(pathname, i.href));
  const pageName = item ? t(navLabelKey(item.href)) : pathname === "/login" ? t("login.signIn") : pathname === "/standby" ? t("standby.title") : pathname?.startsWith("/about") ? t("settings.about") : pathname === "/wallboard" ? t("wallboard.title") : null;
  const title = <title>{pageName ? pageName.includes("OPNexus") ? pageName : `${pageName} · OPNexus` : "OPNexus"}</title>;

  if (pathname === "/login" || pathname === "/standby") return <>{title}{children}</>;
  if (checked && unreachable && !authenticated) {
    return (
      <>
        {title}
        <main id="main-content" tabIndex={-1} className="mx-auto flex max-w-md flex-col items-center gap-4 px-4 py-24 text-center outline-none" role="alert">
          <h1 className="text-lg font-semibold text-slate-900">{t("common.authUnreachableTitle")}</h1>
          <p className="text-sm text-slate-600">{t("common.authUnreachable")}</p>
          <Button onClick={() => setAttempt((n) => n + 1)}>{t("common.authRetry")}</Button>
        </main>
      </>
    );
  }
  if (!checked || !authenticated) return null;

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
      <CommandPalette />
      <main id="main-content" tabIndex={-1} className="mx-auto max-w-[120rem] px-4 py-6 outline-none sm:px-6 sm:py-8">
        <LoginInfoBanner />
        <UpdateBanner />
        {children}
      </main>
      <footer className="mx-auto max-w-[120rem] px-4 pb-6 text-center text-xs text-slate-400 sm:px-6 print:hidden">
        <Link href="/about" className="touch-link hover:text-slate-500">
          {t("common.versionLabel", { version: APP_VERSION, codename: APP_CODENAME })}
        </Link>
      </footer>
    </>
  );
}
