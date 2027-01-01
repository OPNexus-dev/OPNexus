"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { legacyAddress } from "@/lib/subpages";

const current = (pathname: string | null) =>
  // While Next is between two pages the address bar may still show the old one: only an address that matches is judged.
  typeof window !== "undefined" && pathname !== null && window.location.pathname === pathname ? legacyAddress(pathname, window.location.search, window.location.hash) : null;

/** Sends an address of an earlier release to the page that has its content now. Returns true while it does (the old page must not be mounted then). */
export function useLegacyAddress(pathname: string | null): boolean {
  const router = useRouter();
  const [, setHashChanges] = useState(0);
  useEffect(() => {
    const changed = () => setHashChanges((n) => n + 1);
    window.addEventListener("hashchange", changed);
    return () => window.removeEventListener("hashchange", changed);
  }, []);
  const target = current(pathname);
  useEffect(() => { if (target) router.replace(target); }, [target, router]);
  return target !== null;
}
