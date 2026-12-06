import { act, renderHook } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api";
import { editConflictOf, useEditConflict } from "@/lib/editConflict";
import { announceVersion, useVersionSync } from "@/lib/versionSync";

const GENERIC = "EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87";

describe("editConflictOf (R23)", () => {
  it("reads who and when from the named conflict", () => {
    const err = new ApiError(409, "x", "EDIT_CONFLICT_BY", { by: "alice", at: "2026-12-04T10:00:00Z" });
    expect(editConflictOf(err)).toEqual({ by: "alice", at: "2026-12-04T10:00:00Z" });
  });

  it("accepts the plain 'changed in the meantime' code without a name", () => {
    expect(editConflictOf(new ApiError(409, "x", GENERIC))).toEqual({ by: null, at: null });
  });

  it("knows the conflict of the rule lifecycle (R22), which has its own code and the same parameters", () => {
    expect(editConflictOf(new ApiError(409, "x", "RULE_LIFECYCLE_CHANGED", { by: "anna", at: "2026-12-05T08:00:00Z" }))).toEqual({ by: "anna", at: "2026-12-05T08:00:00Z" });
    expect(editConflictOf(new ApiError(422, "x", "RULE_LIFECYCLE_CHANGED", { by: "anna" }))).toBeNull();
  });

  it("does not claim a time without a name", () => {
    expect(editConflictOf(new ApiError(409, "x", "EDIT_CONFLICT_BY", { at: "2026-12-04T10:00:00Z" }))).toEqual({ by: null, at: null });
  });

  it("ignores every other failure, also another 409 and the same code with another status", () => {
    expect(editConflictOf(new ApiError(409, "x", "SOMETHING_ELSE"))).toBeNull();
    expect(editConflictOf(new ApiError(409, "x"))).toBeNull();
    expect(editConflictOf(new ApiError(400, "x", "EDIT_CONFLICT_BY", { by: "a" }))).toBeNull();
    expect(editConflictOf(new ApiError(500, "x", GENERIC))).toBeNull();
    expect(editConflictOf(new Error("boom"))).toBeNull();
    expect(editConflictOf(null)).toBeNull();
    expect(editConflictOf("409")).toBeNull();
  });
});

describe("useEditConflict", () => {
  it("remembers a conflict, says so, and forgets it on clear", () => {
    const { result } = renderHook(() => useEditConflict());
    expect(result.current.conflict).toBeNull();
    let handled = true;
    act(() => { handled = result.current.capture(new Error("network")); });
    expect(handled).toBe(false);
    expect(result.current.conflict).toBeNull();
    act(() => { handled = result.current.capture(new ApiError(409, "x", "EDIT_CONFLICT_BY", { by: "bob", at: "t" })); });
    expect(handled).toBe(true);
    expect(result.current.conflict).toEqual({ by: "bob", at: "t" });
    act(() => result.current.clear());
    expect(result.current.conflict).toBeNull();
  });
});

describe("version sync between forms of one object", () => {
  it("a sibling that still holds the version the save was checked against adopts the new one", () => {
    const adopt = vi.fn();
    renderHook(() => useVersionSync("k-adopt", "v1", adopt));
    act(() => announceVersion("k-adopt", "v1", "v2"));
    expect(adopt).toHaveBeenCalledWith("v2");
  });

  it("a sibling that saw an outside change keeps its version, so its next save still reports the conflict", () => {
    const adopt = vi.fn();
    renderHook(() => useVersionSync("k-keep", "v0", adopt));
    act(() => announceVersion("k-keep", "v1", "v2"));
    expect(adopt).not.toHaveBeenCalled();
  });

  it("other objects and unchanged versions are ignored", () => {
    const adopt = vi.fn();
    renderHook(() => useVersionSync("k-a", "v1", adopt));
    act(() => { announceVersion("k-b", "v1", "v2"); announceVersion("k-a", "v1", "v1"); announceVersion("k-a", "v1", undefined); });
    expect(adopt).not.toHaveBeenCalled();
  });

  it("stops listening when the form goes away", () => {
    const adopt = vi.fn();
    const { unmount } = renderHook(() => useVersionSync("k-gone", "v1", adopt));
    unmount();
    act(() => announceVersion("k-gone", "v1", "v2"));
    expect(adopt).not.toHaveBeenCalled();
  });
});
