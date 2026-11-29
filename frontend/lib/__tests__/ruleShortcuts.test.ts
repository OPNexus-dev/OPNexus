import { describe, expect, it } from "vitest";
import { isShortcutBlocked, moveCursor, shortcutFor, SHORTCUTS } from "@/lib/ruleShortcuts";

const key = (k: string, over: Record<string, boolean> = {}) => ({ key: k, ctrlKey: false, metaKey: false, altKey: false, repeat: false, ...over });

describe("shortcutFor", () => {
  it("maps the documented keys", () => {
    expect(shortcutFor(key("j"), false)).toBe("next");
    expect(shortcutFor(key("k"), false)).toBe("prev");
    expect(shortcutFor(key("/"), false)).toBe("search");
    expect(shortcutFor(key("?"), false)).toBe("help");
    expect(shortcutFor(key("x"), false)).toBe("select");
    expect(shortcutFor(key("e"), false)).toBe("edit");
    expect(shortcutFor(key("c"), false)).toBe("clone");
    expect(shortcutFor(key("d"), false)).toBe("toggle");
  });

  it("uses the arrow keys only once a cursor exists, so the page still scrolls", () => {
    expect(shortcutFor(key("ArrowDown"), false)).toBeNull();
    expect(shortcutFor(key("ArrowUp"), false)).toBeNull();
    expect(shortcutFor(key("ArrowDown"), true)).toBe("next");
    expect(shortcutFor(key("ArrowUp"), true)).toBe("prev");
  });

  it("never takes a browser shortcut (Ctrl, Cmd, Alt)", () => {
    for (const mod of ["ctrlKey", "metaKey", "altKey"]) {
      for (const k of ["j", "k", "d", "c", "e", "x", "/", "?"]) expect(shortcutFor(key(k, { [mod]: true }), true)).toBeNull();
    }
  });

  it("does not repeat a change while a key is held", () => {
    for (const k of ["e", "c", "d", "x"]) expect(shortcutFor(key(k, { repeat: true }), true)).toBeNull();
    expect(shortcutFor(key("j", { repeat: true }), true)).toBe("next");   // moving may repeat
  });

  it("ignores other keys and capital letters", () => {
    for (const k of ["a", "Enter", " ", "Escape", "D", "J"]) expect(shortcutFor(key(k), true)).toBeNull();
  });

  it("lists every action once, and marks exactly e, c and d as changing something", () => {
    const actions = SHORTCUTS.map((s) => s.action);
    expect(new Set(actions).size).toBe(actions.length);
    expect(SHORTCUTS.filter((s) => s.write).map((s) => s.action).sort()).toEqual(["clone", "edit", "toggle"]);
  });
});

describe("moveCursor", () => {
  const ids = ["a", "b", "c"];
  it("starts at the first row going down and at the last going up", () => {
    expect(moveCursor(ids, null, "next")).toBe("a");
    expect(moveCursor(ids, null, "prev")).toBe("c");
  });
  it("moves one row and stays at the ends", () => {
    expect(moveCursor(ids, "a", "next")).toBe("b");
    expect(moveCursor(ids, "b", "prev")).toBe("a");
    expect(moveCursor(ids, "c", "next")).toBe("c");
    expect(moveCursor(ids, "a", "prev")).toBe("a");
  });
  it("starts over when the row is gone, and has no cursor for an empty list", () => {
    expect(moveCursor(ids, "gone", "next")).toBe("a");
    expect(moveCursor([], "a", "next")).toBeNull();
  });
});

describe("isShortcutBlocked", () => {
  const add = (html: string) => { document.body.innerHTML = html; return document.body.firstElementChild as HTMLElement; };
  it("blocks typing in fields and selects", () => {
    for (const html of ["<input>", "<textarea></textarea>", "<select><option>x</option></select>"]) expect(isShortcutBlocked(add(html))).toBe(true);
  });
  it("blocks inside an open menu or list", () => {
    expect(isShortcutBlocked(add('<div role="menu"><button>x</button></div>').firstElementChild)).toBe(true);
    expect(isShortcutBlocked(add('<div role="listbox"><div>x</div></div>').firstElementChild)).toBe(true);
  });
  it("blocks everything while a dialog is open", () => {
    add('<div role="dialog"></div><button id="b">x</button>');
    expect(isShortcutBlocked(document.getElementById("b"))).toBe(true);
    add('<div aria-modal="true"></div><button id="b">x</button>');
    expect(isShortcutBlocked(document.getElementById("b"))).toBe(true);
  });
  it("lets a key on the page or on a plain button through", () => {
    add('<button id="b">x</button>');
    expect(isShortcutBlocked(document.getElementById("b"))).toBe(false);
    expect(isShortcutBlocked(document.body)).toBe(false);
    expect(isShortcutBlocked(null)).toBe(false);
  });
});
