import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Bot, Group } from "@/state/store";

const fixtureAt = Date.UTC(2026, 8, 7, 12);
const fixtureBots: Bot[] = [
  {
    id: "atlas",
    threadId: "thread-atlas",
    name: "Atlas",
    title: "Test bot",
    description: "",
    notifications: false,
    color: "green",
    unread: false,
    modelSelection: { instanceId: "fixture", model: "fixture-model" },
    tasks: [
      {
        threadId: "thread-atlas",
        title: "Task",
        createdAt: fixtureAt,
        usage: { input: 100, output: 20, costUsd: 0.01, turns: 1 },
      },
    ],
    messages: [],
  },
];

const fixtureGroups: Group[] = [
  {
    id: "fixture-room",
    threadId: "thread-room",
    name: "Launch crew",
    memberIds: ["atlas"],
    defaultResponder: { kind: "member", botId: "atlas" },
    bulletin: "",
    unread: false,
    createdAt: fixtureAt,
    setupCompletedAt: fixtureAt,
    messages: [],
  },
];

vi.mock("@/state/store", async (original) => {
  const actual = await original<typeof import("@/state/store")>();
  return {
    ...actual,
    useStore: () => ({
      state: { ...actual.initialState, bots: fixtureBots, groups: fixtureGroups },
      dispatch: vi.fn(),
    }),
  };
});

vi.mock("./DesktopCapabilities", () => ({
  useDesktopCapabilities: () => ({ capabilities: { dictation: { available: false } } }),
  useCaptionChrome: () => ({}),
}));

vi.mock("react-dom", async (original) => ({
  ...(await original<object>()),
  createPortal: (children: unknown) => children,
}));

import { CommandPalette } from "./CommandPalette";
import { NewRoomPanel } from "./Sidebar";

const render = (component: Parameters<typeof renderToStaticMarkup>[0]) => {
  vi.stubGlobal("window", { ogb: undefined });
  vi.stubGlobal("document", { body: {} });
  return renderToStaticMarkup(component);
};

afterEach(() => vi.unstubAllGlobals());

describe("modal dialog ARIA and accessible input names", () => {
  it("renders NewRoomPanel with modal dialog semantics, heading linkage, bordered inputs, and labels", () => {
    const html = render(createElement(NewRoomPanel, { onClose: vi.fn() }));
    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain('aria-labelledby="new-room-dialog-title"');
    expect(html).toMatch(/<h2[^>]*id="new-room-dialog-title"/);
    const inputs = html.match(/<input\b[^>]*>/g) ?? [];
    expect(inputs.length).toBe(2);
    for (const input of inputs) {
      expect(input).toMatch(/aria-label="[^"]+"/);
      expect(input).toContain("border-transparent");
      expect(input).not.toContain("outline-none");
    }
  });

  it("renders CommandPalette with dialog semantics, wrapper focus, and an accessible search input name", () => {
    const html = render(createElement(CommandPalette, { defaultOpen: true }));
    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain('aria-label="Command palette"');
    expect(html).toContain("focus-within:border-focus");
    const input = html.match(/<input\b[^>]*>/)?.[0] ?? "";
    expect(input).toContain('data-wrapper-focus="true"');
    expect(input).toMatch(/aria-label="Search bots, channels, messages"/);
    expect(input).not.toContain("outline-none");
  });
});
