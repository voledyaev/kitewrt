import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { SubscriptionsSection } from "./Subscriptions";
import type { Subscription } from "../types";

const store = vi.hoisted(() => ({
  busy: false,
  state: { subscriptions: [] as Subscription[] },
}));

vi.mock("../store", () => ({ useStore: () => store }));

function renderWith(ids: string[]) {
  // Identical labels are legal: order and movement boundaries belong to IDs.
  store.state.subscriptions = ids.map((id) => ({
    id, label: "Provider", source: "https://example.test/",
    fetched_at: "", servers: [],
  }));
  return renderToStaticMarkup(createElement(SubscriptionsSection));
}

describe("subscription order controls", () => {
  it("only offers reordering when another subscription exists", () => {
    expect(renderWith(["a"])).not.toContain("reorder subscriptions");
  });

  it("offers only valid directions at the beginning and end of the list", () => {
    const order = renderWith(["a", "b", "c"]).split("</ol>")[0];
    const disabled = Array.from(order.matchAll(/aria-disabled="(true|false)"/g), (m) => m[1]);
    expect(disabled).toEqual(["true", "false", "false", "false", "false", "true"]);
  });
});
