import type { CheckoutSessionResponse } from "@whatstopatch/shared/types";
import { WEBHOOK_TYPE_LABELS } from "@whatstopatch/shared/types";
import { plural } from "../lib/format.ts";
import { api, ApiError, goToStripe } from "./api.ts";
import { copyFrom, find, messageOf, showNotice, whileBusy } from "./dom.ts";

const POLL_MS = 2_500;
const GIVE_UP_MS = 90_000;

const title = find("[data-title]");
const text = find("[data-text]");

function stop(heading: string, message: string): void {
  title.textContent = heading;
  text.textContent = message;
  find<HTMLElement>("[data-help]").hidden = false;
}

type ReadySession = Extract<CheckoutSessionResponse, { manage_token: string }>;

function showReady({ manage_token: token, stack_slugs, webhook_type }: ReadySession): void {
  const link = `${window.location.origin}/manage?token=${token}`;
  title.textContent = "Your alerts are on";
  text.textContent = "We sent a welcome message to your webhook. If it did not arrive, check the address on the manage page.";
  const input = find<HTMLInputElement>("[data-manage-link]");
  input.value = link;
  find<HTMLInputElement>("[data-manage-token]").value = token;
  find<HTMLAnchorElement>("[data-manage-button]").href = link;
  find("[data-summary]").textContent =
    `Watching ${plural(stack_slugs.length, "product")} and sending to ${WEBHOOK_TYPE_LABELS[webhook_type]}: ${stack_slugs.join(", ")}.`;
  find<HTMLElement>("[data-ready]").hidden = false;

  find<HTMLButtonElement>("[data-copy]").addEventListener("click", (event) => {
    input.select();
    void copyFrom(event.currentTarget as HTMLButtonElement, link);
  });
  find<HTMLButtonElement>("[data-portal]").addEventListener("click", (event) => {
    void whileBusy(event.currentTarget as HTMLButtonElement, async () => {
      try {
        goToStripe((await api<{ url: string }>("/api/portal", { method: "POST", token })).url);
      } catch (error) {
        showNotice(find("[data-notice]"), messageOf(error));
      }
    });
  });
}

async function poll(sessionId: string): Promise<void> {
  const started = Date.now();
  while (Date.now() - started < GIVE_UP_MS) {
    try {
      const session = await api<CheckoutSessionResponse>(`/api/checkout/session?session_id=${encodeURIComponent(sessionId)}`);
      if (session.manage_token) {
        showReady(session);
        return;
      }
    } catch (error) {
      // Keep trying through network and server trouble, but not a clear refusal.
      if (error instanceof ApiError && error.status >= 400 && error.status < 500) {
        stop("We could not open this checkout", error.message);
        return;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, POLL_MS));
  }
  stop(
    "Your payment is still being confirmed",
    "Nothing is lost. Reload this page in a few minutes to get your manage link.",
  );
}

const sessionId = new URLSearchParams(window.location.search).get("session_id");
if (sessionId) void poll(sessionId);
else stop("There is no checkout to show", "Open this page from the link Stripe sends you to after payment.");
