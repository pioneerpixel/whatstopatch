import type { ManageResponse } from "@whatstopatch/shared/types";
import { WEBHOOK_TYPE_LABELS } from "@whatstopatch/shared/types";
import { validateWebhookUrl } from "@whatstopatch/shared/webhook-url";
import { api, ApiError, goToStripe } from "./api.ts";
import { copyFrom, find, messageOf, showNotice, whileBusy } from "./dom.ts";

const STATUS_LABELS: Record<string, string> = {
  active: "Active",
  trialing: "Active, in trial",
  past_due: "Payment failed. Alerts are paused until you update your card under billing. Until then, the website and your RSS feed show what is new.",
  unpaid: "Unpaid. Alerts are paused.",
  canceled: "Canceled. Alerts are off.",
  paused: "Paused. Alerts are off.",
};

const notice = find<HTMLElement>("[data-notice]");
const loading = find<HTMLElement>("[data-loading]");
const signedOut = find<HTMLElement>("[data-signed-out]");
const signedIn = find<HTMLElement>("[data-signed-in]");
const webhook = find<HTMLInputElement>("#webhook");
const format = find("[data-format]");
const editForm = find<HTMLFormElement>("[data-edit-form]");
const testButton = find<HTMLButtonElement>("[data-test]");
const boxes = [...editForm.querySelectorAll<HTMLInputElement>('input[name="stack"]')];

let token = new URLSearchParams(window.location.search).get("token")?.trim() ?? "";
let saved: ManageResponse | undefined;

function say(message: string, tone: "ok" | "error"): void {
  showNotice(notice, message, tone);
  notice.scrollIntoView({ block: "nearest" });
}

function describeFormat(): void {
  const result = validateWebhookUrl(webhook.value);
  format.textContent = result.ok ? `Format: ${WEBHOOK_TYPE_LABELS[result.type]}` : result.reason;
  testButton.disabled = webhook.value.trim() !== saved?.webhook_url;
  testButton.title = testButton.disabled ? "Save your changes first" : "";
}

function render(subscription: ManageResponse): void {
  saved = subscription;
  find("[data-status]").textContent = STATUS_LABELS[subscription.status] ?? subscription.status;
  webhook.value = subscription.webhook_url;
  for (const box of boxes) box.checked = subscription.stack_slugs.includes(box.value);
  find<HTMLElement>("[data-secret]").hidden = subscription.signing_secret === null;
  find<HTMLInputElement>("#secret").value = subscription.signing_secret ?? "";
  describeFormat();
}

async function open(): Promise<void> {
  notice.hidden = true;
  signedOut.hidden = true;
  loading.hidden = false;
  try {
    render(await api<ManageResponse>("/api/manage", { token }));
    signedIn.hidden = false;
    // Keeps the address bookmarkable after typing the token in.
    window.history.replaceState(null, "", `/manage?token=${encodeURIComponent(token)}`);
  } catch (error) {
    signedOut.hidden = false;
    say(
      error instanceof ApiError && error.status === 401
        ? "That token does not work. Check that you copied all of it."
        : messageOf(error),
      "error",
    );
  } finally {
    loading.hidden = true;
  }
}

function onAction(button: HTMLButtonElement, action: () => Promise<void>): void {
  void whileBusy(button, async () => {
    try {
      await action();
    } catch (error) {
      say(messageOf(error), "error");
    }
  });
}
const submitButton = (form: HTMLFormElement) => find<HTMLButtonElement>('button[type="submit"]', form);

find<HTMLFormElement>("[data-token-form]").addEventListener("submit", (event) => {
  event.preventDefault();
  token = find<HTMLInputElement>("#token").value.trim();
  void open();
});

const recoverForm = document.querySelector<HTMLFormElement>("[data-recover-form]");
recoverForm?.addEventListener("submit", (event) => {
  event.preventDefault();
  onAction(submitButton(recoverForm), async () => {
    await api("/api/manage/recover", { method: "POST", body: { email: find<HTMLInputElement>("#email").value } });
    say("If that address has a subscription, the link is on its way. Check your spam folder too. We send it at most once every 6 hours.", "ok");
  });
});

webhook.addEventListener("input", describeFormat);

editForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const checked = validateWebhookUrl(webhook.value);
  const slugs = boxes.filter((box) => box.checked).map((box) => box.value);
  if (!checked.ok) return say(checked.reason, "error");
  if (slugs.length === 0) return say("Choose at least one product. To stop alerts, cancel under billing.", "error");
  onAction(submitButton(editForm), async () => {
    render(await api<ManageResponse>("/api/manage", {
      method: "PUT", token, body: { webhook_url: checked.url, stack_slugs: slugs },
    }));
    say("Changes saved.", "ok");
  });
});

testButton.addEventListener("click", () => {
  void whileBusy(testButton, async () => {
    try {
      await api("/api/manage/test", { method: "POST", token });
      say("Test alert sent.", "ok");
    } catch (error) {
      say(messageOf(error), "error");
    }
  }).then(describeFormat);
});

find<HTMLButtonElement>("[data-portal]").addEventListener("click", (event) => {
  onAction(event.currentTarget as HTMLButtonElement, async () => {
    goToStripe((await api<{ url: string }>("/api/portal", { method: "POST", token })).url);
  });
});

find<HTMLButtonElement>("[data-copy-secret]").addEventListener("click", (event) => {
  void copyFrom(event.currentTarget as HTMLButtonElement, find<HTMLInputElement>("#secret").value);
});

if (token) void open();
else signedOut.hidden = false;
