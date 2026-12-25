export function find<T extends Element>(selector: string, root: ParentNode = document): T {
  const element = root.querySelector<T>(selector);
  if (!element) throw new Error(`Missing element: ${selector}`);
  return element;
}

export function cloneTemplate(id: string): HTMLElement {
  const root = find<HTMLTemplateElement>(`#${id}`).content.firstElementChild;
  if (!root) throw new Error(`Empty template: ${id}`);
  return document.importNode(root, true) as HTMLElement;
}

export function showNotice(element: HTMLElement, message: string, tone: "ok" | "error" = "error"): void {
  element.dataset.tone = tone;
  element.textContent = message;
  element.hidden = false;
}

/** Copies text and confirms on the button itself. */
export async function copyFrom(button: HTMLButtonElement, text: string): Promise<void> {
  const label = button.dataset.label ?? button.textContent ?? "Copy";
  button.dataset.label = label;
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Copied";
  } catch {
    button.textContent = "Press Ctrl+C";
  }
  setTimeout(() => { button.textContent = label; }, 2_000);
}

/** Disables a button while its action runs, so it cannot be sent twice. */
export async function whileBusy(button: HTMLButtonElement, action: () => Promise<void>): Promise<void> {
  button.disabled = true;
  try {
    await action();
  } finally {
    button.disabled = false;
  }
}

export const messageOf = (error: unknown) => (error instanceof Error ? error.message : "Something went wrong. Try again.");
