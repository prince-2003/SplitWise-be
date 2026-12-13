import type { Breadcrumb, ErrorEvent } from "@sentry/node";
import { redactLogText, redactSensitive } from "@/utils/logger";

function stripUrl(raw: string, originOnly: boolean): string {
  try {
    const u = new URL(raw);
    return originOnly ? u.origin : `${u.origin}${u.pathname}`;
  } catch {
    // Relative or malformed: drop query/fragment textually.
    return raw.split(/[?#]/)[0] ?? "";
  }
}

const BREADCRUMB_DROP_KEYS = ["http.query", "http.fragment", "body", "query"];

/** Reduces outgoing URLs to their origin (push-subscription tokens live in the path) and drops query/body fields. */
export function scrubServerBreadcrumb<T extends Breadcrumb>(crumb: T): T {
  if (crumb.data && typeof crumb.data === "object") {
    const data = { ...crumb.data } as Record<string, unknown>;
    if (typeof data.url === "string") data.url = stripUrl(data.url, true);
    for (const key of BREADCRUMB_DROP_KEYS) delete data[key];
    crumb.data = data;
  }
  if (typeof crumb.message === "string") crumb.message = redactLogText(crumb.message);
  return crumb;
}

/** Strips request bodies/headers/cookies/query, user info, and redacts free text before an event leaves the process. */
export function scrubServerEvent<T extends ErrorEvent>(event: T): T {
  if (event.request) {
    const { method, url } = event.request;
    event.request = {
      ...(method ? { method } : {}),
      ...(typeof url === "string" ? { url: stripUrl(url, false) } : {}),
    };
  }
  delete event.user;
  if (typeof event.message === "string") event.message = redactLogText(event.message);
  for (const ex of event.exception?.values ?? []) {
    if (typeof ex.value === "string") ex.value = redactLogText(ex.value);
  }
  if (event.extra) event.extra = redactSensitive(event.extra);
  if (event.contexts) event.contexts = redactSensitive(event.contexts);
  if (Array.isArray(event.breadcrumbs)) {
    event.breadcrumbs = event.breadcrumbs.map((b) => scrubServerBreadcrumb(b));
  }
  return event;
}
