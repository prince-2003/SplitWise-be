/** Invite/claim link lifetimes (days), configurable via env. */
const readDays = (name: string, fallback: number): number => {
  const raw = process.env[name]?.trim();
  if (raw && /^\d+$/.test(raw)) {
    const n = Number(raw);
    if (Number.isSafeInteger(n) && n > 0) return n;
  }
  return fallback;
};

const DAY_MS = 24 * 60 * 60 * 1000;

export const claimTokenTtlMs = (): number => readDays("CLAIM_TOKEN_TTL_DAYS", 14) * DAY_MS;
export const groupInviteTtlMs = (): number => readDays("GROUP_INVITE_TTL_DAYS", 30) * DAY_MS;

export const newClaimTokenExpiry = (now = Date.now()): Date => new Date(now + claimTokenTtlMs());
export const newGroupInviteExpiry = (now = Date.now()): Date => new Date(now + groupInviteTtlMs());

export const CLAIM_TOKEN_EXPIRED_MESSAGE =
  "This invite link has expired. Ask a group member to send you a new one.";
export const GROUP_INVITE_EXPIRED_MESSAGE =
  "This invite link has expired. Ask a group member for a new link.";
