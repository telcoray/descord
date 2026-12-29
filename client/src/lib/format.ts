import type { ContactTicket } from "./tauri";

const INVITE_PREFIX = "descord1:";

/**
 * Encode a signed ContactTicket into a compact single-line `descord1:...` invite code.
 */
export function encodeInviteCode(ticket: ContactTicket): string {
  const json = JSON.stringify(ticket);
  const bytes = new TextEncoder().encode(json);
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  const b64url = btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  return `${INVITE_PREFIX}${b64url}`;
}

/**
 * Decode either a compact `descord1:...` invite code or a raw ContactTicket JSON string.
 */
export function decodeInviteCode(input: string): ContactTicket {
  const trimmed = input.trim();
  if (trimmed.startsWith(INVITE_PREFIX)) {
    const payload = trimmed.slice(INVITE_PREFIX.length);
    const b64 = payload.replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    const json = new TextDecoder().decode(bytes);
    return JSON.parse(json) as ContactTicket;
  }
  return JSON.parse(trimmed) as ContactTicket;
}

/**
 * Convert a human-readable decimal amount (e.g. "0.001" ETH) to an integer base-unit string using BigInt.
 */
export function parseUnits(amount: string, decimals: number): string {
  const cleaned = amount.trim().replace(/,/g, ".");
  if (!/^\d+(\.\d+)?$/.test(cleaned)) {
    throw new Error("Enter a valid positive number (e.g. 0.01 or 10).");
  }
  const [wholePart, fracPart = ""] = cleaned.split(".");
  if (fracPart.length > decimals) {
    throw new Error(`Too many decimal places (max ${decimals}).`);
  }
  const paddedFrac = fracPart.padEnd(decimals, "0");
  const combined = BigInt(wholePart) * 10n ** BigInt(decimals) + BigInt(paddedFrac || "0");
  return combined.toString();
}

/**
 * Format an integer base-unit string/number (e.g. wei or 6-decimal USDC) into a readable decimal string.
 */
export function formatUnits(
  raw: string | number,
  decimals: number,
  maxFractionDigits = 6
): string {
  try {
    const str = typeof raw === "number" ? Math.trunc(raw).toString() : raw.trim();
    const val = str.startsWith("0x") ? BigInt(str) : BigInt(str || "0");
    const factor = 10n ** BigInt(decimals);
    const whole = val / factor;
    const rem = val % factor;
    if (rem === 0n) return whole.toString();
    const frac = rem
      .toString()
      .padStart(decimals, "0")
      .slice(0, maxFractionDigits)
      .replace(/0+$/, "");
    return frac ? `${whole}.${frac}` : whole.toString();
  } catch {
    return "0";
  }
}
