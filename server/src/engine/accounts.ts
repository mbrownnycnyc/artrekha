// Local console accounts (auth mode "accounts"): scrypt password hashes in <dataDir>/users.json,
// in-memory sessions (12 h) carried by an HttpOnly SameSite=Strict cookie or a Bearer session token.
// Same model as the ANTEX console so both consoles behave identically.
// Roles: viewer < operator < approver < admin. "submitter" stays machine-only (ARTREKHA_AUTH_TOKENS).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { AuthRole } from "../types.js";

export type AccountRole = Exclude<AuthRole, "submitter">;
type StoredUser = { username: string; role: AccountRole; salt: string; hash: string; created_at: string; created_by: string };
type Session = { username: string; role: AccountRole; expires: number };

export const ACCOUNT_ROLES: AccountRole[] = ["viewer", "operator", "approver", "admin"];
export const SESSION_COOKIE = "artrekha_session";
const SESSION_MS = 12 * 3_600_000;

export class AccountError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const hashPassword = (pw: string, salt: string) => crypto.scryptSync(pw, salt, 32).toString("hex");
const sameHash = (a: string, b: string) => {
  const x = Buffer.from(a, "hex"), y = Buffer.from(b, "hex");
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

export class AccountStore {
  private users: StoredUser[] = [];
  private readonly sessions = new Map<string, Session>();
  private readonly file: string;
  private readonly now: () => number;

  constructor(dataDir: string, now: () => number = Date.now) {
    this.file = path.join(dataDir, "users.json");
    this.now = now;
    if (fs.existsSync(this.file)) this.users = JSON.parse(fs.readFileSync(this.file, "utf8")) as StoredUser[];
  }

  get count(): number {
    return this.users.length;
  }

  list() {
    return this.users.map(({ username, role, created_at, created_by }) => ({ username, role, created_at, created_by }));
  }

  create(username: string, password: string, role: AccountRole, createdBy: string): void {
    if (!/^[a-z][a-z0-9._-]{1,31}$/.test(username)) throw new AccountError(400, "username: lowercase letters, digits, . _ - (2-32 chars)");
    if (password.length < 12) throw new AccountError(400, "password must be at least 12 characters");
    if (!ACCOUNT_ROLES.includes(role)) throw new AccountError(400, `role must be one of ${ACCOUNT_ROLES.join("|")}`);
    if (this.users.some((u) => u.username === username)) throw new AccountError(409, "user exists");
    const salt = crypto.randomBytes(16).toString("hex");
    this.users.push({ username, role, salt, hash: hashPassword(password, salt), created_at: new Date(this.now()).toISOString(), created_by: createdBy });
    this.persist();
  }

  setRole(username: string, role: AccountRole): void {
    const u = this.users.find((x) => x.username === username);
    if (!u) throw new AccountError(404, "no such user");
    if (!ACCOUNT_ROLES.includes(role)) throw new AccountError(400, `role must be one of ${ACCOUNT_ROLES.join("|")}`);
    if (u.role === "admin" && role !== "admin" && this.users.filter((x) => x.role === "admin").length === 1) throw new AccountError(409, "cannot demote the last admin");
    u.role = role;
    this.persist();
    for (const [tok, s] of this.sessions) if (s.username === username) this.sessions.delete(tok); // re-login with the new role
  }

  remove(username: string): void {
    const u = this.users.find((x) => x.username === username);
    if (!u) throw new AccountError(404, "no such user");
    if (u.role === "admin" && this.users.filter((x) => x.role === "admin").length === 1) throw new AccountError(409, "cannot remove the last admin");
    this.users = this.users.filter((x) => x.username !== username);
    this.persist();
    for (const [tok, s] of this.sessions) if (s.username === username) this.sessions.delete(tok);
  }

  // Re-authentication for destructive actions: checks the password without starting a session.
  checkPassword(username: string, password: string): boolean {
    const u = this.users.find((x) => x.username === username);
    const candidate = hashPassword(password, u?.salt ?? "0".repeat(32));
    return !!u && sameHash(candidate, u.hash);
  }

  login(username: string, password: string): string | null {
    const u = this.users.find((x) => x.username === username);
    // Hash even for unknown users so timing does not reveal which usernames exist.
    const candidate = hashPassword(password, u?.salt ?? "0".repeat(32));
    if (!u || !sameHash(candidate, u.hash)) return null;
    const token = crypto.randomBytes(32).toString("base64url");
    this.sessions.set(token, { username: u.username, role: u.role, expires: this.now() + SESSION_MS });
    return token;
  }

  session(token: string | undefined): Session | null {
    if (!token) return null;
    const s = this.sessions.get(token);
    if (!s) return null;
    if (s.expires < this.now()) {
      this.sessions.delete(token);
      return null;
    }
    return s;
  }

  logout(token: string): void {
    this.sessions.delete(token);
  }

  private persist(): void {
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const tmp = `${this.file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.users, null, 1), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }
}

export function readCookie(header: string | undefined, name: string): string | undefined {
  for (const part of String(header ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return undefined;
}
