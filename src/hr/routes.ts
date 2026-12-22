import { verifyShiptrackRequest } from "./shiptrackSso.js";
import { isItManagedEmail } from "./resetSafety.js";
import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import type { Config } from "../config.js";
import type { Store } from "../store.js";
import type { Stalwart } from "../stalwart.js";
import { AppError } from "../errors.js";

const prefix = "/api/hr/v1",
  cookieName = "hr_sid";
export function registerHr(
  app: FastifyInstance,
  config: Config,
  store: Store,
  stalwart: Stalwart,
) {
  if (!config.HR_ENABLED || !store.hr) return;
  const hr = store.hr;
  const allowed = (id: string) =>
    (config.HR_ADMIN_ACCOUNT_IDS || "")
      .split(",")
      .map((x) => x.trim())
      .includes(id);
  const sid = (r: FastifyRequest) =>
    r.headers.cookie
      ?.split(";")
      .map((v) => v.trim())
      .find((v) => v.startsWith(cookieName + "="))
      ?.slice(cookieName.length + 1) || "";
  const cookie = (id: string, maxAge: number) =>
    `${cookieName}=${id}; Path=${prefix}; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${config.NODE_ENV === "production" ? "; Secure" : ""}`;
  const standalone = () => {
    if (!config.HR_ORIGIN)
      throw new AppError(
        "HR_STANDALONE_DISABLED",
        403,
        "Standalone HR sign-in is disabled. Open Email Accounts in ShipTrack.",
      );
  };
  const origin = (r: FastifyRequest) => {
    standalone();
    let valid = false;
    try {
      valid =
        new URL(r.headers.origin || r.headers.referer || "").origin ===
        new URL(config.HR_ORIGIN!).origin;
    } catch {}
    if (!valid)
      throw new AppError(
        "CSRF_FAILED",
        403,
        "Request origin could not be verified.",
      );
  };
  type HrSession = { id: string; accountId: string; email: string; platformSubject?: string };
  const ssoRequests = new WeakMap<FastifyRequest, Promise<HrSession>>();
  const session = async (r: FastifyRequest): Promise<HrSession> => {
    // Explicit server assertions never fall back to a browser session on failure.
    if (r.headers.authorization) {
      let pending = ssoRequests.get(r);
      if (!pending) {
        pending = (async () => {
          const actor = await verifyShiptrackRequest(config, r.headers.authorization!, r.method, r.url, r.body);
          if (!allowed(actor.accountId)) throw new AppError("HR_FORBIDDEN", 403, "This account is not authorized for HR administration.");
          const policy = await store.onboarding.get(actor.accountId);
          if (policy?.state !== "complete" || !policy.completedAt) throw new AppError("HR_SETUP_REQUIRED", 403, "Complete password setup in webmail before using the HR dashboard.");
          if (r.url === prefix + "/auth/session") await hr.audit(actor.accountId, "shiptrack_session_verified", undefined, undefined, actor.platformSubject);
          return { ...actor, id: "" };
        })();
        ssoRequests.set(r, pending);
      }
      return pending;
    }
    standalone();
    const s = await store.get(sid(r));
    if (!s || Date.now() - s.createdAt >= 3600000)
      throw new AppError(
        "SESSION_EXPIRED",
        401,
        "Sign in to the HR dashboard again.",
      );
    if (!allowed(s.accountId))
      throw new AppError(
        "HR_FORBIDDEN",
        403,
        "This account is not authorized for HR administration.",
      );
    if (
      s.passwordChangeRequired ||
      !(await store.onboarding.get(s.accountId))?.completedAt
    )
      throw new AppError(
        "HR_SETUP_REQUIRED",
        403,
        "Complete password setup in webmail before using the HR dashboard.",
      );
    return s;
  };
  const state = async (r: FastifyRequest) => {
    if (!r.headers.authorization) origin(r);
    const s = await session(r);
    if (s.platformSubject) {
      await hr.limit("write:" + s.accountId, 30, 60000);
      return s;
    }
    const csrf = r.headers["x-csrf-token"];
    if (typeof csrf !== "string" || !(await store.checkCsrf(s.id, csrf)))
      throw new AppError("CSRF_FAILED", 403, "Invalid CSRF token.");
    await hr.limit("write:" + s.accountId, 30, 60000);
    return s;
  };
  const id = (r: FastifyRequest) => {
    const parsed = z.object({ id: z.string().uuid() }).safeParse(r.params);
    if (!parsed.success)
      throw new AppError("INVALID_REQUEST", 400, "Invalid batch ID.");
    return parsed.data.id;
  };
  app.post(prefix + "/auth/login", async (r, reply) => {
    origin(r);
    const b = z
      .object({
        email: z.string().email().max(254),
        password: z.string().min(1).max(1024),
      })
      .strict()
      .safeParse(r.body);
    if (!b.success)
      throw new AppError(
        "INVALID_REQUEST",
        400,
        "Enter your company email and password.",
      );
    await hr.limit("login:" + b.data.email.toLowerCase(), 10, 900000);
    await hr.limit("login-ip:" + r.ip, 50, 900000);
    const { token, accountId } = await stalwart
      .login(b.data.email, b.data.password)
      .catch(async (error) => {
        await hr.audit("unverified", "login_failed");
        throw error;
      });
    if (!allowed(accountId)) {
      await hr.audit(accountId, "login_denied");
      throw new AppError(
        "HR_FORBIDDEN",
        403,
        "This account is not authorized for HR administration.",
      );
    }
    const policy = await store.onboarding.get(accountId);
    if (policy?.state !== "complete")
      throw new AppError(
        "HR_SETUP_REQUIRED",
        403,
        "Complete password setup in webmail before using the HR dashboard.",
      );
    const old = sid(r);
    if (old) await store.delete(old, "replaced_by_login");
    const s = await store.create(b.data.email.toLowerCase(), accountId, token);
    await hr.audit(accountId, "login_succeeded");
    reply.header("Set-Cookie", cookie(s.id, 3600));
    return {
      user: { email: s.email },
      csrfToken: s.csrf,
      domains: hr.domains(),
    };
  });
  app.get(prefix + "/auth/session", async (r) => {
    const s = await session(r);
    return {
      user: { email: s.email },
      csrfToken: s.platformSubject ? "" : store.csrfToken(s.id),
      domains: hr.domains(),
    };
  });
  app.post(prefix + "/auth/logout", async (r, reply) => {
    const s = await state(r);
    if (s.platformSubject) throw new AppError("INVALID_REQUEST", 400, "Use the platform sign-out action.");
    await store.delete(s.id, "logout");
    await hr.audit(s.accountId, "logout");
    return reply.header("Set-Cookie", cookie("", 0)).code(204).send();
  });
  app.post(prefix + "/batches/preview", async (r) => {
    const s = await state(r);
    try {
      return await hr.preview(s.accountId, s.email, r.body, s.platformSubject);
    } catch (e) {
      if (e instanceof AppError) throw e;
      throw new AppError(
        "DIRECTORY_UNAVAILABLE",
        503,
        "Could not check the mail directory. Check the provisioning credential and try again.",
      );
    }
  });
  app.get(prefix + "/employees", async (r) => {
    const s = await session(r);
    await hr.limit("directory-read:" + s.accountId, 20, 60000);
    try {
      const employees = [];
      for (const domain of hr.domains()) {
        // Scope comes only from the server allowlist, never from request parameters.
        const scoped = await hr.directory.list(domain);
        employees.push(
          ...scoped
            .filter((employee) => employee.domain === domain)
            .map((employee) => ({
              ...employee,
              canResetPassword:
                employee.canResetPassword &&
                employee.id !== s.accountId &&
                !allowed(employee.id) &&
                !isItManagedEmail(employee.email),
            })),
        );
        if (employees.length > 5000)
          throw new Error("Directory limit exceeded");
      }
      employees.sort(
        (a, b) =>
          a.fullName.localeCompare(b.fullName) ||
          a.email.localeCompare(b.email),
      );
      await hr.audit(s.accountId, "directory_viewed");
      return {
        employees: await hr.accountAccess.decorate(employees, s.accountId),
        domains: hr.domains(),
        syncedAt: new Date().toISOString(),
      };
    } catch {
      throw new AppError(
        "DIRECTORY_UNAVAILABLE",
        503,
        "Could not load the employee directory. Check Stalwart access and try refreshing. No accounts were changed.",
      );
    }
  });
  app.post(prefix + "/employees/:accountId/access", async (r) => {
    const s = await state(r);
    const params = z
      .object({ accountId: z.string().regex(/^[a-zA-Z0-9_-]{1,255}$/) })
      .safeParse(r.params);
    if (!params.success)
      throw new AppError(
        "INVALID_REQUEST",
        400,
        "Invalid employee account ID.",
      );
    await hr.limit("account-access:" + s.accountId, 20, 3600000);
    return hr.accountAccess.change(
      s.accountId,
      params.data.accountId,
      r.body,
      (id) => store.revokeAccount(id, "hr_account_access_changed"),
    );
  });
  app.get(prefix + "/account-access/:id", async (r) => {
    const s = await session(r);
    return hr.accountAccess.status(id(r), s.accountId);
  });
  app.post(prefix + "/employees/:accountId/password-reset", async (r) => {
    const s = await state(r);
    const params = z
      .object({ accountId: z.string().regex(/^[a-zA-Z0-9_-]{1,255}$/) })
      .safeParse(r.params);
    if (!params.success)
      throw new AppError("INVALID_REQUEST", 400, "Invalid employee ID.");
    await hr.limit("password-reset:" + s.accountId, 10, 3600000);
    return hr.passwordResets.reset(
      s.accountId,
      params.data.accountId,
      r.body,
      (id) => store.revokeAccount(id, "hr_password_reset"),
    );
  });
  app.get(prefix + "/password-resets/:id", async (r) => {
    const s = await session(r);
    return hr.passwordResets.status(id(r), s.accountId);
  });
  app.get(prefix + "/batches", async (r) => {
    const s = await session(r);
    return { batches: await hr.history(s.accountId) };
  });
  app.get(prefix + "/batches/:id", async (r) => {
    const s = await session(r);
    return hr.batch(id(r), s.accountId);
  });
  app.post(prefix + "/batches/:id/start", async (r) => {
    const s = await state(r);
    return hr.start(id(r), s.accountId);
  });
  app.post(prefix + "/batches/:id/credentials", async (r) => {
    const s = await state(r);
    return { credentials: await hr.credentials(id(r), s.accountId) };
  });
  app.get(prefix + "/audit", async (r) => {
    await session(r);
    return { events: await hr.auditLog() };
  });
  let active: Promise<void> | undefined,
    stopping = false;
  const tick = () => {
    if (stopping || active) return;
    active = (async () => {
      for (let n = 0; n < 5 && !stopping; n++) if (!(await hr.tick())) break;
    })()
      .catch(() =>
        app.log.error(
          { event: "hr_worker_failed" },
          "HR provisioning needs review.",
        ),
      )
      .finally(() => {
        active = undefined;
      });
  };
  let timer: ReturnType<typeof setInterval>;
  app.addHook("onReady", async () => {
    timer = setInterval(tick, 2000);
    timer.unref();
    tick();
  });
  app.addHook("preClose", async () => {
    stopping = true;
    clearInterval(timer);
    await active;
  });
}
