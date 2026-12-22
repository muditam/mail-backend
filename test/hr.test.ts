import {
  unrestrictedPermissions,
  hrSuspensionPermissions,
} from "../src/hr/resetSafety.js";
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { MongoMemoryServer } from "mongodb-memory-server";
import { MongoClient } from "mongodb";
import { Store } from "../src/store.js";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import {
  HrProvisioning,
  employeeAddress,
  employeeSchema,
} from "../src/hr/provisioning.js";
import {
  HrDirectory,
  ProvisionError,
  type Account,
  type Directory,
} from "../src/hr/provider.js";
async function fixture() {
  const mongo = await MongoMemoryServer.create(),
    client = new MongoClient(mongo.getUri());
  await client.connect();
  const db = client.db("hr");
  const config: Config = {
    NODE_ENV: "test",
    HOST: "127.0.0.1",
    PORT: 3000,
    APP_ORIGIN: "http://localhost:5173",
    STALWART_URL: "https://mail.example.test",
    STALWART_AUTH_URL: "https://mail.example.test/api/auth",
    STALWART_TOKEN_URL: "https://mail.example.test/auth/token",
    STALWART_JMAP_SESSION_URL: "https://mail.example.test/jmap/session",
    OAUTH_CLIENT_ID: "test",
    OAUTH_REDIRECT_URI: "https://app.example.test/callback",
    SESSION_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
    MONGODB_URI: mongo.getUri(),
    MONGODB_DB_NAME: "hr",
    SESSION_IDLE_MINUTES: 0,
    SESSION_ABSOLUTE_HOURS: 720,
    HR_ENABLED: true,
    HR_ORIGIN: "http://localhost:5188",
    HR_ADMIN_ACCOUNT_IDS: "hr-owner",
    HR_ALLOWED_DOMAINS: "example.test",
    HR_MANAGEMENT_TOKEN: "mock-management-only",
  };
  const accounts = new Map<string, Account>();
  let calls = 0;
  const accessPolicies = new Map<string, any>();
  const directory: Directory = {
    accessTarget: async (id, domains) => {
      const account = Array.from(accounts.values()).find((a) => a.id === id);
      if (!account) throw new ProvisionError("Not found", true);
      const permissions = accessPolicies.get(id) || { "@type": "Inherit" };
      return {
        id,
        email: account.name + "@" + domains[0],
        fullName: account.description || account.name,
        permissions,
        accessPolicy: unrestrictedPermissions(permissions)
          ? "standard"
          : hrSuspensionPermissions(permissions)
            ? "suspended"
            : "custom",
      };
    },
    setAccountDisabled: async (target, disabled) => {
      accessPolicies.set(
        target.id,
        disabled
          ? {
              "@type": "Merge",
              enabledPermissions: {},
              disabledPermissions: { authenticate: true, emailSend: true },
            }
          : {
              "@type": "Merge",
              enabledPermissions: {},
              disabledPermissions: {},
            },
      );
    },
    resetTarget: async (id, domains) => {
      const account = Array.from(accounts.values()).find((a) => a.id === id);
      if (!account) throw new ProvisionError("Account not found", true);
      return {
        id,
        email: account.name + "@" + domains[0],
        fullName: account.description || account.name,
        credentialIndex: "0",
        credentialId: "primary",
      };
    },
    resetPassword: async () => {},
    list: async (domain) =>
      Array.from(accounts.values()).map((a) => ({
        id: a.id,
        fullName: a.description || a.name,
        email: a.name + "@" + domain,
        domain,
        createdAt: null,
        canResetPassword: true,
        accessPolicy: accessPolicies.get(a.id)?.disabledPermissions
          ?.authenticate
          ? ("suspended" as const)
          : ("standard" as const),
      })),
    domain: async () => "domain1",
    existing: async (email) => accounts.get(email),
    create: async (email, fullName) => {
      calls++;
      const a = {
        id: "account" + calls,
        name: email.split("@")[0]!,
        domainId: "domain1",
        description: fullName,
      };
      accounts.set(email, a);
      return a.id;
    },
  };
  const hr = new HrProvisioning(db, config, directory);
  await hr.init();
  return {
    db,
    config,
    hr,
    directory,
    accounts,
    calls: () => calls,
    close: async () => {
      await client.close();
      await mongo.stop();
    },
  };
}
const employee = (fullName = "Alex Morgan") => ({
  fullName,
  department: "Operations",
  firstNameOnly: false,
});
const input = (employees = [employee()]) => ({
  domain: "example.test",
  employees,
});
async function finish(hr: HrProvisioning) {
  for (let i = 0; i < 10; i++) if (!(await hr.tick())) break;
}
test("HR names, domain and batch validation fail closed without provisioning", async () => {
  const x = await fixture();
  try {
    assert.equal(
      employeeAddress(employee("NLK Durga"), "example.test").email,
      "nlk.durga@example.test",
    );
    assert.equal(
      employeeAddress(employee("rIsHiKa Middle CHATTERJEE"), "example.test")
        .email,
      "rishika.chatterjee@example.test",
    );
    assert.equal(employeeAddress(employee("Aleena"), "example.test").email, "");
    assert.equal(
      employeeAddress(
        { ...employee("Aleena"), firstNameOnly: true },
        "example.test",
      ).email,
      "aleena@example.test",
    );
    assert.equal(
      employeeSchema.safeParse({ ...employee(), role: "admin" }).success,
      false,
    );
    await assert.rejects(
      x.hr.preview("hr-owner", "hr@example.test", {
        ...input(),
        domain: "other.test",
      }),
    );
    const b = await x.hr.preview(
      "hr-owner",
      "hr@example.test",
      input([employee(), employee("Alex Middle Morgan")]),
    );
    assert.deepEqual(
      b.rows.map((r) => r.state),
      ["blocked", "blocked"],
    );
    await assert.rejects(x.hr.start(b._id, "hr-owner"));
    assert.equal(x.calls(), 0);
  } finally {
    await x.close();
  }
});
test("preview has no side effects; confirmed batch creates once, enrolls onboarding, reveals credentials once and never logs secrets", async () => {
  const x = await fixture();
  try {
    const b = await x.hr.preview("hr-owner", "hr@example.test", {
      ...input(),
      temporaryPassword: "ExamplePass!2026",
    });
    assert.equal(x.calls(), 0);
    assert.ok(!JSON.stringify(b).includes("credential"));
    const raw = await x.db
      .collection("hr_provisioning_rows")
      .findOne({ batchId: b._id });
    assert.ok(raw?.credential && !raw.credential.includes("ExamplePass"));
    await assert.rejects(x.hr.batch(b._id, "other-hr"));
    await Promise.all([
      x.hr.start(b._id, "hr-owner"),
      x.hr.start(b._id, "hr-owner"),
    ]);
    await finish(x.hr);
    assert.equal(x.calls(), 1);
    assert.equal((await x.hr.batch(b._id, "hr-owner")).status, "finished");
    assert.equal(
      (
        await x.db
          .collection("password_onboarding")
          .findOne({ _id: "account1" as any })
      )?.state,
      "required",
    );
    const c = await x.hr.credentials(b._id, "hr-owner");
    assert.equal(c[0]?.temporaryPassword, "ExamplePass!2026");
    assert.deepEqual(await x.hr.credentials(b._id, "hr-owner"), []);
    assert.ok(!JSON.stringify(await x.hr.auditLog()).includes("ExamplePass"));
    await finish(x.hr);
    assert.equal(x.calls(), 1);
  } finally {
    await x.close();
  }
});
test("existing users are skipped without changing their profile or password", async () => {
  const x = await fixture();
  try {
    x.accounts.set("alex.morgan@example.test", {
      id: "old",
      name: "alex.morgan",
      domainId: "domain1",
      description: "Existing Name",
    });
    const b = await x.hr.preview("hr-owner", "hr@example.test", input());
    assert.equal(b.rows[0]?.state, "existing");
    await assert.rejects(x.hr.start(b._id, "hr-owner"));
    assert.equal(x.calls(), 0);
    assert.equal(
      x.accounts.get("alex.morgan@example.test")?.description,
      "Existing Name",
    );
  } finally {
    await x.close();
  }
});
test("concurrent batches reserve an address atomically across workers", async () => {
  const x = await fixture();
  try {
    const a = await x.hr.preview("hr-owner", "hr@example.test", input()),
      b = await x.hr.preview("hr-owner", "hr@example.test", input());
    await x.hr.start(a._id, "hr-owner");
    await x.hr.start(b._id, "hr-owner");
    const second = new HrProvisioning(x.db, x.config, x.directory);
    await Promise.all([x.hr.tick(), second.tick()]);
    await finish(x.hr);
    assert.equal(x.calls(), 1);
    const states = [
      ...(await x.hr.batch(a._id, "hr-owner")).rows,
      ...(await x.hr.batch(b._id, "hr-owner")).rows,
    ].map((r) => r.state);
    assert.ok(states.includes("created"));
    assert.ok(states.includes("conflict"));
  } finally {
    await x.close();
  }
});
test("uncertain response is not retried and definitive policy rejection is reported", async () => {
  const x = await fixture();
  try {
    x.directory.create = async () => {
      throw new ProvisionError("Response lost.");
    };
    const a = await x.hr.preview("hr-owner", "hr@example.test", input());
    await x.hr.start(a._id, "hr-owner");
    await finish(x.hr);
    assert.equal(
      (await x.hr.batch(a._id, "hr-owner")).rows[0]?.state,
      "attention",
    );
    assert.equal(
      await x.db.collection("hr_address_reservations").countDocuments(),
      1,
    );
    x.directory.create = async () => {
      throw new ProvisionError("Password policy rejected.", true);
    };
    const b = await x.hr.preview(
      "hr-owner",
      "hr@example.test",
      input([employee("Jane Smith")]),
    );
    await x.hr.start(b._id, "hr-owner");
    await finish(x.hr);
    assert.equal(
      (await x.hr.batch(b._id, "hr-owner")).rows[0]?.state,
      "failed",
    );
    assert.deepEqual(await x.hr.credentials(b._id, "hr-owner"), []);
  } finally {
    await x.close();
  }
});
test("expired plans, revoked HR access and interrupted work cannot create accounts", async () => {
  const x = await fixture();
  try {
    const b = await x.hr.preview("hr-owner", "hr@example.test", input());
    await x.db
      .collection("hr_provisioning_batches")
      .updateOne({ _id: b._id as any }, { $set: { expiresAt: 0 } });
    await assert.rejects(x.hr.start(b._id, "hr-owner"));
    await x.db
      .collection("hr_provisioning_batches")
      .updateOne(
        { _id: b._id as any },
        { $set: { expiresAt: Date.now() + 10000 } },
      );
    await x.hr.start(b._id, "hr-owner");
    x.config.HR_ADMIN_ACCOUNT_IDS = "another";
    await finish(x.hr);
    assert.equal(x.calls(), 0);
    assert.equal(
      (await x.hr.batch(b._id, "hr-owner")).rows[0]?.state,
      "failed",
    );
    const c = await x.hr.preview(
      "hr-owner",
      "hr@example.test",
      input([employee("Jane Doe")]),
    );
    await x.hr.start(c._id, "hr-owner");
    await x.db
      .collection("hr_provisioning_rows")
      .updateMany(
        { batchId: c._id },
        { $set: { state: "dispatching", startedAt: 0 } },
      );
    await finish(x.hr);
    assert.equal(
      (await x.hr.batch(c._id, "hr-owner")).rows[0]?.state,
      "attention",
    );
    assert.equal(x.calls(), 0);
  } finally {
    await x.close();
  }
});
test("provider exposes only ordinary-user creation and rejects ambiguous remote responses", async () => {
  const x = await fixture();
  try {
    let body: any;
    const provider = new HrDirectory(x.config, (async (_u, init) => {
      body = JSON.parse(String(init?.body));
      assert.equal(init?.redirect, "error");
      return new Response(
        JSON.stringify({
          methodResponses: [
            [
              "x:Account/set",
              { created: { employee: { id: "new-user" } } },
              "hr",
            ],
          ],
        }),
      );
    }) as typeof fetch);
    assert.equal(
      await provider.create(
        "alex.morgan@example.test",
        "Alex Morgan",
        "domain1",
        "private-placeholder",
      ),
      "new-user",
    );
    const payload = body.methodCalls[0][1];
    assert.deepEqual(Object.keys(payload), ["create"]);
    assert.deepEqual(payload.create.employee.roles, { "@type": "User" });
    assert.equal(payload.create.employee.description, "Alex Morgan");
    const bad = new HrDirectory(
      x.config,
      (async () =>
        new Response(JSON.stringify({ methodResponses: [] }))) as typeof fetch,
    );
    await assert.rejects(
      bad.create("a@example.test", "A", "domain1", "private-placeholder"),
      ProvisionError,
    );
  } finally {
    await x.close();
  }
});
test("HR HTTP authorization, onboarding, origin, CSRF and ownership are enforced", async () => {
  const x = await fixture();
  const store = await Store.connect(x.config);
  Object.defineProperty(store, "hr", { value: x.hr });
  const adapter = {
    login: async (email: string) => ({
      accountId: email.startsWith("hr@") ? "hr-owner" : "ordinary",
      token: { access_token: "mock", expires_at: Date.now() + 3600000 },
    }),
  };
  const app = buildApp(x.config, store, adapter as any);
  try {
    const base = "/api/hr/v1",
      origin = { origin: x.config.HR_ORIGIN! };
    assert.equal(
      (await app.inject({ url: base + "/employees" })).statusCode,
      401,
    );

    assert.equal(
      (await app.inject({ url: base + "/batches" })).statusCode,
      401,
    );
    let r = await app.inject({
      method: "POST",
      url: base + "/auth/login",
      headers: origin,
      payload: { email: "employee@example.test", password: "mock" },
    });
    assert.equal(r.statusCode, 403);
    r = await app.inject({
      method: "POST",
      url: base + "/auth/login",
      headers: origin,
      payload: { email: "hr@example.test", password: "mock" },
    });
    assert.equal(r.statusCode, 403);
    await store.onboarding.mark("hr-owner", "hr@example.test");
    const policy = await store.onboarding.get("hr-owner");
    await store.onboarding.complete(
      "hr-owner",
      await store.onboarding.begin("hr-owner", policy!.version),
    );
    r = await app.inject({
      method: "POST",
      url: base + "/auth/login",
      headers: origin,
      payload: { email: "hr@example.test", password: "mock" },
    });
    assert.equal(r.statusCode, 200);
    assert.match(String(r.headers["set-cookie"]), /HttpOnly; SameSite=Strict/);
    const headers = {
      ...origin,
      cookie: String(r.headers["set-cookie"]).split(";")[0]!,
      "x-csrf-token": r.json().csrfToken,
    };
    assert.equal(
      (await app.inject({ url: base + "/auth/session", headers })).statusCode,
      200,
    );
    x.accounts.set("legacy.person@example.test", {
      id: "legacy",
      name: "legacy.person",
      domainId: "domain1",
      description: "Legacy Person",
    });
    const directoryResult = await app.inject({
      url: base + "/employees?domain=outside.test",
      headers,
    });
    assert.equal(directoryResult.statusCode, 200);
    assert.deepEqual(
      directoryResult.json().employees.map((e: any) => e.email),
      ["legacy.person@example.test"],
    );
    assert.ok(directoryResult.json().syncedAt);
    assert.ok(
      (await x.hr.auditLog()).some((e) => e.action === "directory_viewed"),
    );
    assert.equal(x.calls(), 0);
    const ordinary = await store.create("ordinary@example.test", "ordinary", {
      access_token: "mock",
      expires_at: Date.now() + 3600000,
    });
    assert.equal(
      (
        await app.inject({
          url: base + "/employees",
          headers: { cookie: "hr_sid=" + ordinary.id },
        })
      ).statusCode,
      403,
    );
    const list = x.directory.list;
    x.directory.list = async () => {
      throw new Error("secret-management-value");
    };
    const unavailable = await app.inject({ url: base + "/employees", headers });
    assert.equal(unavailable.statusCode, 503);
    assert.ok(!unavailable.body.includes("secret-management-value"));
    x.directory.list = list;
    const accessBody = {
      operationId: randomUUID(),
      email: "legacy.person@example.test",
      disabled: true,
    };
    assert.equal(
      (
        await app.inject({
          method: "POST",
          url: base + "/employees/legacy/access",
          headers: { ...headers, "x-csrf-token": "bad" },
          payload: accessBody,
        })
      ).statusCode,
      403,
    );
    assert.equal(
      (
        await app.inject({
          method: "POST",
          url: base + "/employees/legacy/access",
          headers: { origin: x.config.HR_ORIGIN! },
          payload: accessBody,
        })
      ).statusCode,
      401,
    );
    const disabled = await app.inject({
      method: "POST",
      url: base + "/employees/legacy/access",
      headers,
      payload: accessBody,
    });
    assert.equal(disabled.statusCode, 200);
    assert.equal(disabled.json().status, "succeeded");
    const accessStatus = await app.inject({
      url: base + "/account-access/" + accessBody.operationId,
      headers,
    });
    assert.equal(accessStatus.json().disabled, true);
    const disabledDirectory = await app.inject({
      url: base + "/employees",
      headers,
    });
    assert.equal(disabledDirectory.json().employees[0].accessState, "disabled");
    assert.equal(disabledDirectory.json().employees[0].canToggleAccount, true);
    const reenabled = await app.inject({
      method: "POST",
      url: base + "/employees/legacy/access",
      headers,
      payload: { ...accessBody, operationId: randomUUID(), disabled: false },
    });
    assert.equal(reenabled.statusCode, 200);
    assert.equal(reenabled.json().disabled, false);
    const resetBody = {
      operationId: randomUUID(),
      email: "legacy.person@example.test",
    };
    assert.equal(
      (
        await app.inject({
          method: "POST",
          url: base + "/employees/legacy/password-reset",
          headers: { ...headers, "x-csrf-token": "bad" },
          payload: resetBody,
        })
      ).statusCode,
      403,
    );
    assert.equal(
      (
        await app.inject({
          method: "POST",
          url: base + "/employees/legacy/password-reset",
          headers: { origin: x.config.HR_ORIGIN! },
          payload: resetBody,
        })
      ).statusCode,
      401,
    );
    const reset = await app.inject({
      method: "POST",
      url: base + "/employees/legacy/password-reset",
      headers,
      payload: resetBody,
    });
    assert.equal(reset.statusCode, 200);
    assert.equal(reset.json().status, "succeeded");
    assert.ok(reset.json().temporaryPassword);
    assert.equal((await store.onboarding.get("legacy"))?.state, "required");
    const repeated = await app.inject({
      method: "POST",
      url: base + "/employees/legacy/password-reset",
      headers,
      payload: resetBody,
    });
    assert.equal(repeated.json().status, "succeeded");
    assert.ok(!repeated.json().temporaryPassword);
    const status = await app.inject({
      url: base + "/password-resets/" + resetBody.operationId,
      headers,
    });
    assert.equal(status.json().status, "succeeded");
    assert.ok(!status.json().temporaryPassword);
    assert.equal(
      (
        await app.inject({
          method: "POST",
          url: base + "/employees/hr-owner/password-reset",
          headers,
          payload: { operationId: randomUUID(), email: "hr@example.test" },
        })
      ).statusCode,
      403,
    );

    assert.equal(
      (
        await app.inject({
          method: "POST",
          url: base + "/batches/preview",
          headers: { ...headers, origin: "https://evil.test" },
          payload: input(),
        })
      ).statusCode,
      403,
    );
    assert.equal(
      (
        await app.inject({
          method: "POST",
          url: base + "/batches/preview",
          headers: { ...headers, "x-csrf-token": "bad" },
          payload: input(),
        })
      ).statusCode,
      403,
    );
    r = await app.inject({
      method: "POST",
      url: base + "/batches/preview",
      headers,
      payload: input(),
    });
    assert.equal(r.statusCode, 200);
    assert.equal(x.calls(), 0);
    assert.equal(
      (await app.inject({ url: base + "/batches/invalid", headers }))
        .statusCode,
      400,
    );
    const b = r.json();
    const other = await x.hr.preview(
      "someone-else",
      "other@example.test",
      input(),
    );
    assert.equal(
      (await app.inject({ url: base + "/batches/" + other._id, headers }))
        .statusCode,
      404,
    );
    assert.equal(
      (
        await app.inject({
          method: "POST",
          url: base + "/auth/logout",
          headers,
          payload: {},
        })
      ).statusCode,
      204,
    );
    assert.equal(
      (await app.inject({ url: base + "/batches/" + b._id, headers }))
        .statusCode,
      401,
    );
  } finally {
    await app.close();
    await store.close();
    await x.close();
  }
});

test("a created employee must complete password setup before entering webmail and can then sign in with the new password", async () => {
  const x = await fixture();
  let currentPassword = "";
  const create = x.directory.create;
  x.directory.create = async (email, name, domain, password) => {
    currentPassword = password;
    return create(email, name, domain, password);
  };
  const store = await Store.connect(x.config);
  Object.defineProperty(store, "hr", { value: x.hr });
  const adapter = {
    login: async (email: string, password: string) => {
      assert.equal(password, currentPassword);
      const account = x.accounts.get(email);
      assert.ok(account);
      return {
        accountId: account.id,
        token: {
          access_token: "mock-new-employee",
          expires_at: Date.now() + 3600000,
        },
      };
    },
    mailboxes: async () => [],
    setupPassword: async (_s: any, old: string, next: string) => {
      assert.equal(old, currentPassword);
      currentPassword = next;
    },
  };
  const app = buildApp(x.config, store, adapter as any);
  try {
    const b = await x.hr.preview("hr-owner", "hr@example.test", input());
    await x.hr.start(b._id, "hr-owner");
    await finish(x.hr);
    const credentials = await x.hr.credentials(b._id, "hr-owner");
    assert.equal(credentials.length, 1);
    const employee = credentials[0]!;
    const origin = { origin: x.config.APP_ORIGIN };
    let r = await app.inject({
      method: "POST",
      url: "/api/app/v1/auth/login",
      headers: origin,
      payload: { email: employee.email, password: employee.temporaryPassword },
    });
    assert.equal(r.statusCode, 200);
    assert.equal(r.json().passwordChangeRequired, true);
    const headers = {
      ...origin,
      cookie: String(r.headers["set-cookie"]).split(";")[0]!,
      "x-csrf-token": r.json().csrfToken,
    };
    assert.equal(
      (await app.inject({ url: "/api/app/v1/mailboxes", headers })).statusCode,
      403,
    );
    r = await app.inject({
      method: "POST",
      url: "/api/app/v1/auth/password-setup",
      headers,
      payload: {
        currentPassword: employee.temporaryPassword,
        newPassword: "A new private employee passphrase!",
      },
    });
    assert.equal(r.statusCode, 200);
    assert.equal(
      (await app.inject({ url: "/api/app/v1/auth/session", headers }))
        .statusCode,
      401,
    );
    r = await app.inject({
      method: "POST",
      url: "/api/app/v1/auth/login",
      headers: origin,
      payload: {
        email: employee.email,
        password: "A new private employee passphrase!",
      },
    });
    assert.equal(r.statusCode, 200);
    assert.equal(r.json().passwordChangeRequired, false);
    const finalHeaders = {
      cookie: String(r.headers["set-cookie"]).split(";")[0]!,
    };
    assert.equal(
      (
        await app.inject({
          url: "/api/app/v1/mailboxes",
          headers: finalHeaders,
        })
      ).statusCode,
      200,
    );
  } finally {
    await app.close();
    await store.close();
    await x.close();
  }
});

test("employee directory reads all pages, restricts domains and users, and whitelists safe metadata", async () => {
  const x = await fixture();
  try {
    let accountPages = 0,
      mode = "ok";
    const provider = new HrDirectory(x.config, (async (_url, init) => {
      const body = JSON.parse(String(init?.body));
      const [method, args, tag] = body.methodCalls[0];
      let result: any;
      if (method === "x:Domain/query")
        result = { ids: ["domain1"], position: 0, queryState: "domain-state" };
      else if (method === "x:Domain/get")
        result = {
          list: [{ id: "domain1", name: "example.test" }],
          notFound: [],
        };
      else if (method === "x:Account/query") {
        accountPages++;
        assert.equal(args.filter.domainId, "domain1");
        result = {
          ids:
            args.position === 0
              ? Array.from({ length: 100 }, (_, i) => "u" + i)
              : ["u100", "u101", "u102"],
          position: args.position,
          queryState:
            mode === "changed" && args.position > 0
              ? "changed"
              : "accounts-state",
        };
        if (mode === "duplicates") result.ids = ["u1", "u1"];
      } else if (method === "x:Account/get") {
        assert.ok(!args.properties.includes("credentials"));
        assert.ok(args.properties.includes("permissions"));
        assert.ok(args.properties.includes("roles"));
        result = {
          list: args.ids.map((id: string) => ({
            id,
            "@type": id === "u100" ? "Group" : "User",
            domainId: id === "u101" ? "unapproved" : "domain1",
            name: "person." + id,
            description: id === "u102" ? "" : "Person " + id,
            createdAt: "2026-01-01T00:00:00Z",
            credentials: { secret: "never-return-this" },
            permissions: { admin: true },
          })),
          notFound: [],
        };
      } else throw Error("Unexpected write: " + method);
      return new Response(
        JSON.stringify({ methodResponses: [[method, result, tag]] }),
      );
    }) as typeof fetch);
    const employees = await provider.list("example.test");
    assert.equal(accountPages, 2);
    assert.equal(employees.length, 101);
    assert.ok(!employees.some((e) => ["u100", "u101"].includes(e.id)));
    assert.equal(
      employees.find((e) => e.id === "u102")?.fullName,
      "person.u102",
    );
    assert.deepEqual(Object.keys(employees[0]!).sort(), [
      "accessPolicy",
      "canResetPassword",
      "createdAt",
      "domain",
      "email",
      "fullName",
      "id",
    ]);
    assert.ok(!JSON.stringify(employees).includes("never-return-this"));
    mode = "changed";
    await assert.rejects(provider.list("example.test"), ProvisionError);
    mode = "duplicates";
    await assert.rejects(provider.list("example.test"), ProvisionError);
  } finally {
    await x.close();
  }
});

test("password reset changes only the verified primary credential, preserves completed onboarding and never persists the password", async () => {
  const x = await fixture();
  const store = await Store.connect(x.config);
  try {
    x.accounts.set("alex.morgan@example.test", {
      id: "employee",
      name: "alex.morgan",
      domainId: "domain1",
      description: "Alex Morgan",
    });
    await store.onboarding.mark("employee", "alex.morgan@example.test");
    const policy = await store.onboarding.get("employee");
    await store.onboarding.complete(
      "employee",
      await store.onboarding.begin("employee", policy!.version),
    );
    const completedPolicy = await store.onboarding.get("employee");
    const session = await store.create("alex.morgan@example.test", "employee", {
      access_token: "mock",
      expires_at: Date.now() + 3600000,
    });
    await x.db.collection("hr_provisioning_rows").insertOne({
      accountId: "employee",
      credential: "obsolete-encrypted-credential",
      credentialExpiresAt: new Date(Date.now() + 86400000),
    });
    let writes = 0;
    let received = "";
    x.directory.resetPassword = async (target, password) => {
      writes++;
      assert.equal(target.id, "employee");
      received = password;
    };
    const input = {
      operationId: randomUUID(),
      email: "alex.morgan@example.test",
      temporaryPassword: "Unique reset placeholder!2026",
    };
    const result = await x.hr.passwordResets.reset(
      "hr-owner",
      "employee",
      input,
      (id) => store.revokeAccount(id),
    );
    assert.equal(result.status, "succeeded");
    assert.equal(result.temporaryPassword, received);
    assert.ok(
      !(
        await x.db
          .collection("hr_provisioning_rows")
          .findOne({ accountId: "employee" })
      )?.credential,
    );
    assert.equal((await store.onboarding.get("employee"))?.state, "complete");
    assert.equal(
      (await store.onboarding.get("employee"))?.completedAt,
      completedPolicy?.completedAt,
    );
    assert.equal(result.passwordChangeRequired, false);
    assert.equal(await store.get(session.id), undefined);
    const repeated = await x.hr.passwordResets.reset(
      "hr-owner",
      "employee",
      input,
      (id) => store.revokeAccount(id),
    );
    assert.equal(repeated.status, "succeeded");
    assert.ok(!repeated.temporaryPassword);
    assert.equal(writes, 1);
    assert.ok(
      !JSON.stringify(
        await x.db.collection("hr_password_resets").find().toArray(),
      ).includes(received),
    );
    assert.ok(!JSON.stringify(await x.hr.auditLog()).includes(received));
    await assert.rejects(
      x.hr.passwordResets.status(input.operationId, "other-hr"),
    );
    await assert.rejects(
      x.hr.passwordResets.reset(
        "hr-owner",
        "employee",
        { ...input, temporaryPassword: "Another placeholder!" },
        async () => {},
      ),
    );
  } finally {
    await store.close();
    await x.close();
  }
});

test("reset rejects protected identities, changed addresses, extra fields and concurrent password setup", async () => {
  const x = await fixture();
  try {
    x.accounts.set("alex.morgan@example.test", {
      id: "employee",
      name: "alex.morgan",
      domainId: "domain1",
    });
    let writes = 0;
    x.directory.resetPassword = async () => {
      writes++;
    };
    for (const [id, email] of [
      ["hr-owner", "hr@example.test"],
      ["employee", "outside@outside.test"],
      ["employee", "wrong@example.test"],
    ])
      await assert.rejects(
        x.hr.passwordResets.reset(
          "hr-owner",
          id!,
          { operationId: randomUUID(), email },
          async () => {},
        ),
      );
    await assert.rejects(
      x.hr.passwordResets.reset(
        "hr-owner",
        "employee",
        {
          operationId: randomUUID(),
          email: "alex.morgan@example.test",
          roles: "Admin",
        },
        async () => {},
      ),
    );
    const { Onboarding } = await import("../src/onboarding.js");
    const onboarding = new Onboarding(x.db);
    await onboarding.mark("employee", "alex.morgan@example.test");
    await onboarding.begin(
      "employee",
      (await onboarding.get("employee"))!.version,
    );
    await assert.rejects(
      x.hr.passwordResets.reset(
        "hr-owner",
        "employee",
        { operationId: randomUUID(), email: "alex.morgan@example.test" },
        async () => {},
      ),
      (e: any) => e.code === "PASSWORD_SETUP_BUSY",
    );
    assert.equal(writes, 0);
    assert.equal((await onboarding.get("employee"))?.state, "changing");
  } finally {
    await x.close();
  }
});

test("explicit reset rejection restores onboarding; an uncertain response blocks blind retries", async () => {
  const x = await fixture();
  try {
    x.accounts.set("alex.morgan@example.test", {
      id: "employee",
      name: "alex.morgan",
      domainId: "domain1",
    });
    const { Onboarding } = await import("../src/onboarding.js");
    const onboarding = new Onboarding(x.db);
    await onboarding.mark("employee", "alex.morgan@example.test");
    await onboarding.complete(
      "employee",
      await onboarding.begin(
        "employee",
        (await onboarding.get("employee"))!.version,
      ),
    );
    const previous = await onboarding.get("employee");
    x.directory.resetPassword = async () => {
      throw new ProvisionError("policy rejected", true);
    };
    await assert.rejects(
      x.hr.passwordResets.reset(
        "hr-owner",
        "employee",
        { operationId: randomUUID(), email: "alex.morgan@example.test" },
        async () => {},
      ),
      (e: any) => e.code === "RESET_REJECTED",
    );
    assert.deepEqual(await onboarding.get("employee"), previous);
    assert.equal(
      await x.db.collection("hr_password_reset_locks").countDocuments(),
      0,
    );
    let writes = 0;
    x.directory.resetPassword = async () => {
      writes++;
      throw new ProvisionError("response lost");
    };
    const request = {
      operationId: randomUUID(),
      email: "alex.morgan@example.test",
    };
    await assert.rejects(
      x.hr.passwordResets.reset(
        "hr-owner",
        "employee",
        request,
        async () => {},
      ),
      (e: any) => e.code === "RESET_UNCONFIRMED",
    );
    assert.equal(
      (await x.hr.passwordResets.status(request.operationId, "hr-owner"))
        .status,
      "attention",
    );
    assert.equal((await onboarding.get("employee"))?.state, "complete");
    assert.equal(
      (
        await x.hr.passwordResets.reset(
          "hr-owner",
          "employee",
          request,
          async () => {},
        )
      ).status,
      "attention",
    );
    await assert.rejects(
      x.hr.passwordResets.reset(
        "hr-owner",
        "employee",
        { ...request, operationId: randomUUID() },
        async () => {},
      ),
      (e: any) => e.code === "RESET_BUSY",
    );
    assert.equal(writes, 1);
  } finally {
    await x.close();
  }
});

test("two concurrent HR reset requests never dispatch two password updates", async () => {
  const x = await fixture();
  try {
    x.accounts.set("alex.morgan@example.test", {
      id: "employee",
      name: "alex.morgan",
      domainId: "domain1",
    });
    let writes = 0;
    let release!: () => void;
    const hold = new Promise<void>((r) => (release = r));
    x.directory.resetPassword = async () => {
      writes++;
      await hold;
    };
    const request = {
      operationId: randomUUID(),
      email: "alex.morgan@example.test",
    };
    const first = x.hr.passwordResets.reset(
      "hr-owner",
      "employee",
      request,
      async () => {},
    );
    while (!writes) await new Promise((r) => setTimeout(r, 5));
    const repeated = await x.hr.passwordResets.reset(
      "hr-owner",
      "employee",
      request,
      async () => {},
    );
    assert.equal(repeated.status, "processing");
    await assert.rejects(
      x.hr.passwordResets.reset(
        "hr-owner",
        "employee",
        { ...request, operationId: randomUUID() },
        async () => {},
      ),
      (e: any) => e.code === "RESET_BUSY",
    );
    release();
    assert.equal((await first).status, "succeeded");
    assert.equal(writes, 1);
  } finally {
    await x.close();
  }
});

test("provider reset refuses privileged or ambiguous credentials and patches only the primary secret", async () => {
  const x = await fixture();
  try {
    let mode = "ordinary";
    let patch: any;
    let writes = 0;
    const provider = new HrDirectory(x.config, (async (_url, init) => {
      const [method, args, tag] = JSON.parse(String(init?.body)).methodCalls[0];
      let result: any;
      if (method === "x:Account/get")
        result = {
          list: [
            {
              id: "employee",
              "@type": "User",
              name: "alex.morgan",
              description: "Alex Morgan",
              domainId: mode === "outside" ? "elsewhere" : "domain1",
              roles: { "@type": mode === "admin" ? "Admin" : "User" },
              permissions: { "@type": "Inherit" },
              memberGroupIds: mode === "group" ? { adminGroup: true } : {},
              credentials: {
                "2": {
                  "@type": "Password",
                  credentialId: "primary",
                  secret: "never-copy-secret",
                },
                "3": { "@type": "ApiKey", credentialId: "key" },
                ...(mode === "ambiguous"
                  ? { "4": { "@type": "Password", credentialId: "other" } }
                  : {}),
              },
            },
          ],
          notFound: [],
        };
      else if (method === "x:Domain/query")
        result = { ids: ["domain1"], position: 0 };
      else if (method === "x:Domain/get")
        result = {
          list: [{ id: "domain1", name: "example.test" }],
          notFound: [],
        };
      else if (method === "x:Account/set") {
        writes++;
        patch = args;
        result =
          mode === "reject"
            ? {
                notUpdated: {
                  employee: {
                    type: "invalidProperties",
                    description: "private-error",
                  },
                },
              }
            : mode === "lost"
              ? {}
              : { updated: { employee: null } };
      } else throw Error(method);
      return new Response(
        JSON.stringify({ methodResponses: [[method, result, tag]] }),
      );
    }) as typeof fetch);
    for (const m of ["admin", "group", "ambiguous", "outside"]) {
      mode = m;
      await assert.rejects(
        provider.resetTarget("employee", ["example.test"]),
        ProvisionError,
      );
    }
    assert.equal(writes, 0);
    mode = "ordinary";
    const target = await provider.resetTarget("employee", ["example.test"]);
    assert.equal(target.credentialIndex, "2");
    await provider.resetPassword(target, "new-placeholder!");
    assert.deepEqual(patch, {
      update: { employee: { "credentials/2/secret": "new-placeholder!" } },
    });
    assert.ok(!JSON.stringify(patch).includes("never-copy-secret"));
    mode = "reject";
    await assert.rejects(
      provider.resetPassword(target, "another-placeholder!"),
      (e: any) => e.definitive && !e.message.includes("private-error"),
    );
    mode = "lost";
    await assert.rejects(
      provider.resetPassword(target, "another-placeholder!"),
      (e: any) => !e.definitive,
    );
  } finally {
    await x.close();
  }
});

test("HR reset of an existing employee signs out old sessions and allows direct sign-in without repeating first-login setup", async () => {
  const x = await fixture();
  const store = await Store.connect(x.config);
  let password = "original-test-passphrase";
  x.accounts.set("alex.morgan@example.test", {
    id: "employee",
    name: "alex.morgan",
    domainId: "domain1",
  });
  x.directory.resetPassword = async (_target, next) => {
    password = next;
  };
  Object.defineProperty(store, "hr", { value: x.hr });
  const { AppError } = await import("../src/errors.js");
  const adapter = {
    login: async (_email: string, current: string) => {
      if (current !== password)
        throw new AppError("INVALID_CREDENTIALS", 401, "Incorrect password.");
      return {
        accountId: "employee",
        token: {
          access_token: "mock-employee",
          expires_at: Date.now() + 3600000,
        },
      };
    },
    mailboxes: async () => [],
    setupPassword: async (_s: any, current: string, next: string) => {
      assert.equal(current, password);
      password = next;
    },
  };
  const app = buildApp(x.config, store, adapter as any);
  try {
    await store.onboarding.mark("employee", "alex.morgan@example.test");
    await store.onboarding.complete(
      "employee",
      await store.onboarding.begin(
        "employee",
        (await store.onboarding.get("employee"))!.version,
      ),
    );
    const origin = { origin: x.config.APP_ORIGIN };
    const before = await app.inject({
      method: "POST",
      url: "/api/app/v1/auth/login",
      headers: origin,
      payload: { email: "alex.morgan@example.test", password },
    });
    assert.equal(before.json().passwordChangeRequired, false);
    const oldHeaders = {
      cookie: String(before.headers["set-cookie"]).split(";")[0]!,
    };
    const reset = await x.hr.passwordResets.reset(
      "hr-owner",
      "employee",
      { operationId: randomUUID(), email: "alex.morgan@example.test" },
      (id) => store.revokeAccount(id),
    );
    assert.equal(
      (await app.inject({ url: "/api/app/v1/mailboxes", headers: oldHeaders }))
        .statusCode,
      401,
    );
    assert.equal(
      (
        await app.inject({
          method: "POST",
          url: "/api/app/v1/auth/login",
          headers: origin,
          payload: {
            email: "alex.morgan@example.test",
            password: "original-test-passphrase",
          },
        })
      ).statusCode,
      401,
    );
    const login = await app.inject({
      method: "POST",
      url: "/api/app/v1/auth/login",
      headers: origin,
      payload: {
        email: "alex.morgan@example.test",
        password: reset.temporaryPassword,
      },
    });
    assert.equal(login.statusCode, 200);
    assert.equal(login.json().passwordChangeRequired, false);
    assert.equal(reset.passwordChangeRequired, false);
    const headers = {
      ...origin,
      cookie: String(login.headers["set-cookie"]).split(";")[0]!,
      "x-csrf-token": login.json().csrfToken,
    };
    assert.equal(
      (await app.inject({ url: "/api/app/v1/mailboxes", headers })).statusCode,
      200,
    );
    const final = await app.inject({
      method: "POST",
      url: "/api/app/v1/auth/login",
      headers: origin,
      payload: {
        email: "alex.morgan@example.test",
        password: reset.temporaryPassword,
      },
    });
    assert.equal(final.statusCode, 200);
    assert.equal(final.json().passwordChangeRequired, false);
  } finally {
    await app.close();
    await store.close();
    await x.close();
  }
});

test("resetting a first-time employee preserves required setup and clients cannot bypass it", async () => {
  const x = await fixture();
  const store = await Store.connect(x.config);
  try {
    x.accounts.set("new.person@example.test", {
      id: "new-person",
      name: "new.person",
      domainId: "domain1",
    });
    await store.onboarding.mark("new-person", "new.person@example.test");
    let writes = 0;
    x.directory.resetPassword = async () => {
      writes++;
    };
    const body = {
      operationId: randomUUID(),
      email: "new.person@example.test",
    };
    await assert.rejects(
      x.hr.passwordResets.reset(
        "hr-owner",
        "new-person",
        { ...body, passwordChangeRequired: false },
        async () => {},
      ),
      (e: any) => e.code === "INVALID_REQUEST",
    );
    assert.equal(writes, 0);
    const result = await x.hr.passwordResets.reset(
      "hr-owner",
      "new-person",
      body,
      async () => {},
    );
    assert.equal(result.status, "succeeded");
    assert.equal(result.passwordChangeRequired, true);
    assert.equal((await store.onboarding.get("new-person"))?.state, "required");
    const session = await store.create(
      "new.person@example.test",
      "new-person",
      { access_token: "mock", expires_at: Date.now() + 3600000 },
    );
    assert.equal(session.passwordChangeRequired, true);
    const status = await x.hr.passwordResets.status(
      body.operationId,
      "hr-owner",
    );
    assert.equal(status.passwordChangeRequired, true);
    assert.equal(writes, 1);
  } finally {
    await store.close();
    await x.close();
  }
});

test("IT-managed mailboxes cannot be reset through HR, including case variants and forged email payloads", async () => {
  const x = await fixture();
  try {
    const { isItManagedEmail } = await import("../src/hr/resetSafety.js");
    x.config.HR_ALLOWED_DOMAINS = "muditam.in";
    let writes = 0;
    x.directory.resetPassword = async () => {
      writes++;
    };
    for (const [i, email] of [
      "abhishek@muditam.in",
      "devesh@muditam.in",
      "vaibhav@muditam.in",
    ].entries()) {
      assert.equal(isItManagedEmail(email), true);
      assert.equal(isItManagedEmail(" " + email.toUpperCase() + " "), true);
      const id = "protected" + i;
      x.accounts.set(email, {
        id,
        name: email.split("@")[0]!,
        domainId: "domain1",
      });
      for (const submitted of [
        email,
        email.toUpperCase(),
        "unprotected@muditam.in",
      ])
        await assert.rejects(
          x.hr.passwordResets.reset(
            "hr-owner",
            id,
            { operationId: randomUUID(), email: submitted },
            async () => {},
          ),
          (e: any) => e.code === "RESET_PROTECTED",
        );
    }
    assert.equal(isItManagedEmail("abhishek@example.test"), false);
    assert.equal(isItManagedEmail("other@muditam.in"), false);
    assert.equal(writes, 0);
    assert.equal(
      await x.db.collection("hr_password_resets").countDocuments(),
      0,
    );
  } finally {
    await x.close();
  }
});

test("directory marks named IT-managed accounts as protected even when they have ordinary User roles", async () => {
  const x = await fixture();
  try {
    const names = ["abhishek", "devesh", "vaibhav", "other"];
    const provider = new HrDirectory(x.config, (async (_url, init) => {
      const [method, args, tag] = JSON.parse(String(init?.body)).methodCalls[0];
      let value: any;
      if (method === "x:Domain/query")
        value = { ids: ["domain1"], position: 0 };
      else if (method === "x:Domain/get")
        value = { list: [{ id: "domain1", name: "muditam.in" }], notFound: [] };
      else if (method === "x:Account/query")
        value = { ids: names, position: 0 };
      else if (method === "x:Account/get")
        value = {
          list: args.ids.map((id: string) => ({
            id,
            name: id,
            domainId: "domain1",
            "@type": "User",
            roles: { "@type": "User" },
            permissions: { "@type": "Inherit" },
            memberGroupIds: {},
            credentials: {
              "0": { "@type": "Password", credentialId: "primary" },
            },
          })),
          notFound: [],
        };
      else throw Error("Unexpected mutation");
      return new Response(
        JSON.stringify({ methodResponses: [[method, value, tag]] }),
      );
    }) as typeof fetch);
    const directory = await provider.list("muditam.in");
    for (const employee of directory)
      assert.equal(employee.canResetPassword, employee.id === "other");
    for (const id of names.slice(0, 3))
      await assert.rejects(
        provider.resetTarget(id, ["muditam.in"]),
        (e: any) => e instanceof ProvisionError && e.definitive,
      );
  } finally {
    await x.close();
  }
});

test("temporary disable and re-enable preserve mailbox/password/onboarding, revoke sessions, and dispatch once", async () => {
  const x = await fixture();
  const store = await Store.connect(x.config);
  try {
    x.accounts.set("alex.morgan@example.test", {
      id: "employee",
      name: "alex.morgan",
      domainId: "domain1",
    });
    await store.onboarding.mark("employee", "alex.morgan@example.test");
    await store.onboarding.complete(
      "employee",
      await store.onboarding.begin(
        "employee",
        (await store.onboarding.get("employee"))!.version,
      ),
    );
    const policy = await store.onboarding.get("employee");
    const session = await store.create("alex.morgan@example.test", "employee", {
      access_token: "mock",
      expires_at: Date.now() + 3600000,
    });
    let passwordWrites = 0;
    x.directory.resetPassword = async () => {
      passwordWrites++;
    };
    let accessWrites = 0;
    const apply = x.directory.setAccountDisabled;
    x.directory.setAccountDisabled = async (target, disabled) => {
      accessWrites++;
      return apply(target, disabled);
    };
    const request = {
      operationId: randomUUID(),
      email: "alex.morgan@example.test",
      disabled: true,
    };
    const disabled = await x.hr.accountAccess.change(
      "hr-owner",
      "employee",
      request,
      (id) => store.revokeAccount(id),
    );
    assert.equal(disabled.status, "succeeded");
    assert.equal(disabled.disabled, true);
    assert.equal(await store.get(session.id), undefined);
    assert.deepEqual(await store.onboarding.get("employee"), policy);
    assert.equal(
      (
        await x.hr.accountAccess.change(
          "hr-owner",
          "employee",
          request,
          async () => {},
        )
      ).status,
      "succeeded",
    );
    assert.equal(accessWrites, 1);
    const listing = await x.hr.accountAccess.decorate(
      await x.directory.list("example.test"),
      "hr-owner",
    );
    assert.equal(listing[0]?.accessState, "disabled");
    assert.equal(listing[0]?.canToggleAccount, true);
    assert.equal(listing[0]?.canResetPassword, false);
    const enabled = await x.hr.accountAccess.change(
      "hr-owner",
      "employee",
      { ...request, operationId: randomUUID(), disabled: false },
      (id) => store.revokeAccount(id),
    );
    assert.equal(enabled.status, "succeeded");
    assert.equal(enabled.disabled, false);
    assert.equal(
      (await x.directory.accessTarget("employee", ["example.test"]))
        .accessPolicy,
      "standard",
    );
    assert.equal(accessWrites, 2);
    assert.equal(passwordWrites, 0);
    assert.deepEqual(await store.onboarding.get("employee"), policy);
    assert.equal(x.calls(), 0);
    await assert.rejects(
      x.hr.accountAccess.status(request.operationId, "other-hr"),
    );
    await assert.rejects(
      x.hr.accountAccess.change(
        "hr-owner",
        "employee",
        { ...request, disabled: false },
        async () => {},
      ),
    );
    assert.ok(
      (await x.hr.auditLog()).some((e) => e.action === "account_disabled"),
    );
    assert.ok(
      (await x.hr.auditLog()).some((e) => e.action === "account_reenabled"),
    );
  } finally {
    await store.close();
    await x.close();
  }
});

test("IT-managed, HR, self, other-domain and forged-email targets are excluded from both toggle directions", async () => {
  const x = await fixture();
  try {
    x.config.HR_ALLOWED_DOMAINS = "muditam.in";
    let writes = 0;
    const original = x.directory.setAccountDisabled;
    x.directory.setAccountDisabled = async (t, d) => {
      writes++;
      return original(t, d);
    };
    for (const [i, email] of [
      "abhishek@muditam.in",
      "devesh@muditam.in",
      "vaibhav@muditam.in",
      "hr@muditam.in",
    ].entries()) {
      const id = i === 3 ? "hr-owner" : "managed" + i;
      x.accounts.set(email, {
        id,
        name: email.split("@")[0]!,
        domainId: "domain1",
      });
      for (const disabled of [true, false])
        for (const submitted of [
          email,
          email.toUpperCase(),
          "forged@muditam.in",
        ])
          await assert.rejects(
            x.hr.accountAccess.change(
              "hr-owner",
              id,
              { operationId: randomUUID(), email: submitted, disabled },
              async () => {},
            ),
            (e: any) => e.code === "ACCESS_PROTECTED",
          );
    }
    const listing = await x.hr.accountAccess.decorate(
      await x.directory.list("muditam.in"),
      "hr-owner",
    );
    assert.ok(
      listing.every(
        (e) =>
          !e.canToggleAccount &&
          !e.canResetPassword &&
          e.accessState === "managed",
      ),
    );
    assert.equal(writes, 0);
    await assert.rejects(
      x.hr.accountAccess.change(
        "hr-owner",
        "outside",
        {
          operationId: randomUUID(),
          email: "someone@outside.test",
          disabled: true,
        },
        async () => {},
      ),
      (e: any) => e.code === "DOMAIN_FORBIDDEN",
    );
  } finally {
    await x.close();
  }
});

test("IT permission changes cannot be overridden by re-enabling, and uncertain account changes are not replayed", async () => {
  const x = await fixture();
  try {
    x.accounts.set("alex.morgan@example.test", {
      id: "employee",
      name: "alex.morgan",
      domainId: "domain1",
    });
    const request = {
      operationId: randomUUID(),
      email: "alex.morgan@example.test",
      disabled: true,
    };
    await x.hr.accountAccess.change(
      "hr-owner",
      "employee",
      request,
      async () => {},
    );
    const lookup = x.directory.accessTarget;
    x.directory.accessTarget = async (id, domains) => {
      const t = await lookup(id, domains);
      return {
        ...t,
        permissions: {
          ...t.permissions,
          disabledPermissions: {
            authenticate: true,
            emailSend: true,
            emailReceive: true,
          },
        },
        accessPolicy: "custom",
      };
    };
    await assert.rejects(
      x.hr.accountAccess.change(
        "hr-owner",
        "employee",
        { ...request, operationId: randomUUID(), disabled: false },
        async () => {},
      ),
      (e: any) => e.code === "ACCESS_CONFLICT",
    );
    x.directory.accessTarget = lookup;
    await x.hr.accountAccess.change(
      "hr-owner",
      "employee",
      { ...request, operationId: randomUUID(), disabled: false },
      async () => {},
    );
    let writes = 0;
    x.directory.setAccountDisabled = async () => {
      writes++;
      throw new ProvisionError("Response lost");
    };
    const uncertain = { ...request, operationId: randomUUID() };
    await assert.rejects(
      x.hr.accountAccess.change(
        "hr-owner",
        "employee",
        uncertain,
        async () => {},
      ),
      (e: any) => e.code === "ACCESS_UNCONFIRMED",
    );
    assert.equal(
      (await x.hr.accountAccess.status(uncertain.operationId, "hr-owner"))
        .status,
      "attention",
    );
    assert.equal(
      (
        await x.hr.accountAccess.change(
          "hr-owner",
          "employee",
          uncertain,
          async () => {},
        )
      ).status,
      "attention",
    );
    await assert.rejects(
      x.hr.accountAccess.change(
        "hr-owner",
        "employee",
        { ...request, operationId: randomUUID() },
        async () => {},
      ),
    );
    assert.equal(writes, 1);
  } finally {
    await x.close();
  }
});

test("account-access and password reset share a lock and cannot execute simultaneously", async () => {
  const x = await fixture();
  try {
    x.accounts.set("alex.morgan@example.test", {
      id: "employee",
      name: "alex.morgan",
      domainId: "domain1",
    });
    let release!: () => void;
    const hold = new Promise<void>((r) => (release = r));
    let writes = 0;
    const apply = x.directory.setAccountDisabled;
    x.directory.setAccountDisabled = async (t, d) => {
      writes++;
      await hold;
      return apply(t, d);
    };
    const pending = x.hr.accountAccess.change(
      "hr-owner",
      "employee",
      {
        operationId: randomUUID(),
        email: "alex.morgan@example.test",
        disabled: true,
      },
      async () => {},
    );
    while (!writes) await new Promise((r) => setTimeout(r, 5));
    await assert.rejects(
      x.hr.passwordResets.reset(
        "hr-owner",
        "employee",
        { operationId: randomUUID(), email: "alex.morgan@example.test" },
        async () => {},
      ),
      (e: any) => e.code === "RESET_BUSY",
    );
    release();
    assert.equal((await pending).status, "succeeded");
    assert.equal(writes, 1);
  } finally {
    await x.close();
  }
});

test("provider disables only sign-in/sending and re-enables using narrow permission patches", async () => {
  const x = await fixture();
  try {
    let mode = "standard";
    let patch: any;
    const provider = new HrDirectory(x.config, (async (_url, init) => {
      const [method, args, tag] = JSON.parse(String(init?.body)).methodCalls[0];
      let value: any;
      if (method === "x:Account/get")
        value = {
          list: [
            {
              id: "employee",
              "@type": "User",
              name: "alex.morgan",
              domainId: "domain1",
              roles: { "@type": mode === "admin" ? "Admin" : "User" },
              memberGroupIds: {},
              permissions:
                mode === "standard"
                  ? { "@type": "Inherit" }
                  : {
                      "@type": "Merge",
                      enabledPermissions: {},
                      disabledPermissions:
                        mode === "custom"
                          ? {
                              authenticate: true,
                              emailSend: true,
                              emailReceive: true,
                            }
                          : { authenticate: true, emailSend: true },
                    },
            },
          ],
          notFound: [],
        };
      else if (method === "x:Domain/query")
        value = { ids: ["domain1"], position: 0 };
      else if (method === "x:Domain/get")
        value = {
          list: [{ id: "domain1", name: "example.test" }],
          notFound: [],
        };
      else if (method === "x:Account/set") {
        patch = args;
        value = { updated: { employee: null } };
      } else throw Error(method);
      return new Response(
        JSON.stringify({ methodResponses: [[method, value, tag]] }),
      );
    }) as typeof fetch);
    const employee = await provider.accessTarget("employee", ["example.test"]);
    await provider.setAccountDisabled(employee, true);
    assert.deepEqual(patch, {
      update: {
        employee: {
          permissions: {
            "@type": "Merge",
            enabledPermissions: {},
            disabledPermissions: { authenticate: true, emailSend: true },
          },
        },
      },
    });
    assert.ok(!JSON.stringify(patch).includes("emailReceive"));
    mode = "suspended";
    await provider.setAccountDisabled(
      await provider.accessTarget("employee", ["example.test"]),
      false,
    );
    assert.deepEqual(patch, {
      update: {
        employee: {
          "permissions/disabledPermissions/authenticate": null,
          "permissions/disabledPermissions/emailSend": null,
        },
      },
    });
    mode = "custom";
    await assert.rejects(
      provider.setAccountDisabled(
        await provider.accessTarget("employee", ["example.test"]),
        false,
      ),
      ProvisionError,
    );
    mode = "admin";
    await assert.rejects(
      provider.accessTarget("employee", ["example.test"]),
      ProvisionError,
    );
  } finally {
    await x.close();
  }
});

for (const standaloneEnabled of [true, false]) {
test(`ShipTrack SSO uses mapped canonical identity with standalone login ${standaloneEnabled ? "enabled" : "disabled"}`, async (t) => {
  const x = await fixture();
  const { SignJWT } = await import("jose");
  const { createHash } = await import("node:crypto");
  const { validateShiptrackConfig } = await import("../src/hr/shiptrackSso.js");
  const sub = "507f1f77bcf86cd799439011";
  if (!standaloneEnabled) delete x.config.HR_ORIGIN;
  x.config.HR_SHIPTRACK_SSO_SECRET = "test-email-sso-secret-at-least-32-bytes";
  x.config.HR_SHIPTRACK_API_URL = "https://shiptrack.example.test";
  x.config.HR_SHIPTRACK_ACCOUNT_MAP = JSON.stringify({ [sub]: { accountId: "hr-owner", email: "hr@example.test" } });
  validateShiptrackConfig(x.config);
  let authorized = true;
  t.mock.method(globalThis, "fetch", async () => Response.json({ allowed: authorized }));
  const store = await Store.connect(x.config);
  Object.defineProperty(store, "hr", { value: x.hr });
  let loginCalls = 0;
  const adapter = { login: async () => { loginCalls++; return { accountId: "hr-owner", token: { access_token: "standalone-test", expires_at: Date.now() + 3600000 } }; } };
  const app = buildApp(x.config, store, adapter as any);
  async function assertion(path: string, method = "GET", body?: object, overrides: object = {}) {
    return new SignJWT({ method, path, bodyHash: createHash("sha256").update(method === "GET" ? "" : JSON.stringify(body)).digest("hex"), ...overrides })
      .setProtectedHeader({ alg: "HS256" }).setSubject(sub).setIssuer("shiptrack").setAudience("hr-email-accounts").setIssuedAt().setExpirationTime("30s")
      .sign(new TextEncoder().encode(x.config.HR_SHIPTRACK_SSO_SECRET));
  }
  try {
    const sessionPath = "/api/hr/v1/auth/session";
    let token = await assertion(sessionPath);
    assert.equal((await app.inject({ url: sessionPath, headers: { authorization: "Bearer " + token } })).statusCode, 403);
    await store.onboarding.mark("hr-owner", "hr@example.test");
    const policy = await store.onboarding.get("hr-owner");
    await store.onboarding.complete("hr-owner", await store.onboarding.begin("hr-owner", policy!.version));
    const response = await app.inject({ url: sessionPath, headers: { authorization: "Bearer " + token } });
    assert.equal(response.statusCode, 200);
    assert.equal(response.json().user.email, "hr@example.test");
    assert.equal(response.headers["set-cookie"], undefined);
    assert.equal(loginCalls, 0);
    // An assertion is bound to its exact route and body, and cannot authorize another route.
    assert.equal((await app.inject({ url: "/api/hr/v1/employees", headers: { authorization: "Bearer " + token } })).statusCode, 403);
    const path = "/api/hr/v1/batches/preview", payload = input();
    token = await assertion(path, "POST", payload);
    const preview = await app.inject({ method: "POST", url: path, headers: { authorization: "Bearer " + token }, payload });
    assert.equal(preview.statusCode, 200);
    assert.equal(preview.json().platformSubject, sub);
    assert.equal((await app.inject({ method: "POST", url: path, headers: { authorization: "Bearer " + token }, payload: { ...payload, domain: "outside.test" } })).statusCode, 403);
    // Revocation after preview/confirmation also blocks the durable worker.
    await x.hr.start(preview.json()._id, "hr-owner");
    authorized = false;
    await finish(x.hr);
    assert.equal(x.calls(), 0);
    assert.equal((await x.hr.batch(preview.json()._id, "hr-owner")).rows[0]!.state, "failed");
    token = await assertion(sessionPath);
    assert.equal((await app.inject({ url: sessionPath, headers: { authorization: "Bearer " + token } })).statusCode, 403);
    const standalone = await app.inject({ method: "POST", url: "/api/hr/v1/auth/login", headers: { origin: x.config.HR_ORIGIN || "https://shiptrack.example.test" }, payload: { email: "hr@example.test", password: "standalone-password" } });
    if (standaloneEnabled) {
      assert.equal(standalone.statusCode, 200);
      assert.equal(loginCalls, 1);
      assert.ok(String(standalone.headers["set-cookie"]).startsWith("hr_sid="));
    } else {
      assert.equal(standalone.statusCode, 403);
      assert.equal(standalone.json().error.code, "HR_STANDALONE_DISABLED");
      assert.equal(standalone.headers["set-cookie"], undefined);
      assert.equal(loginCalls, 0);
      const old = await store.create("hr@example.test", "hr-owner", { access_token: "old-standalone-test", expires_at: Date.now() + 3600000 });
      const headers = { cookie: "hr_sid=" + old.id };
      for (const url of [sessionPath, "/api/hr/v1/employees"]) {
        const blocked = await app.inject({ url, headers });
        assert.equal(blocked.statusCode, 403);
        assert.equal(blocked.json().error.code, "HR_STANDALONE_DISABLED");
      }
      const blocked = await app.inject({ method: "POST", url: path, headers: { ...headers, origin: "https://shiptrack.example.test", "x-csrf-token": old.csrf }, payload });
      assert.equal(blocked.statusCode, 403);
      assert.equal(blocked.json().error.code, "HR_STANDALONE_DISABLED");
      assert.equal((await app.inject({ url: sessionPath, headers: { ...headers, authorization: "Bearer invalid" } })).json().error.code, "HR_FORBIDDEN");
      assert.equal((await app.inject({ url: "/ready" })).statusCode, 200);
    }
    const events = await x.hr.auditLog();
    assert.ok(events.some(e => e.platformSubject === sub && e.actorId === "hr-owner"));
  } finally { await app.close(); await store.close(); await x.close(); }
});

}

test("ShipTrack SSO config rejects ambiguous identities and mappings outside existing HR allowlists", async () => {
  const { validateShiptrackConfig } = await import("../src/hr/shiptrackSso.js");
  const x = await fixture();
  try {
    const config = { ...x.config, HR_SHIPTRACK_SSO_SECRET: "test-email-sso-secret-at-least-32-bytes", HR_SHIPTRACK_API_URL: "https://shiptrack.example.test", HR_SHIPTRACK_ACCOUNT_MAP: JSON.stringify({ "507f1f77bcf86cd799439011": { accountId: "hr-owner", email: "hr@example.test" } }) };
    validateShiptrackConfig(config);
    assert.throws(() => validateShiptrackConfig({ ...config, HR_SHIPTRACK_SSO_SECRET: "short" }));
    assert.throws(() => validateShiptrackConfig({ ...config, HR_SHIPTRACK_API_URL: "https://shiptrack.example.test/api" }));
    assert.throws(() => validateShiptrackConfig({ ...config, HR_ADMIN_ACCOUNT_IDS: "other-owner" }));
    assert.throws(() => validateShiptrackConfig({ ...config, HR_SHIPTRACK_ACCOUNT_MAP: JSON.stringify({ "507f1f77bcf86cd799439011": { accountId: "hr-owner", email: "hr@example.test" }, "507f1f77bcf86cd799439012": { accountId: "hr-owner", email: "hr@example.test" } }) }));
  } finally { await x.close(); }
});
