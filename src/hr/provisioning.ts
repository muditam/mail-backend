import { authorizeShiptrack, shiptrackAccounts } from "./shiptrackSso.js";
import { AccountAccess } from "./accountAccess.js";
import { PasswordResets } from "./passwordResets.js";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  randomUUID,
} from "node:crypto";
import { type Db, type Collection, MongoServerError } from "mongodb";
import { z } from "zod";
import type { Config } from "../config.js";
import { AppError } from "../errors.js";
import { Onboarding } from "../onboarding.js";
import { HrDirectory, ProvisionError, type Directory } from "./provider.js";

export const employeeSchema = z
  .object({
    fullName: z
      .string()
      .trim()
      .min(1)
      .max(120)
      .refine((s) => !/[\x00-\x1f]/.test(s)),
    department: z.string().trim().max(80).default(""),
    localPart: z
      .string()
      .trim()
      .toLowerCase()
      .regex(/^[a-z]+(?:\.[a-z]+)*$/)
      .max(64)
      .optional(),
    firstNameOnly: z.boolean().default(false),
  })
  .strict();
export const batchSchema = z
  .object({
    domain: z.string(),
    employees: z.array(employeeSchema).min(1).max(100),
    temporaryPassword: z
      .string()
      .min(8)
      .max(128)
      .refine((s) => !/[\r\n]/.test(s) && !!s.trim())
      .optional(),
  })
  .strict();
export type Employee = z.infer<typeof employeeSchema>;
type State =
  | "ready"
  | "blocked"
  | "existing"
  | "pending"
  | "dispatching"
  | "created"
  | "failed"
  | "attention"
  | "conflict";
type Row = {
  _id: string;
  batchId: string;
  actorId: string;
  platformSubject?: string;
  fullName: string;
  department: string;
  email: string;
  domainId: string;
  state: State;
  reason: string;
  accountId?: string;
  startedAt?: number;
  finishedAt?: number;
  credential?: string;
  credentialExpiresAt?: Date;
};
type Batch = {
  _id: string;
  actorId: string;
  platformSubject?: string;
  actorEmail: string;
  domain: string;
  createdAt: number;
  expiresAt: number;
  status: "preview" | "queued" | "finished";
  count: number;
};
export function employeeAddress(row: Employee, domain: string) {
  const parts = row.fullName.trim().split(/\s+/);
  const local =
    row.localPart ||
    (parts.length === 1
      ? row.firstNameOnly
        ? parts[0]!
        : ""
      : parts[0]! + "." + parts.at(-1)
    ).toLowerCase();
  if (!local || !/^[a-z]+(?:\.[a-z]+)*$/.test(local) || local.length > 64)
    return {
      email: "",
      reason:
        "Provide an email username, or approve a first-name-only address.",
    };
  return { email: local + "@" + domain, reason: "" };
}
export class HrProvisioning {
  private rows: Collection<Row>;
  private batches: Collection<Batch>;
  private auditRows: Collection<any>;
  private reservations: Collection<any>;
  private limits: Collection<any>;
  private onboarding: Onboarding;
  readonly directory: Directory;
  readonly passwordResets: PasswordResets;
  readonly accountAccess: AccountAccess;
  constructor(
    private db: Db,
    private config: Config,
    directory?: Directory,
  ) {
    this.rows = db.collection<Row>("hr_provisioning_rows");
    this.batches = db.collection<Batch>("hr_provisioning_batches");
    this.auditRows = db.collection("hr_audit");
    this.reservations = db.collection("hr_address_reservations");
    this.limits = db.collection("hr_limits");
    this.onboarding = new Onboarding(db);
    this.directory = directory || new HrDirectory(config);
    this.accountAccess = new AccountAccess(
      db,
      config,
      this.directory,
      this.audit.bind(this),
    );
    this.passwordResets = new PasswordResets(
      db,
      config,
      this.directory,
      this.audit.bind(this),
    );
  }
  async init() {
    await this.passwordResets.init();
    await this.accountAccess.init();
    await Promise.all([
      this.rows.createIndex({ batchId: 1 }),
      this.rows.createIndex({ state: 1, startedAt: 1 }),
      this.batches.createIndex({ actorId: 1, createdAt: -1 }),
      this.limits.createIndex({ expireAt: 1 }, { expireAfterSeconds: 0 }),
      this.auditRows.createIndex({ time: -1 }),
    ]);
  }
  async audit(
    actorId: string,
    action: string,
    batchId?: string,
    email?: string,
    platformSubject?: string,
  ) {
    await this.auditRows.insertOne({
      actorId,
      ...(platformSubject ? { platformSubject } : {}),
      action,
      batchId,
      email,
      time: new Date().toISOString(),
    });
  }
  async limit(key: string, max: number, period: number): Promise<void> {
    const slot = Math.floor(Date.now() / period);
    const _id = createHash("sha256")
      .update(key + ":" + slot)
      .digest("hex");
    let row;
    try {
      row = await this.limits.findOneAndUpdate(
        { _id },
        {
          $inc: { count: 1 },
          $setOnInsert: { expireAt: new Date((slot + 2) * period) },
        },
        { upsert: true, returnDocument: "after" },
      );
    } catch (e) {
      if (e instanceof MongoServerError && e.code === 11000)
        return this.limit(key, max, period);
      throw e;
    }
    if ((row?.count || 0) > max)
      throw new AppError(
        "RATE_LIMITED",
        429,
        "Too many requests. Please try again later.",
      );
  }
  private seal(password: string) {
    const iv = randomBytes(12),
      c = createCipheriv(
        "aes-256-gcm",
        Buffer.from(this.config.SESSION_ENCRYPTION_KEY, "base64"),
        iv,
      );
    c.setAAD(Buffer.from("hr-temporary-password:v1"));
    const data = Buffer.concat([c.update(password), c.final()]);
    return Buffer.concat([iv, c.getAuthTag(), data]).toString("base64");
  }
  private open(value: string) {
    const b = Buffer.from(value, "base64"),
      c = createDecipheriv(
        "aes-256-gcm",
        Buffer.from(this.config.SESSION_ENCRYPTION_KEY, "base64"),
        b.subarray(0, 12),
      );
    c.setAAD(Buffer.from("hr-temporary-password:v1"));
    c.setAuthTag(b.subarray(12, 28));
    return Buffer.concat([c.update(b.subarray(28)), c.final()]).toString();
  }
  domains() {
    return (this.config.HR_ALLOWED_DOMAINS || "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
  }
  async preview(actorId: string, actorEmail: string, input: unknown, platformSubject?: string) {
    const parsed = batchSchema.safeParse(input);
    if (!parsed.success)
      throw new AppError(
        "INVALID_REQUEST",
        400,
        "Check names, email usernames and password length (8–128 characters).",
      );
    const b = parsed.data;
    if (!this.domains().includes(b.domain))
      throw new AppError(
        "DOMAIN_FORBIDDEN",
        403,
        "This domain is not approved for HR provisioning.",
      );
    const domainId = await this.directory.domain(b.domain),
      batchId = randomUUID(),
      seen = new Set<string>();
    const rows: Row[] = [];
    for (const employee of b.employees) {
      const { email, reason } = employeeAddress(employee, b.domain);
      let state: State = reason ? "blocked" : "ready",
        issue = reason;
      if (email && seen.has(email)) {
        state = "blocked";
        issue = "Duplicate address in this batch.";
        for (const old of rows.filter((r) => r.email === email)) {
          old.state = "blocked";
          old.reason = issue;
        }
      }
      seen.add(email);
      if (
        state === "ready" &&
        (await this.directory.existing(email, domainId))
      ) {
        state = "existing";
        issue = "Already exists. Password and profile will stay unchanged.";
      }
      rows.push({
        _id: randomUUID(),
        batchId,
        actorId,
        ...(platformSubject ? { platformSubject } : {}),
        fullName: employee.fullName,
        department: employee.department,
        email,
        domainId,
        state,
        reason: issue,
        ...(state === "ready"
          ? {
              credential: this.seal(
                b.temporaryPassword ||
                  "M!" + randomBytes(18).toString("base64url") + "9a",
              ),
              credentialExpiresAt: new Date(Date.now() + 86400000),
            }
          : {}),
      });
    }
    // Make audit persistence a prerequisite to accepting the plan.
    await this.audit(actorId, "preview_created", batchId);
    await this.rows.insertMany(rows);
    await this.batches.insertOne({
      _id: batchId,
      actorId,
      actorEmail,
      ...(platformSubject ? { platformSubject } : {}),
      domain: b.domain,
      createdAt: Date.now(),
      expiresAt: Date.now() + 86400000,
      status: "preview",
      count: rows.length,
    });
    return this.batch(batchId, actorId);
  }
  async batch(id: string, actorId: string) {
    const batch = await this.batches.findOne({ _id: id, actorId });
    if (!batch) throw new AppError("NOT_FOUND", 404, "Batch not found.");
    const rows = await this.rows
      .find(
        { batchId: id },
        { projection: { credential: 0, domainId: 0, credentialExpiresAt: 0 } },
      )
      .toArray();
    return { ...batch, rows };
  }
  async history(actorId: string) {
    return this.batches
      .find({ actorId }, { projection: { actorEmail: 0 } })
      .sort({ createdAt: -1 })
      .limit(50)
      .toArray();
  }
  async auditLog() {
    return this.auditRows
      .find({}, { projection: { _id: 0 } })
      .sort({ time: -1 })
      .limit(200)
      .toArray();
  }
  async start(id: string, actorId: string) {
    const batch = await this.batch(id, actorId);
    if (batch.status !== "preview") return batch;
    if (batch.expiresAt <= Date.now())
      throw new AppError(
        "PLAN_EXPIRED",
        409,
        "Preview expired. Create a new preview.",
      );
    if (batch.rows.some((r) => r.state === "blocked"))
      throw new AppError(
        "PLAN_BLOCKED",
        409,
        "Correct blocked rows and create a new preview.",
      );
    if (!batch.rows.some((r) => r.state === "ready"))
      throw new AppError("PLAN_EMPTY", 409, "No new accounts to create.");
    await this.audit(actorId, "creation_confirmed", id);
    const result = await this.batches.updateOne(
      { _id: id, actorId, status: "preview" },
      { $set: { status: "queued" } },
    );
    if (result.modifiedCount)
      await this.rows.updateMany(
        { batchId: id, state: "ready" },
        { $set: { state: "pending" } },
      );
    return this.batch(id, actorId);
  }
  async credentials(id: string, actorId: string) {
    const batch = await this.batch(id, actorId);
    if (batch.status !== "finished")
      throw new AppError("BATCH_BUSY", 409, "Wait for the batch to finish.");
    await this.audit(actorId, "credentials_revealed", id);
    const result = [];
    for (const r of batch.rows.filter((r) => r.state === "created")) {
      const row = await this.rows.findOneAndUpdate(
        {
          _id: r._id,
          actorId,
          state: "created",
          credential: { $exists: true },
          credentialExpiresAt: { $gt: new Date() },
        },
        { $unset: { credential: "", credentialExpiresAt: "" } },
        { returnDocument: "before" },
      );
      if (row?.credential)
        result.push({
          email: row.email,
          fullName: row.fullName,
          temporaryPassword: this.open(row.credential),
        });
    }
    return result;
  }
  async tick() {
    const now = Date.now();
    await this.rows.updateMany(
      { state: "dispatching", startedAt: { $lt: now - 120000 } },
      {
        $set: {
          state: "attention",
          reason:
            "Creation was interrupted. IT must reconcile the account before another attempt.",
        },
      },
    );
    await this.rows.updateMany(
      { credentialExpiresAt: { $lte: new Date() } },
      { $unset: { credential: "", credentialExpiresAt: "" } },
    );
    // Repair a crash between the batch transition and pending-row activation.
    const queued = await this.batches
      .find({ status: "queued" })
      .limit(50)
      .toArray();
    for (const b of queued)
      await this.rows.updateMany(
        { batchId: b._id, state: "ready" },
        { $set: { state: "pending" } },
      );
    if (!queued.length) return false;
    const row = await this.rows.findOneAndUpdate(
      { batchId: { $in: queued.map((b) => b._id) }, state: "pending" },
      { $set: { state: "dispatching", startedAt: now } },
      { returnDocument: "after" },
    );
    if (row) {
      try {
        if (
          !(this.config.HR_ADMIN_ACCOUNT_IDS || "")
            .split(",")
            .map((s) => s.trim())
            .includes(row.actorId)
        ) {
          await this.finish(
            row,
            "failed",
            "HR access was revoked before creation.",
          );
          return true;
        }
        if (row.platformSubject && (shiptrackAccounts(this.config)[row.platformSubject]?.accountId !== row.actorId || !(await authorizeShiptrack(this.config, row.platformSubject)))) {
          await this.finish(row, "failed", "Platform email-management access could not be verified before creation. Preview again after access is restored.");
          return true;
        }
        // Reservation is never automatically cleared after an uncertain create.
        try {
          await this.reservations.insertOne({
            _id: row.email,
            batchId: row.batchId,
            rowId: row._id,
            at: now,
          });
        } catch (e) {
          if (e instanceof MongoServerError && e.code === 11000) {
            await this.finish(
              row,
              "conflict",
              "This address is reserved by another creation. Ask IT to inspect its result.",
            );
            return true;
          }
          throw e;
        }
        if (await this.directory.existing(row.email, row.domainId)) {
          await this.finish(
            row,
            "existing",
            "Already exists. Password and profile unchanged.",
          );
          return true;
        }
        if (
          !row.credential ||
          !row.credentialExpiresAt ||
          row.credentialExpiresAt.getTime() <= now
        ) {
          await this.finish(
            row,
            "failed",
            "Temporary credential expired. Create a fresh preview.",
          );
          return true;
        }
        await this.audit(
          row.actorId,
          "account_creation_started",
          row.batchId,
          row.email,
        );
        const accountId = await this.directory.create(
          row.email,
          row.fullName,
          row.domainId,
          this.open(row.credential),
        );
        const verified = await this.directory.existing(row.email, row.domainId);
        if (
          !verified ||
          verified.id !== accountId ||
          verified.description !== row.fullName
        )
          throw new ProvisionError(
            "Account creation could not be verified. IT review is required.",
          );
        await this.onboarding.enrollIfNew(accountId, row.email);
        await this.audit(
          row.actorId,
          "account_created",
          row.batchId,
          row.email,
        );
        await this.rows.updateOne(
          { _id: row._id, state: "dispatching" },
          {
            $set: {
              state: "created",
              accountId,
              finishedAt: Date.now(),
              reason:
                "Account verified. Password setup required at first webmail login.",
            },
          },
        );
      } catch (e) {
        await this.finish(
          row,
          e instanceof ProvisionError && e.definitive ? "failed" : "attention",
          e instanceof ProvisionError
            ? e.message
            : "Creation could not be confirmed. IT review is required.",
        );
      }
    }
    for (const b of queued) {
      if (
        !(await this.rows.countDocuments({
          batchId: b._id,
          state: { $in: ["ready", "pending", "dispatching"] },
        }))
      )
        await this.batches.updateOne(
          { _id: b._id, status: "queued" },
          { $set: { status: "finished" } },
        );
    }
    return !!row;
  }
  private async finish(row: Row, state: State, reason: string) {
    await this.rows.updateOne(
      { _id: row._id, state: "dispatching" },
      {
        $set: { state, reason, finishedAt: Date.now() },
        $unset: { credential: "", credentialExpiresAt: "" },
      },
    );
    await this.audit(row.actorId, "account_" + state, row.batchId, row.email);
  }
}
