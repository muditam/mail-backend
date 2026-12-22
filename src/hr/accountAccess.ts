import { isDeepStrictEqual } from "node:util";
import { type Db, type Collection, MongoServerError } from "mongodb";
import { z } from "zod";
import type { Config } from "../config.js";
import { AppError } from "../errors.js";
import {
  ProvisionError,
  type Directory,
  type DirectoryEmployee,
  type AccessTarget,
} from "./provider.js";
import { isItManagedEmail } from "./resetSafety.js";
const schema = z
  .object({
    operationId: z.string().uuid(),
    email: z
      .string()
      .email()
      .max(254)
      .transform((v) => v.toLowerCase()),
    disabled: z.boolean(),
  })
  .strict();
type Operation = {
  _id: string;
  actorId: string;
  targetId: string;
  email: string;
  disabled: boolean;
  status: "processing" | "succeeded" | "failed" | "attention";
  startedAt: number;
  finishedAt?: number;
};
type Suspension = {
  _id: string;
  email: string;
  status: "disabled" | "enabled" | "processing" | "attention";
  operationId: string;
  previousPermissions: any;
  disabledPermissions: any;
  updatedAt: number;
};
export type AccessState =
  "enabled" | "disabled" | "managed" | "changing" | "review";
export class AccountAccess {
  private operations: Collection<Operation>;
  private suspensions: Collection<Suspension>;
  private locks: Collection<any>;
  constructor(
    private db: Db,
    private config: Config,
    private directory: Directory,
    private audit: (
      actor: string,
      action: string,
      batch?: string,
      email?: string,
    ) => Promise<void>,
  ) {
    this.operations = db.collection<Operation>("hr_account_access_operations");
    this.suspensions = db.collection<Suspension>("hr_account_suspensions");
    this.locks = db.collection("hr_password_reset_locks");
  }
  async init() {
    await this.operations.createIndex({ status: 1, startedAt: 1 });
  }
  private protected(id: string, email: string, actorId: string) {
    return (
      id === actorId ||
      (this.config.HR_ADMIN_ACCOUNT_IDS || "")
        .split(",")
        .map((s) => s.trim())
        .includes(id) ||
      isItManagedEmail(email)
    );
  }
  async decorate(employees: DirectoryEmployee[], actorId: string) {
    const ids = employees.map((e) => e.id);
    const [records, locks] = await Promise.all([
      this.suspensions.find({ _id: { $in: ids } }).toArray(),
      this.locks.find({ _id: { $in: ids } }).toArray(),
    ]);
    const recordMap = new Map(records.map((r) => [r._id, r])),
      lockMap = new Map(locks.map((r) => [r._id, r]));
    return employees.map((employee) => {
      let accessState: AccessState = "managed",
        canToggleAccount = false;
      const record = recordMap.get(employee.id),
        lock = lockMap.get(employee.id),
        protectedAccount = this.protected(employee.id, employee.email, actorId);
      if (!protectedAccount) {
        if (lock)
          accessState =
            lock.startedAt > Date.now() - 120000 ? "changing" : "review";
        else if (
          record?.status === "attention" ||
          record?.status === "processing"
        )
          accessState = "review";
        else if (record?.status === "disabled") {
          if (
            employee.accessPolicy === "suspended" &&
            record.email === employee.email
          ) {
            accessState = "disabled";
            canToggleAccount = true;
          } else accessState = "review";
        } else if (employee.accessPolicy === "standard") {
          accessState = "enabled";
          canToggleAccount = true;
        }
      }
      return {
        ...employee,
        accessState,
        canToggleAccount,
        canResetPassword:
          employee.canResetPassword && accessState === "enabled",
      };
    });
  }
  private result(row: Operation) {
    return {
      operationId: row._id,
      status: row.status,
      email: row.email,
      disabled: row.disabled,
    };
  }
  async status(id: string, actorId: string) {
    await this.operations.updateMany(
      { status: "processing", startedAt: { $lt: Date.now() - 120000 } },
      { $set: { status: "attention", finishedAt: Date.now() } },
    );
    const row = await this.operations.findOne({ _id: id, actorId });
    if (!row)
      throw new AppError("NOT_FOUND", 404, "Account access request not found.");
    return this.result(row);
  }
  async change(
    actorId: string,
    targetId: string,
    input: unknown,
    revoke: (id: string) => Promise<void>,
  ): Promise<ReturnType<AccountAccess["result"]>> {
    const parsed = schema.safeParse(input);
    if (!parsed.success || !/^[a-zA-Z0-9_-]{1,255}$/.test(targetId))
      throw new AppError(
        "INVALID_REQUEST",
        400,
        "Confirm the exact employee email and account access action.",
      );
    const body = parsed.data;
    const allowed = (this.config.HR_ADMIN_ACCOUNT_IDS || "")
      .split(",")
      .map((s) => s.trim());
    if (!allowed.includes(actorId))
      throw new AppError(
        "HR_FORBIDDEN",
        403,
        "This account is not authorized for HR administration.",
      );
    if (this.protected(targetId, body.email, actorId))
      throw new AppError(
        "ACCESS_PROTECTED",
        403,
        "This account is managed by IT. HR cannot disable or re-enable it.",
      );
    const domains = (this.config.HR_ALLOWED_DOMAINS || "")
      .split(",")
      .map((s) => s.trim());
    if (!domains.includes(body.email.split("@")[1]!))
      throw new AppError(
        "DOMAIN_FORBIDDEN",
        403,
        "This employee is outside the approved domains.",
      );
    const old = await this.operations.findOne({ _id: body.operationId });
    if (old) {
      if (
        old.actorId !== actorId ||
        old.targetId !== targetId ||
        old.email !== body.email ||
        old.disabled !== body.disabled
      )
        throw new AppError(
          "ACCESS_CONFLICT",
          409,
          "This action differs from the earlier confirmation.",
        );
      return this.status(body.operationId, actorId);
    }
    let target: AccessTarget;
    try {
      target = await this.directory.accessTarget(targetId, domains);
    } catch (e) {
      if (e instanceof ProvisionError && e.definitive)
        throw new AppError("ACCESS_PROTECTED", 403, e.message);
      throw new AppError(
        "DIRECTORY_UNAVAILABLE",
        503,
        "Could not verify this employee. No account access was changed.",
      );
    }
    if (this.protected(target.id, target.email, actorId))
      throw new AppError(
        "ACCESS_PROTECTED",
        403,
        "This account is managed by IT.",
      );
    if (target.email.toLowerCase() !== body.email)
      throw new AppError(
        "ACCESS_CONFLICT",
        409,
        "The employee email changed. Refresh the directory.",
      );
    const previous = await this.suspensions.findOne({ _id: targetId });
    if (
      body.disabled
        ? target.accessPolicy !== "standard" ||
          previous?.status === "disabled" ||
          previous?.status === "attention" ||
          previous?.status === "processing"
        : !previous ||
          previous.status !== "disabled" ||
          target.accessPolicy !== "suspended" ||
          previous.email !== target.email ||
          !isDeepStrictEqual(previous.disabledPermissions, target.permissions)
    )
      throw new AppError(
        "ACCESS_CONFLICT",
        409,
        "Account permissions or access changed outside this action. Refresh the directory or ask IT to review.",
      );
    const row: Operation = {
      _id: body.operationId,
      actorId,
      targetId,
      email: body.email,
      disabled: body.disabled,
      status: "processing",
      startedAt: Date.now(),
    };
    try {
      await this.operations.insertOne(row);
    } catch (e) {
      if (e instanceof MongoServerError && e.code === 11000)
        return this.change(actorId, targetId, input, revoke);
      throw e;
    }
    let locked = false,
      staged = false,
      dispatched = false;
    try {
      try {
        await this.locks.insertOne({
          _id: targetId,
          operationId: row._id,
          startedAt: row.startedAt,
          type: "account-access",
        });
        locked = true;
      } catch (e) {
        if (e instanceof MongoServerError && e.code === 11000)
          throw new AppError(
            "ACCESS_BUSY",
            409,
            "Another account change is in progress or needs IT review.",
          );
        throw e;
      }
      await this.audit(
        actorId,
        body.disabled ? "account_disable_started" : "account_enable_started",
        undefined,
        target.email,
      );
      const latest = await this.suspensions.findOne({ _id: targetId });
      if (
        latest?.operationId !== previous?.operationId ||
        latest?.status !== previous?.status
      )
        throw new AppError(
          "ACCESS_CONFLICT",
          409,
          "Account access changed while this dialog was open. Refresh before continuing.",
        );
      const fresh = await this.directory.accessTarget(targetId, domains);
      if (
        this.protected(fresh.id, fresh.email, actorId) ||
        fresh.email !== target.email ||
        !isDeepStrictEqual(fresh.permissions, target.permissions)
      )
        throw new AppError(
          "ACCESS_CONFLICT",
          409,
          "The account changed. Refresh the directory before changing access.",
        );
      const disabledPermissions = {
        "@type": "Merge",
        enabledPermissions: {},
        disabledPermissions: { authenticate: true, emailSend: true },
      };
      await this.suspensions.replaceOne(
        { _id: targetId },
        {
          email: target.email,
          status: "processing",
          operationId: row._id,
          previousPermissions: body.disabled
            ? target.permissions
            : previous!.previousPermissions,
          disabledPermissions: body.disabled
            ? disabledPermissions
            : previous!.disabledPermissions,
          updatedAt: Date.now(),
        },
        { upsert: true },
      );
      staged = true;
      dispatched = true;
      await this.directory.setAccountDisabled(fresh, body.disabled);
      // Verify the result before reporting success; never grant access from MongoDB state alone.
      const verified = await this.directory.accessTarget(targetId, domains);
      if (
        this.protected(verified.id, verified.email, actorId) ||
        verified.email !== target.email ||
        verified.accessPolicy !== (body.disabled ? "suspended" : "standard")
      )
        throw new Error("Account access verification failed");
      await revoke(targetId);
      await this.suspensions.updateOne(
        { _id: targetId, operationId: row._id },
        {
          $set: {
            status: body.disabled ? "disabled" : "enabled",
            updatedAt: Date.now(),
            ...(body.disabled
              ? { disabledPermissions: verified.permissions }
              : {}),
          },
        },
      );
      await this.audit(
        actorId,
        body.disabled ? "account_disabled" : "account_reenabled",
        undefined,
        target.email,
      );
      await this.operations.updateOne(
        { _id: row._id, status: "processing" },
        { $set: { status: "succeeded", finishedAt: Date.now() } },
      );
      await this.locks.deleteOne({ _id: targetId, operationId: row._id });
      return this.result({ ...row, status: "succeeded" });
    } catch (e) {
      const certain =
        !dispatched || (e instanceof ProvisionError && e.definitive);
      if (staged) {
        if (certain) {
          if (previous)
            await this.suspensions.replaceOne(
              { _id: targetId, operationId: row._id },
              previous,
            );
          else
            await this.suspensions.deleteOne({
              _id: targetId,
              operationId: row._id,
            });
        } else
          await this.suspensions.updateOne(
            { _id: targetId, operationId: row._id },
            { $set: { status: "attention", updatedAt: Date.now() } },
          );
      }
      // Even an uncertain disable must invalidate the employee's local webmail sessions.
      if (!certain) await revoke(targetId).catch(() => {});
      await this.operations.updateOne(
        { _id: row._id },
        {
          $set: {
            status: certain ? "failed" : "attention",
            finishedAt: Date.now(),
          },
        },
      );
      await this.audit(
        actorId,
        certain ? "account_access_failed" : "account_access_attention",
        undefined,
        target.email,
      );
      if (certain && locked)
        await this.locks.deleteOne({ _id: targetId, operationId: row._id });
      if (certain && e instanceof AppError) throw e;
      throw new AppError(
        certain ? "ACCESS_REJECTED" : "ACCESS_UNCONFIRMED",
        certain ? 400 : 503,
        certain
          ? "Stalwart rejected the account access change. Check the management key update permission."
          : "The account access change could not be confirmed. Do not repeat it. Ask IT to verify the account and operation.",
      );
    }
  }
}
