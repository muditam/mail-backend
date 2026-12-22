import { isItManagedEmail } from "./resetSafety.js";
import { createHmac, randomBytes } from "node:crypto";
import { MongoServerError, type Collection, type Db } from "mongodb";
import { z } from "zod";
import type { Config } from "../config.js";
import { AppError } from "../errors.js";
import { Onboarding, type PasswordPolicy } from "../onboarding.js";
import { ProvisionError, type Directory } from "./provider.js";
const schema = z
  .object({
    operationId: z.string().uuid(),
    email: z
      .string()
      .email()
      .max(254)
      .transform((v) => v.toLowerCase()),
    temporaryPassword: z
      .string()
      .min(8)
      .max(128)
      .refine((v) => !!v.trim() && !/[\r\n]/.test(v))
      .optional(),
  })
  .strict();
type Reset = {
  _id: string;
  actorId: string;
  targetId: string;
  email: string;
  fingerprint: string;
  status: "processing" | "succeeded" | "failed" | "attention";
  startedAt: number;
  finishedAt?: number;
  passwordChangeRequired?: boolean;
};
export class PasswordResets {
  private operations: Collection<Reset>;
  private locks: Collection<any>;
  private onboarding: Onboarding;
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
    this.operations = db.collection<Reset>("hr_password_resets");
    this.locks = db.collection("hr_password_reset_locks");
    this.onboarding = new Onboarding(db);
  }
  async init() {
    await this.operations.createIndex({ status: 1, startedAt: 1 });
  }
  private response(row: Reset) {
    return {
      operationId: row._id,
      status: row.status,
      email: row.email,
      ...(row.passwordChangeRequired !== undefined
        ? { passwordChangeRequired: row.passwordChangeRequired }
        : {}),
    };
  }
  async status(operationId: string, actorId: string) {
    await this.expire();
    const row = await this.operations.findOne({ _id: operationId, actorId });
    if (!row) throw new AppError("NOT_FOUND", 404, "Reset request not found.");
    return this.response(row);
  }
  private async expire() {
    await this.operations.updateMany(
      { status: "processing", startedAt: { $lt: Date.now() - 120000 } },
      { $set: { status: "attention", finishedAt: Date.now() } },
    );
  }
  async reset(
    actorId: string,
    targetId: string,
    input: unknown,
    revoke: (id: string) => Promise<void>,
  ): Promise<{
    operationId: string;
    status: Reset["status"];
    email: string;
    temporaryPassword?: string;
    fullName?: string;
    passwordChangeRequired?: boolean;
  }> {
    const parsed = schema.safeParse(input);
    if (!parsed.success)
      throw new AppError(
        "INVALID_REQUEST",
        400,
        "Confirm the exact employee email and use an 8–128 character temporary password.",
      );
    const body = parsed.data,
      approved = (this.config.HR_ADMIN_ACCOUNT_IDS || "")
        .split(",")
        .map((s) => s.trim());
    if (!approved.includes(actorId))
      throw new AppError(
        "HR_FORBIDDEN",
        403,
        "This account is not authorized for HR administration.",
      );
    if (!/^[a-zA-Z0-9_-]{1,255}$/.test(targetId))
      throw new AppError(
        "INVALID_REQUEST",
        400,
        "Invalid employee account ID.",
      );
    if (isItManagedEmail(body.email))
      throw new AppError(
        "RESET_PROTECTED",
        403,
        "This account is managed by IT. HR password resets are not allowed.",
      );
    if (targetId === actorId || approved.includes(targetId))
      throw new AppError(
        "RESET_PROTECTED",
        403,
        "HR and administrator accounts must change passwords through webmail or IT.",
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
    const fingerprint = createHmac(
      "sha256",
      Buffer.from(this.config.SESSION_ENCRYPTION_KEY, "base64"),
    )
      .update(
        JSON.stringify([
          actorId,
          targetId,
          body.email,
          body.temporaryPassword ?? null,
        ]),
      )
      .digest("hex");
    const previous = await this.operations.findOne({ _id: body.operationId });
    if (previous) {
      if (
        previous.actorId !== actorId ||
        previous.targetId !== targetId ||
        previous.fingerprint !== fingerprint
      )
        throw new AppError(
          "RESET_CONFLICT",
          409,
          "This reset request does not match the earlier confirmation.",
        );
      return this.status(body.operationId, actorId);
    }
    // Resolve the real target on the server; a browser cannot substitute another account ID or privilege level.
    let target;
    try {
      target = await this.directory.resetTarget(targetId, domains);
    } catch (e) {
      if (e instanceof ProvisionError && e.definitive)
        throw new AppError("RESET_PROTECTED", 403, e.message);
      throw new AppError(
        "DIRECTORY_UNAVAILABLE",
        503,
        "Could not verify this employee. No password was changed.",
      );
    }
    if (isItManagedEmail(target.email))
      throw new AppError(
        "RESET_PROTECTED",
        403,
        "This account is managed by IT. HR password resets are not allowed.",
      );
    if (target.email.toLowerCase() !== body.email)
      throw new AppError(
        "RESET_CONFLICT",
        409,
        "The employee email changed. Refresh the directory before resetting.",
      );
    const row: Reset = {
      _id: body.operationId,
      actorId,
      targetId,
      email: target.email,
      fingerprint,
      status: "processing",
      startedAt: Date.now(),
    };
    try {
      await this.operations.insertOne(row);
    } catch (e) {
      if (e instanceof MongoServerError && e.code === 11000)
        return this.reset(actorId, targetId, input, revoke);
      throw e;
    }
    let locked = false,
      policyReserved = false,
      dispatched = false,
      oldPolicy: PasswordPolicy | null = null;
    try {
      try {
        await this.locks.insertOne({
          _id: targetId,
          operationId: row._id,
          startedAt: row.startedAt,
        });
        locked = true;
      } catch (e) {
        if (e instanceof MongoServerError && e.code === 11000)
          throw new AppError(
            "RESET_BUSY",
            409,
            "Another reset is in progress or needs IT review. Do not submit another reset.",
          );
        throw e;
      }
      const password =
        body.temporaryPassword ||
        "M!" + randomBytes(18).toString("base64url") + "9a";
      await this.audit(
        actorId,
        "password_reset_started",
        undefined,
        target.email,
      );
      oldPolicy = await this.onboarding.reserveAdminReset(
        targetId,
        target.email,
        row._id,
      );
      policyReserved = true;
      row.passwordChangeRequired = oldPolicy?.state !== "complete";
      await this.operations.updateOne(
        { _id: row._id, status: "processing" },
        { $set: { passwordChangeRequired: row.passwordChangeRequired } },
      );
      await revoke(targetId);
      // Recheck identity and credential position immediately before the one allowed remote update.
      const fresh = await this.directory.resetTarget(targetId, domains);
      if (isItManagedEmail(fresh.email))
        throw new AppError(
          "RESET_PROTECTED",
          403,
          "This account is managed by IT. HR password resets are not allowed.",
        );
      if (
        fresh.email !== target.email ||
        fresh.credentialIndex !== target.credentialIndex ||
        fresh.credentialId !== target.credentialId
      )
        throw new AppError(
          "RESET_CONFLICT",
          409,
          "The employee credential changed. Refresh and start a new reset.",
        );
      dispatched = true;
      await this.directory.resetPassword(fresh, password);
      await this.db
        .collection("hr_provisioning_rows")
        .updateMany(
          { accountId: targetId },
          { $unset: { credential: "", credentialExpiresAt: "" } },
        );
      await this.onboarding.finishAdminReset(targetId, row._id, oldPolicy);
      await revoke(targetId);
      await this.audit(
        actorId,
        "password_reset_succeeded",
        undefined,
        target.email,
      );
      const result = await this.operations.updateOne(
        { _id: row._id, status: "processing" },
        { $set: { status: "succeeded", finishedAt: Date.now() } },
      );
      if (result.modifiedCount !== 1) throw new Error("Reset outcome changed");
      await this.locks.deleteOne({ _id: targetId, operationId: row._id });
      return {
        ...this.response({ ...row, status: "succeeded" }),
        temporaryPassword: password,
        fullName: target.fullName,
      };
    } catch (e) {
      const certain =
        !dispatched || (e instanceof ProvisionError && e.definitive);
      if (certain && policyReserved)
        await this.onboarding.restoreAdminReset(targetId, row._id, oldPolicy);
      if (!certain && policyReserved)
        await this.onboarding
          .finishAdminReset(targetId, row._id, oldPolicy)
          .catch(() => {});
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
        certain ? "password_reset_failed" : "password_reset_attention",
        undefined,
        target.email,
      );
      if (certain && locked)
        await this.locks.deleteOne({ _id: targetId, operationId: row._id });
      if (e instanceof AppError && certain) throw e;
      throw new AppError(
        certain ? "RESET_REJECTED" : "RESET_UNCONFIRMED",
        certain ? 400 : 503,
        certain
          ? "The reset was rejected. The existing password remains unchanged; the employee may need to sign in again. Check password strength and the management key update permission."
          : "The password reset could not be confirmed. Do not retry it. Ask IT to verify the account and reset record.",
      );
    }
  }
}
