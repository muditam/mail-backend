import {
  ordinaryEmployee,
  isItManagedEmail,
  basicEmployee,
  unrestrictedPermissions,
  hrSuspensionPermissions,
} from "./resetSafety.js";
import type { Config } from "../config.js";
export class ProvisionError extends Error {
  constructor(
    message: string,
    readonly definitive = false,
  ) {
    super(message);
  }
}
export type Account = {
  id: string;
  name: string;
  domainId: string;
  description?: string;
};
export type DirectoryEmployee = {
  id: string;
  fullName: string;
  email: string;
  domain: string;
  createdAt: string | null;
  canResetPassword: boolean;
  accessPolicy: "standard" | "suspended" | "custom";
};
export type ResetTarget = {
  id: string;
  email: string;
  fullName: string;
  credentialIndex: string;
  credentialId: string;
};
export type AccessTarget = {
  id: string;
  email: string;
  fullName: string;
  permissions: any;
  accessPolicy: "standard" | "suspended" | "custom";
};
export interface Directory {
  accessTarget(id: string, domains: string[]): Promise<AccessTarget>;
  setAccountDisabled(target: AccessTarget, disabled: boolean): Promise<void>;
  resetTarget(id: string, domains: string[]): Promise<ResetTarget>;
  resetPassword(target: ResetTarget, password: string): Promise<void>;
  list(domain: string): Promise<DirectoryEmployee[]>;
  domain(name: string): Promise<string>;
  existing(email: string, domainId: string): Promise<Account | undefined>;
  create(
    email: string,
    fullName: string,
    domainId: string,
    password: string,
  ): Promise<string>;
}
/** Fixed ordinary-user provisioning and narrowly scoped password-secret updates. No general edit/delete API. */
export class HrDirectory implements Directory {
  constructor(
    private config: Config,
    private fetcher: typeof fetch = fetch,
  ) {}
  private async call(method: string, args: object): Promise<any> {
    let response: Response;
    try {
      response = await this.fetcher(
        new URL("/jmap/", this.config.STALWART_URL),
        {
          method: "POST",
          redirect: "error",
          signal: AbortSignal.timeout(15000),
          headers: {
            authorization: `Bearer ${this.config.HR_MANAGEMENT_TOKEN}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            using: ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
            methodCalls: [[method, args, "hr"]],
          }),
        },
      );
    } catch {
      throw new ProvisionError(
        "The mail server response could not be confirmed. IT review is required.",
      );
    }
    if ([401, 403].includes(response.status))
      throw new ProvisionError(
        "Provisioning credential does not have the required permissions.",
        true,
      );
    if (!response.ok)
      throw new ProvisionError(
        "The mail server could not confirm the request.",
      );
    let body: any;
    try {
      body = await response.json();
    } catch {
      throw new ProvisionError("Unreadable mail server response.");
    }
    const matches = body?.methodResponses?.filter(
      (r: any) => Array.isArray(r) && r[2] === "hr",
    );
    if (matches?.length !== 1)
      throw new ProvisionError("Missing or ambiguous mail server response.");
    if (matches[0][0] === "error")
      throw new ProvisionError(
        "Account management request was rejected.",
        true,
      );
    if (matches[0][0] !== method || !matches[0][1])
      throw new ProvisionError("Unexpected mail server response.");
    return matches[0][1];
  }
  private async query(type: string, filter: object = {}) {
    const ids: string[] = [];
    let state: string | undefined;
    for (let position = 0; position < 5000; position += 100) {
      const r = await this.call(`x:${type}/query`, {
        filter,
        position,
        limit: 100,
      });
      if (
        !Array.isArray(r.ids) ||
        r.ids.length > 100 ||
        new Set(r.ids).size !== r.ids.length ||
        r.ids.some(
          (id: any) => typeof id !== "string" || !id || ids.includes(id),
        ) ||
        (r.position !== undefined && r.position !== position)
      )
        throw new ProvisionError("Incomplete directory response.");
      if (
        state !== undefined &&
        r.queryState !== undefined &&
        r.queryState !== state
      )
        throw new ProvisionError("Directory changed. Preview again.");
      state = r.queryState;
      ids.push(...r.ids);
      if (r.ids.length < 100) return ids;
    }
    throw new ProvisionError("Directory query exceeded the supported size.");
  }
  private async get(type: string, ids: string[], properties: string[]) {
    const all: any[] = [];
    for (let n = 0; n < ids.length; n += 100) {
      const batch = ids.slice(n, n + 100),
        r = await this.call(`x:${type}/get`, { ids: batch, properties });
      if (
        !Array.isArray(r.list) ||
        r.notFound?.length ||
        r.list.length !== batch.length ||
        new Set(r.list.map((a: any) => a.id)).size !== batch.length ||
        r.list.some((a: any) => !batch.includes(a.id))
      )
        throw new ProvisionError("Directory records could not be verified.");
      all.push(...r.list);
    }
    return all;
  }
  async domain(name: string) {
    const rows = await this.get("Domain", await this.query("Domain"), [
      "id",
      "name",
    ]);
    const found = rows.filter((r) => r.name?.toLowerCase() === name);
    if (found.length !== 1)
      throw new ProvisionError("The selected domain is not available.");
    return found[0].id as string;
  }
  async existing(email: string, domainId: string) {
    const name = email.split("@")[0];
    const rows = await this.get(
      "Account",
      await this.query("Account", { name, domainId }),
      ["id", "name", "domainId", "description"],
    );
    const found = rows.filter(
      (r) => r.name?.toLowerCase() === name && r.domainId === domainId,
    );
    if (found.length > 1) throw new ProvisionError("Ambiguous account match.");
    return found[0] as Account | undefined;
  }
  async list(domain: string): Promise<DirectoryEmployee[]> {
    const domainId = await this.domain(domain);
    const rows = await this.get(
      "Account",
      await this.query("Account", { domainId }),
      [
        "id",
        "@type",
        "name",
        "domainId",
        "description",
        "createdAt",
        "roles",
        "permissions",
        "memberGroupIds",
      ],
    );
    const employees: DirectoryEmployee[] = [];
    for (const row of rows) {
      // Check scope again: never trust upstream filtering alone, or return raw directory objects.
      if (row.domainId !== domainId || row["@type"] !== "User") continue;
      if (typeof row.name !== "string" || !/^[^@\s<>]+$/.test(row.name))
        throw new ProvisionError("An account address could not be verified.");
      employees.push({
        id: row.id,
        accessPolicy:
          basicEmployee(row) && unrestrictedPermissions(row.permissions)
            ? "standard"
            : basicEmployee(row) && hrSuspensionPermissions(row.permissions)
              ? "suspended"
              : "custom",
        canResetPassword:
          ordinaryEmployee(row) && !isItManagedEmail(row.name + "@" + domain),
        fullName:
          typeof row.description === "string" && row.description.trim()
            ? row.description.trim()
            : row.name,
        email: row.name + "@" + domain,
        domain,
        createdAt:
          typeof row.createdAt === "string" &&
          Number.isFinite(Date.parse(row.createdAt))
            ? row.createdAt
            : null,
      });
    }
    return employees;
  }
  async accessTarget(id: string, domains: string[]): Promise<AccessTarget> {
    const rows = await this.get(
      "Account",
      [id],
      [
        "id",
        "@type",
        "name",
        "domainId",
        "description",
        "roles",
        "permissions",
        "memberGroupIds",
      ],
    );
    const account = rows[0];
    if (!basicEmployee(account))
      throw new ProvisionError(
        "This account is managed by IT. HR cannot change its access.",
        true,
      );
    let domain: string | undefined;
    for (const approved of domains)
      if ((await this.domain(approved)) === account.domainId) {
        domain = approved;
        break;
      }
    if (
      !domain ||
      typeof account.name !== "string" ||
      !/^[^@\s<>]+$/.test(account.name) ||
      isItManagedEmail(account.name + "@" + domain)
    )
      throw new ProvisionError(
        "This account is outside HR account-access management.",
        true,
      );
    return {
      id: account.id,
      email: account.name + "@" + domain,
      fullName: account.description || account.name,
      permissions: account.permissions,
      accessPolicy: unrestrictedPermissions(account.permissions)
        ? "standard"
        : hrSuspensionPermissions(account.permissions)
          ? "suspended"
          : "custom",
    };
  }
  async setAccountDisabled(
    target: AccessTarget,
    disabled: boolean,
  ): Promise<void> {
    if (
      disabled
        ? target.accessPolicy !== "standard"
        : target.accessPolicy !== "suspended"
    )
      throw new ProvisionError(
        "Account permissions changed. Ask IT to review its access.",
        true,
      );
    const patch = disabled
      ? target.permissions["@type"] === "Inherit"
        ? {
            permissions: {
              "@type": "Merge",
              enabledPermissions: {},
              disabledPermissions: { authenticate: true, emailSend: true },
            },
          }
        : {
            "permissions/disabledPermissions/authenticate": true,
            "permissions/disabledPermissions/emailSend": true,
          }
      : {
          "permissions/disabledPermissions/authenticate": null,
          "permissions/disabledPermissions/emailSend": null,
        };
    const result = await this.call("x:Account/set", {
      update: { [target.id]: patch },
    });
    if (result.notUpdated?.[target.id])
      throw new ProvisionError(
        "Stalwart rejected the account access change. Check the management key update permission.",
        true,
      );
    if (
      !result.updated ||
      !Object.prototype.hasOwnProperty.call(result.updated, target.id)
    )
      throw new ProvisionError(
        "The account access change could not be confirmed. IT review is required.",
      );
  }
  async resetTarget(id: string, domains: string[]): Promise<ResetTarget> {
    const rows = await this.get(
      "Account",
      [id],
      [
        "id",
        "@type",
        "name",
        "domainId",
        "description",
        "roles",
        "permissions",
        "memberGroupIds",
        "credentials",
      ],
    );
    const account = rows[0];
    if (!ordinaryEmployee(account))
      throw new ProvisionError(
        "This account is protected. Ask IT to manage its password.",
        true,
      );
    let domain: string | undefined;
    for (const approved of domains)
      if ((await this.domain(approved)) === account.domainId) {
        domain = approved;
        break;
      }
    if (
      !domain ||
      typeof account.name !== "string" ||
      !/^[^@\s<>]+$/.test(account.name)
    )
      throw new ProvisionError(
        "This account is outside the approved employee directory.",
        true,
      );
    if (isItManagedEmail(account.name + "@" + domain))
      throw new ProvisionError(
        "This account is managed by IT. HR password resets are not allowed.",
        true,
      );
    const passwords = Object.entries(account.credentials || {}).filter(
      ([, value]: any) => value?.["@type"] === "Password",
    );
    if (passwords.length !== 1)
      throw new ProvisionError(
        "This account does not have one supported primary password. Ask IT to reset it.",
        true,
      );
    const [index, credential] = passwords[0] as [string, any];
    if (
      !/^(0|[1-9][0-9]*)$/.test(index) ||
      typeof credential.credentialId !== "string" ||
      !credential.credentialId
    )
      throw new ProvisionError(
        "The password credential could not be verified. Ask IT to reset it.",
        true,
      );
    return {
      id: account.id,
      email: account.name + "@" + domain,
      fullName: account.description || account.name,
      credentialIndex: index,
      credentialId: credential.credentialId,
    };
  }
  async resetPassword(target: ResetTarget, password: string): Promise<void> {
    const result = await this.call("x:Account/set", {
      update: {
        [target.id]: {
          ["credentials/" + target.credentialIndex + "/secret"]: password,
        },
      },
    });
    if (result.notUpdated?.[target.id])
      throw new ProvisionError(
        "Stalwart rejected the reset. Check password strength and the management key account-update permission.",
        true,
      );
    if (
      !result.updated ||
      !Object.prototype.hasOwnProperty.call(result.updated, target.id)
    )
      throw new ProvisionError(
        "The password reset response could not be confirmed. Ask IT to verify the account.",
      );
  }
  async create(
    email: string,
    fullName: string,
    domainId: string,
    password: string,
  ) {
    const r = await this.call("x:Account/set", {
      create: {
        employee: {
          "@type": "User",
          name: email.split("@")[0],
          domainId,
          description: fullName,
          credentials: { "0": { "@type": "Password", secret: password } },
          roles: { "@type": "User" },
          permissions: { "@type": "Inherit" },
        },
      },
    });
    if (r.notCreated?.employee)
      throw new ProvisionError(
        r.notCreated.employee.type === "invalidProperties"
          ? "Account rejected. Check the address and temporary password policy."
          : "Account creation was rejected by the mail server.",
        true,
      );
    const id = r.created?.employee?.id;
    if (typeof id !== "string" || !id)
      throw new ProvisionError(
        "Creation was not confirmed. IT must inspect this address before another attempt.",
      );
    return id;
  }
}
