/** Resetting a privileged mailbox would turn HR access into administrator access. */
export function ordinaryEmployee(account: any): boolean {
  return basicEmployee(account) && unrestrictedPermissions(account.permissions);
}

// These mailboxes are managed by IT, even if their Stalwart role is an ordinary User.
const itManagedEmails = new Set([
  "abhishek@muditam.in",
  "devesh@muditam.in",
  "vaibhav@muditam.in",
]);
export function isItManagedEmail(email: string): boolean {
  return itManagedEmails.has(email.trim().toLowerCase());
}

export function basicEmployee(account: any): boolean {
  return (
    account?.["@type"] === "User" &&
    account.roles?.["@type"] === "User" &&
    account.memberGroupIds &&
    Object.keys(account.memberGroupIds).length === 0
  );
}
export function unrestrictedPermissions(permissions: any): boolean {
  return (
    permissions?.["@type"] === "Inherit" ||
    (permissions?.["@type"] === "Merge" &&
      Object.keys(permissions.enabledPermissions || {}).length === 0 &&
      Object.keys(permissions.disabledPermissions || {}).length === 0)
  );
}
export function hrSuspensionPermissions(permissions: any): boolean {
  const denied = permissions?.disabledPermissions;
  return (
    permissions?.["@type"] === "Merge" &&
    Object.keys(permissions.enabledPermissions || {}).length === 0 &&
    denied?.authenticate === true &&
    denied?.emailSend === true &&
    Object.keys(denied).length === 2
  );
}
