# Support access

You decide whether to create the **Invardia Support app** in your tenant. PIM Manager runs, updates and protects itself
without it.

## The support team

Every request -- a portal ticket, a mail to support@invardia.com, the in-product assistant, or an automatic event
(a failed run, a guard trip, an install failure) -- becomes a numbered ticket (SUP-yyyy-nnnnn) and is handled at three
levels:

| Level | Who | What it does |
|---|---|---|
| 1 | Support agent (24x7) | Reads every event within minutes and **qualifies it before routing**: is it valid; a feature, a defect, a question or a customer-side setting; its priority (P1-P4); a bigger design; a hotfix. Answers how-to and customer-side questions from the published documentation. |
| 2 | Product engineering (PIM Manager) | Reproduces and fixes a defect, tests it, monitors it and reports back. |
| 3 | Support manager | Bigger design changes, security defects, every reply on a P1, and the approval of a release to customers. |

- **Release rule:** a fix runs at Invardia first. A person at Invardia approves it before it reaches customers; an AI
  agent never does.
- **Every message is checked** before it reaches you, and shows the level and role that wrote it.
- You follow the ticket in the portal and by mail: Received, Acknowledged, Escalated, Fix in progress, Fix ready,
  Resolved.

## When you want help

1. Run Invardia's setup script for the Support app (published at https://invardia.com/support/) and choose a level.
2. Give it access to this installation with `Grant-PimSupportAccess.ps1`. The app gets its own read-only user in the PIM
   database. PIM Manager never makes the Support app a member of the database admin group, also not during an install that you let the Support app run.
3. Invardia works on your case. When it is done, switch the app off or remove it.

## Levels

| Level | What it allows |
|---|---|
| Installation documentation | Start the one installation documentation job and read the PDF it writes (the installation's configuration, without people, user names or secrets). The PDF is deleted after 24 hours. |
| Troubleshoot | Read-only Graph and Azure on the scopes you name; read the PIM database |
| Setup | Install and repair on your behalf. Tier-0 equivalent: grant it for an install or repair, then lower it |

## Your consent in the database

How far support may go in the PIM database is your consent, set in the Invardia customer portal. Only you change it.

| Consent | Database access |
|---|---|
| None | No Support database user; PIM Manager removes it |
| Read only | The read-only database user. Never admin rights, in or out of a support session |
| Troubleshoot | The read-only database user. Never admin rights, in or out of a support session |
| Setup | The read-only database user, and the database owner role while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active) |

At level Setup, an open support session or an active support ticket makes the Support app database admin. PIM Manager closes this access after 8 hours at the latest. While a ticket is active, it opens the access again by itself at its next check. A ticket is active until 24 hours after its last change; a message from us counts too.

## Fixes by Invardia support

Under **Settings > Manager access & roles > Support access**, a SuperAdmin chooses how a fix that Invardia support
makes on a ticket is applied:

- **Wait for approval by your admins (default):** the fix waits on the Approvals page until an Admin or SuperAdmin
  approves or rejects it. Your SuperAdmins and the people on your alert list get a mail with what would change; several
  requests come in one mail. When no SuperAdmin has a mail address, the Approvals page says so next to the request, and
  support is told.
- **Apply automatically:** the fix is applied at once. Your admins get a mail for it.

Either way, every fix carries the ticket number, goes through the same checks as your own changes and is written to the
audit trail.

## What Invardia support can change

Support can change your installation through its support connection only with a request that is signed by Invardia,
made for your installation and tied to a support ticket, and only when your consent is Troubleshoot or Setup. A
request without a valid signature is refused and written to the audit trail. With the default setting, **Wait for
approval by your admins**, every fix and every change to an entry waits for your approval first. Before PIM Manager
carries a change by support out, it checks Invardia's signature a second time. A change it cannot confirm is held.

Support can:

- **Fix a reported problem.** Remove the one entry that a failure names, change that one assignment from active to
  eligible, or create a missing Defender XDR role with exactly the permissions your own definition lists. One catalogued fix
  creates a Defender role that PIM Manager already expects and that is missing; an assignment a person approved before can
  then take effect. For a break-glass group, a SuperAdmin decides.
- **Make the change you ask for on a ticket.** When you chose **Apply automatically**, support can by itself only take access
  away or make it shorter, make an active assignment eligible, disable an admin, remove an ordinary entry, correct
  descriptions, notes and an admin's first and last name, job title and country, choose a stricter policy, and add a person to
  an ordinary group. Support cannot give a group or a person a role by itself, whatever the role is called. A person is added
  to a group directly only when it is an ordinary membership: the admin already has an entry, it is eligible, it lasts no
  longer than your standard time, and the group leads to nothing in tier 0 or 1. PIM Manager counts every role as tier 0 or 1,
  so a group that has a role is not ordinary. A group whose entry states no tier is not ordinary either: PIM Manager cannot
  say what it leads to. At most 25 access entries can change per hour. More is refused; a SuperAdmin makes that change. One
  request can change at most 200 entries. A request that would give a second group the name of an existing one is refused.
- **Propose what only a person at your organization can change.** This is every other change to your definitions and
  assignments: every new role and every change of a role, its scope or its group, a new group, a new admin, a new
  department, administrative unit or access package, the name and the tier of a group, and the name, tag and visibility of an
  administrative unit. It covers the owners of a group or a department, the department a group or an admin belongs to, the
  sign-in name of an admin, who approves an activation or an access request, who reviews access, an assignment that is active
  without activation, lasts longer or has no end, what an access package gives, to whom and for how long, an admin's level,
  his access pass and where it or a sign-in code is sent, who gets the notice that a role was used, a policy that asks for
  less or sends its notices to other people, and a break-glass account, its groups and what those groups may do. It also
  covers every change after which somebody would get access in tier 0 or 1, or access without activation, that he did not have
  before, and an assignment that support removed less than 24 hours ago and that comes back with more. Support's request is
  never carried out by itself, also not when you chose **Apply automatically**: a SuperAdmin of your organization approves or
  rejects it. The Approvals page shows every change of the request. Without an answer the request ends after 72 hours and
  nothing is changed.
- **Change six settings.** Before such a change, PIM Manager checks its record of the support session and refuses when
  the record shows none. It also refuses unless you chose **Apply automatically** above. One is the domain for new admin
  accounts, which must be a verified domain of your tenant. The other five can only be made stricter: require a
  second approver for more changes, switch off approving your own change, require a second person to release a held
  change, switch off the automatic creation of groups for discovered resources, and switch off demo mode.

- **Add a person to PIM Manager when you ask for it.** Only with your consent at the Setup level, and while Invardia support has a support session open for
  the same ticket. Support adds one account of your own tenant, or raises its role. Support never removes anybody
  and never lowers a role. With the default setting, **Wait for approval by your admins**, a SuperAdmin approves the
  request first. It is checked again when it is approved, and again just before it is applied. With **Apply
  automatically**, it is applied at once. Every SuperAdmin gets a mail, and the access list marks the person with the
  date and the ticket.

Support can never use this connection to change the PIM Manager access list (who may sign in and with which role) in any other way, the
list of break-glass accounts, the choice between **Wait for approval** and **Apply automatically**, your support consent,
the licence and edition, which applications may connect, the contacts of external companies, the hybrid worker's
settings, PIM Manager's alert mails and who gets them, the job schedule, the mail relay password or any other setting that is not listed above. Support never approves a change on your behalf.

**Update now.** Invardia can also ask your installation to start the update to the version that is approved for your
update ring. This is not part of the support connection above and needs no ticket. Your installation checks the signed
release as at every update.

An install or repair with **Setup** consent can change more than this; see the levels above.

This is about the support connection of PIM Manager. What the Invardia Support app itself can do in your tenant and in
Azure at each level is in the security review pack.

## How Invardia works through it

- Every action uses Invardia's support tool, which checks that the token's tenant and app match your environment and
  asks for an extra confirmation before it works on a production environment.
- Every SQL statement goes through Invardia's support SQL route, which records the statement and its reason **before**
  it runs.
- Security changes to a running installation are made with a scripted cut-over: a plan first, every change read back,
  a rollback record. Customers are told beforehand.
- Everything the Support app does is in **your** Entra sign-in and audit logs, the Azure Activity Log and the SQL audit
  in your Log Analytics workspace.

## Private installations

On an installation without public access to the database, support reads through a separate identity of your own
installation. It can only read, and it runs inside your network.

## The credential

The Support app is the only identity in the product allowed a client secret, and only for setup and support, never
for the runtime. You choose how long it lives (1 to 730 days, 90 if you do not choose). An optional
Conditional Access policy can restrict the app to Invardia's support address.

## How you end it

- Switch the Support app off or delete it in Entra ID. The access ends at once.
- Or run `Grant-PimSupportAccess.ps1 -Remove` to take back the database user, the group membership and the ownerships.
  It also withdraws the support consent in the database, so your installation does not give the access again. Run the
  script with a level to give it again.
