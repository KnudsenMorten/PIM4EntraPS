<p align="center">
  <picture>
    <source media="(prefers color scheme: dark)" srcset="img/brand/pim-manager-reversed.svg">
    <img src="img/brand/pim-manager.svg" alt="Invardia PIM Manager" width="360">
  </picture>
</p>

# PIM Manager — delivered feature catalog

> This is the feature list; the customer documentation is at https://invardia.com/docs/pim-manager/.

This is the delivered feature set of **PIM Manager**, written in plain language for IT
admins and customers. It is grouped by area, and individual entries carry their own date.

PIM Manager is a privileged-access governance solution for Microsoft Entra. It models
your privileged delegation as nested groups, applies the right PIM policies, and keeps
everything in sync from a single source of truth — with no unauthenticated endpoint
(every visit to the Manager passes Microsoft Entra sign-in, and a private-only
deployment is a supported choice) and no credentials lying around.

---

## 1. Hosting / Runtime
- **Health reports include the database.** ✅ 2026-11-12 — A connected installation's health report says how its database is doing: its size and limit, how hard it worked in the last hour, and whether its statistics are kept fresh. Problems show up before anyone notices a slow page.
- **Old images are cleaned up after every update.** ✅ 2026-11-12 — After an update has finished and reads back healthy, your installation's own container registry keeps only the current and the previous version (plus anything still running) and removes the rest. Old images no longer show old vulnerabilities in your security reports, and you can still roll back one version.
- **Six supported setups, and you are never locked into the one you start with.** ✅ 2026-09-18
  A deployment is described by who runs it, where the platform runs and where its updates come
  from — and the supported combinations are a fixed, named set rather than something improvised
  per installation:
  - **a single tenant, on our release** — portal, engine and database in that tenant's own
    subscription, updating itself overnight from our release channel;
  - **a single tenant, community edition** — the same shape, free, installed and kept current by
    you from the public repository (a provider — managing — tenant is always part of Pro);
  - **a provider (managing tenant), on our release** — a service provider's own tenant, with the
    provider half on top: define once, sign it, roll it out in waves;
  - **a managed tenant hosted by the provider** — the portal and database run in the provider's
    tenant and govern the customer's directory;
  - **a managed tenant hosted in its own tenant** — the portal and database run in the customer's
    own tenant.

  In every one of them the model being applied lives in **that environment's own database**, and a
  managed tenant always **pulls** — the provider never writes into it. So a tenant can start on its
  own, be taken on by a provider later, and be detached again at any time: detaching removes the
  provider's synced administrators and nothing else, the definitions stay where they are, and the
  environment keeps running exactly as before.
- **Run it where it fits you.** The Manager can run centrally for the whole team, or
  locally on an admin's PC straight against the database — no central web server
  required. A break-glass loopback edition runs on a client PC for the times your
  hosted plan is unavailable, so senior admins are never locked out.
- **Reach the Manager from anywhere, or only from your own network — sign-in is always
  required.** ✅ 2026-09-10 A new hosted deployment makes the Manager reachable over the
  internet behind Microsoft Entra sign-in, so admins can open it without a VPN; building it
  private-only (reachable from your own network only) is a supported choice. Either way
  sign-in is never optional: the installation creates the sign-in registration, switches
  authentication on, reads the setting back, and **stops rather than finishing with an
  unprotected console**. ✅ 2026-09-08
- **Sign-in and token checks by Microsoft, permissions by PIM — no keys, no secrets.** ✅ 2026-11-15 (3.1) Microsoft's
  built-in sign-in stands in front of the Manager. On every request the Manager also checks the person's Entra access
  token with Microsoft's own token library (signature, your tenant, the Manager as audience, expiry) and then decides
  what the person may do. The browser renews the token on its own before it ends, so an open page keeps working through
  the 8-hour session; when that is not possible it offers **Sign in again** or **Sign in with another account**. Scripts
  use a person's Entra token (the Azure CLI works without a consent prompt), AI assistants sign in over OAuth with Entra
  (the MCP endpoint tells them where), and services use their own Entra application token, accepted only when you list
  the application. There are no API keys and no shared secrets anywhere. See *How to authenticate* in the manual.
- **Say exactly who may open the Manager.** ✅ 2026-09-09 Signing in only proves someone has
  an account in your organisation. You can name the people or groups allowed in as part of
  the installation: they are assigned first, the assignments are checked, and only then is
  the Manager switched to "assignment required" — in that order, so it can never lock
  everyone out. Leave it out and the installation tells you plainly that anyone in the
  organisation can open it (their role inside the Manager still decides what they can do).
- **Updates follow the ring Invardia keeps for your installation.** ✅ 2026-12-05 (3.1) Your installation asks Invardia which update ring it is on, instead of telling Invardia its own setting. When the answer is unclear, nothing is updated in that check.
- **Update and licence checks wait when Invardia asks them to.** ✅ 2026-12-05 (3.1) When Invardia answers that it is busy, the update and licence checks wait the time it asks for and try again, instead of failing.

- **The web app runs all the time or starts on demand.** ✅ 2026-12-08 (3.1) Settings has a new card where you choose whether the PIM Manager web app runs all the time or starts when someone opens it. On demand is the default and costs less: the first page after a quiet period takes a little longer to open. Your choice is kept on every update.
- **Security fixes on the version you run.** ✅ 2026-12-08 (3.1) When Microsoft publishes a security fix for the image PIM Manager runs on, your installation receives it on the version it already runs. You no longer need to move to a newer version to get the fix.
- **Your firewall's CA certificate.** ✅ 2026-12-09 (3.1) If your firewall inspects encrypted traffic, Invardia support can add its CA certificate to your installation, kept in your own key vault. PIM Manager trusts it. See it under Support > About; admins get a mail before it expires.
- **Security updates are not held back.** ✅ 2026-12-12 (3.1) When feature updates are held for your installation, a security update of the version you run is still installed.
- **A security update lets a running job finish.** ✅ 2026-12-12 (3.1) A security update of the version you run does not stop a job that is running. The job finishes on its current version, and the next run uses the update.
- **Every part updates from Invardia's signed release.** ✅ 2026-12-12 (3.1) Every part of PIM Manager, the hybrid worker included, takes its update ring and version from Invardia's signed release for your installation. Without a signed source, nothing is updated.
- **Rollbacks only on a signed release.** ✅ 2026-12-13 (3.1) PIM Manager returns to an earlier version only when Invardia's signed release for your installation marks the rollback.
- **Hung job runs are stopped.** ✅ 2026-12-13 (3.1) A job run that makes no progress for a long time is stopped, so it does not block the next run or an update. A setup check shows that every job has its designed time limit.
- **An update is finished only when everything runs on it.** ✅ 2026-12-15 (3.1) The updater moves itself last, after every other PIM Manager job and app is read back healthy on the new version. If one is not, the update is reported as failed and names it.
- **Newer Microsoft images arrive by themselves.** ✅ 2026-12-15 (3.1) When Microsoft publishes a newer version of the image PIM Manager runs on, your installation takes it without waiting for a new PIM Manager version. Running jobs are not interrupted, and if PIM Manager does not work on the new image, the previous one is put back.
- **Image updates are finished and reported.** ✅ 2026-12-15 (3.1) PIM Manager finishes its own part of an image update in every run, and reports which Microsoft image your installation runs on, where that is known.
- **Switched-off updates stay off.** ✅ 2026-12-18 (3.1) — When updates or scheduled jobs are switched off, no new version is installed, and the Updates page says a version is available.
- **Every forced update is in the audit log.** ✅ 2026-12-18 (3.1) — Every "update now" and forced update from Invardia is recorded in the audit log.
- **A smaller engine for smaller tenants.** ✅ 2026-12-18 (3.1) — Smaller tenants run the engine at 1 vCPU and 2 GiB, which lowers the Azure cost; larger tenants keep the bigger size.
- **Versions shown with three parts.** ✅ 2026-12-18 (3.1) — Versions in PIM Manager are shown with three parts everywhere you read them.
- **The Invardia support link.** ✅ 2026-11-10 (3.0) — The connection to Invardia is called the "Invardia support link" everywhere, and a single failed delivery no longer mails you a warning.
- **The Updates page shows Microsoft's security updates.** ✅ 2026-12-19 (3.1) — The Updates page shows whether the job that installs Microsoft's security updates is set up, when it last ran and how it ended, with the reason below it when something is wrong. If reports to Invardia are switched on, the job reports its own result; it reads your setting at every run and sends nothing when reports are off.

## 2. Containers
- **One image, many roles.** A single configurable engine image runs as manager,
  scheduler, engine, connector, queue worker or discovery job — you simply tell each
  instance which roles to take on. No separate images to build or keep in lock-step.
- **Each worker does only its assigned jobs.** You scope every running worker to the
  job types it should handle, run a single pass on demand, or preview changes without
  applying them.
- **Headless and safe by default.** Containers authenticate using a managed identity —
  no interactive prompts, no secrets baked into the image, and diagnostics that work in
  a fully unattended environment.
- **The web console cannot change your directory by itself.** ✅ 2026-09-12 The Manager's own
  identity holds no Microsoft Graph permission (*changed 2026-11-17, 3.1: before that it held a read-only
  set*); its pickers read what the engine stored. Everything that changes the tenant — a
  revoke, a Temporary Access Pass re-issue, a sign-in session revoke, a configuration commit —
  is queued and carried out by the engine, which holds the write permissions. A compromised
  browser session or web process therefore cannot write to Entra directly.

## 3. Setup / Deploy
- **Import from version 1 keeps your PIM policies as they are.** ✅ 2026-11-12 — When you import your version 1 files, every imported group and Entra role is set to "Keep current" for its PIM policy settings, so version 1 and PIM Manager can run side by side without changing each other's policies. Choose other policy settings yourself on the Policy settings page when you are ready.
- **Office users can be imported as administrators.** ✅ 2026-11-12 — Mark an existing user (cloud-only or synced from on-premises Active Directory) with the admin type "existing-account" in your import file. The import keeps the type, gives the person their delegations and never creates, renames or changes the account.
- **Setup never touches your DNS, and checks the region first.** ✅ 2026-10-10 — With a custom host name, setup prints
  the one DNS record to add (name, zone, address) with paste-ready lines and a check command; it never writes Active
  Directory DNS, never adds a wildcard and never creates a zone named after your domain (an Azure private zone is only
  written when it already exists). Before anything is created, setup checks that the chosen Azure region offers every
  service PIM Manager needs, so an unsuitable region stops the install at the start instead of halfway.
- **One command to stand up — or update — the whole solution.** A single "deploy
  everything" entry brings up (or updates) the entire solution for an environment in the
  right order: it makes sure the engine identity and its permissions exist, stands up the
  hosting (containers or a server host), brings the database schema up to date safely, then
  builds and deploys the latest app — and finally proves the result with an automated
  validation. ✅ 2026-06-16
- **Several environments can update from one automation host, on the same schedule, safely.**
  The daily update can be scheduled to the minute, so environments that share an automation
  host can be spread across an hour instead of all starting together. They also take turns
  automatically: each run claims the shared code directory before it starts, and a run that
  cannot claim it **waits, then skips and says so in its log** rather than building from a
  directory another update is still rewriting. So an update that overruns its slot delays the
  next one instead of corrupting it. ✅ 2026-09-06
- **A warning from a supporting tool no longer looks like a failed update.** Command-line
  tools routinely print advisory notices, and on Windows PowerShell 5.1 those notices could
  abort an update that had already built and published a correct application image. Updates
  now judge each step by its actual result, so only a real error stops a deploy — and when one
  does, the full error text is reported rather than swallowed. ✅ 2026-09-06
- **Safe to run again any time.** The same command is both the installer and the updater:
  anything already in the desired state is skipped, so re-running it only fixes what has
  drifted. A preview ("what would happen") mode is the default, so you always see the plan
  before anything changes.
- **Proves itself, and undoes a bad deploy.** After deploying, it runs a live check of the
  running app plus a tenant validation; if that fails, it automatically rolls the app back
  to the previous known-good version and reports exactly what happened. A validation-only
  mode re-checks an existing environment without changing anything.
- **Repeatable, script-driven setup.** Deployment runs through setup scripts (single-tenant
  and MSP variants, hosted on Azure Container Apps) rather than manual clicking, so every environment comes out the
  same way.
- **Database access without passwords.** When using a managed identity against the
  database, setup wires up the correct passwordless access automatically.
- **The installation grants itself database access, and proves it.** ✅ 2026-09-09 A first
  installation no longer leaves the Manager unable to reach its own database. On every
  installation (not only the first) it authorises the environment's network on the database
  server, reads the rule back, and stops with the real start-up error if access still fails.
  A switch covers installations that reach the database over a private connection instead.
- **Support access to the database is declared, not added by hand.** ✅ 2026-09-09 If you want
  a named support identity to be able to work in the database, you name it at install time and
  it receives database rights only — never server administration. Leave it out and no support
  access is granted. Because it is declared, a later re-install keeps it instead of silently
  removing it.
- **Someone can administer the new environment from the first minute.** ✅ 2026-09-10 The
  installation records the senior administrators you name in the Manager's access list in the
  database, so a freshly built environment is never one nobody is allowed to manage.
- **Permissions granted for you.** Setup assigns the engine's identity the exact directory
  permissions it needs, and gives the Manager's identity no Graph permission at all (*changed 2026-11-17, 3.1*),
  so the engine works on first run instead of failing on access — and a re-run cannot quietly widen the Manager. A
  refused grant stops the installation and names the permission, instead of producing a
  deployment that looks healthy and cannot work.
- **Notification mail is set up with the narrowest send right.** ✅ 2026-09-13 The installation
  provisions the sender mailbox and gives the environment's identity the right to send from
  that one mailbox only — not from every mailbox in the tenant.
- **Updates arrive through release rings, and an environment updates itself.** ✅ 2026-09-13
  Every hosted environment carries a release ring, and customer environments start on the
  most conservative one. Each night the environment checks which version its ring has
  approved and moves only to that version — never simply to "the newest". ✅ 2026-09-10 It needs
  no build machine: it fetches the approved version's source, builds it in its **own**
  container registry, brings the database up to date **first** (additive changes only, and it
  refuses to move if the schema cannot be verified), rolls **every** component that runs the
  product, verifies the result, and rolls back automatically if verification fails. Each
  nightly run leaves one short status record — from which version, to which, what it did, how
  long it took, any error — so you can see whether one site is stuck or one release is failing
  everywhere. If it cannot read what its ring approves, it stays where it is. Tools run by
  hand obey the same ring and refuse an unapproved version unless an override is given with a
  logged reason. *(Since 2026-10-28 a community installation has the same self-updating job, on
  Invardia's signed Community channel — see "The community edition updates itself each night" below.)*
- **Updates never go backward by themselves.** ✅ 2026-09-18 Before it builds or rolls anything, the
  nightly update compares the version its ring approves with the highest version the environment is
  known to have reached, and **refuses** to move backward — naming both versions, the ring that
  proposed the older one and the ways out. A target that is not a version number at all is refused the
  same way. A deliberate rollback stays possible, but only when it is explicitly switched on for that
  environment; it is off by default, and a run that uses it says so loudly. Forward updates, the
  "already on that version" no-op and the ring approval itself are unchanged.
- **The update ring you configure is the ring you get.** ✅ 2026-09-18 The ring chosen for an
  installation is carried through to the update job that enforces it; an installation that names no
  ring is told which default it is getting and why; an unreadable ring value stops the installation
  instead of being guessed at; and the installation reads the ring back off the deployed update job and
  fails if it is not the ring that was asked for. A ring nobody verified is a version nobody chose.
- **The Manager shows which update ring this environment is on.** ✅ 2026-09-18 The release ring that
  decides which version an environment may move to used to be visible only to someone who could read the
  update job's configuration. It now appears **beside the mode badge** in the Manager header — marked only
  when it needs attention (behind the version its ring approves, held, or the last update failed) — with an
  **Updates & ring** panel under **Jobs** giving the version running now, the version the ring approves,
  the last update run and the last successful one. Each nightly update records its own run into the
  environment's database, including the runs where it deliberately refused to move, and the Manager reads
  that record: an environment that has not run an update since upgrading shows **"not recorded yet"**
  rather than a guess, and a record older than two days is flagged as stale instead of being shown as
  current. The panel is **read-only by design** — moving a ring stays a deliberate act on the update job,
  and the Manager offers no control that writes one.
- **The community edition installs exactly as the README says.** ✅ 2026-09-25 A fresh tenant, the README commands
  and nothing else: the installation finishes, checks itself (the Manager runs its latest version, the page answers
  behind sign-in, the engine job exists), runs the engine every five minutes, and applies a first delegation. Proven
  on a clean test tenant, then removed without a trace.
- **The community edition updates with one command.** ✅ 2026-09-26 One update command pulls the latest release from
  GitHub and re-runs your installation with the parameters it was installed with, which the installation keeps on the
  machine that ran it (never a secret). Run it without the apply switch first: it shows the version it would move to
  and the plan, and changes nothing. A copy with local changes is left alone. Proven by updating a running community
  installation from GitHub and re-running the full end-to-end test against it. (*changed 2026-10-28, 3.0: the command
  no longer trusts a plain download; it checks the signed release first, as below.*)
- **The community edition updates itself each night, to signed releases.** ✅ 2026-10-28 (3.0) — A community
  installation gets the same updater as Pro. Each night it asks Invardia's Community channel which version is released
  for its ring (ring 3 unless you choose ring 2), without a key or a licence. It checks the signed release against a key
  built into PIM Manager, refuses a replayed or older release, fetches the archive the release names from the public
  GitHub release, checks its SHA-256 and size, builds it in your own registry, updates the database first and rolls back
  when the health check fails. A version reaches the Community channel only when a person at Invardia has approved it. To
  update by hand instead, install without the updater and run the update command, which checks the same signed release
  before it deploys anything.
- **Microsoft's security updates of the images arrive within about 15 minutes of their release at an installation with an install key.** ✅ 2026-11-24 (3.1) —
  Invardia tests a security update of the base images and then releases it to all update rings
  at once. Every 15 minutes the installation asks Invardia whether such an update has been released to its update
  ring. A security update that keeps the same code and database is applied at once, without waiting for the nightly update and without
  stopping running jobs. A code release still waits for the nightly update. After each update only the images still in
  use are kept (*changed 2026-11-27, 3.1*).
- **Only signed updates.** ✅ 2026-11-24 (3.1) — Your installation and its hybrid worker update only from Invardia's
  signed release of their update ring. The older unsigned update source is gone: an installation still set to it does not
  update and says what to set instead. The hybrid worker no longer needs a storage right.
- **Invardia support can update one installation at once.** ✅ 2026-11-30 (3.1) — When a case needs it, Invardia
  can ask one installation to update at once. Its updater uses the same checks as every update, installs only the version
  your ring approves and starts a full engine run. Normally it waits for running PIM jobs to end and respects a hold.
  When Invardia's management orders it, with a recorded reason, an urgent update goes first and past a hold, but it
  never stops a running PIM job: it waits a few minutes for it to end, and if a job is still running then, nothing is
  updated (`NOT updated: <job> still running`) and the next 15-minute check tries again. A running job is never stopped
  by any update; a job on the older version finishes on its own and the next run uses the new one (*changed 2026-12-23,
  3.1*). For an urgent update: when Pro updates from Invardia or
  Scheduled jobs is off, or the updater job is disabled, nothing updates and Invardia is told at once. Invardia sees the
  update as started only after the running jobs have ended (*changed 2026-11-30, 3.1*).
- **Give your Invardia support access, and take it back.** ✅ 2026-10-04 — One command gives your Invardia Support
  app its own read-only user in the PIM database. At the troubleshoot level that is all; at the setup level (it may
  repair and upgrade) it also becomes database admin in the PIM database itself while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active). The app is never made a member of the database admin
  group (*changed 2026-11-17, 3.1: before that it was a time-limited member of that group during a session*), and
  never an owner of PIM's own app registrations or groups (*changed 2026-11-05, 3.0*). The same command with a remove switch takes everything back. Nothing is granted twice, and every change is read back.
- **Your installation documentation stays in your environment.** ✅ 2026-11-05 — When support asks for the installation documentation,
  the installation creates it and writes it to your own storage, where it is kept for one day; support reads it there
  only with your consent. An admin can also download the same document in PIM Manager at any time. The document is
  never sent to Invardia or anywhere else, also not from a private installation (*changed 2026-12-11: until then the
  installation also sent a copy to Invardia; that sending is removed, nothing about your configuration leaves your
  environment*).
- **Support's database access needs your consent.** ✅ 2026-11-02 — You decide, once, how far
  Invardia support may go in the PIM database (none, Read only, Troubleshoot or Setup — *named read and owner before
  2026-11-04; Read only added 2026-12-04, 3.1*); only you can change that setting, in the Invardia customer portal.
  Read only and Troubleshoot give the read-only database user and never admin rights; none removes the database user. At level Setup, an open support session or an active support ticket makes the Support app database admin. PIM Manager closes this access after 8 hours at the latest. While a ticket is active, it opens the access again by itself at its next check. A ticket is active until 24 hours after its last change; a message from us counts too.
  The job that gave the access takes it back, and the PIM heartbeat and the job each also remove any access whose end
  has passed. Access that was
  already there before is recorded and left alone. Every grant, extension and removal is recorded.
- **The web app holds no Microsoft Graph permission.** ✅ 2026-11-17 (3.1) — The people and group pickers read what
  the engine stores in the PIM database, so PIM Manager no longer gives its web app User.ReadBasic.All or
  GroupMember.Read.All. Where an installation still holds them, the updater's check of the web identity lists them as
  more than it needs.
- **The engine's bundle-store role is on the approved rights list.** ✅ 2026-11-17 (3.1) — A managing tenant whose
  bundle store is reached over the internet gives the engine one custom role, "PIM Manager bundle store network rules",
  on that one storage account (read and set its network rules; no data, no keys). It is now listed with the engine's
  approved rights and recognised by its name, so it is never reported as unexpected.
- **A Key Vault key address is not taken for a secret.** ✅ 2026-11-17 (3.1) — The setup check "secrets only in Key
  Vault" and the move of secrets into Key Vault read a setting whose name ends in Id, Url, Uri or Name as an address,
  never as a secret. Real secrets are still found.
- **Support's rights in the database.** ✅ 2026-11-22 (3.1) — The Support app has its read-only
  user and, when you gave Setup consent, database admin access while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active). The update checks this and
  records the result in the audit log.
- **The retired sign-in front leaves nothing behind.** ✅ 2026-11-22 (3.1) — Updates no longer build its image, remove
  its stored images from the installation's own registry, and no longer re-create its database schema.
- **PIM Manager signs people in through Microsoft's built-in sign-in only.** ✅ 2026-11-22 (3.1) — The sign-in code
  of the retired sign-in front is removed, and a setting left over from it refuses every sign-in. Nothing changes in how
  you sign in or work.
- **Only the engine can send mail.** ✅ 2026-11-22 (3.1) — The mail setup steps and the commands PIM Manager shows
  give the send right and the mail relay password to the engine only, never to the web app (which sends no mail).
- **Pro updates arrive signed, through Invardia.** ✅ 2026-10-06 — A Pro installation claims its install key with its
  licence, then takes each new version from Invardia for its own update ring: the release is signed, checked against a
  key built into PIM, checked for its sequence (no replay, no step back) and its archive fingerprint, built in your own
  registry and rolled out at night.
- **A new installation updates itself from day one, and Invardia support can install it.** ✅ 2026-10-07 — The guided
  install and the managing / managed tenant build set up Pro updates themselves: the update job, its ring (ring 3 by
  default, ring 2 for design partners) and the install key, which is in place within minutes. Invardia support can run
  the whole installation with its own Support app, limited to your tenant and subscriptions, and the app never becomes
  your PIM Manager administrator. The managing / managed tenant build also registers the licence and gives support its
  access, and refuses a licence that cannot run it. Rehearsed end to end on fresh tenants: a single tenant, a Community
  installation, and a managing + managed tenant pair.
- **A version reaches you only after it was approved for your update ring.** ✅ 2026-10-12 — Every installation is on one
  update ring. A new version runs at Invardia first and is checked there. It reaches customers, ring 2 and then ring 3,
  only when a person at Invardia approves it for that ring. Nothing is pushed into your environment: at the
  nightly update, your installation's own updater asks which version its ring has, pulls that version, checks it and
  rolls it. If nothing was released to your ring, nothing moves.
- **An update does not change the database while a PIM job runs.** ✅ 2026-11-05 — Before an update makes any change to
  the PIM database, it checks whether any of the installation's PIM jobs is running, and it holds the scheduled jobs so
  that none starts during the change. When nothing is running, the update goes first and lifts the hold as soon as its
  database work is done. Nothing is ever stopped or cancelled. When a job is still running, the update waits for it
  for up to 20 minutes and otherwise postpones itself to its next run.
- **A healthy update is not undone by a slow Azure listing.** ✅ 2026-11-05 — After an update, the health check reads the
  app's current ready version directly in one request, instead of listing the app's whole version history. A long history
  could make Azure's listing time out, and the check then treated a healthy update as failed and undid it.
- **A short network fault during an update's build is retried, not reported as a failure.** (2026-11-17) — When the build of a new version fails because a container registry did not answer in time, dropped the
  connection, answered with a server error or asked to slow down, the update builds once more a minute later. If that
  fails too, PIM Manager keeps running its current version, the next update run (normally within 15 minutes) builds again, and
  Invardia is told that the update is retrying, so no failure alert goes out. Only when the third run in a row fails the
  same way is it reported as a failed update. Any other build failure is reported at once, as before.
- **Support sees what the guards hold right now.** ✅ 2026-10-12 — With an install key, the regular status report to
  Invardia lists the guards that hold something at that moment, and reports a guard as cleared once it holds nothing.
  So the status support sees follows your installation, also after you released or approved something. The list
  names the guard, its outcome, its severity and since when. It does not name the accounts, groups or policies that
  are held, and an installation without an install key does not send the list.
- **Support sees whether status reports are behind.** ✅ 2026-11-05 — With an install key, each status heartbeat to
  Invardia also carries a backlog figure: how many finished job runs are still waiting to be reported, and since when.
  When everything is reported, it says zero. It is a count and a time only; it carries no job content.
- **The access request broker deploys completely in one run.** ✅ 2026-10-04 — Deploying the access request broker
  now also registers its API, gives the broker its send right on your notification mailbox only, and tells PIM where
  the broker is. All three are read back and reported. If a step lacks what it needs, it prints the exact command
  instead.
- **No leftover sign-in secret.** ✅ 2026-11-04 — Microsoft's built-in sign-in runs without a client secret (a federated
  credential), and setup removes the old Easy Auth client secret from the PIM Manager app registration and reads the
  result back. (The optional sign-in front this first came with is retired: every installation uses the built-in sign-in.)
- **Support hears about the findings that matter at once.** ✅ 2026-11-06 — Live access that differs from your
  definitions, new privileged roles or groups that nobody manages, and the break-glass emergency override being switched
  on also reach Invardia support as alerts. Each update reports its stages, and every status report says which PIM jobs
  are running and for how long, so support can tell a long job from a stuck one.
- **A new installation starts at the right size.** ✅ 2026-11-06 — New installations start at the sizes the fleet has
  learned instead of starting small and being raised later.
  *(Changed December 2026: the engine job runs at 1 CPU / 2 GiB in a tenant with fewer than 15,000 users, groups and
  enterprise apps, and at 4 CPU / 8 GiB from there. It was 2 CPU / 4 GiB. No
  nightly update makes the engine of an existing installation smaller by itself. A size you set yourself stays. If the engine runs out of memory, it gets the
  next size by itself within about 15 minutes and keeps it.)*
- **Database users and grants are kept up to date, even while a job runs.** ✅ 2026-11-07 — The database setup job can run
  its safe part (database users, role membership and grants, only ever added) while a PIM job is running. Every other step
  waits for the run to end.
- **The updater owns PIM's own app registrations.** ✅ 2026-11-07 — Each installation's updater is an owner of PIM's own
  app registrations. It proves this once with a harmless change it reads back, and from then on changes only the
  registrations it owns. Support adds the updater as an owner, and removes its own ownership only after that proof. On a
  Community installation the updater owns only its own sign-in registration.
- **A pull job with its own database user.** ✅ 2026-11-07 — On a managed tenant, every update gives the pull job its own
  least-privilege database user and reports whether it still uses the database admin group.
- **Identity names are checked on every update.** ✅ 2026-11-07 — Every update reports whether each part of the
  installation runs as its own identity, named for its role, and whether an identity it used before still holds rights.
  The answer is ok only when both are true; otherwise it names what is left to move or clean up.
- **The mail relay password vault is protected against purge.** ✅ 2026-11-07 — A Key Vault created by the SMTP relay
  password script has purge protection on: a deleted vault and its secret cannot be permanently removed before the
  retention period ends.
- **New installations get longer unique names.** ✅ 2026-12-05 (3.1) A new installation uses a longer name code for its database, registry and key vault, so a name is almost never taken. Existing installations keep their names, and a taken name is explained in plain words before anything is created.
- **A new installation asks for its licence sooner.** ✅ 2026-12-04 (3.1) A new Pro installation asks Invardia for its licence within minutes of the install, instead of up to half an hour later.

- **Firewall addresses for a private installation.** ✅ 2026-12-08 (3.1) For a private installation, the setup prints the addresses that must pass your firewall without TLS inspection. When a secure connection breaks inside your network, the message names TLS inspection as the likely cause.
- **Private installations: firewall step in Get Started.** ✅ 2026-12-11 (3.1) On a private installation, Get Started shows the addresses that must pass your firewall without TLS inspection, and whether the last update check found a problem there. The same list is in the documentation inside PIM Manager.
- **The rights for Intune and Defender roles are given at setup.** PIM Manager's setup gives the engine two Microsoft Graph rights: DeviceManagementRBAC.ReadWrite.All, to manage Intune roles and scope tags, and RoleManagement.ReadWrite.Defender, to manage Microsoft Defender XDR roles. They do nothing until you switch on Intune and Defender delegation. You may refuse them: then only that delegation is left out, PIM Manager says so, and everything else works.
- **You see at once which right a feature needs.** When you switch a feature on, the page says which right is still missing and what gives it.
- **Secrets only in your own key vault, under PIM Manager's own names.** ✅ 2026-12-12 (3.1) PIM Manager writes a secret only to your installation's own key vault and only under the names it uses itself. A relay password stored under another name is moved once to the standard name; the old secret is switched off, never deleted.
- **Clearer names for two installation identities.** ✅ 2026-12-12 (3.1) New installations name the image-pull identity and the SQL setup identity for what they do. The pull identity holds only the right to pull images. Existing installations keep their current names and keep working.
- **Only PIM Manager's own Key Vault is changed.** ✅ 2026-12-15 (3.1) The private-installation Key Vault step changes the network settings only of a Key Vault PIM Manager made itself. Network rules that others added stay as they are. The same release fixes the setup of a new private installation, which stopped at the Key Vault step.
- **A smaller network block for the app.** ✅ 2026-11-30 (3.1) The installer accepts a /27 or larger for the app's network block, instead of a /23, so a private installation fits in a /24 network your team provides.
- **Get-Help works for every setup script.** ✅ 2026-12-15 (3.1) — Get-Help now shows the help of every published setup script.
- **A deleted CA certificate secret stops setup.** ✅ 2026-12-15 (3.1) — Setup stops with a clear message when the CA certificate secret has been soft-deleted, instead of recovering it.
- **The install link works at once.** ✅ 2026-12-15 (3.1) — The public install link works from the moment a release becomes the latest one.
- **The Pro installer waits when Invardia is busy.** ✅ 2026-12-18 (3.1) — The Pro installer waits and tries again when Invardia is busy, instead of stopping at once.
- **The version 1 import asks you to pause the jobs first.** ✅ 2026-12-18 (3.1) — The version 1 import tells you first to switch scheduled jobs off before you import, and to check the preview.
- **The hybrid worker host can make its own subnet.** ✅ 2026-12-08 (3.1) — The hybrid worker host script can create its own subnet in an existing network, and checks the address ranges and the region before any change.
- **Removing the custom CA certificate keeps the secret.** ✅ 2026-12-12 (3.1) — Removing the custom CA certificate now disables the stored secret instead of deleting it.
- **Private installs check their outbound path first.** ✅ 2026-11-04 (3.0) — A private install checks that its network has an outbound path before it creates the build pool, and names the step that is needed if not.
- **The installer cleans up and checks first.** ✅ by 2026-12-19 (3.1) — The installer closes the SQL setup rule it opened even after a failure, and checks SuperAdmins and alert recipients before it creates anything.
- **Setup takes back only the access it gave itself.** ✅ 2026-12-28 (3.1.119) — While setup works it opens the database for itself. Afterwards it removes only the database access and the firewall rule that it added, never what was there before. The audit log shows when it opened and closed them.

## 4. MSP
- **Support sees where your environment lives.** ✅ 2026-10-10 — With an install key, the heartbeat names the
  environment's public addresses (PIM Manager, and the access request portal, its API and the MCP server where used;
  https only, never an internal address), and each guard report links to the page where you act on it.
- **A managed tenant only works when something changed -- much lower running cost.** ✅ 2026-10-02
  The managed tenant's pull compares the signed set it fetched (and everything that decides what it projects) with the last
  one it applied, and stops in seconds when nothing changed; the engine pass that follows only runs for the areas not
  already handled in the same cycle. A full pull still happens on the first run, on Run now, after an update and once a
  day as a safety pass. Measured on a managed test tenant: a pull went from about 200 s to under 40 s, and the daily
  container cost fell from about 13-15 to under 2 (DKK), leaving mostly the fixed cost of the hosting.
- **Replication rings — roll a change to one wave of customers before the rest.** ✅ 2026-09-18
  Three rings in the same order as the software rings — **0 = dev, 1 = test, 2 = broad**
  (existing rows and tenants from an older model were converted so each keeps its reach). Every managed tenant sets its own ring and every definition row carries one; a
  row reaches the tenants whose ring is at or below its own, so a new administrator starts on ring 0
  (dev tenants only) and is promoted 0 → 1 → 2. **Tags belong to the ring:** the provider names each
  ring and may narrow it with a tag rule once (e.g. *test = tenants tagged `wave:pilot`*), instead of
  setting tags on every row; a tenant outside its ring's rule receives nothing ring-gated. A row
  reaches a tenant only when it is marked for replication **and** the ring admits the tenant, and a
  row can be marked as never leaving the provider. Tenant tags live in the provider's own tenant
  record and travel inside the signed set, so a tenant cannot tag itself into scope.
  **A row the ring does not admit is withheld, not retracted** — the tenant does not receive it and
  whatever it already holds is untouched; widening the ring later releases it. Withdrawing access a
  tenant already has is a separate, deliberate act: off by default, reported before it is done, and
  stopped rather than exceeding a safety limit. If a reaching row depends on a row the ring or
  target would have excluded, the dependency is included anyway and the run says so, naming the
  row, what needed it and the tenant. **This is a different control from the release ring that
  decides which software version an environment runs** (chapter 3) — both run in the same order
  (ring 0 first, ring 2 widest), but neither one implies the other.
- **See what reaches each tenant, and what is held back, before you send it.** ✅ 2026-09-18 The
  provider's Manager shows per row how many managed tenants it will reach and which ones, and per
  role which tenants it is **withheld** from with the reason — the ring, the target, the
  relationship policy, a capability the customer switched off, or something unresolved. The preview
  builds the real set and runs **the same plan every managed tenant runs**, so it is the decision
  itself rather than a separate estimate. Narrowing a relationship refuses to "let in" a tenant
  that is actually held back by something else, and says which axis is really holding it, instead
  of writing a rule that would change nothing and report success.
- **Replication settings in plain words.** ✅ 2026-09-19 Each row says *Follow (default) — sent only
  when a replicated row needs it*, *Replicate to managed tenants*, or *No replication to managed
  tenants — managing tenant only*. Each ring option says which tenants it reaches (Ring 0 = dev tenants
  only, Ring 2 = every managed tenant), and every tenant is shown with its ring. A group set
  to replicate on its own now reaches its tenants even before any administrator is replicated.
- **Pull, never push.** In a managed-service setup, the provider never reaches into or
  writes to your tenant. Each tenant pulls a signed baseline into its own local database;
  your data never leaves your tenant and your local IT keeps full autonomy.
- **Per-tenant isolation.** Each customer has its own data store with no cross-customer
  visibility, while the provider keeps only the central template.
- **One image, built in your own registry.** ✅ 2026-06-15 Each environment builds the one
  PIM container image **in its own container registry** from the released source for its
  version, so nothing is pulled from the provider's registry. The image carries **no secrets
  and no customer data** (identity, database and configuration are all supplied locally at
  run time).
- **Choose the sync model that fits your governance.** ✅ 2026-06-15 You are not forced into a
  single managed-service shape. Pick how the central template reaches your tenant — pull a
  signed baseline, pull a versioned template by rollout ring, read the central template
  read-only at run time, emit a signed status summary back to the provider, or run fully
  autonomously with the provider delegating to your local IT. **Every** option is initiated
  by your own tenant (pull, never push), and the platform refuses any configuration that
  would let the provider write into your tenant or let your data leave it.
- **Signed baseline with an instant kill-switch.** ✅ 2026-06-15 The baseline you receive is
  cryptographically signed; your environment verifies the signature before applying anything,
  so a tampered or forged baseline is rejected. If a signing key is ever compromised, it is
  removed from the keys your tenant trusts and your environment refuses anything signed by it
  from the next pull. A separately **signed central-kill instruction** lets an authorized owner disable or
  revoke a specific privileged account across every managed tenant at once — applied locally
  by your own engine through the same audited, authorized path as any other change (never a
  back-door write from outside).
- **Each admin says whether it is synced to managed tenants, and to which.** ✅ 2026-09-13 On
  the managing (managing tenant) tenant, an admin is synced to managed tenants only when its own record
  is marked as MSP-managed, optionally narrowed to tenants carrying particular tags; every other
  admin stays local. Managed tenants keep their own local admins separately, and a synced admin
  is governed by the managing tenant — including its status and its auto-disable date, which flow down with
  it. Admins that are not synced are reported with the reason.
- **A permission delegation can be given its own activation policy.** ✅ 2026-09-16 When you create a
  permission group — for Entra ID or for an Azure resource — you choose the activation policy it uses,
  including one that makes activation need **approval**. The choices are the policy templates *your
  tenant* has, including any you added or edited yourself, and each is labelled with what it does.
  **"Use default" is the first choice and changes nothing**, so a group created without touching the
  field behaves exactly as before.
- **The delegation table is in the menu, under the name of the job.** ✅ 2026-09-16 Access → *Delegations
  — all rows* opens every existing delegation in one table, so changing an eligibility from 90 to
  365 days, or switching a delegation to a policy that needs approval, is a couple of clicks. Edits queue
  in Pending changes and commit like any other change. *All records* remains as the raw view of
  everything, and the narrowed table says it is narrowed with one click back.
- **Rename a group or an Administrative Unit — it stays the same object.** ✅ 2026-09-24 In *All records*, the ✎
  on a definition renames it: name, description and, if you want, its tag. Every row that points at the tag is
  updated in the same change. After the commit, the engine renames the **existing** group or AU in Entra ID, so its
  members, roles and history stay with it. Earlier versions created a second group and left the old one with its
  access. Changing the name directly in the grid works the same way.
- **Mail about an administrator goes to their sponsor department's owners.** ✅ 2026-09-16 When PIM sends
  anything about an administrator account — the new-account notice, the Temporary Access Pass — it goes to
  the **owners of the department that sponsors that administrator**, all of them, not to a manager recorded
  on the person. Departments outlive reorganisations and people do not, so the mail keeps arriving when
  somebody changes job. Two deliberate exceptions: an administrator may carry an explicit forwarding
  address, which always wins because it is a decision written on that record; and a manager address on an
  older record still works so existing data keeps running, but it is reported as legacy everywhere it is
  used, so you can move it to the department. If none of those resolves, PIM **refuses to send** and tells
  you exactly what to set — the administrator's department, or that department's owners — rather than
  quietly mailing nobody.
- **Each admin's sponsor department is on the Admin accounts screen.** ✅ 2026-09-16 The department that
  sponsors an administrator is what decides who approves for them and where their mail — including
  their Temporary Access Pass — is delivered. It now has its own column, with the department's owners
  shown on hover, so you can see the whole sponsor chain from the list. Two gaps are called out
  separately because they are fixed in different places: an administrator with **no department** (fix
  the administrator) and a department with **no owners** (fix the department). If the owner list could
  not be read at all, the column says *owners not checked* rather than claiming there are none.
- **PIM deletes an account only when an operator says so, and never disables one just for being missing.** ✅ 2026-09-16 (delete path 2026-10-06)
  Two things the product deliberately will not do, on any tenant: it **never deletes an account on
  its own** — offboarding and the auto-disable date disable the account, revoke its sessions and
  remove its privileged access, and the account then stays in your directory, disabled; a reconcile
  or prune never deletes anything, and PIM never deletes an account it does not manage. There is
  **one** delete path, and it is an operator's decision: **Delete account** on a PIM-managed admin
  account (a SuperAdmin, an Admin, or a delegated operator for admins at or below its own level,
  who types DELETE to confirm — that confirmation is the approval). The engine then deletes the
  account once: sessions revoked first, never a break-glass account, never an enabled account the
  disable safety brake did not allow, **at most five per run**. On a managed tenant, an admin account
  that comes from the managing tenant is only disabled, until a SuperAdmin of the managing tenant
  approves the delete of exactly that one account (types DELETE and gives a reason). The managed tenant
  then deletes at most one such account per run, and never an account that was there before PIM Manager.
  Entra keeps a deleted user restorable for 30
  days, and the path can be switched off per environment (`PIM_ADMIN_ACCOUNT_DELETE=0`). It also
  **never disables an account merely because it is absent from your definitions** — a
  live administrator account you have not defined is **reported** in every run so you can see it,
  and switching it off is your decision, made on its record. The date that switches an account off
  is called **Auto-disable date**, it is shown and editable on the Admin accounts screen, and it
  does exactly what its name says.
- **You can always see which mode a tenant runs in.** ✅ 2026-09-13 The Manager header shows the
  tenant's mode (for example single tenant, managing tenant, or managed tenant), so nobody has
  to guess whether a change made here is local or arrives from a managing tenant.
- **The provider publishes the baseline from its own cloud environment.** ✅ 2026-09-17 A
  scheduled job in the provider's environment builds and signs the baseline every day (and on demand)
  with a signing key that never leaves the provider's key vault. It runs as its own managed identity
  with no certificate, secret or storage key, checks the signature before it uploads and reads the
  published baseline back the way your tenant will before it reports success. No management server or
  scheduled task is involved.
- **Your tenant decides which provider key it trusts.** ✅ 2026-09-17 You configure the
  identifier of the provider's signing key once; a baseline signed by any other key is refused before
  anything is applied. Several keys can be trusted at the same time, so the provider can change keys
  without interrupting you, and you stop trusting a key by removing it from your configuration.
- **No expiring links, no shared credentials.** ✅ 2026-09-17 Your tenant reads the provider's
  signed baseline over the network: through a private endpoint when your private network is connected
  to the provider's (no public access to the file at all), or, when it is not, as an anonymous read of
  that one file from the networks the provider names. The signature — not the network — is what you
  rely on, and nothing in that path expires.
- **A fully private deployment on both sides.** ✅ 2026-09-17 Provider and managed tenant can each
  run with no public entry point at all: a network-internal application environment, a baseline store
  reachable only through a private endpoint, and a database that admits only that environment. Each
  side publishes the name it reaches the other by in its own private DNS, so neither side needs rights
  in the other's network. During a build the deploying machine gets a time-boxed database window that
  is closed again when the build finishes.
- **Deploy with your own administrator sign-in.** ✅ 2026-09-17 Both the provider and a managed
  tenant can be built with one command while signed in as an administrator, without creating a
  deployment application or certificate first. The build confirms it is running as a person in the
  intended tenant and subscription before it changes anything.
- **The baseline banner says why a baseline is not verified.** ✅ 2026-09-17 The Manager's
  managed-service view names the key that signed the baseline and, when the baseline is not verified,
  the reason — an untrusted key reads differently from a tampered or expired one — instead of a bare
  "not verified".
- **One shared platform for related tools.** ✅ 2026-06-15 The tenant/application registry is
  shared and **keyed by product**, so companion tooling (such as tenant management) reuses the
  exact same registry, authentication and storage model rather than a separate parallel
  system — fewer moving parts, one consistent security posture.

- **Your administrators are never held back because of how they are named.** ✅ 2026-09-22 A managed tenant's admin
  naming convention says which accounts *in that tenant* are administrator accounts. It was also deciding which
  administrators the provider was allowed to send — so an account named differently from the customer's convention
  was quietly dropped, and the sync still reported success. Now every administrator you publish is sent, the
  tenant's engine recognises it because **its own record names it**, and a naming difference is reported as
  something to look at rather than acted on.
- **The pull says what it did, afterwards.** ✅ 2026-09-22 How many administrators were sent, what was excluded by
  policy or ring, how many groups will be created — that explanation used to exist only while the job was running.
  It is now kept with the run and shown on **Job schedule**.
- **Copy a setting from one tenant to another.** ✅ 2026-09-22 A supported script exports a named setting (naming
  conventions, a schedule) from one tenant and imports it into another, backing up the target's current value first
  and reading back what it wrote. It refuses the settings that name the tenant they came from — who may use the
  Manager, trust pins, store pointers — because copying those points one tenant at another's identities.
- **An admin account can follow the delegations that need it.** ✅ 2026-09-22 An administrator's account is
  either kept on your own tenant, replicated to every managed tenant its ring admits, or — new — sent **only
  where a replicated delegation names that person**. Before this, a delegation you had marked *Replicate to
  managed tenants* was **dropped without a word** when the admin it named was master-only: the row looked
  correct, reached nobody, and nothing said so. Now the account travels with the delegation, exactly where it is
  needed, and a delegation whose admin is still master-only is **listed as not published with the fix in the
  sentence**. An account you have explicitly marked as staying on the managing tenant is never dragged out by a
  delegation. *Why it matters:* "I gave them the role in the customer tenant and nothing happened" was, in every
  case, this.
- **On a managed tenant, every record says where it came from.** ✅ 2026-09-22 The replication settings belong to
  your provider and are hidden on a managed tenant — which left no way to tell a row the provider sent from one
  you created yourself. Each replicable record type now carries a **Source** column (*from the managing tenant* /
  *local*) and counts both in its header line. It is a statement of provenance, not a new control: your own rows
  are still yours, and the provider's sync still touches only what it put there.
- **A replicating row must name its ring.** ✅ 2026-09-22 Setting replication on and leaving the ring empty
  produced a row that looked finished and reached nobody. It is now refused when saved, and the bulk control
  tells you how many of the rows you selected would have hit it.
- **Set replication and ring on many rows at once.** ✅ 2026-09-22 Tick rows in **All records** and use **Set
  replication to…** and **Move to ring…** in the selection bar — the same words and the same values as the
  per-row dropdowns, with a count of how many rows now reach your managed tenants (or no longer do). The ring
  action previously existed only for admin accounts.
- **Revoke someone's sessions everywhere at once.** ✅ 2026-09-25 When you revoke an administrator's sign-in
  sessions on the managing tenant, you can have every managed tenant revoke the sessions of that person's account there
  too — no approval needed in each tenant. Each tenant carries it out once, on its next sync, and checks that it took
  effect. Break-glass accounts are never revoked. *Why it matters:* when someone leaves, their access ends in every
  customer, not only in yours.
- **Remove an administrator in all, some or none of your managed tenants.** ✅ 2026-09-25 Removing a replicated
  administrator (or any replicated record) on the managing tenant asks whether the managed tenants should remove it too —
  in all of them, or only the ones you pick. The chosen tenants remove the administrator and their memberships on
  the next sync; the others keep it and report it. A removal never overrides something the managing tenant still publishes.
- **The managed-tenant setup leaves other Key Vaults alone.** ✅ 2026-12-18 (3.1) — The managed-tenant setup never changes a Key Vault it did not create.
- **Multi-tenant features stay off on a single tenant.** ✅ 2026-11-25 (3.1) — On a single-tenant install, multi-tenant features show as not used and cannot be switched on.
- **More actions for central admins on managed tenants.** ✅ by 2026-12-19 (3.1) — Central admins on managed tenants can reset a Temporary Access Pass and revoke sign-in sessions, failing jobs sort to the top, and refused policy changes log what is needed to fix them.

## 5. SQL / Data
- **Single source of truth in SQL.** ✅ 2026-09-13 Configuration, settings, access rules,
  delegation profiles, policy templates, mail templates, the audit trail, scheduler state and
  tenant caches all live in the database — no scattered configuration files or shares to keep in
  sync, and nothing of that lost when a container is replaced. The Manager requires
  the database to start and never falls back to reading files.
- **Passwordless database auth.** Cloud databases use Entra/managed-identity authentication
  only (no SQL logins or stored passwords); on-prem uses integrated Windows auth.
- **One consistent data path for the app.** The Manager reads and writes through a single
  database-aware layer, shows you which database you're connected to, and lets you switch
  between databases from a dropdown.
- **Run against a local database with zero extra setup (development).** ✅ 2026-06-14 For
  development and management-server inner-loop work, the engine can read its desired
  configuration from a **local database** using the signed-in machine identity — no cloud
  connection, no separate database login, no token juggling; just point the engine at the
  local instance and run. (The single authoritative store in production — and for break-glass
  — is always the cloud database; the local instance is a developer convenience.)
- **Moving from the file-based edition is a one-time import.** ✅ 2026-09-13 An existing
  installation that kept its configuration in files is brought into the database once, by an
  import you run during migration. It reads your files **read-only** (they are never modified
  or written back), brings each row up to the current shape on the way in, and writes each
  file's rows inside a single transaction — a file that fails is rolled back whole, named, and
  makes the import end as a failure rather than "complete". It also carries over the runtime
  state the old edition kept beside its configuration (alerts, scheduler state, exemptions,
  audit history and customised mail templates). Re-running it is safe. After the import the database is the only store.
- **Changes recompute on their own.** ✅ 2026-06-14 When the configuration in the database
  changes — from the Manager, from another management node, or edited directly — the platform
  notices and **automatically schedules a recalculation** so the live environment reconciles to
  the new desired state without anyone kicking off a run.
- **Always-on database + resilient health checks.** ✅ 2026-06-14 The hosted database is
  configured to **stay awake** (no auto-pause), so neither the health probe nor the first
  request after an idle period suffers a cold start. The health endpoint **tolerates a brief
  database hiccup** (a single blip is reported as a transient warning but the service stays up)
  and only reports unhealthy on a **sustained** outage.
- **Full database audit.** ✅ 2026-12-05 (3.1) Your PIM database records every statement and who ran it, in your Log Analytics workspace, kept for 90 days. No identity is left out. Existing installations are brought to this by the updater.
- **Encrypted connections to your own SQL store.** ✅ by 2026-12-19 (3.1) — Connections to an on-premises or hybrid SQL store are always encrypted.

## 6. Engine — Core
- **How the engine starts, and why nothing is missed.** The engine runs by itself every 5 minutes. A change you commit,
  or **Run now**, only makes it start sooner: usually within a minute, at most about 5 minutes.
  - Your change is saved in PIM Manager's database. The message that starts the engine sooner carries no change, so if
    that message is lost, nothing is lost: the next run finds the change in the database.
  - A job that could not start, because another one was still working, stays due and starts later. A job that fails shows
    as failed and runs again at its next normal time. A **Run now** that failed must be pressed again.
  - **PIM for Active Directory** does not wait for the engine in the cloud. The worker on your own server checks Entra for
    activations every few seconds, all the time, and updates Active Directory. An hourly run checks everything again. A new
    group or assignment is first made in Entra by the engine in the cloud.
  - If the engine stands still, your changes wait in the database and are made when it runs again. Things with a fixed time,
    such as the end of an account or of an emergency override, then happen late. Activations, and PIM for Active Directory,
    go on meanwhile.
- **Modern, dependency-free engine.** The engine talks directly to Microsoft's APIs and
  the database — no heavy PowerShell modules to install or keep updated — so it runs in a
  lightweight container (v2 is hosted on Azure Container Apps).
- **Fast incremental runs.** Instead of a one-to-two-hour full sweep every time, the
  engine queues changes and applies only what actually changed, scoped to the area you
  ask for. Full reprocessing is still available when you want it.
- **A change runs only the engine steps its data needs.** ✅ 2026-09-14 When you commit a change,
  the platform works out which kind of data changed and runs only the engine steps that read it —
  for example an Azure role delegation runs the Azure policy and Azure assignment steps, not
  every step for the whole tenant. A kind of data the platform does not recognise still runs
  everything, so a gap can cost time but never a missed change. (The first change after an
  update runs every step once, because there is nothing yet to compare against.)
- **Changes start moving within minutes.** ✅ 2026-11-14 A commit, a queue commit or **Run now**
  is picked up by the engine at its next scheduled start (within about five minutes), and the
  Manager says so. The web app holds no right to start or change the engine's job: the part of
  the product that is reachable from the internet keeps only its own data. A run that is already
  in progress picks new commits and queued work up as soon as its current job finishes, instead
  of waiting for the whole run.
- **Queued actions do not wait for a long run.** ✅ 2026-09-14 A committed queued action — such as
  a Temporary Access Pass re-issue or a sign-in session revoke — is applied **between the engine's
  steps**,
  so it lands within minutes even while a long reconcile is working through the tenant.
- **Engine errors name what they are about.** ✅ 2026-09-13 A failing item reads like "group
  PIM-X → Azure role 'Reader' at management group Y (Active)" or "PIM policy for Azure role
  'Reader' at management group X (template Y)", with a link to that scope's PIM settings in the
  Azure portal — never an empty group or an object id. A group that simply has not been created
  yet is reported as such, and a refused permission is reported as a missing permission, naming
  it, instead of "not found".
- **Sets everything up for you.** From one run the engine creates the groups, delegations,
  org-group access, time-limited access passes, admin schedules and notification emails —
  nothing has to be wired up by hand.
- **Clear, readable logs.** Every action is logged on one tagged line (assign / update /
  extend / remove / OK), errors name the actual resource or role instead of an opaque ID,
  and a full transcript is kept for each run.
- **Stricter policy for the most privileged roles.** ✅ 2026-06-14 Global-Administrator-style
  delegation is automatically configured to **require approval at activation** (verified live
  against a real PIM-for-Groups policy). The approver is resolved the same way ownership is —
  from the group's owners, sponsor, or its department contact — so a high-privilege group is
  never left requiring approval with nobody able to grant it.
- **Safe by default — reconciliation never deletes silently.** ✅ 2026-06-14 A normal run only
  creates and updates. Removing live access that isn't in your configuration is a separate,
  explicit opt-in, and the engine will refuse to "prune" an area whose desired set is empty —
  so a partial or half-loaded configuration can never wipe out real administrators.
- **Guards hold only what cannot heal; the rest is a warning.** ✅ 2026-10-11 — A guard stops a change only where
  the damage would not fix itself: a **policy change** (it waits for a SuperAdmin of the tenant — see chapter 7),
  **many removals or account disables in one run**, a change that would remove the tenant's **last Global
  Administrator** (held until a SuperAdmin releases exactly that change), and the **last PIM Manager SuperAdmin**
  (refused: add another one first). Everything else is a warning, shown on its own page (for example access that is
  not yet in line with your definitions). Form mistakes are plain form errors, and platform problems (database, licence) are reported to support over
  the Invardia support link — none of these appear on the Guards page.
- **A hold that is no longer needed clears itself.** ✅ 2026-10-12 — When the plan a guard held is no longer wanted
  (for example the removals were taken back, or the change was applied), the next run finds nothing to hold and
  clears the hold by itself. Nobody has to acknowledge it. A held policy change set reads the same on every page that
  shows it — Approvals, Guards, Get Started and Overview — and the Guards page says what a guard holds right now.
- **A row that cannot be applied is a warning, not a failed job.** ✅ 2026-11-17 (3.1) — When the only problem in
  a run is rows written in a way that cannot be applied (for example a workload role name the workload does not have),
  the job is a warning that names those rows and says what to do — fix the value or remove the row in the grid it
  names. Everything else in the run was done. A real failure, a removal that did not happen or an unknown error still
  fails the job. "Auto-fix available" is said only where a fix can really run by itself on that installation.
- **Your last Global Administrator stays.** ✅ 2026-12-16 (3.1) PIM Manager never takes the last Global Administrator of your tenant away by itself, whatever groups the role comes through. The admin run, offboarding, group retirement and nestings use the same check. If it cannot check, the change waits and is tried again. Only the affected change waits: it is shown on Operations > Guards and in a mail, and a SuperAdmin can release exactly that change.
- **Commit and Run now work right after an update.** ✅ 2026-12-18 (3.1) — After an update, Commit and Run now start the engine right away again.
- **Throttling only when it is throttling.** ✅ 2026-12-18 (3.1) — A run hit by a Microsoft service that did not answer is described as such; only a real rate limit is called throttling.
- **Plans show only real changes.** ✅ by 2026-12-19 (3.1) — The engine recognises assignments that already exist, so its plans show only real changes.
- **No duplicate groups when the directory is slow.** ✅ by 2026-12-19 (3.1) — PIM no longer creates a duplicate group or administrative unit when the directory is slow to show a new one.
- **A new group's first eligibility is retried.** ✅ by 2026-12-19 (3.1) — A first eligibility on a group created moments earlier is retried as a short directory delay, not reported as a failed run.
- **A new group's PIM for Groups membership is retried.** ✅ 2026-10-01 (2.4) — A PIM for Groups membership on a group created moments earlier is retried, not reported as a failed run.
- **An approval hold is never shown as a failure.** ✅ by 2026-12-19 (3.1) — A run with both an approval hold and real errors now reports them separately, so the approval step is never hidden as a failure.

## 7. Engine — Providers / Connectors
- **Map one PIM group to many workloads.** Connectors translate your PIM groups into the
  right access across Entra roles, Azure RBAC, Power BI / Fabric, gallery enterprise apps
  (such as SAP or ServiceNow), and Dataverse / Dynamics 365 — each connector turns on its
  own access prerequisite.
- **Defender XDR & Intune access from the same PIM groups.** ✅ 2026-06-14 — give a PIM group
  a Microsoft Defender XDR (Unified RBAC) security role, or an Intune (device-management) role
  optionally limited to specific Intune scope tags, exactly the way you grant Entra and Azure
  roles. Admins get the workload access by being a member of the group; assignments are
  matched by what already exists (so re-running never duplicates them), and the engine only
  reads at collection time — it makes changes solely when applying your desired configuration,
  and only removes a role you no longer want when you explicitly ask it to prune.
- **Any enterprise app, one connector.** ✅ 2026-06-16 — grant a PIM group an app role in *any*
  enterprise application — gallery apps (SAP, ServiceNow, Salesforce, …) or your own
  line-of-business apps — with a single generic pattern, so you don't need a separate connector
  per app. Name the target app (by its display name, application id, or service-principal id)
  and the app role you want (by the role's name, or leave it blank for the app's default
  access); the engine looks up the role on the app and assigns your group to it. Like every
  other connector it matches what already exists (re-running never creates a duplicate),
  reads-only at collection time, and removes an app-role grant only when you explicitly prune.
  If you name an app role the app doesn't expose, it fails clearly instead of guessing.
- **You decide every policy setting — PIM Manager changes no policy on its own.** ✅ 2026-10-12 — On the
  **Policy settings** page (Templates menu) and in the **Policies** step of Get Started, every policy setting has
  three buttons: **Microsoft default**, **PIM Manager recommendation** and **Keep current**. Each button shows the
  value it stands for, so you see what you choose. This covers Entra role policies, PIM for Groups policies (member
  and owner) and Azure role policies: how long an activation lasts, multifactor authentication, a reason, a ticket,
  approval, how long an assignment may last, and who is notified.
  - **Nothing changes until you choose.** A setting without a choice is left exactly as it is in your tenant. It is
    listed as waiting for your choice — a note, not an error.
  - **A choice is not yet a change.** After you press **Save choices**, the next policy run plans the change and
    holds it. It is applied only when a **SuperAdmin of your tenant approves** that change set under Approvals. One
    policy or a thousand: every change set waits.
  - **A quick selection for all settings.** Three buttons set every setting at once (all to the recommendation, all
    to the Microsoft default, or all to keep current). The page first says what that sets, then asks you to type the
    word **confirm**. The result still waits for a SuperAdmin's approval like any other choice.
  - **The recommendation is always shown.** The PIM Manager recommendation is the value of your policy template, so
    it is there from the first minute. **Keep current** can be chosen before your tenant's values are read, and
    fills in by itself.
  - **Microsoft default** can be chosen for Entra role policies and for PIM for Groups policies. For Azure role
    policies the button is shown switched off, with the reason. A single role or group can have its own choice.
  - **New advice asks again.** When a release changes a recommended value, that setting is asked again. Until you
    answer, your earlier choice stands and nothing changes.
  - **In an MSP setup (Pro), the managing tenant's choices are the default.** They travel to each managed tenant
    inside the signed set it already pulls. A managed tenant can choose differently per setting, and the change is
    approved by a SuperAdmin of *that* tenant.
  - **An existing installation gets no reminder mail for this step.** The Policies step stays open on the Get Started
    page until every setting has a choice; a new installation gets the normal reminder.
- **A group's activation policy is fully managed and self-correcting.** ✅ 2026-06-16 — *(Changed 2026-10-12: this
  applies to the settings you chose a value for, and each correction waits for a SuperAdmin's approval — see the
  entry above.)* The
  engine doesn't just set a PIM group's activation policy once; it keeps the whole policy in
  line with the template you chose — how long an activation lasts, whether multi-factor and a
  justification are required, whether activation needs approval (and who approves), and who is
  notified. On every run it reads the group's current policy back and compares the *entire* rule
  set: if nothing has drifted it changes nothing (re-running is safe and silent), and if anyone
  has altered a setting in the portal it puts it back to your intended policy. Adding or removing
  an approver is detected and corrected too. Existing settings the engine doesn't manage are left
  untouched.
- **Azure resource role policies are managed too.** ✅ 2026-09-13 The settings on Azure roles —
  maximum activation and assignment durations, MFA and justification on activation,
  notifications, and approval where the template asks for it — follow your policy templates,
  exactly as for Entra roles and PIM for Groups. A policy that was only partly configured is
  repaired rule by rule, and approval that is already switched on is never removed.
- **Group owner policies and the full notification set.** ✅ 2026-09-13 The owner-role policy on
  each PIM group is managed as well as the member policy, and the complete set of notification
  settings is applied.
- **PIM only touches what you define.** ✅ 2026-09-25 A policy, group, admin or assignment is
  changed only when your data defines it. Groups, roles and admins that PIM does not manage, and
  break-glass accounts, are never touched, whatever their name. If your data defines nothing at all,
  the engine changes nothing.
- **Moving from v1 changes no PIM policy.** ✅ 2026-09-13 The standard policy templates for Entra
  roles, Azure resource roles and PIM for Groups (member and owner) carry exactly the values v1
  used, and a standing check compares every rule with v1's definitions so they cannot drift
  apart. Templates stored before an update receive new settings automatically, without
  overwriting anything you changed.
- **A safety brake on large or weakening policy changes.** ✅ 2026-09-13 If a run would change
  many PIM policies at once, or weaken protection (for example remove MFA on activation),
  **nothing is changed**: the plan is held and shown for an administrator to approve under
  **Approvals**, which shows each held change set with its settings as current → new and its own **Approve**
  button. The approval covers exactly that plan and nothing else. Held changes stay listed at all times. The brake covers Entra role,
  Azure resource and PIM for Groups policies in every case. Ordinary drift is still corrected
  straight away, and applying a template to a brand-new group's untouched default policy is not
  treated as weakening, so creating new delegations does not trip it. *(Changed 2026-10-12: the brake no longer waits
  for "many" or "weakening". Every policy change set waits, whatever its size, and a **SuperAdmin of the tenant**
  approves it — see "You decide every policy setting" above.)*
- **Only the rules that differ are updated.** ✅ 2026-09-13 A PIM for Groups policy that differs
  on one rule is updated with one change instead of rewriting every rule (Azure resource policies
  are likewise repaired rule by rule), which makes large policy alignments many times faster and
  leaves the rules that were already right untouched.
- **Full set of building blocks.** The engine covers administrative units, groups and group
  owners, admins and their time-limited access passes, Entra roles and role-scoped
  administrative units, group and admin membership, Azure resources, group policies and
  access reviews — all through direct API calls.
- **Import roles, don't type them.** The Manager reads the live list of available roles for
  a service so you pick from real roles instead of risking typos, diffs them against what
  you already have, and lets a super-admin confirm before importing.
- **Only your PIM groups, nowhere else.** ✅ 2026-11-04 — PIM Manager compares, reports, alerts on and changes only the
  groups its definitions name. Your tenant's other groups and their owners never appear in drift, alerts or pages.
  The one place PIM-enabled groups outside PIM Manager show is the tenant-wide delegations view.
- **The daily workload check has a time limit.** ✅ 2026-12-15 (3.1) Each workload in the daily workload check has 10 minutes and the whole run 30 minutes, so the check no longer runs for hours. A workload that runs out of time is reported as not checked, and the log shows when each check starts and ends.
- **Slow workload checks do not hold up the others.** ✅ 2026-12-15 (3.1) — A workload check that takes too long is stopped at its time budget, so the other checks still run.
- **Hybrid worker servers stay out of management.** ✅ 2026-12-15 (3.1) — Hybrid worker servers are shown as not managed (Tier 0), and their local administrators are never synced.
- **Defender roles are not held back.** ✅ 2026-11-16 (3.1) — Defender roles are no longer held back by an outdated prerequisite check; the check runs again right after an update.
- **Your own workloads.** ✅ by 2026-12-19 (3.1) — Define your own workloads (for example SAP) with their roles, or add a quick custom workload straight from the delegation wizard, and export it as a template.

## 8. Discovery
- **No orphan warnings before you have imported.** ✅ 2026-11-12 — An installation that has no definitions yet does not mail "left over" warnings for the groups already in your tenant; they show as "not imported yet" on the Discovery & gaps page. Warnings start after your first import.
- **New Power BI workspaces become ready-to-delegate access groups.** As workspaces appear,
  the solution proposes a correctly-named, tier- and plane-classified access group for each
  one — so a new workspace is delegable minutes after it exists, with the same naming and
  structure as everything else.
- **Renames are tracked, not duplicated.** A workspace, subscription or management group that
  is renamed or moved is matched by its stable identity and the existing access group is
  renamed in place — you never end up with an orphan plus a duplicate.
- **Propose, never auto-assign.** Discovery creates the empty access-group container for a new
  resource (when you opt in to auto-import) but never grants anyone access automatically —
  who gets in stays a human decision. Anything without an auto-import rule is simply listed
  for review.
- **New built-in roles are catalogued automatically.** When a service (Entra, Defender,
  Intune) gains a new built-in role, it is added to the catalog so you can pick it — and an
  already-catalogued role never shows up again as "new".
- **You only ever see what's new.** Each discovery run surfaces only the items you haven't
  handled yet; once an item is acted on it stops reappearing, so the review list stays short.
- **Discovery runs on its own schedule — and only ever shows you what's new.** ✅ 2026-06-17 — the
  solution can scan for new Azure scopes (subscriptions and management groups) and new Power BI
  workspaces on a regular cadence, entirely in the background, so a freshly-created resource becomes
  ready to delegate without anyone remembering to run a scan. Each scheduled pass is careful in three
  ways. It **remembers what it has already surfaced**, so an item you've already seen never reappears
  on the next run — the review list stays short and only genuinely-new resources show up. It is
  **safe by design**: a scheduled run can only ever *propose* — it creates an empty, correctly-named
  access-group container for a new resource where you've opted into auto-import, and it renames an
  existing container in place when a resource is renamed (matched by stable identity, so you never get
  an orphan plus a duplicate). It **never deletes**: a resource that has disappeared is surfaced for
  you to look at, but a scheduled run will never remove access on its own — destructive cleanup stays
  a deliberate, human decision. Everything a scheduled pass decides to do is staged onto the normal
  change pipeline (the same one your reviewed commits use), so nothing is granted without going through
  your usual review and approval. A preview ("what would this find") mode reports without changing
  anything.
- **Discovery and gaps — one page for what is in your tenant and not delegated yet (Pro).** ✅ 2026-10-12 — The
  separate Discovery page and the page for what is and is not delegated are now **one page, Discovery and gaps,
  under the Access menu**. It replaces the Discovery inbox of 2026-09-27.
  - **What it lists.** Entra ID, Intune and Defender XDR roles, Power BI workspaces, Azure subscriptions and
    management groups, Administrative Units, PIM for Groups and, with a hybrid worker, Windows servers. Each item
    is covered or a **gap**. The page also shows groups that hold nothing and privileged groups PIM Manager does not
    manage.
  - **It opens on the gaps.** The list starts on Status = Gap. Each gap comes with a ready proposal, named by your
    own naming convention.
  - **Stage what you want.** Tick the gaps and press **Stage selected gaps into Pending changes**. They are reviewed
    and committed like every other change, and nothing is granted to anyone by the page itself.
  - **Ignore, and bring back.** **Ignore** takes a gap off the list and out of the gap count. Status = Ignored shows
    who ignored what and when, with **Bring back**. Ignoring changes nothing in your tenant. What you had ignored on
    the old Discovery page stays ignored.
  - **Both buttons count gaps.** Stage and Ignore each say how many gaps are selected. One line says how many of the
    gaps shown are selected, how many groups and roles that creates, and how many gaps have no ready proposal.
  - **A workload that was not read says so.** A plain block per workload says that it was not read, what is missing
    and the steps to fix it, with **Check again**. A workload that was not read is never shown as covered.
  - **No number in the menu.** A gap is a warning, so it puts no number and no dot in the menu.

- **Import your departments straight from Entra.** ✅ 2026-06-15 — point the solution at a group
  naming convention (for example `ORG-*`) and one click pulls every matching Entra group in as a
  department for approval routing, with each group's owners brought along as the people who
  approve for that department. Re-import any time: nothing is duplicated, no department is removed,
  and an owner that is already set stays. If Entra has another owner, you see both side by side
  before anything is saved, and tick the ones you want to take from Entra. You set
  and confirm the pattern right in Settings before importing.
- **Intune and Defender XDR are read with the connector.** ✅ 2026-12-04 (3.1) Discovery and gaps reads your Intune and Defender XDR roles as soon as the Intune + Defender XDR connector is on. Check again reads them first, then refreshes the page.
- **Findings stay when a source is off.** ✅ 2026-12-15 (3.1) When you switch off a source, its earlier findings in drift and coverage stay listed as not known. They are not shown as fixed just because the source is off.
- **Switched-off sources are not shown as fixed.** ✅ 2026-12-15 (3.1) — Findings from a source you switched off are kept as "not known" instead of being shown as fixed.
- **Overview and Discovery agree.** ✅ 2026-11-12 (3.1) — The gap numbers on the Overview now match the Discovery & gaps page.
- **Microsoft's PIM-only mode per Azure subscription.** ✅ 2026-12-20 (3.1) — PIM Manager reads once a day whether Microsoft's PIM-only mode is on for each Azure subscription it manages and shows it on Discovery and gaps. Home warns you when Deny would refuse a right the engine still needs there. PIM Manager only reads it.

## 9. Auth / Identity
- **The web portal never reads your directory.** ✅ 2026-11-16 — The internet-facing PIM Manager portal makes no
  Microsoft Graph call at all. The people and group pickers, and every check that turns a name into an account, search
  PIM's own database. The engine — which is not reachable from the internet — reads the directory and keeps that database
  current: the people and groups PIM already works with, plus any name an admin types that is not stored yet (the page
  shows "looking it up…" for about a minute, then the answer). The portal's identity therefore needs no directory-read
  permission.
- **Sign-in by Microsoft's built-in Container Apps sign-in, with no secret.** ✅ 2026-11-15 — the PIM Manager page,
  its API and its AI assistant endpoint sit behind Microsoft's own sign-in for Azure Container Apps. Microsoft's platform
  checks every request's sign-in before it reaches PIM, and refuses a request without a valid Entra sign-in for PIM. The
  sign-in uses no password or client secret: the Manager's managed identity proves the app to Entra. Signed-in sessions
  are kept in the customer's own storage account, which accepts no shared keys. You choose the account you sign in
  with, so an admin account can be used instead of the account signed in to the computer. The only address that answers
  without a sign-in is the standard discovery document that tells an AI assistant where to sign in; it holds no data.
- **Signing in works whatever an administrator is called.** ✅ 2026-09-22 — the Manager verifies that the two
  identity headers its authentication front door supplies describe the same person, and only then accepts the
  sign-in. An HTTP header can carry plain English letters only, so a display name with a space or an accent
  arrives encoded (`S%C3%B8rensen`) while the companion record carries it as written — and the two were compared
  letter by letter, so every such administrator was refused with *"no authenticated principal — this app must be
  reached through its authentication edge"*, blaming the deployment for a front door that was working. The
  comparison now understands the encoding. *Why it matters:* it is the difference between "nobody outside a
  narrow set of names can use the tool" and "everyone can", and the check it protects — a name header without
  its matching record, or naming somebody else, is still refused — is unchanged.
- **An admin whose first-time sign-in pass has expired is rescued automatically.** New admin
  accounts are handed a time-boxed Temporary Access Pass so they can sign in and register their
  own MFA. If nobody uses it before it expires, that admin previously had **no way back in at
  all** — and the system reported everything as healthy, because it only checked whether a pass
  existed, not whether it still worked. It now checks that the pass is genuinely **usable**, and
  shows an admin whose pass has lapsed. *(✅ 2026-08-21, verified against a live tenant.)*
  **Each admin gets one pass automatically.** When that pass expires, the system does **not**
  mint and mail a new one on its own. A new pass is issued only when an administrator clicks
  **Reset TAP** in the Manager.
  - **It refuses to issue a pass it cannot deliver.** If the notification mailbox is not set up,
    the recipient address is missing, or email is switched off, the system **changes nothing** and
    says why. A sign-in credential that was created but never reached anyone is worse than the
    expired one it replaced — so it will not create one it cannot hand over. If a pass is issued
    and the email then fails anyway, that is now reported loudly rather than passing silently.
  - **It never issues in a loop.** Once an admin holds a working pass the system leaves it alone;
    and if it cannot read an admin's current state, it deliberately does nothing rather than risk
    issuing a new credential on every cycle.
  - **The button tells you when it cannot work.** ✅ 2026-09-24 Without a notification mailbox, **Reset TAP** in
    Accounts & TAP is disabled and says why. A click always answers, even before the list under the grid has
    finished loading.
  - **The code only ever appears in the email** — never in a web response, on screen, or in an
    audit record. Passes can also be re-issued on demand from the Manager by an administrator; the
    re-issue is queued, applied by the engine, and mailed to the account owner's address (below).
    If that mail cannot be delivered, the existing pass is left untouched.
- **Admin mail goes to the person behind the admin account.** ✅ 2026-09-12 An admin account
  usually has no mailbox of its own, so mail about it — the welcome mail and its Temporary
  Access Pass — goes to the account owner's everyday office address: the forwarding address
  recorded on the account when forwarding is switched on, otherwise the manager address. The
  admin screen shows exactly which address a mail will go to, and a value that is not a real
  email address is refused rather than used — with no valid address, nothing is issued.
- **Mail is sent as the environment's own identity, from one mailbox only.** ✅ 2026-09-13 A hosted
  environment sends notification mail as its managed identity, with the right to send limited to
  the configured sender mailbox. No tenant-wide send permission is granted, and a refused send
  names the identity and the exact grant that is missing.
- **Every cloud admin gets a Temporary Access Pass, on time.** ✅ 2026-09-13 A pass is issued to
  every cloud admin account (on-premises AD admins cannot hold one), respects the start date you
  set, is issued once, and follows your tenant's own pass policy (for example one-time use).
- **100% direct API, no modules.** Authentication runs entirely over REST, so the solution
  works in a clean container with nothing pre-installed.
- **Managed identity or certificate, not shared secrets.** A hosted environment runs the engine
  and the Manager as the containers' own managed identities, so there is no credential to store or
  rotate. An engine that runs on a server signs in as an application with a certificate from the
  machine certificate store. A client secret is accepted only where a platform requires one — for
  example the Manager's sign-in registration — and grants sign-in only.
- **No secrets in configuration.** Access uses a managed identity or a Key Vault pointer;
  settings live in the database and seed files never carry secrets.
- **Tells you exactly which permission is missing.** When a call is refused for lack of
  permission, the tool no longer stops at a bare "access denied" — it names the precise
  permission to grant (for the automation identity) or the privileged role you need to
  activate (when you are signed in as yourself), and points at the one script that grants
  it. No more guessing which consent is missing. *(✅ 2026-06-14)* The same "name the exact
  fix" guidance now also covers **Azure resource (RBAC) refusals** — an Azure
  "AuthorizationFailed" is recognised as a missing **Azure role at the scope** (not a
  directory consent), so the hint says to grant or activate the right Azure role on the
  subscription / management group rather than pointing you at the wrong place — and the
  newer workload connectors (Microsoft Defender XDR, Intune, and granting a group an app
  role in any enterprise application) each name their own exact permission too. *(✅ 2026-06-17)*
- **Tells you what to activate BEFORE you act — not after a failure.** When you are signed
  in as yourself and start a privileged change (for example configuring a PIM policy,
  managing an administrative unit, or assigning an app role), the tool checks up front
  whether the directory role that action needs is **currently active** for you. If it is
  only *eligible* and not yet activated, you get a clear "activate this role in PIM first"
  prompt **before** the change is attempted — so you activate once and proceed, instead of
  driving all the way to an "access denied" and then starting over. If the right role is
  already active you are never interrupted, and an emergency super-admin path is never
  blocked. *(✅ 2026-06-17)*
- **Always shows the account picker — never reuses a stale login silently.** Interactive
  sign-in always lets you confirm which account you are using, and forces a fresh sign-in
  when the cached account is not the one you expected, so you can't accidentally act as the
  wrong identity. *(✅ 2026-06-14)*
- **Explains on-prem AD failures instead of hiding them.** If an Active Directory action
  fails, the tool reports *why* — the identity it actually ran as, whether it had a domain
  logon and Kerberos tickets, and whether a domain controller was reachable — so you know
  whether to fix the credential, the network/DNS, or the target object's rights. *(✅ 2026-06-14)*
- **MFA-gated admin console (optional).** The privileged Manager console can require a fresh
  multi-factor sign-in before it opens, so a copied script can't be replayed without you
  passing MFA. When the console runs centrally behind Entra sign-in, that gateway already
  enforces MFA, so the local gate stays out of the way. *(✅ 2026-06-14)*
- **Scripts and services use the Manager API — only the applications you list (Pro).** ✅ 2026-11-01 — A script or a
  service works with the PIM Manager through its own Entra application. No application is accepted until a SuperAdmin
  adds it on **Manager access & roles › API applications**; every SuperAdmin is told by mail. Each application gets the
  Reader or Admin role. Setup: `Set-PimManagerApiAuth.ps1` (it shows its plan first).
- **Manage settings with code, not only in the page (Pro).** (3.1) — An application with the Admin role changes your
  settings and saves them through the same checks as a person. Switching something on, adding to it or making it stricter
  is saved at once; switching a protection off, lowering a requirement or shortening a retention waits for a SuperAdmin.
  An application never approves. Export every setting as one JSON file and import it again (secret values are never in
  the file). Set up a new environment in one go: one file with your settings and the permission packs to switch on, a
  preview first, then apply once, with a result per change (`Invoke-PimManagerApi.ps1`). Some settings stay with people:
  who signs in and approves, break-glass accounts, licence and edition, which applications may use the API and the
  second-person rules. Since 2026-11-16 the Manager accepts only application sign-ins that say they are an application: if you
  already use API applications, run `Set-PimManagerApiAuth.ps1 -Apply` once after the update, or your scripts are refused.
- **Scripts propose changes to admins and their roles (Pro).** (3.1) — Scripts can propose changes to admins and their
  roles; a person with the Approver role approves each one, and it is then saved through the same checks as a change made
  in the page. Proposals always show on the Approvals page. The audit trail shows the application that proposed it and the
  person who approved it.
- **Invardia support fixes known problems, with your approval (Pro).** (3.1) — Invardia support fixes known problems
  and can make the change you ask for on a support ticket. Each fix waits on the Approvals page until an Admin or
  SuperAdmin of your environment approves or rejects it; a SuperAdmin can choose to apply fixes automatically instead
  (Settings › Manager access & roles › Support access: "Wait for approval by your admins (default)" or "Apply
  automatically"). (*changed 2026-11-24, 3.1: before, fixes applied automatically unless you chose to approve them;
  an environment where a SuperAdmin chose "Apply automatically" keeps that choice.*) Your admins get a mail for every such change. Each
  change carries the ticket number, goes through the same checks as your own changes and is shown in the audit trail.
  When a Defender XDR role that your PIM definition names is missing, support can create it on a ticket with exactly the
  permissions your definition lists. Support can make a few security settings stricter,
  never looser, and can set the domain for new admin accounts to a verified domain of your tenant; every other setting
  is yours alone. What only a person at your organization should decide, support can only propose, also with "Apply
  automatically": who owns, approves and reviews, where access passes and notices go, an admin's level, a policy that asks
  for less, every new or changed role, a new group, admin or administrative unit, a new assignment that is active, has no end or lasts longer than your standard, every change that gives somebody
  access in tier 0 or 1, and everything about a break-glass account. A SuperAdmin approves or rejects it, and gets a mail about it
  (*changed, 3.1*). Support is on by default; your admin
  runs `Set-PimManagerApiAuth.ps1 -SupportApp` once to let it in.
- **Every update checks the rights of the web app's identity.** — After every update
  has rolled and is healthy, the updater checks the rights of the identity the PIM Manager web app signs in as against the
  list of rights PIM approves for it. It takes no right away: a right outside the list is named in the update run and handed to
  Invardia support. If you want such rights removed, set `PIM_WEB_TRIM=remove` on the update job. The same
  check lists database admin access of support that no open session and no active ticket explains, and database users of identities that no
  longer exist (listed only). Your admins get one mail when something is found for the first time. The check
  never stops or rolls back an update. `PIM_WEB_TRIM=off` on the update job switches it off.
- **No stored client secrets.** ✅ 2026-12-12 (3.1) PIM Manager's services sign in with certificates or managed identities. The runtime refuses a client secret.
- **One sign-in, one change.** ✅ 2026-12-13 (3.1) When signed requests are enforced, each change needs its own sign-in token. A token that was already used for another change is refused: the attempt is recorded, not run. Reading is unaffected.
- **A clear message when there is no SuperAdmin.** ✅ 2026-12-18 (3.1) — When nobody is SuperAdmin, every page says so and explains what to do. When the installation names SuperAdmins that PIM Manager cannot find in your directory, the notice names the setting to check on the PIM Manager container app; each name must be the person's full sign-in name.
- **Support adds a person only after your approval.** ✅ 2026-12-18 (3.1) — When Invardia support asks to add a person to PIM Manager or raise a role, a SuperAdmin of your installation approves it first by default, and your SuperAdmins and alert recipients get a mail with the ticket number. The request is checked again when it is approved and again just before it is applied. Support never removes anybody and never lowers a role.
- **Support access extensions are audited.** ✅ 2026-12-18 (3.1) — An extension of support access is recorded in the audit log with its reason.
- **An unreadable sign-in proof setting is never "off".** ✅ 2026-12-18 (3.1) — A sign-in proof setting that cannot be read holds changes and tells admins to contact support; it is never treated as off.
- **Changes to the sign-in proof setting are noticed.** ✅ 2026-12-18 (3.1) — PIM Manager notices when its sign-in proof setting is changed outside PIM Manager, records it and alerts once.
- **No role, no access.** ✅ 2026-12-28 (3.1.119) — In a new installation, a person who signs in and has not been given a role sees nothing. An existing installation keeps its setting; an administrator can change it with one button under **Settings › Manager access & roles**.
- **Your sign-in renews itself.** ✅ 2026-11-16 (3.1) — Your PIM Manager sign-in renews itself before it expires, and a workload role deleted after it was applied shows as a warning, not a failure.
- **Unverified scope means no change.** ✅ by 2026-12-19 (3.1) — A change is refused when PIM Manager cannot verify the delegated admin's scope.
- **Readers added under the right account.** ✅ 2026-10-10 (2.4) — Alert recipients and department owners whose mail address differs from their sign-in name are added as Readers under the right account.
- **Department owners can read PIM Manager.** ✅ by 2026-12-19 (3.1) — When you set a department owner, they get Reader access to PIM Manager by default, with an option to create an admin account for them too.

## 10. Delegation model
- **Existing accounts get delegations only.** ✅ 2026-11-12 — An administrator of the type "Existing account (office user)" receives PIM delegations, and nothing else: PIM Manager never creates, renames, changes, disables or deletes the account, and the hybrid worker never touches it in Active Directory. PIM Manager also never changes any account it did not create itself.
- **Two-tier group nesting at the core.** Admins are added to direct groups (by role, task,
  process, cross-org or department) which nest into permission groups that hold the actual
  roles and scopes. This delivers least-privilege access across many apps by reusing group
  nesting and RBAC — and it's the heart of the model.
- **Nesting into a role-assignable group is always Eligible — and old Active nestings are one click
  from fixed.** ✅ 2026-09-13 Microsoft Entra refuses an *Active* membership of a group inside a
  role-assignable group, so such a delegation could never reach the tenant. Every wizard now writes
  that kind of nesting as **Eligible**, whatever else is chosen, and a delegation made Eligible is
  written Eligible everywhere. An existing Active nesting of that kind is reported by validation as
  an error with a one-click **Set to Eligible** fix (staged to Pending changes for you to commit),
  and the engine lists it under Engine logs & errors instead of skipping it silently.
- **Direct groups by type, including projects and cross-organisation teams.** ✅ 2026-09-12 A new
  direct group asks what it is — role, organisation, department, process, project or cross-org —
  and is stored with the other groups of that type; department and process groups are created by
  the engine like every other group, and the wizard adds the group type's administrative unit when
  it is missing.
- **Everything is a group.** The thing you grant is always a group; administrative units
  and Azure scopes are only the *where*, never the *who*. Delegation is simply group
  membership.
- **Every group has an owner — automatically.** Groups are never created without an owner;
  the owner is resolved from the assignment, the sponsor, or the department-to-owner
  mapping.
- **Scoped portal admins.** A delegated/portal admin profile carries the services, tier and
  level ceilings, scopes and the set of admins they may manage. A workload owner sees only
  the groups they own, and even the admin list is filtered so they cannot see the most
  privileged tiers. Super-admins bypass the scoping.
- **Invite an external consultant straight into the delegation model.** ✅ 2026-06-15 Bring an
  external consultant in as a cloud guest and place them into a delegation group in one step:
  the solution prepares the guest invitation and, at the same time, the consultant's admin record
  and their membership in the chosen delegation group — all staged for the normal Review & Save
  flow, so nothing is granted until you confirm and the engine applies it. Guest invitation is
  cloud-only (you cannot invite a guest into on-prem Active Directory), and only an operator with
  the guest-invite delegation right (or a super-admin) may do it. If your tenant does not allow guest invitations,
  the engine stops at once, changes nothing, and names the External collaboration setting to change.
- **Self-service consultant enable / disable.** ✅ 2026-06-15 A department or service owner can
  switch one of *their own* managed consultants on or off from the console — without a central
  request. The action is allowed only for the consultants that owner manages (a super-admin may
  toggle any), and it is queued as a normal account change that the engine applies, so it is
  audited and reversible like everything else.
- **Local self-service delegation — no central request needed.** ✅ 2026-06-14 When you run
  the solution for your own organisation, your local IT can self-delegate any permission,
  including the most privileged, without raising a request to a managed-service provider —
  full local autonomy. In a managed-service setup that self-grant path is closed instead, and
  an organisation can additionally pin specific privileged groups as "enforced" so they can
  never be locally overridden. Super-admins are never locked out, and a self-delegation is
  recorded as an ordinary assignment so it is audited and offboarded like any other.
- **Two clearly separated approvals — one yours, one the platform's.** ✅ 2026-06-14 *Delegation
  approval* (who may be added to a group) is handled by the solution: it can route to a
  department — automatically resolving the department to its responsible people — and it
  layers and escalates as a request ages. *Activation approval* (approving an activation in
  the moment) is handled natively by Microsoft Entra PIM. Because Entra only accepts named
  people as approvers, the solution automatically turns any department or role persona into
  the actual people before it configures the policy, and refuses to publish an approval rule
  that would end up with nobody to approve. The two are never confused, and the solution never
  sends activation emails — Entra does that.
- **Reachability by classification — privileged-workstation aware, opt-in.** ✅ 2026-06-14
  (opt-in default OFF ✅ 2026-06-15) Each delegation can carry a network-reach classification
  derived from its tier, plane and level — for example the most privileged tier is confined to
  the privileged-workstation (PAW) segment, the management plane is limited, and broad workload
  roles reach the whole corporate network. **Privileged-workstation detection is opt-in and OFF
  by default**: out of the box nothing is confined to a PAW segment (so a tenant that does not
  run privileged workstations is never blocked), and you turn it on with a single setting when
  your environment is ready for it. The classification is fully configurable to match your own
  segmentation, and emergency super-admin access is never locked out.
- **A membership added outside PIM is shown as what it is.** ✅ 2026-12-05 (3.1) A group membership that was added outside PIM is shown as its own state, instead of a repeated alarm.
- **A delegation is removed once.** ✅ 2026-10-28 (3.0) — Removing the same delegation twice no longer queues it twice; the page shows "already queued".
- **A tag in use is refused.** ✅ by 2026-12-19 (3.1) — Creating a definition with a tag that is already in use is refused with a clear fix hint; existing duplicates are shown as a warning.
- **Make standing access eligible, many at once.** ✅ 2026-12-20 (3.1, Pro) — On Delegation overview a SuperAdmin can make many standing role assignments eligible at once, after a preview. Above your bulk limit (five unless you changed it), you confirm by typing the number; if a second person must approve, another SuperAdmin does. Each row can be undone for 30 days.
- **Custom extensions on Policy templates.** ✅ 2026-12-20 (3.1) — The Policy templates page lists Microsoft PIM's custom extensions and the role and group settings that use them. PIM Manager only reads them.

## 11. GUI / Manager

- **System Documentation: the architecture and security report of your installation.** ✅ 2026-11-26 (3.1) — **Settings > Documentation**, tab System Documentation, shows, read live, PIM Manager's own identities and the rights they hold with the reason (expected, missing, extra), the Azure resources and network exposure, the features, the data flows, the change history and the findings. Export it to PDF or JSON. Admin and SuperAdmin only. *(Changed 2026-11-26, 3.1: the page was called Environment report.)*
- **Security image release overview.** ✅ 2026-11-26 (3.1) — **Operations > Security image release overview** lists PIM Manager's own security image releases: when each Microsoft update was detected, when work started, when it first reached each update ring, and the hours between. A time that was not recorded shows as "not recorded", never a guess. Pick the last 7, 30, 90 or 365 days. Read-only, for every signed-in role.
- **Access packages.** ✅ 2026-11-12 — Create access packages from the Create menu, see them in a list with their state, pause and resume them, and find them in the access map. Each package gets new groups of its own (their names end in -AP); existing groups are never used or renamed. When anything is in doubt, the package pauses and says why.
- **Saving policy settings shows the whole way to the result.** ✅ 2026-11-12 — After you save your policy choices, the page shows the change being planned, then waiting for your approval (with Approve all on the same page), then approved and applied. Every policy change still waits for a SuperAdmin's approval of the exact plan; you can approve your own change.
- **The overview counts gaps the same way as Discovery & gaps.** ✅ 2026-11-12 — The overview's gap figures come from the coverage check and open the Discovery & gaps page. Policy settings you have not chosen yet show as information, not as something wrong.
![PIM Manager — Home / Overview dashboard](img/manager-home.png)
*The Manager opens on Home: red/amber/green attention tiles for engine health, validation findings, break-glass, delegation by tier, gaps, expiring access and pending reviews. (Synthetic demo data.)*

- **Four words that mean four different things — defined once, on the screen where you choose.** ✅ 2026-09-22 —
  **Stop managing**, **Remove**, **Revoke** and **Delete** act on three different things, and the difference
  decides whether somebody still has access tomorrow. Every list that offers them now carries the same short
  table, and the same wording appears in each confirmation:

  | word | acts on | what happens | undo |
  |---|---|---|---|
  | **Stop managing** | the delegation **row** | the row leaves the product; the access stays exactly as it is and nobody loses anything | yes — add the row back |
  | **Remove** | the **access** that row grants | that exact assignment is taken away on the next run, then the row is deleted (it is a one-time instruction) | no |
  | **Revoke** | the **live** assignment, now | taken away immediately. When a row gives this **person** exactly that Entra role for the whole tenant, or that place in a group, the row goes too and the access stays away. For any other assignment, such as one that a **group** has, the row stays: while it says *Assign*, the access is **created again** on the next run | no. For a person: add the row again. For a group: it comes back unless you also Remove |
  | **Delete** | the **group** itself | roles removed, members taken out, group deleted | no |

  **Revoke** is the word that used to surprise people. What you revoke for a person stays away, and the
  history shows which row was taken out. What you revoke for a group comes back while the row of the group
  says *Assign*. The revoke screen says so, and every removal dialog shows the table so the right act is
  one click away.

- **Take a delegation away, from the list or from the map.** ✅ 2026-09-22 — a delegation row now has a
  **⊖** that removes the access it grants: the engine takes that exact assignment away on its next run and
  then clears the row. The same act is what the Access map stages when you remove a link. Both are staged,
  both are reversible until you commit, and a row waiting to be removed shows it — with a one-click undo.

- **Two clearly different ways to get rid of a group — and the screen says which is which.** ✅ 2026-09-22 —
  on any list of group definitions, each row now offers both:
  - **✕ — take the row out of PIM.** The group stays in your directory, everyone keeps the access they
    already have, and the product simply stops managing it. Use it when the group should live on but
    somebody else owns it from now on. The bulk button above the list does the same thing for every
    selected row, and now says so in those words.
  - **🗑 — delete the group.** The product removes the directory roles the group holds, takes every member
    out, and deletes the group itself. This cannot be undone, so it is **refused** while any delegation or
    any live assignment still gives somebody access through that group — and the refusal names them and
    offers to take you there. The dialog also tells you whether automatic group deletion is switched on in
    your environment, so you are never told something was deleted when it was not.

  Both are staged: nothing happens until you commit, and you can back out until then. A short line above
  the list answers the question directly — which button do I want, and what survives each one.

- **Turn any Manager feature on or off in Settings — roll out gradually.** ✅ 2026-06-16 — every
  screen in the Manager (each tab and major panel) can be switched on or off from a **Features** panel in
  **Settings**, so you can introduce capabilities to your team **one at a time** rather than all at once.
  Turn a feature off and its tab simply disappears from the menu on the next page reload; turn it back on
  when you're ready and it returns. Core, everyday screens are on out of the box; newer or more advanced
  screens start off so you can enable them deliberately as you adopt them. A few essential screens (**Home**,
  **Audit**, and **Settings** itself) are always on, so you can never accidentally hide the way back in.
  Changing the feature set is restricted to a senior administrator and every change is recorded in the audit
  trail. Because the on/off choices are saved in the same place the rest of the Manager reads, what you see
  in the menu always matches what's actually enabled.
- **Six menus named after what you came to do.** ✅ 2026-06-16, reorganised ✅ 2026-09-14 — the
  Manager's screens sit under **six top-level menus** so a security leader or a first-time admin can
  find anything in seconds:
  - **Overview** — the Home dashboard.
  - **Access** — the Access map, role look-up, create access, **Discovery and gaps** (since 2026-10-12),
    change existing access, admin accounts
    and Temporary Access Passes, guest/consultant invitations, departments & owners, and all records.
  - **Pending changes** — check for problems, and the one review-and-commit queue.
  - **Jobs** — jobs & status, **Engine logs & errors**, and the **Job schedule**.
  - **Reviews & controls** — review standing access, approvals, **Drift: live vs desired**, access
    reviews, tenant conformance, reports and managed tenants.
  - **Audit & Settings** — the audit trail, Settings, and direct links
    to the Settings sections for Manager access & roles, the emergency override (break-glass) and mail
    templates, plus Support. *(The separate page for newly discovered resources is gone since 2026-10-12: see
    Discovery and gaps under Access.)*

  Every entry says in one line what the screen does. A menu shows a red number only for an error or for an approval
  that blocks work (see "The menu shows a number only for an error or a blocking approval" below). The former Daily
  operations menu is folded into Reviews & controls; permission template packs are a section in Settings, and
  access & roles, emergency access and mail templates are pages of their own.

  ![The six-menu navigation with a dropdown open](img/manager-nav.png)
  *The six top-level menus, each entry described in one line and carrying an attention count. (Synthetic demo data.)*

- **In-context guidance + consistent panel states on every screen.** ✅ 2026-06-17 — every screen now
  carries a short, collapsible **"what this is & how to use it"** banner at the top, so a first-time admin
  always knows what a tab is for and the next step to take — no guessing. Across the whole Manager the
  **loading, empty and error** moments look and read the same: a screen is never left blank, an "empty"
  result says so in plain language (rather than showing nothing), and a problem is shown as a tidy,
  readable message instead of a raw technical error. Screens that talk in terms of privilege **tiers and
  planes** (the delegation map, role lookup and reports) include the same plain-language **tier / plane
  legend** inline, so the vocabulary is explained right where it's used. The guidance can be collapsed once
  you know your way around, and it's a presentation layer only — it changes nothing about how the Manager
  behaves.
- **Home / Overview — "what needs my attention" at a glance.** ✅ 2026-06-15 — the Manager now
  opens on a **Home** dashboard instead of dropping you straight into the map. It summarises the
  health of your privileged-access estate in clear red/amber/green tiles, each of which you can
  click to jump to the tab that owns the detail:
  - **Failed jobs / engine health** — how many background jobs failed, what's running now, when the
    last run was and whether it succeeded, and when the next run is due (so an overnight failure is
    visible the moment you log in, not buried).
  - **Validation findings** — the current count of blocking errors and warnings from the pre-flight
    checks.
  - **Break-glass** — whether an emergency override is active right now, who activated it, and when
    it expires.
  - **Delegation by tier (L0–L9)** — how your delegation groups are spread across privilege levels
    (Azure levels follow the management-group layer: Tenant Root Group L3, one level per layer below,
    up to L9).
  - **Gaps, orphans & unmanaged** — groups that reach nothing, admins who reach nothing, and
    targets no group manages.
  - **Expiring access (next 14 days)** and **pending access reviews** — what needs renewing,
    revoking or deciding soon. ✅ 2026-09-13 Expiring access opens instantly from the scheduler's
    active-assignments snapshot and shows when that snapshot was taken; pending access reviews, which
    are still read live, load only when an admin asks for them — so opening Home never slows the
    Manager down for anyone else.
  Every tile is backed by real engine/job/validation/audit data with an honest empty state — there
  are no decorative or dead tiles. A red number on the Home entry counts only errors and approvals that
  block work; warnings are listed on the page and put no number in the menu (since 2026-10-12).
- **The menu shows a number only for an error or a blocking approval.** ✅ 2026-10-12 — A number in the menu now
  always means "act on this". It appears, in red, for something that **failed** (a failed job, a failed entry in
  Pending changes, a validation error) or for an **approval that holds work back** (an approval request, a held
  change set). Warnings — gaps, validation warnings, corrected drift, policy settings waiting for a choice — are
  listed on their own page and put **no number and no dot** in the menu. Things that wait without blocking (an open
  Get Started step, changes waiting to be committed) show no number either; their page keeps its own count. On the
  pages themselves a warning is amber, never red.
- **Get support from inside PIM Manager.** ✅ 2026-10-12 — A **Get support** button opens a support ticket at
  Invardia without leaving the product. It is on the Support page, on the log of a failed job, in the Overview
  attention list and on a Get Started step that is not done. The ticket is pre-filled with what you were looking
  at (the page, the job or step, the version, the update ring and a piece of the log with secrets removed). **You
  see everything and can change it before it is sent.** Afterwards you get the ticket number, a link to the customer
  portal and a link for uploading files, and the page lists this environment's tickets. Admins and SuperAdmins can
  use it. It needs the install key that comes with a Pro or trial licence; without one the page shows the support
  page and the contact address instead.
- **A missing engine permission is impossible to miss.** ✅ 2026-09-13 When the scheduled engine is
  refused a permission, the permission banner on Home turns **red** and names what was refused — it
  checks the engine's identity, not only the Manager's own.
- **Alerting — get told when something goes wrong.** ✅ 2026-06-15 — choose who is emailed and
  which events raise an alert (an **engine/job run failure**, **configuration drift**, **access
  expiring soon**, **break-glass use**, or a **change without a sign-in proof**) from the Home/Settings **Alerting** panel. Alerts are
  delivered through the same notification path as every other PIM email. If no sender mailbox is
  configured yet, the panel says so plainly ("configure to enable") and prepares the alert without
  sending — it never silently drops or fakes a notification. A **Send test alert** button confirms
  the wiring end-to-end.
- **Alerts you can trust — a feed of what was pushed out, with proof of delivery.** ✅ 2026-06-17 —
  alerting now keeps a durable **Recent alerts** feed: every alert that fired is recorded with **when**
  it fired, **which event** it was, **who was notified**, and whether it was actually **delivered** or
  only **prepared** (when no sender mailbox is configured yet). This turns a claim like "the owners were
  notified when break-glass was used" into something you can **verify** — the feed is the proof. Two
  more refinements ship with it: **access expiring soon** now actually raises an alert when the Manager
  finds time-bound access about to lapse (previously it was an option you could tick but nothing fired
  it), and a **debounce** stops the same recurring condition (for example, the same drift on every run)
  from emailing you over and over — you get told once, not on a loop. The feed appears on the Home/Settings
  **Alerting** panel with a one-line "delivered vs not delivered" summary, and a compact "Recent alerts"
  rollup is on the **Home** dashboard. As with all PIM email, when no sender mailbox is configured the
  alert is recorded honestly as "prepared, not delivered" — never faked.
- **Alerts to Microsoft Teams (or any webhook), not just email.** ✅ 2026-06-17 — alerting is no longer
  email-only. From the same **Alerting** panel you can add an **outbound webhook** so the same events
  (engine/job failure, configuration drift, access expiring soon, break-glass use) are also pushed to a
  **Microsoft Teams** channel or a **generic JSON** endpoint of your choice. Paste a Teams *Incoming
  Webhook* URL and the format is **auto-detected** (a tidy Teams card, colour-coded by severity, with the
  event, tenant, time and a link back to the Manager); point it at any other endpoint and it sends a clean
  JSON payload a system like a Logic App or a ticketing tool can act on. The webhook fires **in addition to**
  email — and an alert can be **Teams-only** even if no mailbox is configured — so a team that lives in Teams
  gets told there without setting up mail at all. Every webhook send is recorded in the **same Recent alerts
  feed** as email (delivered vs prepared-only), so the proof covers both channels. The Manager only ever posts
  to a **public https** endpoint: a mistyped, plain-http, or internal/loopback/private URL is **rejected with
  a clear reason** and the channel stays off, so an alert can never be sent somewhere unintended.
- **Operational policy — configure the defaults from the tool, not out-of-band.** ✅ 2026-06-16 — an
  **Operational policy** panel in **Settings** lets an administrator set the core operational defaults
  in one place, so they no longer have to be applied by hand or left unset:
  - **Expiry defaults** — the default and maximum length of a time-bound activation, and the ceiling
    for an eligible assignment, chosen from sensible standard durations.
  - **Require MFA on activation** — a single toggle for whether activating privileged access must be
    backed by multi-factor authentication.
  - **Connection-sanity** — the timeouts and required-checks used to validate the tenant and database
    connection (how long a SQL or Graph probe may take, and whether each must succeed).
  Settings are saved to the same configuration store the engine and scheduled jobs read, so what you
  see in the panel is what the system actually uses. Invalid entries are **rejected or safely clamped
  with an explanation shown in the panel** — never silently dropped — and a sensible secure default is
  always in place (MFA on, conservative durations) even before anything is customised.

  ![Settings — naming conventions and operational policy](img/manager-settings.png)
  *Settings: naming conventions with a preview of the names they produce, operational-policy defaults, alerting and feature toggles, all stored where the engine reads them. (Synthetic demo data.)*
- **"Who can do what" report — and the reverse.** ✅ 2026-06-16 — a **Reports** tab answers the two
  questions every access audit starts with, instantly and with evidence to hand to security or auditors:
  - **Pick a person → everything they can reach.** See every privileged target the person can
    activate — Entra roles, Administrative-Unit-scoped roles, and Azure resource roles at their scope —
    and, for each one, the **exact path** that grants it (which role group, through which nested groups).
    It is real reachability, not a flat list: access inherited through nested groups is followed and shown.
  - **Pick a role → who can activate it.** The reverse view lists every person who can reach that role
    or target, again with the path. It honestly reports zero when nothing grants a role.
  Both views read the live delegation model (the same data the Delegation Map draws), and both are
  **printable and exportable to CSV**.

  ![Reports — "who can do what", showing a person's reachable targets and the exact granting path](img/manager-reports.png)
  *Reports: pick a person to see every target they can reach and the exact granting path, or pick a role to see who can activate it. (Synthetic demo data.)*
- **Tier-impact report — every user who can reach your most privileged assets.** ✅ 2026-06-17 — a
  third **Reports** mode answers the question a security review opens with: *who can reach a Tier-0 or
  Tier-1 target?* It lists **every** user with a path to high-privilege access — and crucially it counts
  reach **inherited through nested groups**, not just roles assigned to a person directly, so it surfaces
  the hidden privilege a flat "what roles does this person hold" list misses entirely. Each row shows the
  user, the **highest tier** they can reach (Tier-0 flagged most strongly), **how many** distinct
  high-tier targets they reach, the **worst** target, whether they get there **directly or through a
  nested group**, and the **exact granting path**. The list is sorted most-privileged-first, with a
  one-line summary (how many of all scanned users can reach Tier-0 vs top out at Tier-1), and a switch to
  narrow it to **Tier-0 only**. It reads the same live delegation model the Delegation Map and the other
  reports use — so it is real reachability, never a guess — and is **printable and exportable to CSV** for
  an audit or a board report. When nothing reaches high tier it says so honestly rather than inventing
  rows.
- **Global search — one box, jump to any object.** ✅ 2026-06-16 — a search box in the header finds any
  **person, group, role, scope or tag** across the whole estate and takes you straight to it: a person or
  role result opens the matching "who can do what" report; a group, scope or tag focuses it on the
  Delegation Map. No more hunting through grids to find the object in question.
- **Export everywhere — CSV and print on every operational view.** ✅ 2026-06-16 (Role Lookup + active
  assignments added ✅ 2026-06-17) — the **Reports**, **Delegation Map**, **Validate**, **Access Review**
  and **Audit** views each carry an **Export CSV** and **Print** action, so any screen can become evidence
  for a review, a ticket or a management report without re-keying. The same one-click export now also covers
  the **Role Lookup** tab — in all four of its modes — and the "active assignments" list on **Delegation overview**:
  - **Role permissions for a least-privilege ticket.** From *what a role can do*, export the role's concrete
    permissions (every allowed and excluded action, with its area) straight into a ticket — no retyping a
    permission set by hand.
  - **The narrowest role for an action.** From *find roles by action*, export the ranked, least-privilege-first
    list of roles that grant an operation (with each role's total permission count and whether it grants the
    action only through a broad wildcard), so a reviewer can see and justify the tightest fit.
  - **Who can activate a role — with the path.** From *who can activate a role*, export every person who can
    reach it together with the exact granting path, as genuine audit evidence.
  - **A role-vs-role split.** From *compare two roles*, export who can activate both versus only one.
  - **Who has what is active right now.** From **Delegation overview**, export the currently-active
    privileged assignments shown (principal, role/group, scope, type, when it was activated and when it
    expires, and the justification) as a point-in-time "who has access" extract for a review or audit.

  Exports are spreadsheet-safe — values that could be misread as formulas are neutralised, so a CSV opened in
  Excel can never execute injected content. Printing opens a clean, titled, tenant-stamped page (date + row
  count), not the whole application.
- **Management report as a PowerPoint (Pro).** ✅ 2026-10-30 — under **Reports > Management report** you tick
  the sections you want and pick a period (the last 7, 30 or 90 days, or a calendar month), and PIM Manager hands
  you a ready PowerPoint deck in the PIM Manager look:
  - **Key figures and trends** — changes, new and removed access, policy changes and offboardings, each compared
    with the period before.
  - **Risk and exceptions** — standing access, break-glass use, changes held by a guard, overdue access reviews,
    open failures and Tier 0 exposure.
  - **Changes and audit** — who approved, and the most recent changes.
  - **Compliance evidence** — access review outcomes, how close the tenant is to its baseline, and whether
    activations ask for MFA and approval.

  A figure that cannot be read says so and why — it never shows as 0. A trend appears only where the history
  reaches back far enough. You can also switch on a **monthly report** (off by default): on the first run of a
  new month it builds the last month's deck and mails it to the people you choose. Community shows the menu entry
  with a note that the report is part of Pro.
- **Browser-based delegation editor — "PIM Manager".** Create, map, delete, bulk-edit,
  revoke and clone delegations through a browser grid with guided wizards.
- **Role tiers with the right powers.** Reader, Admin, Super-Admin and Delegated roles.
  Super-Admin sees everything, skips validation, and can update the schema; the hosted role
  comes from configuration; and the system fails closed to read-only if a role can't be
  determined.
- **Authoring helpers that turn many clicks into one.** ✅ 2026-06-14 — the Manager now
  generates whole sets of rows for you, which you then approve through the normal Review &
  Save flow (the engine remains the only thing that writes to your tenant):
  - **Bulk-attach wizard** — pick several directory roles, Azure scopes and administrative
    units at once and attach them all to one permission/role group in a single action.
  - **Clone** — duplicate a role, group or definition onto several new groups at once, and
    clone an Azure role assignment to a different Azure role (or to several) at the same scope.
  - **Administrative-Unit wizard** — define a new AU (and optionally bind roles to it) without
    hand-editing files.
  - **Admin bulk import** — paste a list of people (first name / last name / initials, plus
    optional department) and have each row expanded against a chosen admin template, with
    initials and display names filled in automatically.
  - **Replace-mode admin move** — move an admin from one role group to another as a single
    all-or-nothing change (the old grant is removed and the new one added together).
  - **Multi-select delete** — remove several selected assignment rows in one step.
  - **Role-permission drill-down** — see the concrete permissions behind any directory role,
    grouped by area, for review or export.
- **Review & Save shows what really changed — reordering a row is not a change.** ✅ 2026-06-16 —
  the commit preview now compares your edited rows to the current ones by each row's **identity**
  (the natural key the system already uses to recognise that row — e.g. its group tag, department,
  administrative unit, or the combination that uniquely names an assignment), not by its position in
  the list. So if you simply move rows around — after an Excel round-trip, a sort, or an authoring
  reorder — the preview correctly shows **no changes** instead of falsely flagging modifies, removes
  and adds. A genuine edit to a row still shows as exactly one modify (with the changed columns
  highlighted), a new row as one add, and a deleted row as one remove. If two rows can't be told
  apart by their key, the preview falls back to comparing them by content rather than guessing — it
  never miscounts or errors out. The result is a Review & Save diff you can trust to say exactly what
  the commit will do.
- **Every save is backed up first, all-or-nothing, and reversible.** ✅ 2026-06-16 — committing your
  changes on Review & Save is now safe to do and easy to undo. **Before** anything is written, the
  Manager takes a **timestamped backup** of the affected data, so there is always a point to return to.
  The save itself is **all-or-nothing**: if something goes wrong part-way through, the whole change is
  **rolled back automatically** and your data is left exactly as it was, with a clear message telling
  you the commit was reversed — never a half-applied, half-changed state. And if you commit something
  and then change your mind, the new **Backups / Undo** view on the Review & Save tab lists the recent
  pre-commit snapshots per data set and lets you **roll back to any of them**. Before an older copy is put
  back, the page names every row that is newer than the copy and would go, and in the lists that give
  access also who would get a right again. Nothing is put back until you say yes to exactly those rows. A
  copy of today's list is made first; when that is not possible, nothing is put back. Where a save needs a
  second person, putting back an older copy needs one too. The most
  recent backups are kept automatically (older ones are pruned), so the safety net stays tidy.
- **Pending changes — one queue for everything waiting on you.** ✅ 2026-09-12, refined through
  ✅ 2026-09-14 — every change that has not reached the tenant yet sits in **one queue** on the
  **Pending changes** page (where Review & Save now lives): configuration edits, access revokes, Temporary Access Pass re-issues and
  sign-in session revokes. You select and commit them in one place, and **Commit all** includes the
  queued actions too.
  - **Nothing staged is lost.** Edits you have staged but not committed are kept in your browser and
    put back after a page reload or a Manager restart (for example during an update), applied on top of
    the current data so a colleague's commit in the meantime is kept. The page asks before you leave it
    with uncommitted changes, and nothing is ever committed for you.
  - **The badge counts only what failed.** Since 2026-10-12 the red count on the menu shows failed
    entries only; changes that wait for a commit are counted on the page, not in the menu. Entries already
    committed and waiting for the engine show in blue. Pending entries are
    listed first, entries show real names (not object ids), and changes queued by other administrators
    appear within a minute.
  - **See what was committed recently.** A Show filter switches between the open queue and recent
    commits of configuration, of directory actions, or both. Discarded entries are hidden unless you
    tick **Show discarded**, which shows who discarded them and why.
  - **The page opens on the queue *and* your recent commits — you never have to pick a filter to find
    your own change.** ✅ 2026-09-18 A configuration or delegation change is saved the moment you commit
    it, but the list used to show open directory actions only — so a successful commit looked like a lost
    one. **Change queue & recent commits** is now one table with a **state** column: a committed
    configuration change shows as **saved**, with *"saved to desired state · the engine applies it on its
    next run"*, alongside the pending, committed, applied and failed directory actions. The counter is
    computed from the rows in front of you and names anything it hides, instead of counting something
    else. *Open queue only* remains as a filter.
  - **A commit says what it did, and the message stays.** ✅ 2026-09-18 Committing reports the per-item
    numbers the server actually wrote (added / removed / changed, and the new row count), names where it
    went and what happens next — and the message is no longer erased by the next screen refresh. Pressing
    **Refresh** adds *"Reloaded from the server and re-checked."* to it rather than overwriting it. The
    "nothing is waiting" line now separates **nothing is waiting to be committed** from *what you just
    committed is already saved and listed below*.
  - **A refused commit explains itself where you are.** Commit re-checks your staged changes first (so a
    fix you just staged counts); if blocking errors remain, the page stays on Pending changes and lists
    each error with the rows it concerns and a link to its fix. Informational validation notes no longer
    raise the warning banner and can be hidden; errors can never be hidden.

  ![Pending changes — the one queue of configuration edits and queued directory actions](img/manager-pending-changes.png)
  *Pending changes: configuration edits and queued revokes and pass re-issues in one queue, with a keyed diff and one commit. (Synthetic demo data.)*

- **Authoring panel.** ✅ 2026-06-15 — a dedicated **Authoring** tab puts the bulk-attach, clone,
  admin-import and admin-move helpers behind simple forms. Each action composes the rows for you
  and stages them straight into the pending list, so you finish on the familiar **Review & Save**
  tab. It is available to Administrators (and above) and is read-only for everyone else.
- **Authoring — see exactly what each action will change before you commit.** ✅ 2026-06-16 — every
  Authoring action (Move admin, clone, clone to another Azure role, clone an administrative unit,
  bulk-attach, import administrators, delete rows) now shows an **inline preview** the moment you run
  it, and stages nothing until you confirm. The preview lists precisely what will be **added,
  changed (with the specific columns), or removed**, matched by each row's identity (so simply
  reordering rows is correctly shown as "no change"), and it raises a clear **destructive warning**
  whenever an action would remove existing rows — including the operations that used to happen
  silently behind the scenes. **Moving an administrator between groups can no longer lose rows:** the
  move re-points only the chosen assignment and carries every other row through untouched, and the
  system refuses to produce a plan that would drop any row. *Why it matters:* you always know what an
  authoring action will do before it happens, so there are no surprises and no silent data loss.
- **Name your emergency accounts, and PIM Manager does not take their access away by itself.** — On the page **Emergency access**.
  Until one is named, PIM Manager leaves everybody alone who is Global Administrator permanently: what it would do by itself
  waits on **Guards**, Home says so, and the page asks before you revoke that role or make it eligible. Only a SuperAdmin
  answers that question, names the emergency account, or lets one account go. Another administrator is told that a SuperAdmin
  must do it, and nothing is changed.
- **You decide whether a second person must approve.** — One switch under **Settings › Approvals & policy**,
  off by default: one administrator can do the work alone, and the audit says "approved alone". Switch it on, and another
  person must approve offboarding of an administrator with high rights, large revokes, changes to the emergency accounts
  and to the API applications, and one's own requests. Switching it off again needs another SuperAdmin, unless there has
  been only one for 72 hours. A change to the emergency accounts is told to every SuperAdmin by mail; when no mail
  could be sent, the page says that nobody was told.
- **A second pair of eyes on the most sensitive changes.** ✅ 2026-06-16 — with *Second-approver on sensitive changes*
  switched on, the most sensitive Authoring and Onboarding actions need a **second administrator to approve them before
  they commit**. This covers **attaching a privileged role or scope** to a delegation group (for example a
  highly-privileged directory role, an Azure Owner assignment, or any Tier-0 / control-plane access),
  **placing a guest / external account into a privileged group**, and **disabling or offboarding an
  account**. One administrator (the *maker*) stages the change as usual; before it can be committed a
  **different** administrator (the *checker*) must approve it on the Approvals tab — **you cannot
  approve your own change**. Ordinary, non-privileged authoring is completely unaffected and commits as
  before. When a staged change needs that second approval, the Manager tells you exactly why and takes
  you straight to the Approvals tab to raise the request; it uses the **same approval queue and audit
  trail** as the rest of the platform, so there is nothing new to learn. *Why it matters:* the changes
  that could do the most damage can no longer be made by a single person without an independent check.
- **Approval-gated offboarding — request, approve, then execute.** ✅ 2026-06-17 — disabling or
  offboarding an account is a **deliberate, recorded** flow instead of a single
  unguarded click. One administrator **raises** an offboard request (with a justification and ticket); it is
  **approved** on the Approvals tab — by another administrator when you chose that a second person must
  approve; and only then can an administrator **execute** it. Executing runs the **guided offboard
  sequence** — disable the account and revoke its active access — through the platform's existing
  account-status path, and the request is **consumed once** so it can never run a second time.
  **The account itself is kept:** an offboard never deletes the account (only an operator's separate
  *Delete account* does — see *PIM deletes an account only when an operator says so*), so the sequence
  ends with a disabled, stripped account that stays in the directory. The flow **cannot run automatically** and refuses to act on
  an **empty** target outright or on a **bulk / multi-account** target without an explicit extra
  confirmation; the platform's mass-change safety brake and the protection for break-glass / emergency
  accounts **still apply and are never overridden** by an approval. *Why it matters:* offboarding is
  destructive and irreversible enough that it deserves the same human-approved path as onboarding.
- **Approval-gated bulk revoke — preview, approve, then execute.** ✅ 2026-06-17 — revoking many active
  privileged assignments at once is the single most destructive thing you can do in the Manager, so it is
  no longer a raw, one-click action. The screen where it lives is clearly named (today **Review standing
  access**, under Reviews & controls) with an up-front warning, so it is never buried behind an innocuous
  label. Before anything happens you
  get a **what-if preview** — exactly which assignments would be revoked, which **break-glass / emergency
  accounts are protected and skipped**, and whether the batch is over your limit. A **large** batch
  (over a configurable safety threshold) is confirmed by **typing its number**; PIM Manager counts again when you
  save, and asks again if the list changed. When you chose that a second person must approve, a large batch is
  **blocked until another administrator approved it** on the Approvals tab. Every revoke is **audited** (who, what,
  when, and the business justification, which is mandatory), break-glass accounts are **always excluded**
  whether or not there is an approval, and an approved large-batch request is **consumed once** so it can
  never silently run again. *Why it matters:* one click can never strip live access across the
  estate: bulk revoke gets the same human-approved, fully-recorded treatment as offboarding.
- **Delegation overview opens instantly — for everyone.** ✅ 2026-09-13 Reading every active Entra
  role, Azure and PIM for Groups assignment live takes minutes in a large tenant, and used to hold up
  every other Manager user while it ran. The scheduler now takes an **active-assignments snapshot every
  2 hours** (the cadence is editable on the Job schedule page), and **Delegation overview**, the
  revoke list and the Home expiring-access tile open from it at once, showing when it was taken.
  **Refresh** queues a fresh read for the scheduler instead of reading while you wait, and a completed
  revoke queues one automatically. A row you revoke is marked **revoke queued** until the next snapshot
  no longer contains it.
- **Clean up access held by deleted accounts quickly.** ✅ 2026-09-14 Delegation overview hides rows
  held by principals that no longer exist in the directory by default. Tick **show deleted principals**
  to list them, and a "deleted" filter selects only those rows for a bulk revoke.
- **"Revoke selected" tells you what it staged — and refuses a row it cannot address, one row at a
  time.** ✅ 2026-09-18 A bulk revoke now checks every selected row **before** anything is staged. A row
  that genuinely cannot be addressed — an Azure resource assignment whose snapshot is missing the detail
  that identifies it (press **Refresh** to rebuild the snapshot), a row with no principal, an Entra role
  row with no role — is **refused individually, with its reason**, while every other selected row is still
  staged. A short status line sits **beside the button** and is written on every outcome: working, staged
  *N*, refused *N*, or the error in plain words — the click can never end in silence. Opening the tab
  re-arms the button, so it is never present, enabled and inert. The confirmation says the rows are
  **staged as pending changes**, not that access is being removed: nothing is revoked until you commit,
  and the queued entries carry your justification and the real names of what they target.
- **Review all delegations shows exactly what grants access outside PIM Manager.** ✅ 2026-11-11 (3.1) The
  tenant-wide view lists everything that gives someone access and that PIM Manager does not manage:
  - people, apps and deleted accounts that hold an Entra ID role or an Azure role — **active and eligible**, each row
    marked with its state (filter Active, Eligible or All);
  - roles assigned outside PIM, for example partner (GDAP) groups, Microsoft apps and roles scoped to an administrative
    unit;
  - groups that hold an Entra ID or Azure role, and the **members of those groups** — so a group with Owner on a
    subscription also shows who can act as Owner;
  - a separate **API permissions** list: apps that hold high-privilege permissions (for example one that could make
    itself Global Administrator). These rows are read-only here; you remove them in Entra ID > Enterprise applications.
  Membership of ordinary groups is not listed — a class or team group is not a delegation. The view is read from a
  snapshot, so it opens at once: Entra roles, apps and group members are refreshed every 2 hours, Azure once a night and
  right after PIM Manager changes an Azure assignment, and the page shows when each part was read. **Refresh now** asks
  for a new snapshot; it never makes the page wait. Checked against a direct read of Entra ID and Azure on a live
  tenant before release.
- **Delegation overview (All privileged permissions) — a graph of who holds what, right now.** ✅ 2026-10-10
  The page that lists every privileged permission held in the tenant (Entra roles, Azure roles, PIM for Groups) is
  renamed and opens in a **Graph view**: the live assignments drawn exactly like the Access map — people, the groups
  they are in, the groups those are nested in, and the roles and scopes they reach. Click a person, a group, a role or a
  line and the board collapses to that path, with its live assignments listed underneath; tick the ones to take away and
  press **Revoke**. The graph only takes access away — it has no give or add — and revoking goes through the same
  safeguards as the list: queued under Pending changes, break-glass accounts always skipped, a large
  batch confirmed with its number, and a reminder that the delegation that granted the access is not changed. **List view**
  is one click away; every filter on the page applies to both views, and the page remembers which one you use.
  While a new read of the tenant is under way the page says **Loading current delegations…** with when it started and
  updates by itself — Refresh stays disabled, so nobody asks for the same read twice. In the list, Scope gets room and
  long Azure paths wrap at "/", while names and roles no longer crowd it out.

  ![Delegation overview, Graph view — the live assignments as the Access map board, one person selected with the Revoke list](img/manager-standing-access.png)
  *Delegation overview (All privileged permissions), Graph view: the live assignments drawn like the Access map; selecting a person shows their path and the live assignments you can revoke. (Synthetic demo data.)*

  ![Delegation overview, List view — the same live assignments as a table](img/manager-delegation-list.png)
  *Delegation overview, List view: the same assignments as a table, read from the scheduler's snapshot, with queued revokes marked. (Synthetic demo data.)*
- **Delegation overview and Access map scroll, and nothing hides behind the detail panel.** ✅ 2026-10-12 — On both
  pages the board scrolls on its own above the detail panel, so a long board is readable to its last row and no box
  sits behind the panel. The list inside the panel scrolls inside the panel, and its buttons (Select all, Clear,
  Revoke) stay visible. On Delegation overview the panel can be **collapsed to one line** and expanded again; the
  page remembers it while the browser stays open. **Back to overview** is a clear button on both pages.
- **Get Started covers Azure and the workloads, and says who needs what.** ✅ 2026-11-10 (3.0) — Get Started has
  two optional steps. **Azure resources** shows each Azure scope PIM Manager manages and, for a scope where the engine
  identity lacks User Access Administrator (or Owner), the exact command that grants it. **Workloads** shows Defender
  XDR, Intune and Power BI: what is missing, with **Confirm** or **Not used** per workload. Both steps use the same
  checks as Discovery & gaps > Workload prerequisites, stay grey while nothing needs them and turn amber only for
  something in use that is not ready. The **Engine permissions** step opens with a **Who needs what** table: each
  identity by name and object id, with its rights.
- **Onboarding panel.** ✅ 2026-06-15 — a dedicated **Onboarding** tab to **invite an external
  consultant as a guest** straight into the delegation model (it prepares the invitation and the
  account + group placement for you to review and commit) and to **enable or disable a managed
  consultant** with one toggle. As everywhere else, the system itself remains the only thing that
  writes to your tenant — the panel only prepares the change for your approval, and the live
  invitation send is a separate, deliberate step.
- **Role Lookup panel.** ✅ 2026-06-15 — a read-only **Role Lookup** tab that lets you **see
  exactly what a directory role can do before you delegate it**. Type any role name and it drills
  into the role's concrete permissions live from the tenant, grouped by area. It never changes
  anything. When the tenant connection (or directory-read access) isn't available yet, it shows a
  clear "not available yet — connect and retry" message with a one-click **Retry**, rather than a
  technical error.
- **Role Lookup answers every role question — and forgives a typo.** ✅ 2026-06-16
  (search-by-action added ✅ 2026-06-17) — the Role Lookup tab now does far more than show a role's
  permissions, with four modes you switch between:
  - **What a role can do** — the permission drill-down above, now **typo-tolerant**: a misspelled
    or partial role name no longer errors out. Instead you get a ranked **"did you mean…"** list of
    the closest real role names; click one to look it up. A name that genuinely matches nothing
    simply shows no suggestions — never a technical error.
  - **Find roles by action** — the inverse question. When you know the **operation** you need to
    delegate (for example "update a user's password"), type the action and get **every role that
    grants it, ranked least-privileged first** (fewest total permissions), each with the matched
    permission(s). A role that grants the action only through a broad wildcard is flagged "broad" and
    ranked last, so the narrowest fit is always at the top — exactly what you want for a
    least-privilege request. A namespace wildcard also works to find every role that touches an area.
  - **Who can activate a role** — the reverse question. Pick a role and see **every person who can
    activate it**, each with the **exact path** that grants it (which role group, through which
    nested groups). It honestly reports "no one" when nothing grants the role. This reads the same
    live delegation model the Delegation Map and reports use, so the answer is real and auditable.
  - **Compare two roles** — pick two roles and instantly see **who can activate both** versus **who
    can activate only one**, side by side — ideal for spotting over-lapping privilege or confirming
    a least-privilege split. Everything stays read-only.

  ![Role Lookup — what a role can do, find roles by action, who can activate it, compare two](img/manager-role-lookup.png)
  *Role Lookup: what a role can do, the least-privileged role for an action, who can activate a role, and two roles side by side. (Synthetic demo data.)*
- **Role look-up and the delegation wizards help you avoid duplicates.** ✅ 2026-09-13 The Entra role
  picker in the delegation wizards hides roles that already have a delegation group (one click shows
  them, marked), so the list shows the gaps. Suggestion lists — workloads, domains, short codes — show
  **every value in use** when you click the field, and narrow as you type. Role look-up reads directory
  roles straight from Microsoft Graph, so it answers on the hosted Manager too, and the permission-group
  wizard no longer offers Department or Organization, which are direct-group types.
- **Clearer top banner — you always know which tenant you're working in.** ✅ 2026-06-15 — the
  banner now shows the **connected tenant by name with its ID beside it**, grouped under a clear
  *Tenant* label, and (when you manage more than one) the **instance/environment switcher under its
  own label** — no more jumbled run-on text. The tenant name and ID are read from your real
  connection, and the *mode / source / generated* status reads cleanly on a single line.
- **The Access map shows every direct group with what it is linked to.** ✅ 2026-09-14 The Access map
  (formerly the Delegation Map) places departments, the organisation, projects and cross-org groups with
  the other direct groups — "what people are assigned to" — so selecting one shows the permissions it is
  linked to. Names are matched ignoring upper/lower case, so an admin spelled differently in two places
  still shows their access, and a name that genuinely matches nothing is reported rather than silently
  dropped. Each workload role box shows whether it is in place, missing or left out (exempted).

- **Filter one column of the Access map and drag onto what is left.** ✅ 2026-11-16 Each of the four columns has
  its own *Filter this column* box, left of the All / Assigned / Not assigned choice. Typing narrows only that
  column — by the name shown, the group tag or role name behind it, or the box's type word (*access package*,
  *package group*, *central*) — and the other columns stay as they are. So you can type "Reports" in the last
  column and drag a person or a group straight onto *Reports Reader*, or select and Ctrl+click as before. The box
  works together with the All / Assigned choice and the search, hides a section heading when nothing under it
  is left, shows a small "3 of 40", and clears with × or Esc. Each column remembers its text in your browser.
  The *Workload recon* button is gone from the toolbar; the badge on each workload box says the same thing.
- **The Access map at enterprise scale: chips, scope groups, pins, many at once, a staging tray.** ✅ 2026-11-16
  Built for an installation with many admins, many roles and hundreds of Azure delegation groups.
  - *Chips under each column header* narrow that column by **type** (what it grants: Entra role, AU role, Azure
    RBAC, Workload, Access package), by **tier** (T0–T2, L0–L4, from the box or its name) and to the boxes with a
    **staged** change. Chips in one row are either / or; they combine with the column's text box and the All /
    Assigned choice. Each chip shows its count, and only chips that can narrow the column are offered.
  - *Azure RBAC is filed by scope*: management group, then subscription, then resource group, each heading with
    its count. Azure delegation groups whose grants all sit in one subscription are filed the same way in the
    permission-group column. Every heading opens and closes with a click; in a column of more than 60 boxes the
    scope groups start closed, and typing in the column's box finds what is inside a closed group.
  - *Pins*: the ☆ on a box keeps it visible whatever the filters, closed groups or focus; *Clear pins* drops
    them. Pins and closed groups are remembered in your browser.
  - *Many at once*: with a box selected, Ctrl+click or Shift+click other boxes in the **same** column (hold Ctrl
    to see the rest of that column while the board is focused). Drag one of them onto a box — or Ctrl+click
    it — to link them all; *Remove from N selected* lists what they are linked to today and stages those
    removals. More than 10 links at once asks first, naming the count and the first 15.
  - *Staged links* (toolbar) lists every link staged to be given or removed, with **Undo** on each line.
  Every link is still staged one by one under Pending changes, through the same checks as a single drag or
  Ctrl+click: access-package groups stay locked, central boxes stay read-only, removals stay Action=Remove,
  and the commit's own approvals apply. A filter keystroke over 2,000 boxes in a column is measured in the
  test harness.
- **The Access map says what a change gives, who has what, and shows people and groups as a grid.** ✅ 2026-11-16
  - *What a give reaches*: every give on the map (drag, Ctrl+click, the Give buttons, a tick in the grid) says what
    it gives — "This gives Person A 3 permissions, via Helpdesk", and how many of them are new. A give that reaches a
    **Tier-0 / L0** permission, or more than 25 permissions, asks one question first, naming them; a small give is
    staged at once and the line appears under it. Giving many at once asks one question for all of them.
  - *Who has this*: select a group or a permission and the panel lists every person who has it — directly, or through
    which groups (the shortest way) — with **Remove** next to each. Remove takes away the person's own assignment
    (asked first, staged under Pending changes); when the person also gets it another way, the line says so. The list
    sorts by name, gets a filter box above 20 people, and exports to CSV.
  - *Matrix*: a toolbar switch shows people (rows) and direct groups (columns) as a grid of tick boxes, using the
    map's filters, chips and pins. A tick stages a give, an untick a removal (asked first); staged boxes are amber,
    removals red. *+ all* on a column gives that group to everyone in the list (one question first). The header row
    and the names column stay in place while you scroll; 50 people show per page.
  - *Make like… and Compare with…*: on a selected person. *Make like* gives them every direct group another person
    has and they lack — optionally also removing what they have that the other person does not — after one question
    listing the changes. *Compare* shows two people side by side: direct groups and effective permissions, only in
    one / in both / only in the other, with Tier-0 marked.
  Everything is staged under Pending changes through the same checks as a single drag: access-package groups stay
  locked, central links stay read-only, removals are Action=Remove, and the commit's own approvals apply.
- **Filter the access packages.** ✅ 2026-11-16 A box above the Access packages list narrows it by package name,
  description or group name; an open package's details hide with it. It is remembered in your browser and clears
  with × or Esc.

- **The Access map is tested at every option, in a real browser.** ✅ 2026-09-25 Every kind of box is clicked
  and must draw its whole chain — up to the people, down to the roles and scopes — with every line joining the
  right boxes and sitting exactly on them. The focus toggle, Back to overview, search, the risk overlay, removing
  access, three screen widths, export and print are covered too, so a change that breaks the lines is caught
  before it ships.

- **The Access map also maps — put people into groups and permissions into groups, from either end.**
  ✅ 2026-09-21 Selecting a person offers **+ Assign to a direct group**, so you can put them into a job
  role, department, organisation or project group. Selecting one of those groups offers **+ Add people**
  and **+ Add permissions**, and selecting a permission group offers **+ Give this to a direct group** —
  so you can start from whichever end you happen to be looking at. **Three ways, whichever suits you:**
  select the source and **Ctrl+click** each target (⌘ on a Mac); **drag** one box onto another, where only
  boxes that can accept it light up; or use the **➕ buttons in the toolbar** — *Give access*, *Add people*,
  *Add permissions*, *Give to a group* — named for whatever you have selected. Both ends of a link you have
  not committed yet are **marked in amber with the word "staged"**, so you can see what you changed in this
  session at a glance; the mark clears itself when you commit. The buttons open a **list you
  can filter by name or tag** — click an entry to add it, keep clicking to add more, then press Done;
  anything already linked is listed as *already linked* rather than hidden. The matching column on the
  board lights up and can be clicked instead, whichever you prefer. Each pick adds one change and draws
  it on the board at once as a dashed line, and nothing reaches your tenant until you commit on
  Review & Save — which takes a backup first, applies in one transaction, and lets the engine make the
  change in your tenant on the run it starts immediately. Permissions that carry a directory role are added as
  eligible, because Entra allows them no other way; everything else is added as active. The buttons need the
  Admin role.
- **…and it removes a delegation — as its own, clearly separate action.** ✅ 2026-09-22 Until now the map could
  only add: asked to remove a link it pointed at *Delegation overview*, which lists the access that is
  **live in your tenant** and never contained these rows — so searching there for the group came back empty.
  Selecting anything now offers **two kinds of button**: **➕ Give access / Add people / Add permissions** in
  blue, and **➖ Remove access / Remove people / Remove permissions** in red. Each opens a list of only that
  direction's candidates — giving lists what it does **not** have yet, removing lists only what it **is linked to
  today** — so a click can never do the opposite of the button you pressed. Removals are **staged**, not done:
  the entry, both boxes and the line between them turn **red and struck through** and read *"staged remove"*
  (additions stay amber and read *"staged add"*) until you commit on **Review & Save**; clicking again takes it
  back. Ctrl+click or a drop onto an existing link does the same and asks you to confirm by name. If the row is
  replicated to managed tenants you are asked, once, whether they should remove it too. *Why it matters:* the
  board is where you can see that somebody has access they should not — and it is now where you can take it
  away, without ever confusing that with granting it.
- **The selection bar stays in view.** ✅ 2026-09-22 The bar that names what you have selected and carries these
  actions used to sit at the very bottom of a full-height board, off-screen and in plain white. It now sticks to
  the bottom of the window, tinted and outlined — blue while you are giving, red while you are removing.
- **"This group cannot be deleted" now names what is in the way — and takes you to it.** ✅ 2026-09-22 A group
  that still gives somebody access is refused, as before. The refusal used to name the *record type* and a
  count; it now lists each delegation in words — *"anna@… is in ROLE-Operations"*, *"ROLE-Operations gets the
  permissions of TASK-Reader"*, *"…holds the Entra role Global Reader"* — says plainly that these are delegation
  rows rather than live assignments, and offers to **open exactly those rows, already filtered**, so you can
  remove them first. If it is live assignments that block the delete, it offers to open *Review current
  delegations* filtered on the group instead.
- **Delegation overview understands group tags, and an empty result explains itself.** ✅ 2026-09-22 A
  live assignment carries the group's **display name**, while the rest of the Manager speaks **group tags**, so
  searching this page by tag returned nothing — which reads as "there is no such access". The search now matches
  either. And when nothing matches, the page says what it actually lists — access that is **live in the tenant
  right now** — explains that a delegation is a row that lives on the Access map, and offers to look for the
  same text there.

![Access map — admin to direct group to permission group to target, with the risk overlay on](img/manager-access-map.png)
*The Access map traces admin → direct group → permission group → target, with the risk overlay marking orphaned and over-privileged nodes. (Synthetic demo data.)*

- **Delegation Map now spells out the actual permissions and their targets.** ✅ 2026-06-15 —
  the Delegation Map's fourth column, **Permissions & Targets**, no longer leaves you guessing.
  Select any capability bundle or role group and you see exactly what it grants, grouped into
  **Entra ID roles**, **AU-scoped roles** and **Azure RBAC @ scope**: each entry shows a short,
  readable label (for example *Owner @ mg-platform-identity* or *User Administrator @
  AU-Users-Standard*) and reveals the **full detail on hover or click-to-expand** — the complete
  Azure scope path with its kind (management group / subscription / resource group / resource /
  Power BI workspace / Azure DevOps project), or the exact administrative unit for an AU-scoped
  role. Everything shown is read live from your real delegation data, so what you see on the map
  is what is actually granted.
- **Delegation Map search now gives you a clickable result list — and jumps you there.** ✅ 2026-06-16 —
  typing in the Delegation Map's search box no longer just fades the rest of the board. You get a **typed,
  ordered result list** (people first, then groups, then roles and scopes) of everything that matches —
  by name, tag, role, scope or description — and **clicking a result jumps the board straight to that
  object**, centring and selecting it so its full reach lights up. Use the arrow keys and Enter to pick the
  top hit without the mouse. Finding the one group or role you care about in a large estate is now a couple
  of keystrokes instead of a scroll-and-squint.
- **Delegation Map risk overlay — see what needs cleaning up at a glance.** ✅ 2026-06-16 — a **Risk overlay**
  toggle on the Delegation Map highlights the parts of your delegation that deserve attention, computed live
  from your real model: **orphans** (a delegation or permission group that no admin can actually reach — dead
  delegation — or a target nobody reaches at all), **stale** (a node past its review horizon, shown only when
  your data carries a last-reviewed date), and **over-privileged** (a person or group that reaches a
  Tier-0/Tier-1 target, or reaches an unusually large number of targets compared with the rest of your
  estate). The "unusually large" line is learned from your own data — the typical reach across your estate —
  not a fixed number, so it stays meaningful whether you have ten delegations or ten thousand. Hover any
  flagged box for the exact reason. Turn the overlay off to return to the plain map. The visual now drives a
  hunt for what to clean up, instead of just showing the estate.
- **Revoke a grant straight from the Delegation Map.** ✅ 2026-06-17 — the map could already *add* a grant
  from the visual; now you can also *remove* one. Select a node the risk overlay flagged (or any node that
  participates in a grant) and choose **Stage removal**, and the Manager works out exactly which assignment
  rows that revocation touches — the admin's membership, a nested group, or the role/AU/Azure grant that
  attaches a target — and stages their removal. It is never a one-click delete: the removal goes through the
  **same safe path as every other change** — a clear preview that shows precisely which rows will be removed
  (with a loud destructive notice), the second-person approval gate when the grant being revoked is privileged
  (a *different* administrator must approve it first), and the Review & Save commit with its automatic backup
  and one-click undo. So you can hunt for over-privileged or orphaned access on the map and act on it right
  there, without ever leaving the picture, and without any risk of an accidental destructive write.
- **Template Rollout — a reviewable register of every exemption, with revoke.** ✅ 2026-06-17 — an exemption is
  a deliberate, time-boxed waiver that stops one missing template item from being flagged as a gap. You could
  always grant one, but until now you couldn't *see* the ones you had — so they quietly piled up and only ever
  ended when each lapsed on its own. The Template Rollout screen now shows an **active-exemptions register** for
  the selected template: every waiver with its item, the reason, who approved it, its expiry, **how many days
  are left**, and a clear status — **Active**, **Expiring soon** (within 30 days), **Expired**, or **Invalid**
  (a waiver with no usable expiry, which never suppressed a gap and is surfaced so you can clean it up). The
  list is sorted soonest-to-lapse first, so what needs attention is at the top, and a one-line summary tells you
  the totals at a glance. Each row has a **Revoke** button (administrator only) that ends the waiver
  immediately and re-checks its item on the next reconcile — so exemptions can be reviewed and retired
  deliberately instead of accumulating out of sight. Every exemption still requires an expiry, exactly as
  before.
- **Template Rollout across the whole fleet — see and drive conformance for every tenant from one place.** ✅ 2026-06-17 —
  the Template Rollout screen used to show only the tenant you were connected to: to check whether ten managed
  tenants were current you had to switch into each one in turn. It now has a **This tenant / Fleet (all tenants)**
  switch. The **Fleet** view shows a single **tenants × templates matrix**: one row per managed tenant, one column
  per approved template, and each cell tells you at a glance whether that tenant is **up to date**, **behind by N
  versions**, **never deployed**, or **ahead** (on a newer version than the approved one — worth a look). Tenants
  that need attention sort to the top, and a one-line summary tells you how many tenants are fully current versus
  behind on at least one template. Underneath, a **ring-wide rollout** view lets you pick a template and see, per
  **ring band** (rollout wave), how many tenants a wave to that ring would touch and which of them are behind — so
  you can plan "roll this version to the early ring first, then the rest" instead of guessing. The actual deploy to
  each tenant still happens through the same proven, ring-gated, dry-run-first path as before (the fleet view is the
  bird's-eye planner; it never writes to a tenant by itself), and only **approved** templates ever appear as columns
  (a draft is never rolled out). *Why it matters:* a managed-service provider can finally see template conformance
  across the entire fleet — and decide where a rollout should go next — from one screen, instead of one tenant at a
  time.
- **Template Rollout — set each template item's rollout wave (ring) right from the grid.** ✅ 2026-06-17 — every
  template item belongs to a **rollout wave** (ring): a lower number reaches tenants earlier, and an item only
  deploys to a tenant once its wave is at or below that tenant's ring. Until now you could *see* an item but had
  no way to change its wave from the Manager — you had to hand-edit the template behind the scenes. The
  Template Rollout grid now shows a **Ring** column with a per-item selector: an administrator picks the wave
  (for example, promote an item from a pilot wave to everyone, or pull it back), and the change is saved to the
  template immediately and reflected back in the grid. The control is **administrator-only** — everyone else sees
  the ring as a read-only value — and if a change can't be saved the selector snaps back to its previous value so
  what you see always matches what's stored. *Why it matters:* you can stage a careful, wave-by-wave rollout of
  individual template items without ever leaving the screen or touching a file.
- **The Manager main page and the Validate tab work in database mode on a large estate.** ✅ 2026-06-17 — when
  the Manager runs against the shared SQL database (the hosted and managed-service setup) with a large, richly
  populated environment, opening the **main page** and the **Validate** tab could fail with a server error, even
  though the rest of the app worked. The cause was an internal naming detail of the database-backed instance that
  was being used, unchanged, as part of a folder name — which isn't always a legal folder name. The Manager now
  cleans that name before using it for its per-instance working folder, so the **main page renders** and the
  **Validate tab runs its checks** no matter how large the environment.
- **Department edits save reliably in database mode.** ✅ 2026-06-17 — in the grid that manages **departments**
  (used for approval routing), edits made while the Manager was running against the SQL database could silently
  fail to save — the row looked committed but didn't persist. Departments are identified by their **name**, but
  the save path was looking for a group tag they don't carry, so it couldn't tell the rows apart and dropped them.
  The Manager now identifies a department row by its name (falling back sensibly when an older sample shape carries
  a tag instead), so a committed department edit is **stored and stays put**.
- **Jobs — see what the automation is doing.** ✅ 2026-06-15, updated ✅ 2026-09-14 — **Jobs & status**
  lists the scheduled background work that keeps your environment in sync: the per-area engine runs, the
  daily full reconcile, the drift and active-assignments snapshots, the convergence check, the
  tenant-list cache refresh, reminders and escalations, the daily summary and tier report, and the
  discovery passes. Anything **currently running is shown at the top**; everything else shows **how often
  it runs, whether it's enabled, when it last ran and how that went, and when it's due next**. An
  administrator can switch a job on or off and change how often it runs.
- **Choose the domain for admin accounts, per tenant.** ✅ 2026-09-19, improved ✅ 2026-09-20
  **Settings → Admin account domain** is a dropdown of your verified domains, with the tenant's default domain
  as the default. New admin accounts and the New admin account wizard use it. In a managed-service setup, each
  managed tenant creates the administrators its provider replicates at its *own* chosen domain, and every create
  wizard says whether what you create is replicated. The domains are read from **two** places — the directory's
  domain list and the tenant's organisation record — so the list is still offered where only one of the two
  permissions has been granted, and the answer is remembered between page loads. The card shows **how many**
  domains it found, so an empty list reads as something to fix rather than "this tenant has one domain"; when
  it is empty it says **why**, names the permission to grant, and offers **Re-read**.
- **Every menu item opens its own page.** ✅ 2026-09-19 *Manager access & roles*, *Emergency access
  (break-glass)* — the break-glass accounts and the emergency override together — and *Mail templates*
  are pages of their own under Audit & Settings rather than sections inside Settings. Menu numbers
  show only an error or a blocking approval (since 2026-10-12; see the entry on menu numbers above).
- **Job schedule on its own page.** ✅ 2026-09-14 **Jobs › Job schedule** shows which job runs when, which
  area it covers, and the mail jobs, visible by default with a plain-language explanation of every column.
- **Logs that show what the run actually did.** ✅ 2026-09-14 Each run's **Logs** button shows the run's own
  output under a short summary — every area the engine checked, what it created or changed, warnings and
  errors. While an engine job is still running, **live tail** shows its progress as it happens. The last
  three runs of each job keep their full output; the ten most recent runs per job stay in the history.
- **Run now hands the job to the scheduler, honestly.** ✅ 2026-09-13 **Run now** on an engine job — and
  on the convergence check, the drift and active-assignments snapshots and the discovery passes — queues
  the job for the scheduler and says so ("queued"), instead of reporting a completed run that did nothing.
  A request made while the scheduler is busy is kept for its next run, and where permitted the scheduled
  job is started right away (see Engine — Core). Jobs that are running show as running.
- **Failures you can act on, and recoveries that stop looking like failures.** ✅ 2026-06-16, updated
  ✅ 2026-09-14 — a **"needs attention" banner** calls out any job that is **overdue** (it should have fired
  by now but didn't) or **failing**. A job whose failures were followed by a clean run is shown as **failed
  earlier, recovered** and listed under **History**; only failures that are still standing count as needing
  attention. **History** shows the recent runs with pass/fail and when, each linked to its log. **Ack**
  clears every standing failure of a job in one click — the run records stay for the audit trail; only the
  warning is muted.
- **Engine logs & errors — what failed, why, and the fix.** ✅ 2026-09-12 **Jobs › Engine logs & errors**
  lists every recent run across all jobs (failures alone on request) and opens any run's full log. Instead
  of "17 items failed — see the log", failures are **grouped by cause** — for example ten assignments
  rejected because the Azure PIM policy allows a shorter duration, and four rows still pointing at a
  template placeholder subscription. A **Failing now** section lists each item the engine could not apply,
  why, what to do about it, how long it has been failing and for how many runs. Where the row itself is the
  problem, the item offers a **one-click fix** — such as *Remove this row* or *Make it Eligible* — which is
  staged to **Pending changes**; nothing changes until an administrator commits it. A policy change held by
  the safety brake can be approved from the same page.

  ![Engine logs & errors — failures grouped by cause, and a run's own log output](img/manager-jobs-logs.png)
  *Engine logs & errors: failures grouped by cause with a one-click fix, and a run's own output in the log view. (Synthetic demo data.)*
- **One-click "Import departments from Entra" in Settings.** ✅ 2026-06-15 — the Settings →
  Departments area has an **Import** button: set or confirm a group naming pattern (default
  `ORG-*`) and the matching Entra groups are pulled in as departments for approval routing, with
  each group's owners brought along. An owner that is already set stays unless you choose the one
  from Entra. Afterwards you read what happened by number and name, for example "3 owners changed,
  9 kept". Re-import never duplicates and never removes a department.
- **Bulk "Import approvers/owners from CSV" in Settings.** ✅ 2026-06-15 — upload a simple CSV
  (`Department;GroupName;approver1,approver2,…`) to set the approvers/owners for many departments
  at once, and optionally **rename** a department with an extra column. The file is read in your
  browser. Departments not yet present are created and an empty owner is filled in; another owner or
  a new name is shown first, and is saved only when you tick it. A line without a person empties
  nothing, and departments you don't mention are left exactly as they were.
  You then read what was changed, kept, filled in and renamed.
- **AD OU placement is now editable in Settings.** ✅ 2026-06-15 — the on-premises Active Directory
  organisational units where new admin accounts are created are surfaced in a dedicated card: one
  OU for general admins and one for high-privilege (tier-0) admins. You can read and update both in
  place without editing config files.
- **Clearer "Owner" wording in Settings.** ✅ 2026-06-15 — the Settings tab now spells out the
  difference between the naming token that uses an account owner's **initials** and the **people**
  (sign-in names) listed as department / approval owners, so the two are no longer easy to confuse.
- **Target-first "create access" wizard.** ✅ 2026-06-15 — instead of inventing a group name and
  guessing its level/tier, you work the natural way round: pick **what** you are delegating
  (an Entra service, an Azure scope, or a workload), pick **where** (the subscription /
  management group / administrative unit), then pick the **roles** you want there. The wizard
  derives the rest for you — whether it becomes a single-role service group or a multi-role
  bundle, the correct name, and the level, tier and plane (for example, Global-Admin-class roles
  become the most privileged tier; an Azure subscription sits a tier below the tenant root; an
  administrative-unit-scoped role drops a level). The administrative-unit step only appears when
  every role you picked actually supports it, so you are never offered an option that can't apply.
- **Ready-made delegation template packs.** ✅ 2026-06-15 — a growing library of best-practice
  permission packs (today a **Permission template packs** section in Settings) you can adopt with one click instead of authoring
  groups by hand. Each pack is a curated set of permission groups for a Microsoft service, named
  and tiered the right way out of the box, and the Manager shows you exactly which rows your
  instance does not have yet (so a pack that grows later surfaces only the new additions). The
  shipped packs now cover: **Microsoft Defender XDR**, **Microsoft Sentinel**, **Intune /
  Endpoint Manager**, a generic **Azure RBAC** pack (Reader / Contributor /
  Owner / User Access Administrator at a scope you choose), and a common **Entra ID role** pack
  (Helpdesk, User, Authentication, Groups and License administrators, plus Global Reader). The
  workload packs bind the service's own roles directly to the group; the Azure and Entra packs
  also include the matching role-to-group assignment so adopting the pack is complete. **Show**
  (✅ 2026-09-19) lists each new permission a pack would add, what it grants and where, with a tick box per
  row, and **Import** stages only the ones you ticked.
- **Permission templates imported by script — infrastructure as code.** ✅ 2026-09-19 One command imports named
  packs into an environment: it adds only what is missing, names groups by that tenant's own convention, keeps a
  group and its workload role together, and takes a snapshot and an audit entry for every change — a second run
  changes nothing, and a dry run shows the plan. A group the environment already defines, under the same name or an
  older tag, is **adopted** rather than defined a second time. A second command prepares many environments from one
  configuration file: the workload prerequisites with the options you choose, then the packs, with one summary per
  environment.
- **Discovery and gaps across every workload (Pro).** ✅ 2026-09-19 One page shows, for Entra ID roles, Intune,
  Defender XDR, Power BI, Azure subscriptions and PIM for Groups, what is delegated through PIM and what is not: gaps,
  groups without their role, roles held outside PIM, and privileged groups nobody defined. Each gap comes with a
  ready proposal named by your own convention, and you pick which to stage. A scheduled check keeps it current
  and mails new gaps. Since 2026-10-12 this page is called **Discovery and gaps**, sits under the **Access** menu and
  also does what the separate Discovery page did — see chapter 8. Since 2026-11-11 (3.1) the page speaks only about
  what PIM Manager manages — its own groups and administrators: gaps, groups named like yours that nothing defines any
  more, and wrong permissions. Access granted outside PIM Manager is shown on **Review all delegations** instead, and
  ordinary groups are never reported.
- **Defender XDR roles stay yours; PIM Manager only adds the group.** ✅ 2026-11-13 (3.1) PIM Manager never
  creates, changes or deletes a Defender XDR role. You create the role in the Defender portal, named like the group;
  PIM Manager adds the group to that existing role only when the role grants no more than its definition says. A role
  that is missing or grants more is reported, and the assignment waits. Differences in data sources are reported and
  never fail the run. The Defender template covers Security operations, Security posture, Authorization & settings and
  Data operations. (*changed 2026-11-13, 3.1: before that, PIM Manager created each Defender
  custom role itself.*)
- **Workload prerequisites, checked and shown.** ✅ 2026-09-19 One script per workload checks what that
  workload needs (permissions, activation, tenant settings), fixes what can be fixed automatically, and tells you
  exactly what to do by hand. The Manager shows a green, amber or red status with the command to run. For Defender
  Data Operations it can also enable Microsoft Sentinel on a dedicated, empty security workspace (opt-in).
- **Your managed tenants and what they receive, in the Manager.** ✅ 2026-09-19 A provider registers and
  edits its managed tenants (name, ring, tags) on a page, and a replication overview lists every delegation it
  replicates and which tenants each one reaches.
- **Policy templates you can read.** ✅ 2026-09-19 Every activation policy is listed in plain words with the
  delegations that use it, and the delegations table lets you switch a delegation's policy.
- **A Standard and a RequireApproval policy for every kind, renameable, with a default per kind.** ✅ 2026-09-19
  PIM for Groups, Entra ID roles and Azure roles each have a Standard and a RequireApproval template. Every
  template has a fixed id and a name you can change, so renaming never touches what is applied. Settings holds
  one default per kind, and every delegation wizard and the delegations table offer only templates of the right
  kind.
- **Workload groups stay connected to their workload.** ✅ 2026-09-19 A permission group meant for Intune,
  Defender XDR or another workload is flagged when it has no role in that workload, and a workload role held
  by a group PIM does not define is flagged too. The Intune template now ships each group together with its
  Intune role, so an import never leaves a group that grants nothing. An area the engine could not check (the
  feature is off, or it lacks permission) says *not checked*, never *in sync*.
- **More governance pre-flight checks.** ✅ 2026-06-14 — the Validate tab now also flags:
  roles/organisations with no accountable owner or sponsor; admins missing a strong
  (phishing-resistant) sign-in method; Azure assignments pointing at a subscription, resource
  group or resource that no longer exists; and PIM groups that have not been activated within
  a configurable number of days. Each finding comes with a plain-language fix suggestion.
- **Optional audit to Log Analytics.** ✅ 2026-06-14 — in addition to the always-on audit trail in
  the database, every change can optionally be forwarded to Azure Log Analytics (off by default;
  enabled with one configuration setting).
- **One audit trail, in the database.** ✅ 2026-09-13 The Manager and the engine write to the same
  append-only audit trail in the database — never a local file that disappears with a container — so
  "who granted this access?" has one answer regardless of which component did it. Audit times are
  correct on any server time zone.
- **The engine audits its own changes.** ✅ 2026-09-13 Every membership, role assignment and account
  change the engine makes — or fails to make — is recorded with the real person, group, role and scope,
  and carries the id of the job run that made it, so an audit entry leads straight to that run's log.
  **Policy changes are audited rule by rule**: each rule the engine changed, with its value before and
  after, the template, and whether an approved safety-brake plan applied it. Revokes, pass resets and
  sign-in session revokes are audited when they are carried out — who asked, what was done to whom, how
  it was verified and the outcome — not only when they were requested. Commits are recorded as one
  readable sentence per changed row, naming the real group rather than its internal tag. Generated
  initial passwords are never shown, logged or saved.
- **Audit tab — see who did what, when.** ✅ 2026-06-15 — a dedicated **Audit** tab gives you the
  full, searchable history of activity, newest first: when it happened, who did it, the action,
  what it affected, and the result. Filter by category with one click — **logins, delegation
  changes, account and access-pass activity, approvals, engine actions** (policy, discovery,
  configuration) and **emergency overrides** — each chip showing how many events it holds. Search
  across actor, action and target, and page through long histories at the page size you prefer.
  Sign-ins to the Manager are now recorded too, so the Logins filter reflects real activity. The
  view is strictly read-only — it reflects the tamper-evident, append-only audit record and never
  changes anything.
- **Audit you can defend — full history, before/after, and export the whole trail.** ✅ 2026-06-17 —
  the Audit tab now answers an auditor's hardest questions. **Reach the whole history:** a **window**
  selector lets you look at the **last 3 months**, the **last 12 months**, or **all history** — every
  month of activity the system has on record, not just the most recent quarter — and a **From / To date
  range** narrows to exactly the period you need. **See what changed:** every entry now shows a clear
  **before → after** summary of the change (for example, *Account enabled: (none) → True*, or
  *Approval required: No → Yes*), with unchanged details left out and creations and removals labelled, so
  "show me the before and after" is answered right in the row. **Export the whole trail:** alongside the
  existing **Export CSV / Print** of the page on screen, a new **Export full trail (CSV)** button downloads
  **every matching event across the selected window** — honouring your current category, search and date
  filters — as a spreadsheet that **includes the before/after change column**. The export is Excel-ready
  (UTF-8, ISO timestamps that read the same on any machine) and hardened against spreadsheet
  formula-injection, so it is safe to open and to hand to an auditor as ticket evidence or a recertification
  record. As before, the whole view is strictly read-only.
  - **An event with nothing before it reads as a fact, not as a change.** ✅ 2026-09-22 A sign-in has no
    "before", so the change column filled every row with *role: (none) → SuperAdmin; mode: (none) → hosted*
    — arrows pointing out of nothing, page after page, saying only what the row already was. A sign-in is
    now one sentence — *signed in as SuperAdmin (hosted Manager, role from sql ManagerAccess)* — and any
    other event that merely records a state states it. A real before → after is unchanged.
- **Support tab — a one-click self-check and a safe bundle to hand off for help.** ✅ 2026-06-16 —
  when something is not working, the **Support** tab now gives you a first-line diagnostics you can run
  yourself. **Run checks** tests the three things the Manager depends on — the **database**, **Microsoft
  Graph** (with the engine's permissions), and **Azure** (only when your delegation includes Azure
  resources) — and shows each as pass or fail with a **plain-language fix** when it fails (for example,
  exactly which permission to grant, or that the database firewall is blocking this host). Alongside the
  checks you get a **health summary**: which database store is in use, how fresh the tenant
  cache is, the outcome of the most recent background run, and which environment you are connected to.
  **Download diagnostics bundle** saves all of that to a single file you can attach to a support request —
  and it is **sanitised**: secrets, certificates, tokens, connection-string credentials and full
  tenant/subscription IDs are masked out before the file is produced, so you can share it safely. The
  existing "Report an issue on GitHub" path stays, now sitting next to a real diagnostics surface instead
  of being the only option.
- **Drift: live vs desired — its own page, checked automatically.** ✅ 2026-06-16, reworked
  ✅ 2026-09-14 — **Reviews & controls › Drift: live vs desired** compares your real, live tenant with the
  desired configuration and shows what has drifted: what is **missing** (defined but not live), what has
  **changed** (live but no longer matching intent) and what is **extra** (live but not in your desired
  set). The scheduler runs the check **every 4 hours** (editable on the Job schedule page) without writing
  anything, so the page opens instantly with its latest result and the time it was taken. It shows **one
  row per area** with its desired, live and in-sync counts, and each row expands to the named differences —
  for example "admin-x@contoso.com → member of group PIM-ROLE-… (Eligible)" or "group A → member of group
  B"; a principal the directory no longer knows is shown as "unresolved principal" with its group. **Check
  now** queues a fresh check. When there is no drift it simply says so.
  - **The solution's own objects are not counted as drift.** ✅ 2026-09-22 The security group the deployment
    creates to administer PIM's database — and whose members are the identities PIM itself runs as — is not
    something PIM delegates, so it showed up as an extra object that could never be cleared, on the one group
    you must not delete. It is left out of the counts, and the page says **how many items were left out and
    which object they were**, because a number that is quietly smaller is how a real finding hides.
- **Correct drift from the same page.** ✅ 2026-06-16 An administrator can tick items and press **Apply
  now**: the same engine that runs your scheduled reconciles corrects only the selected items. Missing and
  changed items are created or updated; removing an **extra** item needs a deliberate, separate opt-in and
  never happens from a single click. Every apply keeps the engine's safety guards and lands in the audit
  trail.
- **Delete, Keep or Ignore what is extra.** ✅ 2026-09-27 An **extra** item on the Drift page — in the tenant but not
  in PIM — now has three answers, on one item or on the ticked items. **Delete** queues its removal with the same
  safeguards as Delegation overview, and it runs once committed. **Keep** stages the PIM row that defines it,
  so PIM manages it from then on and it stops being drift. **Ignore** is one click (no reason needed), and ignored
  items can be re-added. An Administrative Unit made outside PIM can be kept the same way (its definition is staged
  under its name); PIM never deletes an Administrative Unit, so remove it in Entra if it should go.
- **The drift mail follows your cadence.** ✅ 2026-09-27 The drift alert mail goes out **monthly** by default; a
  SuperAdmin can change it to daily, weekly or quarterly on the Drift page, and the change is audited. The drift check
  itself still runs every few hours and the page always shows the latest result.

  ![Drift: live vs desired — one row per area, expanded to named differences](img/manager-drift.png)
  *Drift: live vs desired, one row per area with desired, live and in-sync counts, expanded to the named items that differ. (Synthetic demo data.)*
- **What discovery finds is on Discovery and gaps.** ✅ 2026-09-14, changed 2026-10-12 — The new subscriptions,
  management groups, Power BI workspaces, Administrative Units and roles that discovery finds had a page of their own
  under Audit & Settings. That page is gone. They are now listed on **Access › Discovery and gaps** (see chapter 8),
  each as a gap with a ready proposal, with Stage, Ignore and Bring back.
- **Access Reviews you can actually complete — attest, assign, and chase from the portal.** ✅ 2026-06-17 —
  the **Access Review** tab is no longer read-only. For each review you can open **Review items** and record a
  per-person decision — **Approve** (keep access), **Deny** (remove access), or **Recertify / Don't-know** —
  one at a time, each with a required justification; every decision is written back to the review and lands in
  the audit trail (who decided what, when). You can **assign the reviewers** for a campaign directly from the
  same place (by email address, object id, a group, or "manager"), so you decide who is asked to attest without
  leaving the tool. A **Send reminders** action emails the reviewers of every review that is **overdue or due
  soon and still has pending items** — it previews exactly who would be contacted before anything is sent,
  never chases a finished review or one with nothing left to decide, and respects a sensible re-send interval so
  nobody is spammed. Finally, **Export** produces the **evidence** an auditor needs — the per-person record of
  who attested what, with the justification and outcome. *Why it matters:* a recertification campaign can be
  run to completion in one place — assign, attest, remind, and prove it — instead of chasing reviewers across
  email and the Entra portal. (Recording decisions and assigning reviewers require the Access Review read-write
  permission on the Manager identity; until it is granted the tool shows an honest "permission not granted yet"
  message rather than failing, and renders sample data so the surface is never blank.)
- **The API and MCP reference, inside the Manager (Pro).** ✅ 2026-11-01 — **Settings › API and MCP reference** lists the
  API routes and the AI-assistant (MCP) tools of the version you run, filtered to what your own role may call, with a
  plain description of each route. Search it, show or hide the page's own helper routes, or download it as JSON. The
  public reference for the everyday routes is at invardia.com/docs/pim-manager/api/ and /mcp/.
- **More of the Manager through your AI assistant (Pro).** ✅ 2026-11-01 — An assistant connected to the Manager's MCP
  server reads the same views as the page: conformance (templates, exemptions, ring plan, fleet), role permissions and
  role compare, commit history, permissions health, the config backup list, drift, coverage, approvals, access reviews,
  guards, job history and more. It also does routine work: deciding and ending access requests, approvals,
  access-review decisions, owner reviews, auto-extend, running and cancelling jobs, and staging and committing your own
  changes. Every tool runs the page's own code under the signed-in person's own role. Emergency access, break-glass,
  revocations, deletions and settings changes stay in the Manager. (*changed 2026-11-16, 3.1: the assistant
  connection is closed on every installation and answers "not found" until it is opened for your installation through
  Invardia support; then a SuperAdmin switches it on under Settings > Features.*)
- **The API for scripts and services is closed until it is opened.** ✅ 2026-11-16 (3.1) — The application API that
  scripts and services use is closed on every installation and answers "not found" until it is opened for your
  installation through Invardia support. The Manager's own pages, sign-in and the person's own assistant are not
  affected.
- **A program says what it had read.** 2026-12-30 (built, not tested, next version) — A change through the API must say what
  the program had read before, so a newer change is never overwritten by an older one: `readDate` for
  `POST /api/owner/extend`, and `read` for `POST /api/admin-accounts/modify`, `PUT /api/settings/departments`,
  `PUT /api/access-map` (the whole list), `PUT /api/msp/tenants/{id}`, `PUT /api/msp/deployment-rings` and
  `PUT /api/downlink/policy`. Without it nothing is saved: the answer is 409, and `readField` names the field.
- **Chat in the Manager (Pro).** ✅ 2026-11-15 (3.1) — An **Ask** button in the Manager opens a chat: ask in plain words
  ("who can activate Global Administrator?", "which jobs failed today?") or have a change prepared. The answers come from
  your own Azure OpenAI deployment, and the chat works only through the assistant (MCP) tools your own role allows, so it
  reads only what you can read. It looks things up and **prepares** changes as pending changes; saving, approving,
  emergency access, revocations and deletions are never done from the chat -- you save a prepared change in the page.
  PIM Manager signs in to Azure OpenAI with its own managed identity: there is no key to enter or store, and only an Azure
  OpenAI address is accepted. Every action the chat runs is in the audit trail; the conversation itself stays in your
  browser tab. Off by default; it needs the AI assistant connection opened and switched on (the chat uses its tools),
  and then a SuperAdmin sets it up under **Settings › Features & edition › AI chat**, and **Check** proves the sign-in
  and one test answer.
- **PIM Manager shows what really happened.** ✅ 2026-12-05 (3.1) Actions you start, such as Run now or Check again, are followed until they finish and the result is shown. Settings show a dot when a value is stored, Reset returns the default, and an unreadable store is said instead of showing defaults.
- **A feature switches on what it needs.** ✅ 2026-12-04 (3.1) When you switch a feature on in Settings, PIM Manager also switches on the features it depends on and tells you which ones.
- **Adopted groups get the right type.** ✅ 2026-12-04 (3.1) Groups you adopt on the Desired vs Live page get their type from their name. A permission-group name becomes a permission group, and PIM Manager asks once if your choice differs from the name.
- **Get Started counts what is left.** ✅ 2026-12-04 (3.1) The Get Started menu entry shows how many required steps are still open, and each step has its own address, so Back returns to the previous step.

- **A bar says when a setting is switched off.** ✅ 2026-12-08 (3.1) When a page depends on a setting that is switched off, a bar at the top says so and links to that setting.
- **More pages say when a setting is off.** ✅ 2026-12-11 (3.1) The bar at the top of a page also names automatic offboarding, reminders, group deletion and, on a Community installation, the connection to Invardia, with a link to each setting.
- **Check again and Refresh always answer.** ✅ 2026-12-18 (3.1) — Check again and Refresh buttons now always say what they found, and Reload asks before throwing away unsaved edits.
- **A bar names the switched-off setting.** ✅ 2026-12-08 (3.1) — Every page that depends on a switched-off setting shows a bar naming it, with a link to the setting.
- **A calm "New" badge.** ✅ 2026-11-30 (3.1) — The "New" badge on the What's new menu item is now a calm blue pill instead of red.
- **Waiting policy choices are calm information.** ✅ 2026-11-12 (3.1) — Waiting policy choices are shown as calm information on the Overview, not as an amber warning.
- **Validation results always appear.** ✅ by 2026-12-19 (3.1) — Validation results now appear reliably after you run validation.
- **Browse roles in Role Lookup.** ✅ by 2026-12-19 (3.1) — Role Lookup opens a browsable, searchable list of roles instead of requiring the exact role name.
- **Validation findings name who and what.** ✅ by 2026-12-19 (3.1) — Validation findings name the admin and group concerned instead of a row number.
- **Overview times in your time zone.** ✅ by 2026-12-19 (3.1) — Overview timestamps show the correct time in your own time zone.
- **A tidy Delegation Map footer.** ✅ by 2026-12-19 (3.1) — The Delegation Map footer groups roles into collapsed sections, so it is no longer one long row of role labels.
- **The batch page asks for names.** ✅ by 2026-12-19 (3.1) — The authoring batch page asks for names instead of tags and shows a running total of staged changes.
- **Refresh shows its progress.** ✅ by 2026-12-19 (3.1) — Refresh now shows its progress on the button and checks your pending changes again.
- **Old engine failures leave the banner.** ✅ 2026-10-04 (2.4) — Old engine failures no longer stay on the banner in an installation that defines nothing yet.
- **Disable an admin and clean up in one step.** ✅ 2026-10-05 (2.4) — Disable an admin and remove all their delegations in one step, and clean up a department or role with all its delegations from All records.
- **Group actions in one step.** ✅ 2026-10-05 (2.4) — Group actions remove all delegations and either keep or delete the group in one step.
- **Next run in your local time.** ✅ 2026-10-06 (2.4) — The Job schedule shows the next run time in your local time.
- **Discovery has its own menu entry.** ✅ 2026-10-06 (2.4) — Discovery has its own plain menu entry.
- **Discarded changes are hidden by default.** ✅ by 2026-12-19 (3.1) — Pending changes hides discarded entries by default, with an option to show them.
- **Run now updates its own row.** ✅ by 2026-12-19 (3.1) — Run now on a job now updates that job's own row with the run's result.
- **Job status heals itself.** ✅ by 2026-12-19 (3.1) — Job status heals itself when a later run succeeds, and the Overview and the Jobs page count failures the same way.
- **Settings apply at once, copy and better grids.** ✅ by 2026-12-19 (3.1) — Saved settings take effect at once, settings can be copied to another environment, and grids can be sorted, filtered and resized.
- **A filter per Access map column.** ✅ by 2026-12-19 (3.1) — Each Access map column has its own filter box, access packages can be filtered, and the Workload recon button is gone.
- **No duplicate admin names.** ✅ 2026-10-02 (2.4) — The New admin wizard refuses a name that is already taken.
- **The MCP server shows what the Manager shows.** ✅ 2026-11-01 (3.0) — The MCP server offers the same read views as the Manager pages, such as assignments, drift, approvals, reviews and job history.
- **Act through the MCP server with the same checks.** ✅ 2026-11-01 (3.0) — Approvals, review decisions, job runs and reconcile pause / resume can be done through the MCP server, with the same role checks as the Manager.
- **Get Started is a step-by-step wizard.** ✅ by 2026-12-19 (3.1) — Get Started is a step-by-step wizard with a real form for each setup step.
- **External companies save at once.** ✅ by 2026-12-19 (3.1) — On External companies, the row button now saves the change and the list shows it at once, without reloading the page.

## 12. Notifications / Email
- **No mail goes out while the sender check fails.** ✅ 2026-12-11 (3.1) When the check of the shared mailbox's send right has failed, PIM Manager does not send the mail, and Get Started shows the fix.
- **Run PIM Manager without mail, on purpose.** ✅ 2026-11-17 — Settings > Mail & alerting (and Get Started > Mail sender) offers **Not set up (on purpose)**. PIM Manager then sends no mail (TAP codes, approvals and alerts are not sent) and says so once a day in its log. The Mail sender step counts as done, and nothing reports mail as a problem: no reminder, no warning, no support case. Choose a shared mailbox or an SMTP relay at any time to start sending.
- **Every mail names the installation that sent it.** ✅ 2026-11-12 — The subject and the first line of every mail name the installation (for example "[PROD] example-prod: Warning: ..."), and the body names your tenant, so you always know which environment a mail is about.
- **One reminder when something waits on you.** ✅ 2026-10-10 — PIM Manager mails your SuperAdmins a single reminder
  listing everything waiting on them: open Get Started steps, policy change sets held by the circuit breaker, approval and
  access requests, guard holds, a break-glass change and staged changes a second administrator must commit, each with a
  link straight to that entry. The first reminder goes out after 4 hours for an approval and 24 hours for a Get Started
  step, then daily while anything waits, and it stops by itself. Tune or switch it off under Settings > Mail & alerting;
  each person can opt out in Notifications. It replaces the separate daily "Get Started not complete" mail.
- **Built-in, template-driven email.** The engine sends notifications (new admin, new role,
  new permission, time-limited access pass delivery) by rendering HTML templates with simple
  placeholder tokens. Templates are fully customizable, and a lab redirect option keeps test
  mail out of real inboxes. Rendering and sending are separated so you can preview output.
- **Customize mail templates in the portal — no rebuild.** ✅ 2026-06-15, one store ✅ 2026-09-13 —
  edit any notification email directly in the Manager (**Settings › Mail templates**): open a
  template, change the wording, and save. Your version is stored in the database and takes effect
  immediately — it survives restarts and product updates, with no file editing and no
  container/image rebuild. The editor shows which templates are still the shipped default and which
  you have customized, lists the placeholders each template can use, and a one-click **Reset**
  restores the original at any time. There is exactly one template store: templates are not read
  from files on disk.
- **Mail is sent as the environment's identity, to real addresses only.** ✅ 2026-09-13 Hosted
  environments send as their managed identity with the send right limited to the sender mailbox, and
  mail about an admin account goes to the account owner's office address — see Auth / Identity.
- **Alerts without noise.** ✅ 2026-09-26 The same drift or the same job failure is mailed once, then at most a daily
  reminder while it lasts; a change is mailed at once. For 45 minutes after a change to your definitions (while groups
  are still being created and access is fanning out), failure and drift alerts are held; anything still wrong after
  that window is mailed. Test runs send their mail only to the environment's own sender mailbox.

- **Calmer alerts about failing jobs.** ✅ 2026-12-07 (3.1) An alert comes from the 3rd failed run in a row; critical jobs and jobs that run daily or less alert at the first failure.
- **The coverage mail starts with what is broken.** ✅ 2026-12-07 (3.1) The coverage mail starts by saying whether anything is broken, then explains each finding.
- **Alert mails link to your environment's page.** ✅ 2026-12-12 (3.1) An alert mail ends with "See details and history" and a link to your environment's page in the Invardia portal. When that page is not known yet, the line is left out.
- **Special characters arrive correctly.** ✅ 2026-12-12 (3.1) Every JSON request PIM Manager sends says it is UTF-8 and is sent as UTF-8, so characters such as æ, ø and å arrive correctly.
- **Alerts reach every recipient.** ✅ 2026-12-15 (3.1) Alert recipients separated by a vertical bar, a semicolon or a comma are split into separate addresses, never sent as one address.
- **Real PDF reports and a clearer Get Started mail.** ✅ 2026-12-18 (3.1) — The daily changes report comes as a real PDF when PDF is chosen, and the daily Get Started mail lists open optional steps separately.
- **Refused mails are not reported as sent.** ✅ 2026-12-18 (3.1) — A job whose mails were refused now shows as failed or as a warning instead of sent.
- **A new SMTP sender is tested first.** ✅ 2026-11-26 (3.1) — A new SMTP sender address is only used after its test mail has gone through.
- **A changed SMTP sender shows as waiting.** ✅ 2026-11-26 (3.1) — A changed SMTP sender is shown as waiting until a test mail sent as that address succeeds.
- **The mail sender setup can run again.** ✅ by 2026-12-19 (3.1) — The mail sender setup script can be run again safely on a tenant that is already configured.
- **Several managed identities in one value.** ✅ by 2026-12-19 (3.1) — The mail sender setup script accepts several managed identity ids as one comma-separated value.
- **The Alerting page tells the truth about the sender.** ✅ by 2026-12-19 (3.1) — The Alerting page no longer says no sender mailbox is configured while alerts are being delivered.
- **Readable policy-hold mails.** ✅ by 2026-12-19 (3.1) — Policy-hold alert mails are readable: they list each policy's setting changes and the approval step, and are sent once.
- **Real last-sent and next-run times.** ✅ 2026-10-11 (2.4) — Settings > Reports shows the real last-sent and next-run times for the reminder mails.

## 13. Lifecycle / Governance / Approvals
- **Scheduled account creation and time-limited access pass.** ✅ 2026-06-14 — Admin
  accounts can be staged for a future date and time (for example, "create on the 1st
  workday of next month, after the mailbox is provisioned"), using plain or symbolic
  dates. The access pass is held back until just before it is actually needed (a
  configurable lead window), so a pass scheduled weeks out is not issued early. The
  scheduler checks each cycle which staged accounts have come due and never re-creates one.
- **The full admin lifecycle, exactly as v1 enforced it.** ✅ 2026-09-13 Moving from v1 never leaves
  an environment worse off; everything v1 enforced is on by default:
  - **Accounts are created when due** (future provisioning dates are respected), with name, job title,
    company and usage location set and kept in step.
  - **Disabled and revoked admins stay disabled.** An account marked Disabled or Revoked, or past its
    auto-disable date, is disabled, its sign-in sessions are ended in the same step, and it is never
    switched back on.
  - **Auto-disable runs on its own schedule**: disable, revoke sessions, remove access, notify — and
    stop, keeping the account. Progress is kept, so an interrupted run resumes where it stopped.
  - **Remove rows revoke.** Marking a delegation for removal revokes it (eligible and active); the row is
    then removed so nothing re-applies it. A removal that is held or fails keeps its row, and bulk
    removals are held for review.
  - **Changes in your data are carried out.** Switching an assignment between eligible and active, or
    changing its duration, updates it; assignments marked to auto-extend are extended before they expire.
  - **Both assignment types are kept unless you say otherwise.** An assignment that exists as both
    eligible and active (common after years on v1) is not trimmed automatically; turn on the
    `RemoveTypeLeftovers` setting once you have reviewed what it would remove.
  - **On-premises AD admins work as in v1.** Admins whose platform is Active Directory are created and
    kept up to date in AD, in the organisational unit and with the names your naming settings produce.
    The first password is random and goes by mail to the person's own address when the account has one,
    otherwise to the owners of the department. When nobody was ever named, the people who receive the alerts
    get it; when nobody can receive it, no account is made. When the mail is refused, the account is switched off, and the next run makes a new password and tries again.
    The password is never stored or logged. These accounts are never touched in Entra ID and raise no cloud-only warnings.
  - **PIM for Active Directory, run by a hybrid worker.** ✅ 2026-09-30 — a small domain-joined
    Azure VM, which the setup builds in its own network peered to your domain controllers (no public IP),
    replaces the older PIM-for-AD scripts. PIM groups marked for Active Directory are mirrored to AD
    groups; people who activate such a group in PIM are put into its AD group within seconds (the sync
    runs continuously), for exactly the time left on their activation, and are taken out when it ends.
    Groups Active Directory protects are handled without failing, and servers are onboarded: each
    server's own administrator group is added to that server's local Administrators (added only,
    never removed). The worker uses one managed service account per privilege tier, with every right
    granted to that account's permission group, and no password or secret is stored on the server.
    *(Changed 2026-11-01, 3.0: the worker's daily update installs only a version the Invardia update service has
    signed and the worker has verified, on the worker's own release ring.)*
    *(Changed 2026-11-30, 3.1: the Azure VM gets the name and the Active Directory OU you choose. Someone with AD rights joins it to the domain by hand in two steps, with their own sign-in: first they create the computer account, then the deploy finishes the join on the server. No tool holds an AD sign-in.)*
    *(Changed 2026-12-12, 3.1: on an Azure VM worker server, only Windows and PIM Manager's own service accounts can use the server's managed identity. Run each product on its own hybrid worker server.)*
    *(Changed 2026-12-15, 3.1: PIM Manager does not manage the local administrators of the servers that run its hybrid worker. Discovery lists such a server as "not managed: hybrid worker host (Tier 0)"; it is never offered a group, and its local Administrators are never read or changed. When PIM Manager cannot tell in a run which servers run the worker, it changes no server's local Administrators in that run.)*
    ![Settings — Hybrid Active Directory: your own naming for PIM for AD](img/manager-settings-hybrid-ad.png)
  - **Workload roles** listed in your data (Defender, Intune, enterprise applications, Power BI, Power
    Platform, Dataverse, Business Central, Azure DevOps, Azure RBAC) are applied, with exemptions, and
    reminders, the daily summary and the tier report carry real content.
- **Lifecycle calendar with reminders and auto-renewal.** ✅ 2026-06-14 — A single pass
  produces a calendar of access that is expiring soon (within a configurable horizon,
  soonest first), sends escalating reminders to the right people as the deadline nears
  (with configurable stages and a sensible re-send interval so nobody is spammed), and
  automatically renews items that are explicitly marked for auto-extension before they
  lapse. Renewals flow through the normal review/commit pipeline.
- **Access review with a feedback loop.** ✅ 2026-06-14 — Owners approve continued access
  before it is extended, with one exception: rows explicitly opted into auto-extension
  skip the owner step. A removal/deny decision is remembered, so the engine does not
  silently re-add a person the owner just removed; the most recent decision always wins.
- **Access reviews created from the group's review cycle.** ✅ 2026-09-24 — Give a group a review cycle
  (weekly, monthly, quarterly, half-yearly or yearly) and the engine creates a recurring access review of its
  members, reviewed by the group's owners. It needs one additional permission for the engine's identity, which
  Microsoft requires for creating reviews. Once granted, every group with a review cycle gets its review, and
  reviewers are notified by mail. **Retired:** access reviews now run per department (below);
  a group's review cycle no longer creates a review, and reviews created earlier stay in Entra with their history
  until you remove them there.
- **Access reviews per department, run by PIM.** ✅ 2026-09-27 — Review rules on the Access reviews page set a
  default rule and, per department, the default, **Off** (the department opts out) or its own rule: how often (any
  number of days), how long a round stays open, the reviewers (the department owner by default), and 1 or 2
  approvers — **parallel** (both decide, any Remove wins) or **serial** (approver 1 first, approver 2 has the final
  word). Each round lists every admin account of the department with the access it holds; reviewers decide **Keep**
  or **Remove** per person on **My people**, and nobody reviews their own account. A reviewer can **remove one access**
  instead of the whole account: only the ticked memberships are staged for removal and carried out under Review &
  commit, the account keeps the rest. Remove with nothing ticked raises the offboarding approval for the whole
  account. A round nobody answers is chased with a weekly reminder, three times, then the alert recipients are told;
  the rule decides whether an unanswered person **keeps** access (the default) or gets an offboarding approval
  request. A SuperAdmin can decide any open person, every decision is in the audit trail, and a department without an
  owner is reported to the alert recipients every day.
- **Admin accounts, built for an administrator's daily tasks.** ✅ 2026-11-16 — One search box
  above the list. Office users (people's own accounts with a delegation) are hidden by default; one click shows them,
  and the count says how many are hidden. Filter by type in plain words (internal admin, consultant, guest, office
  user), by company, department, privilege, platform and status, and by task: auto-disable within 14 days, TAP not
  enforced, staged change. Select the rows (for example every consultant of one company) and act on all of them at once:
  disable, enable, disable and remove delegations, set the auto-disable date, reset the TAP, revoke sessions, give
  access or export. Each bulk action asks first, names the accounts, and goes through the same staging, approvals and
  checks as the single-row button. Each row shows Give access and Disable / Enable; the other actions are in its
  Actions menu. Your filters are remembered, and a link can open the page with filters set.
- **Ignore an admin account PIM should not manage.** ✅ 2026-10-01 — Admin accounts lists the privileged accounts that
  exist in the directory but not in PIM. Next to **Import**, **Ignore** (with an optional reason) leaves one out: it is
  no longer listed or counted, on Admin accounts or on Home, for every administrator. Nothing changes in the directory.
  The ignored accounts stay visible underneath with who ignored them, when and why, and **Stop ignoring** brings one
  back. The box of unmanaged accounts stays closed once you close it, until a new account appears.
- **Stop managing an admin, or import one back.** ✅ 2026-09-27 — **Stop managing** (on Admin accounts and on an admin
  in the Access map) takes an admin out of PIM: the definition and every access row naming the admin are staged for
  removal, and the name is taken out of owner, sponsor, approver and notify fields. **Nothing changes in Entra** — the
  account stays enabled and keeps its access; to take the access away, use offboarding. Admin accounts also lists the
  admin accounts that exist in the directory but not in PIM, each with **Import**: the definition is read from the
  account and a row is offered to keep each group membership it holds in groups PIM manages, all staged for Review &
  commit.
- **Review decisions and reviewer changes are carried out by the engine.** ✅ 2026-09-25 — When a reviewer
  records Approve / Deny / Don't know, or an admin changes who reviews, the Manager records it and starts the
  engine, which applies it within moments and checks that it took effect. The Manager itself only reads, so it
  no longer needs permission to change access reviews, and a correctly set-up environment no longer refuses
  these buttons.
- **A new admin's pass waits for the account.** ✅ 2026-09-24 — The temporary access pass and the account are
  handled by two jobs on their own schedules. If the pass job reaches a new admin first, it waits for the account
  and issues the pass on its next run, instead of reporting a failure.
- **Emergency break-glass override.** ✅ 2026-06-14 — In a genuine emergency an authorized
  super-admin can temporarily lift the approval requirement on the affected privileged
  access, gated by a passphrase. The passphrase is verified against a stored one-way hash,
  never a readable copy, with a short lockout after repeated wrong attempts, and a bounded time-to-live (defaults to 4 hours, capped at 24).
  Every step is audited and the owners are notified, and normal approval policy is
  restored automatically when the window expires. It works from a client PC, so it still
  functions even if the central console is unavailable.
- **A daily check that your delegations still point at something real.** ✅ 2026-09-25 Every day PIM checks that the
  Azure resources, Azure roles and Entra roles your delegations name still exist, and mails you the ones that are gone,
  with the delegations that name them. It reports and never removes anything — you decide. A lookup that could not
  answer is shown as unknown, never as missing.
- **A daily reminder of changes nobody committed.** ✅ 2026-09-25 Changes staged under Pending changes, and queued
  actions such as a pass re-issue or a session revoke, that have waited more than a day are mailed to you with who
  staged them and how long ago. On by default; a SuperAdmin sets how often, or turns it off, under Jobs.
- **Let your ticketing system switch an admin account on for a set time (Pro).** ✅ 2026-10-03 — A system such as
  ServiceNow, which owns the request and its approval, calls one REST API to have a disabled admin account enabled for
  a chosen period, read the request's status, or cancel it. PIM enables the account, switches it off again when the
  period ends or the request is cancelled, and sending the same ticket twice never opens a second window. The caller
  signs in with its own Entra application, and only the applications you list are accepted. A system can also
  *propose* a change, which waits for an administrator instead of being applied.
  *(Changed 2026-11-01, 3.0: a ticketing system can ask only for groups on the list of groups you offer. A request
  for a Tier 0 or Tier 1 group, or for a group with no tier set, waits for a person to approve it; requests for lower
  tiers are approved at once as before.)*

- **An admin requests their own account back, for a set time (Pro).** ✅ 2026-10-03 — A disabled admin, typically a
  consultant who is only switched on when needed, opens the access request portal, signs in with a one-time PIN sent to
  their contact address (valid for 15 minutes) and asks for the account to be enabled for a period, for example 24 hours.
  Depending on the rule for that admin or department, the account is enabled when the person types a second code that PIM
  Manager mails (from 3.1.120), or the request waits for the department's approver. When the period ends the account is switched off again by itself. Every request, approval and expiry is
  recorded in the audit trail.
- **Ask for temporary access to more groups, removed automatically (Pro).** ✅ 2026-10-03 — From the same portal, an admin
  sees the permission groups you have chosen to offer and requests access to one they do not have yet. Approved access is
  given for a set time (24 hours by default, changeable in Settings) and is **taken away automatically** when that time is
  up. It is marked as ad-hoc everywhere it appears, so it is never mistaken for standing delegated access.
- **External companies confirm their consultants (Pro).** ✅ 2026-10-03 — Register each external company with its contact
  person and a review cadence. On that cadence the company's contact receives the list of *their* consultants and confirms
  who still works for them. A consultant the company reports as having left is **switched off at once**, and removing
  their access waits for an internal approver, so nothing is deleted on an outside party's word alone.
  *(Changed 2026-10-12: on the External companies page the button of an open company row is **Save**, and it saves
  at once. After a save the list shows the saved values without reloading the page.)*
- **A new admin's first mail reaches someone.** ✅ 2026-10-12 — The New admin account wizard asks where the admin's
  mail goes. Forwarding to the owner's everyday office address is **on by default**, and the address is required
  while it is on. So the Temporary Access Pass reaches the admin the first time, and does not have to be issued
  again. The wizard is the same for internal and external admins.
- **An admin already gone from Entra ID finishes by itself.** ✅ 2026-11-17 (3.1) — When an admin was deleted or
  removed from PIM and the account no longer exists in Microsoft Entra ID (not even in the deleted items, checked read
  only), the engine finishes it: the admin shows nowhere any more and its Going-live item is done instead of on hold.
  Deleting it again says "already gone" calmly. PIM Manager deletes nothing in Entra ID for this, and never touches an
  existing office account or an admin managed by the managing tenant.
- **The last admin-role holders are always kept.** ✅ 2026-12-16 (3.1) — Offboarding and group changes never take away the last people who hold an admin role; held changes are shown on Guards and mailed once a day.
- **One mail when leavers are held.** ✅ 2026-12-18 (3.1) — When the guard holds admins who should be disabled, SuperAdmins and alert recipients get one mail naming them; the same is shown on Overview and Get Started.
- **Correct order across the year change.** ✅ 2026-12-18 (3.1) — Lists, reviews and requests sort correctly across the year change, and a review without a readable date no longer stops the review job.
- **Support fixes wait for your approval.** ✅ 2026-11-24 (3.1) — Fixes prepared by support now wait for approval by one of your admins by default.
- **The policy save message explains the approval.** ✅ 2026-11-12 (3.1) — The policy save message now explains the approval step clearly, and that you can approve it yourself as SuperAdmin.
- **Policy approvals always have their place.** ✅ 2026-11-12 (3.1) — The Approvals page always shows where policy changes waiting for approval appear, also with the preview off.
- **Valid sign-in names for new admin accounts.** ✅ by 2026-12-19 (3.1) — New admin accounts are created with a valid sign-in name on a verified domain.
- **Report-only offboarding is not counted as applied.** ✅ by 2026-12-19 (3.1) — Report-only offboarding runs are no longer counted as applied changes.
- **A mass-change approval covers its own plan only.** ✅ 2026-09-27 (2.4) — A mass-change approval covers only the plan it was given for, and is cleared once that plan is applied.
- **Group retirement refuses duplicate names.** ✅ 2026-10-06 (2.4) — Group retirement refuses to act when more than one group has the same name.
- **An audit trail in plain sentences.** ✅ by 2026-12-19 (3.1) — The audit trail records each committed change in plain sentences: who delegated what to whom.
- **Clone and Re-add follow your naming.** ✅ by 2026-12-19 (3.1) — Clone and Re-add name groups by your naming pattern, and held policy changes appear on the Approvals page.
- **See and edit policy templates.** ✅ by 2026-12-19 (3.1) — Policy templates show every setting, can be edited with dropdowns, and list exactly where each template is used.
- **Approve all held policy changes at once.** ✅ by 2026-12-19 (3.1) — Approve all held policy changes with one button; an approval stays valid unless a new weakening change appears.
- **Raise the removal budget for one run.** ✅ 2026-10-06 (2.4) — The removal budget can be raised for one run through a guard release, as the drift alert says.
- **Each change is credited to its author.** ✅ 2026-10-06 (2.4) — The audit credits each applied change to the person whose commit asked for it.
- **Policy changes in the audit in plain words.** ✅ 2026-10-11 (2.4) — The audit list shows a policy change in plain words (which setting changed, before and after), with the raw record behind an expand.
- **Held policy changes: one status everywhere.** ✅ 2026-10-11 (2.4) — Held policy change sets show the same status on every page, and a hold clears itself once nothing is held.
## 14. Scale / Performance
- **Built for large tenants.** The solution never bulk-lists hundreds of thousands of users
  or groups. It looks users up on demand and queries only the PIM-managed groups by name
  prefix on the server side, so context builds in seconds even in very large directories.
- **One efficient role-schedule read.** Tenant-wide directory-role schedules are read once
  and indexed, rather than queried over and over.
- **Validate-and-skip with smart retries.** Anything that already exists is skipped; access
  durations that are too long are retried at shorter durations down to permanent; and
  nesting that Entra disallows is reported under Engine logs & errors with its fix, instead of
  failing the run or being skipped without a trace.
- **No artificial caps.** Scaling is empirical — measure, adapt, prune — never arbitrary
  "max N" limits that hide real problems.
- **Fast, stable database access under load.** ✅ 2026-09-13 All database calls share one connection
  pool, so a busy page uses a handful of database sessions instead of hundreds and other users are not
  held up; sign-in tokens for the database refresh on time. Scheduled runs write settings only when they
  actually change, and the job history is kept compact.
- **Fewer, smarter reads of Microsoft Graph.** ✅ 2026-09-13 Group memberships and group policies are read
  in batches, and Azure role assignments come from a single query. When Graph asks the engine to slow
  down, it waits the time Graph requests **once** and then resends the throttled reads together, instead
  of retrying them one by one. The id of each group's PIM policy is remembered across runs, and
  membership reads are reused within a run; a revoke and the drift check always work from fresh data.
- **Routine runs read only the memberships your rows name — and still miss nothing.** ✅ 2026-09-14
  Instead of reading the memberships of every managed group, routine runs read those of the admins and
  groups your rows actually name — a few requests instead of hundreds. Because Microsoft Graph's
  per-person list can leave out some older nestings, anything that list did not return, and every
  removal, is confirmed with a read of that group, and the full read is used if any part of the faster
  read fails.
- **Long runs are never cut short.** ✅ 2026-10-15 Every scheduled job may run for up to seven days, the
  longest the platform allows, so a run on a very large tenant finishes its work instead of being stopped
  after an hour. New installs get it at setup and every update raises existing jobs to it. A run that has
  really stopped is recognised from the platform's own status, never from the clock.
- **No freezing while live data loads.** ✅ by 2026-12-19 (3.1) — PIM Manager no longer freezes while slow live data loads: it reads results prepared in the background.
- **Faster large commits.** ✅ by 2026-12-19 (3.1) — Committing large changes is much faster, and the page checks the real result instead of saying "Not saved" after a timeout.

## 16. PIM Activator (browser extension)
- **One-click bulk activation.** A browser extension for Edge and Chrome lets an admin pick
  the privileged groups they need from a checkbox list, enter a justification and duration,
  and activate them all at once — instead of clicking through the portal one role at a time.
  It covers eligible Entra roles, Azure RBAC and group-based access, and expands nested
  memberships so activating one group folds out everything it grants.
- **See and manage what's active.** The popup shows your currently active access with a live
  expiry countdown, lets you mark favourites, and supports single or bulk self-deactivation —
  and it only shows what you actually have, hiding empty categories.
- **A confirm step for large activations.** When you activate several roles at once, the button
  asks you to click again to confirm — a quick guard against an accidental click elevating far
  more access than you meant to. Small selections activate straight away.
- **The confirm step is tunable to your tenant.** ✅ 2026-06-15 The number of roles that triggers
  the click-again-to-confirm guard is an administrator setting: lower it for extra caution, or
  raise it for teams that routinely activate many roles at once. It is set centrally per tenant
  (and can differ per tenant in a multi-tenant catalog) — never left to individual users.
- **A one-time getting-started tip.** ✅ 2026-06-15 The first time you open the activate list after
  setup, a short dismissible note explains the two things that save the most time: tick several
  roles and activate them in one click, and use the My Access tab to see and end what is currently
  active. Dismiss it once and it never comes back.
- **"Show roles" tells you what a group actually grants — before you activate it.** ✅ 2026-06-26
  Expand any row in the activate list and you see the real permissions behind it, read live from the
  platform: directory roles (tenant-wide as well as those limited to an administrative unit), Azure
  resource roles, and workload permissions such as endpoint security or reporting. Both the access that
  is already active and the access you are eligible for are shown. Because privileged access is usually
  packaged as a group inside a group, the preview follows those links in **both** directions — the groups
  nested inside the one you picked, and the groups it is itself a member of — and merges the result, so
  nothing granted through nesting is hidden. It reports what the platform really says rather than
  guessing from a group's name; a name-based guess only ever appears for access the signed-in account
  genuinely has no permission to read.
- **Activation reports "done" when the access is really there — never on a stopwatch.** ✅ 2026-06-26
  Privileged access does not arrive instantly: the request is accepted immediately, and the underlying
  platform then takes anywhere from seconds to several minutes to fan the permissions out through nested
  groups — often staying flat and then landing all at once. The extension therefore keeps checking what
  you actually hold and only reports completion once it has *observed* the access: the role verified as
  assigned to you, or your access counts settled at a steady value across consecutive checks. There is no
  fixed waiting period, so a fast activation finishes fast, a repeat activation of a set you have used
  before finishes at once, and a slow one is honestly reported as still in progress instead of being
  declared done too early. A safety limit only exists to stop a check running forever.
- **Every shape of privileged access is handled.** ✅ 2026-06-26 Whether you activate the outer group that
  fans out to many permission groups, an individual permission group nested beneath it, or a plain
  single-level assignment with no nesting at all, activation completes correctly for each. The list
  refreshes as access lands, so the extra access that folds out of a nested group appears as it arrives.
- **Deactivation is quick.** ✅ 2026-06-26 Handing access back no longer leaves you waiting on the
  directory. Once your membership has been removed the access is already being torn down, so the
  extension releases you immediately instead of waiting for the platform's slower cleanup to finish;
  where a group fans out to several others, it still confirms those are gone before reporting done.
- **Simple, secure sign-in.** Sign-in uses the browser's built-in flow (no extra software to
  bundle), and a first-run onboarding wizard guides setup when nothing is configured yet.
- **Works for one tenant or many.** Point it at a single tenant for a silent experience, or
  publish a multi-tenant catalog centrally so admins get a tenant switcher. Tenant settings
  can be deployed centrally (managed policy) or entered by the admin for a single tenant.
- **Fleet-friendly deployment.** Ship it to managed devices through Intune or straight to the
  browser policy on non-managed boxes (per-machine or per-user), with automatic updates from
  a published feed and self-healing recovery for the rare case a browser marks the extension
  corrupted.
- **Set your team's (or every tenant's) activation defaults at deploy time.** ✅ 2026-06-18 Any of the
  deployment methods — single-machine, on-prem / Group Policy, or managed-policy — can pre-set the
  justification text and activation length (hours) that the Activate form starts with, so a whole team
  or tenant opens to your standard defaults instead of the built-in ones. For a managed service provider
  deploying to many tenants at once, the override applies to **every** tenant in the deployment. It's
  opt-in — leave it out and the existing defaults are kept — and it applies whether tenant settings
  come from a published catalog file or are auto-discovered.
- **Auto-activate reaches sub-groups.** ✅ 2026-09-30 (Activator 1.6) A permission group nested in a role group
  only appears once the role group is active. Ticked sub-groups are now activated as soon as they appear: the
  extension re-checks every 30 seconds for up to 10 minutes while they wait for their parent, and tries each group
  once per opening.
- **Busy periods do not fail an activation.** ✅ 2026-09-30 (Activator 1.6) When Microsoft temporarily slows an
  account that sends many requests ("429"), the extension waits as long as Microsoft asks and tries again (up to four
  times), for activation, deactivation and Azure roles alike, and shows the wait on the row instead of failing.
- **"Waiting for approval", not "failed".** ✅ 2026-09-30 (Activator 1.6) A group that needs an approver shows
  that it is waiting for approval and is not watched for permissions that cannot arrive yet; a group that was just
  granted shows as already active at once.
- **Settings for Edge and Chrome from one Intune Remediation.** ✅ 2026-09-30 The remediation that writes the
  extension's settings (tenant catalog, limits) now writes them for Google Chrome as well as Edge, and repairs a
  stuck copy in either browser on request.
- **The PIM Activator is part of PIM Manager.** ✅ by 2026-12-19 (3.1) — The PIM Activator browser extension is branded as part of PIM Manager, and the features page shows it with screenshots.

## 17. Naming
- **Naming lives in config, never hardcoded.** All admin, group and resource naming
  patterns are defined in configuration with per-tenant overrides, using simple tokens for
  initials, level, tier and platform — so you can match your own conventions without
  touching code.
- **Preview names and choose your own admin word.** ✅ 2026-09-13 Settings shows what each naming
  pattern produces before you save it, and the word used for admin accounts ("Admin", "adm", …) is
  configurable without loosening name validation. Group tags are checked as the group name they
  produce, so a short tag is not reported as badly named.
- **Every job and identity has its standard name.** ✅ 2026-11-09 Each background job (the engine, the updater, the
  database job, the installation documentation job, the publish job and the pull job of a managed tenant) is named for
  what it does and runs as its own identity, named for its role. The web apps keep their names. An update never switches
  a job back to an older name. The naming page of the manual lists every name, with the earlier one.
- **Existing installations move to the standard names safely.** ✅ 2026-11-09 A supported step renames each job one
  at a time: the new job is created with the same settings and identity, its rights are copied, and one real run must
  succeed before anything switches to it. The old job is deleted only after that proof, with a record kept first, and
  an old identity is removed only when nothing uses it any more. It also works when the database has no public access:
  the settings are read and written by a one-time job inside the installation's own network, removed after each run.
- **A clearer Settings > Naming.** ✅ by 2026-12-19 (3.1) — Settings > Naming is wider, accepts any variable (including {Company}) in admin prefixes and suffixes, and explains every key.
- **No doubled domain in sign-in names.** ✅ by 2026-12-19 (3.1) — The admin wizard no longer doubles the domain in an admin's sign-in name when an admin UPN suffix is set.
- **Group names fill every token.** ✅ by 2026-12-19 (3.1) — Group names fill every naming token cleanly, and the former fixed naming values are editable in Settings.

## 18. Launchers / Structure
- Everything you run is under `tools/` in the install folder; the installer and the update scripts are in `tools/setup/`.

## 19. REST migration
- **Direct-API engine and pagination.** The core runs entirely on direct API calls, with
  robust handling of large, paged result sets — no reliance on module-specific behavior.

## 20. Testing / Validation
- **Tested for real, never faked.** Validation runs against real test tenants — actually
  creating groups, delegations, org-group access, emails, time-limited passes and schedules,
  then verifying and cleaning them up — not just logic checks.
- **Safe, self-cleaning test data.** Test data lives in the database and is deployed by the
  engine under a dedicated marker, so test objects are created, verified and deleted without
  ever touching production groups.
- **Verified end to end.** Delegations are confirmed to be genuinely applied in PIM, Azure
  resource access is validated against real sample resource groups, and a rerunnable offline
  test suite covers the engine and Manager flows.
- **Every feature is tested live, end to end, and the list grows with the product.** ✅ 2026-09-24 A live
  test drives every feature against a dedicated test environment, through both the engine and the Manager in a
  real browser. It covers creating and delegating, revoking, deleting, renaming, policy templates and their safety
  brake and approval, the emergency override, scheduled creation, access reviews and application roles. The
  browser part also checks usability at three screen widths. Every object it creates is marked and removed
  afterwards. A coverage check fails the build when a new feature ships without its live test.
- **Deploy-validation that proves what got built.** ✅ 2026-06-14 After a first-time deploy, an
  automated suite reads the desired configuration straight from the database and confirms —
  against the live tenant — that **every** group, administrative unit, role assignment, admin
  delegation and approval policy was actually created.

## 21. Docs
- **Clear documentation set.** The documentation at invardia.com and this feature catalog describe both how the
  system works and what it does for you.
- **What's new, in plain words.** Settings > What's new shows every release, newest first: a one-line summary, then New
  features and Fixes, with any action you must take shown first; a small "New" label marks it after an update. The same
  text is on invardia.com and in WHATSNEW.md on GitHub.
- **The update source is documented.** ✅ 2026-12-18 (3.1) — The security pack and the manual describe the one signed update source and the checks around every update.
- **A cleaner documentation PDF.** ✅ 2026-10-11 (2.4) — The PIM Manager documentation PDF lists only fields it can read, and its tables wrap long keys.

## 29. Feature customization & editions

![Free vs Pro — the page a Pro menu item opens on a Community install](img/manager-free-vs-pro.png)
- **Every advanced capability is yours to switch on — nothing happens until you say so.** ✅ 2026-06-17 —
  a single **Feature customization** panel in **Settings** lists every optional capability (discovery,
  email & Teams alerting, workload connectors, Power BI, MSP fan-out, scheduled jobs)
  grouped into clear chapters. Each one has a simple on/off switch. A newly-shipped advanced feature always
  starts **off**, so upgrading never springs a new behaviour on your environment — you enable each capability
  deliberately, per customer, when you're ready. The essential PIM features (reconcile, the delegation map,
  authoring) are always on and shown for reference.
- **Off means genuinely off — everywhere, not just hidden in the menu.** ✅ 2026-06-17 — when you disable an
  advanced feature, the engine, the scheduled jobs and the integrations all skip it completely: no changes
  are written, no emails are sent, no matter how the work is triggered (a save, a queued change, a schedule
  or a manual run). A disabled feature is truly inert.
- **A global email kill switch, redirect and allowlist.** ✅ 2026-06-17 — one switch in Settings turns **all**
  outbound email off instantly (every alert, digest and notification becomes a no-op). You can also redirect
  every email to a single address (handy for testing) or restrict sending to an allowlist. These controls are
  honoured by every send path and every scheduled job.
- **Editions: Core is free; Pro covers the advanced integrations and is enforced.** ✅ 2026-06-17,
  updated ✅ 2026-09-20 — choose the active edition per tenant. **Core** includes every essential PIM
  capability at no cost and is **never** gated. **Pro** covers the advanced integrations (workload
  connectors, Power BI, Discovery and gaps, revoking current delegations, access reviews, the second approver,
  delegated administration, the tier-impact report, the evidence export and PIM for on-premises Active
  Directory -- listed as Pro ✅ 2026-10-03; the access request portal, temporary group access and the consultant
  company review -- ✅ 2026-10-05; the second approver and the evidence export moved to both editions 2026-11-04;
  delegated administration moved to both editions 2026-11-20) and the multi-tenant half
  (managing and managed tenants). **Each Pro capability is allowed only while an installed Pro licence
  covers that capability and this tenant** — otherwise it is refused, with the reason shown in plain words.
  The edition you choose records the commercial basis; what is actually unlocked is decided by the installed
  **licence**, not by the edition dropdown. A capability you are not licensed for is shown dimmed and
  labelled, never hidden, so everything stays discoverable. Changing the edition or any feature switch is
  restricted to a senior administrator and recorded in the audit trail.
- **Your Pro licence covers every Pro feature of its edition -- also the ones added after it was issued.**
  (2026-10-09) — the licence names your **edition**, and the product decides which features that
  edition includes, so a new feature never needs a new licence. **Pro Enterprise** and **Pro Business** both
  include every single-tenant Pro capability, current and future; Pro Business differs only by the number of
  managed admin accounts it covers. **Pro MSP** adds the multi-tenant half (managing and managed tenants). A
  licence bought before the consultant company review, the access request portal, the access request API or
  the AI assistant endpoint existed no longer shows those as "not licensed". An expired licence unlocks
  nothing, as before. **Settings ▸ Licence** now says, for every Pro feature, **why** it is or is not
  available: *included in Pro Enterprise*, *included in Pro Business (limits apply)*, *included in Pro MSP*,
  *needs the MSP licence*, or the licence's own reason (for example that it has expired).
- **Register your licence from the portal — no database credentials needed.** ✅ 2026-09-20 — **Settings ▸
  Licence** has a **Register a licence** control: pick the issued licence file or paste its contents. The
  document is checked against our signing certificate **before** anything is stored, so a file that does not
  verify is refused, nothing is written, and the page says so plainly. Previously the only documented route
  was a command line needing your deployment's own database credentials — which most people do not have to
  hand, and which read as though it needed *our* certificate. That command is still offered for whoever
  prefers it, and the page now makes clear that the application id and certificate it asks for are **your**
  deployment's. Registering is restricted to a senior administrator and both the acceptance and any refusal
  are written to the audit trail.
- **Buying Pro and getting support.** ✅ 2026-10-01 — Pro is bought at [invardia.com](https://invardia.com); the
  **Buy Pro** button on the Free vs Pro page opens it. Licensed customers get support at
  [portal.invardia.com](https://portal.invardia.com), linked from the Licence page; the community edition is supported
  by the community.
- **Your licence can arrive by itself.** ✅ 2026-10-04 — Switch on *Request the licence from Invardia automatically*
  (Settings > Features). From then on, when no Pro licence is installed for this tenant or yours ends within 30 days, PIM
  asks Invardia for it every 30 minutes and installs the signed file as soon as it is ready. Before installing, PIM checks
  the file itself: its signature, that it is Pro, and that it is for this tenant. A renewal Invardia has already approved
  arrives on the first try. The Licence page shows where the request stands. PIM sends only the tenant id, its version
  and an installation id. The switch is off until you turn it on.
- **A licence works only in its own tenant.** ✅ 2026-10-04 — Every licence names the tenant (or, for a managing tenant,
  the tenants) it was issued for, and a licence that names no tenant is not accepted anywhere. Where PIM runs as a
  managed identity, it takes the tenant from that identity's own sign-in, not from a setting. So a licence file copied
  to another installation does not unlock Pro there, even if the setting is edited to match.
- **From Community to Pro without reinstalling.** ✅ 2026-10-01 — register the Pro licence on a Community
  installation and the Pro features switch on at once; the edition shown, the features unlocked and the update
  path all follow the same check (a Pro licence for **this** tenant), so a licence for another tenant -- or one
  that is not a Pro licence -- is refused at the door instead of showing "Pro" with everything locked. The
  Licence page then shows the one step that moves the installation's updater to the Pro update channel: the Pro
  installer, run once with the same values you installed with; until it runs, the Community update keeps working.
- **A capability that cannot work here cannot be switched on.** ✅ 2026-09-20 — the feature switches now know
  the shape of your deployment. On a single-tenant install the **managed-tenant downlink** surface is locked
  off with the reason shown, instead of offering a switch that would reveal a page with nothing behind it.
  The refusal is enforced where the setting is saved, not only in the tick box, and a value stored before the
  rule existed is ignored rather than acted on.
- **Dependencies are surfaced.** ✅ 2026-06-17 — where one capability builds on another (for example Power BI
  needs the discovery sweep), the panel shows the prerequisite and warns if you enable a feature whose
  dependency isn't available yet.
- **No nag screens, no phone-home — and Core is never touched.** ✅ 2026-06-17, updated ✅ 2026-09-20 —
  licensing is verified **offline**, against a signed document you install; nothing calls home and nothing
  is checked over the network. Without a licence the product reports itself as Core and **every essential
  capability keeps working exactly as before** — reconcile, the delegation map, authoring, Entra ID roles,
  PIM for Groups, administrative units, Azure RBAC, Intune, Defender XDR, policies, drift and the wizards.
  What a missing licence changes is only the **Pro** capabilities listed above: they are refused, with the
  reason shown, rather than failing quietly. There are no pop-ups, no countdowns and no interruptions.
- **Your senior administrators can never be locked out by licensing.** ✅ 2026-06-17 — even with enforcement
  switched on and no valid licence, a super-administrator keeps full access. Licensing controls which optional
  capabilities are available; it can never become the reason you cannot get into your own environment and fix
  something. This is a hard rule in the product, not a setting.
- **Your privileged-access data is never behind a licence.** ✅ 2026-06-17 — the store that holds your
  administrators, assignments and delegation model is part of the free core and is **never** a licensed
  capability. Whatever happens to a licence, your data stays readable and exportable by you.
- **Licences are verified offline, and a tampered one is refused.** ✅ 2026-06-17 — a licence is a signed file
  you hold; checking it needs **no internet connection and no contact with us**, so it works in an isolated or
  air-gapped environment. The check is cryptographic: a file that has been edited, signed with the wrong key,
  or is simply not a licence is rejected outright rather than partially trusted. Expiry is handled kindly —
  a licence past its end date enters a clearly reported **grace period** before it is treated as expired, and
  one that is not yet valid is reported as such rather than silently accepted.
- **Read-only support access.** ✅ 2026-12-04 (3.1) In the Invardia customer portal you can give support Read only access: support can look at your installation, but never gets admin rights.
- **Support access changes only on clear answers.** ✅ 2026-12-05 (3.1) Support access changes only when Invardia's answer is clear. An incomplete answer changes nothing, and closing support access also takes back what was scheduled for it.
- **Support changes need a request signed by Invardia.** ✅ 2026-12-11 (3.1) Invardia support can change your installation through its support connection only with a request signed by Invardia. Any other such change is refused, changes nothing and is recorded in your audit log.
- **Licences are checked for the right product.** ✅ 2026-12-04 (3.1) PIM Manager accepts only a licence issued for PIM Manager, and says which product another licence was issued for.
- **Your installation documentation stays with you.** ✅ 2026-12-12 (3.1) The installation documentation is no longer sent to Invardia. You download it in PIM Manager, or it is saved in your own storage.
- **The edition follows your signed licence.** ✅ 2026-12-12 (3.1) The signed licence decides the edition. A stored edition setting can only narrow it, never widen it.
- **Support changes are checked before they run.** ✅ 2026-12-13 (3.1) A change made by Invardia support is carried out only when it comes with a signed request that PIM Manager checks first, and only for the settings support may change.
- **Read-only support reads on a private installation.** ✅ 2026-12-13 (3.1) On a private installation, support can read diagnostic information through a separate read-only identity with only the rights it needs. Every read is recorded in your installation.
- **Read consent stays read-only.** ✅ 2026-12-13 (3.1) A Read only consent gives support read-only access to the database, never admin access.
- **Support sessions are confirmed closed.** ✅ 2026-12-15 (3.1) When a support session ends, PIM Manager keeps checking until it has confirmed that the database admin access given for that session is removed.
- **Community connects to Invardia only on your yes.** ✅ 2026-11-11 (3.1) — A Community install asks whether to connect to Invardia for health reports and updates on request, and sends nothing identifying until you say yes.
- **The Pro licence arrives by itself.** ✅ 2026-10-04 (2.4) — PIM requests and installs its Pro licence from Invardia automatically; it is on by default and can be switched off.

### Licensing — what is free and what is paid

- **The public Community release holds no Pro code.** ✅ 2026-11-07 — The Community edition you download from GitHub
  contains only the free product; Pro is delivered in the Pro package from Invardia. A Pro-only page or action on a
  Community installation answers with one plain line ("This is part of PIM Manager Pro. Your installation is
  Community.") and a link to invardia.com.
- **Licence.** ✅ 2026-11-07 — From 3.0.56 the Community edition is licensed under the PolyForm Shield License 1.0.0: you
  may use, change and run it, also commercially for your own organisation, but not to provide a product that competes
  with it. Pro components are licensed only under a commercial agreement. Earlier versions keep the licence they were
  published with.
- **A Community installation contacts Invardia only if you say yes.** ✅ 2026-11-12 — The installer asks one question:
  "Connect this install to Invardia: health reports + updates on request". Say yes and the installation gets its own
  install key: it sends health reports, and "Update now" works exactly as on Pro. Say no — or give no answer — and it
  sends nothing that identifies your tenant: no heartbeat, no licence request, no failure report. It still updates itself
  each night from the anonymous, signed Community channel. You can change the choice at any time in PIM Manager >
  Settings > Licence. Scripted installs answer with `-ConnectToInvardia` or `-NoConnectToInvardia`.

✅ 2026-09-19. The line: **the community edition is free for a single tenant**; a **Pro licence** adds
advanced single-tenant capabilities and the whole multi-tenant half. The product **enforces** it — in the engine,
the scheduled jobs and the portal, which always says why a capability is off. Free capabilities never depend on the
licence state.

**Free — the community edition, for a single tenant.** The full portal; eligible, time-boxed access with approval
and a complete audit trail; a second approver for sensitive changes and the evidence export (*changed 2026-11-04,
3.0: core security is the same in both editions*); delegated administration -- Manager users limited to a tier, level,
service or scope (*changed 2026-11-20: in both editions*); Entra ID roles, PIM for Groups, administrative units and Azure RBAC; Intune and
Defender XDR role delegation (PIM Manager adds your groups to Defender roles you keep; it never creates, changes or deletes a Defender role); delegation by group; access packages; existing office accounts as administrators; policy templates (a Standard and
a RequireApproval template per kind, renameable, with a default per kind); drift detection; reports (standing and expiring access)
and the current delegations list; administrator accounts and first-time access passes; permission templates imported in the portal or by script and tenant
preparation from one configuration file; nightly self-updating to signed releases from Invardia's Community channel; and community support.

**Pro — licensed capabilities for a single tenant.** Discovery and gaps across every workload; the
Power BI, enterprise-app role, Azure DevOps, Dataverse, Business Central and Power Platform
connectors; revoking current delegations (the list itself is free); access reviews (campaigns with decisions recorded and
enforced); the tier-impact report;
the management report (a PowerPoint for management); the access request API for ticketing systems; the AI assistant
connection and API applications (both closed on every installation until opened through Invardia support) and the API
and assistant reference; the chat in the Manager (off by default); and PIM for on-premises Active Directory.

**Pro — the multi-tenant half.** Define once and target tenants by tag and by rollout wave; signed definition sets
verified on arrival; a clear view of what reaches each tenant and what is held back; per-customer rules; a read-only
preview of what a tenant would receive; fleet conformance; rollout waves; central accounts whose lifecycle flows
down; removals that remain the tenant's own call; controlled release rings; the provider-hosted option; and support
with an agreed response time. A managing or managed tenant **requires** a Pro licence: without one its publishing
and downlink jobs refuse to run, and the portal shows a red banner on its MSP pages.

**Settings › Licence** shows the licence status, the customer, the valid-until date and the tenant it is bound to,
which Pro capabilities are on, and how to register a licence file: in the portal itself, or with the two lines it
shows – one downloads the `Set-PimLicense.ps1` script from Invardia, one runs it with a browser sign-in (verified
first, stored in the environment's database, read back).

**For a Pro licence:** try it free for 60 days at [invardia.com/trial](https://invardia.com/trial/), buy it at [invardia.com/order](https://invardia.com/order/), or mail [info@invardia.com](mailto:info@invardia.com). Invardia – a brand of 2LINKIT, founded and owned by Morten Knudsen.

---
*Only delivered capabilities appear in this catalog.*

---

## Editions — what is free and what is paid

The line is simple: **the community edition is free for a single tenant**, and a **Pro licence** adds a
set of advanced single-tenant capabilities and the whole multi-tenant half. The product
**enforces** this: a Pro capability without a valid licence is switched off in the engine, the scheduled
jobs and the portal, and the portal says why. Everything in the free edition keeps working whatever the
licence state.

**Try Pro free for 60 days at [invardia.com/trial](https://invardia.com/trial/), or buy it at [invardia.com/order](https://invardia.com/order/).** Licensed customers get support at **[portal.invardia.com](https://portal.invardia.com/)** or [support@invardia.com](mailto:support@invardia.com); questions to [info@invardia.com](mailto:info@invardia.com). See [Getting a licence](#getting-a-licence).

![Free vs Pro — the page a Pro menu item opens on a Community install](img/manager-free-vs-pro.png)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="img/brand/pim-manager-community-reversed.svg">
    <img src="img/brand/pim-manager-community.svg" alt="Invardia PIM Manager Community edition" width="380">
  </picture>
  &nbsp;&nbsp;&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="img/brand/pim-manager-pro-reversed.svg">
    <img src="img/brand/pim-manager-pro.svg" alt="Invardia PIM Manager Pro edition" width="330">
  </picture>
</p>

### Free — the community edition, for a single tenant

Everything an organisation needs to govern its own tenant:

- the full **portal** — model, review, commit, and see what changed;
- **eligible, time-boxed access** with approval and a complete audit trail;
- a **second approver** for sensitive changes (separation of duties);
- the **evidence export** — who may hold what, who held it, and who approved;
- **delegated administration** — Manager users limited to a tier, level, service or scope;
- **Entra ID roles, PIM for Groups, administrative units and Azure RBAC**;
- **Intune and Defender XDR** role delegation — PIM Manager adds your groups to Defender roles you create and keep; it
  never creates, changes or deletes a Defender role, and reports a role that is missing or grants more than defined;
- **delegation by group** — permission groups and tiering, so access is granted by
  membership rather than by hand;
- **access packages** — a Microsoft Entra access package decides who joins a delegation group, and PIM Manager decides
  how it is activated; each package gets new groups of its own (names ending in -AP), existing groups are never used
  or renamed, and nothing happens until you define a package (the tenant needs a Microsoft Entra ID Governance
  licence);
- **existing accounts as administrators** — an administrator of the type "Existing account (office user)" gets
  delegations only: PIM Manager never creates, changes, disables or deletes that account;
- **policy templates** — a Standard and a RequireApproval template per kind, renameable, with a default per kind;
- **drift detection** — what exists in the directory versus what your model says;
- **reports**, including standing access and expiring access, and the **current delegations** list;
- **administrator accounts and first-time access passes**, issued and tracked;
- **permission templates imported in the portal** (Templates > Workload templates);
- **updates itself each night** to signed releases from Invardia's Community channel, checked and built in your own
  registry — or by one command you run, with the same checks;
- **community support** (GitHub issues on the public repository).

### Pro — licensed capabilities for a single tenant

On top of the free edition, a Pro licence adds:

- **Discovery and gaps** — what is and is not delegated through PIM across every workload, and the
  scheduled jobs that find new roles, groups and resources;
- the **other workload connectors** — Power BI, enterprise-app roles, Azure DevOps, Dataverse,
  Business Central and Power Platform;
- **revoking current delegations** from the portal (the list itself is free);
- **access reviews** — campaigns with decisions recorded and enforced;
- the **tier-impact report** — everyone who can reach tier 0, including through nested groups;
- the **management report** — a PowerPoint for management under **Reports > Management report**: key figures with
  trends, risk and exceptions, changes and audit, and compliance evidence, on demand or every month by mail (the monthly
  report is off until you switch it on);
- the **access request API** — a ticketing system such as ServiceNow switches a disabled admin account on for a set
  time, reads the request's status or cancels it, and PIM switches the account off again when the time is up;
- the **consultant company review** — external companies confirm their consultants on a cadence; a consultant who left
  is disabled, and removing the access waits for an internal approver;
- the **access request portal** — a disabled admin signs in with a one-time PIN and asks for the account to be switched
  on for a set time, approved automatically or by the department; it needs the public portal deployed;
- the **AI assistant connection** — an AI assistant reads every view of the portal and does routine work under the
  person's own role; closed on every installation (it answers "not found") until it is opened for your installation
  through Invardia support, and then a SuperAdmin switches it on under **Settings > Features**;
- the **chat in the Manager** — ask questions in plain words and have changes prepared, answered by your own Azure
  OpenAI deployment without a key, under the person's own role; a change is only prepared, and a person saves it. Off
  by default: it needs the AI assistant connection opened and switched on, and then its own switch;
- **API applications** — scripts and services use the PIM Manager API with their own application, as Reader or Admin: they
  manage settings with code, and propose changes to admins and their roles that a person approves; closed on every
  installation (it answers "not found") until it is opened for your installation through Invardia support;
- the **API and MCP reference** in the portal — every route and assistant tool of the version you run, for your role;
- **PIM for on-premises Active Directory** — admin accounts in on-premises AD, PIM groups mirrored to AD groups and
  just-in-time AD membership for activated PIM groups, applied by a small hybrid worker.

The second approver and the evidence export are not on this list: they are part of both editions and do not depend on
a licence.

### Pro — the multi-tenant half

For a service provider, or any organisation running more than one tenant:

- **define once, target many** — target tenants by tag and by rollout wave rather
  than editing each tenant;
- **signed definition sets, verified on arrival** — a tenant applies a definition set
  only if it verifies against a key that tenant trusts;
- **see what reaches each tenant and what is held back**, per definition;
- **per-customer rules** where one customer must differ;
- **a read-only preview** of exactly what a tenant would receive, before it does;
- **fleet conformance** — which tenants are on which version of which definition set;
- **rollout waves** — reach one wave of customers before the rest;
- **central accounts whose lifecycle flows down** to the tenants they belong to;
- **removals remain the tenant's call** — the provider proposes, the tenant disposes;
- **controlled release rings** for the software itself;
- **the provider-hosted option** — the provider runs the portal and database for the
  customer;
- **support with an agreed response time**, at portal.invardia.com.

A managing tenant or a managed tenant **requires** a Pro licence: without one, its publishing and
downlink jobs refuse to run and the portal shows a red banner on its MSP pages.

### How licensing works

- **A licence is one signed file.** It names you, the edition, the capabilities, the tenants it covers and the
  dates it runs between.
- **Verified offline.** The environment checks the signature against a key built into the product — no
  activation server, no call home, no internet needed.
- **Bound to your tenants.** A licence that names tenants is valid only there.
- **Gentle expiry.** After the end date a grace period keeps the licensed capabilities running with a warning;
  only afterwards do they switch off. The free capabilities are never affected.
- **Settings › Licence** in the portal shows the status, the customer, the valid-until date and the tenant it is
  bound to, and which Pro capabilities are on.

**Register a licence — in the portal.** **Settings › Licence › Register a licence**: pick the issued licence
file, or paste its contents, and save. It is checked against the signing certificate **before** anything is
stored, so a file that does not verify is refused, nothing is written and the page says so. Registering needs
the senior-administrator role and is recorded in the audit trail.

**Or from PowerShell**, as a member of the environment's SQL admin group: line 1 downloads the script from
Invardia, line 2 runs it. You sign in through the browser – no command-line tool, no PowerShell module, no
certificate and no secret. The licence is verified first, stored in the environment's database and read back
(add `-WhatIf` to see what it would do without writing anything):

```powershell
Invoke-WebRequest https://invardia.com/support/pim/Set-PimLicense.ps1 -OutFile Set-PimLicense.ps1
.\Set-PimLicense.ps1 -LicensePath <file> -SqlServer <server>.database.windows.net -TenantId <tenant> -UseSignedInAccount
```

[What does this script do?](https://invardia.com/docs/pim/scripts/Set-PimLicense/)

The running portal and jobs pick it up on their next start.

### Defaults in this release

What an environment does before anyone changes a setting:

- **Always on (free):** the engine, the delegation map and Review & Save.
- **Off until you switch them on (free):** email alerts, Teams / webhook alerts; scheduled jobs are switched on by the
  hosted deploy.
- **Switch themselves on when you have rows for them:** the Intune + Defender XDR connectors (free) and the
  app-role / Azure DevOps / Dataverse / Business Central / Power Platform connectors (Pro).
- **Pro, on when licensed:** Discovery and gaps, revoke, access review campaigns and the
  tier-impact report. **Pro, off until switched on:** discovery, Power BI and MSP.
- **In both editions:** the evidence export (on), delegated administration (on), and the second approver (off until
  switched on).
- **Policy templates:** `Groups_Standard`, `EntraIDRoles_Standard` and `AzureRoles_Standard` are the defaults per kind.
- **Policy settings:** no policy setting is changed until you chose a value for it (Microsoft default,
  PIM Manager recommendation or Keep current), and every change that follows waits for a SuperAdmin's approval.
- **Alert mail:** the drift mail goes out **monthly** (a dropdown on the Drift page changes it); the
  same drift or job failure is mailed once and then at most daily; failure and drift alerts wait 45 minutes after a
  change to your definitions so a rollout in progress is not reported as broken.
- **Workload assignments:** groups are always created; a new Intune / Defender / Power BI / connector assignment waits
  until that workload's prerequisites are green; Azure waits only when a check found a problem.
- **Prerequisite results** are re-checked after 30 days (they keep working meanwhile); **licences** have a 30-day grace
  period unless the licence says otherwise.

### Getting a licence

<p>
  <a href="https://invardia.com/products/pim-manager/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="img/brand/invardia-reversed.svg">
      <img src="img/brand/invardia.svg" alt="Invardia" width="240">
    </picture>
  </a>
</p>

PIM Manager Pro is sold and supported by **Invardia**.

| | |
|---|---|
| **Product page** | [invardia.com/products/pim-manager](https://invardia.com/products/pim-manager/) |
| **Prices** | [invardia.com/pricing](https://invardia.com/pricing/) |
| **Try Pro free for 60 days** | [invardia.com/trial](https://invardia.com/trial/) |
| **Buy** | [invardia.com/order](https://invardia.com/order/) — for the advanced single-tenant capabilities, or for the managing / managed tenant edition |
| **Questions before you buy** | [info@invardia.com](mailto:info@invardia.com) or [invardia.com/contact](https://invardia.com/contact/) |
| **Your licences and installations** | [portal.invardia.com](https://portal.invardia.com/) |

You receive one signed licence file by mail and in the portal (and, for a Community installation, the Pro update feed
used by [Upgrading to Pro](#upgrading-to-pro)). The terms that apply to this code are in **[LICENSE](LICENSE)**.

A Pro or trial installation made through Invardia updates itself from the first night: the installation sets up the
nightly update job with Invardia as its source on its update ring, and the install key is in place within minutes.
Invardia support can run the installation for you with its own Support app, limited to your tenant and subscriptions;
you name the PIM Manager administrators, and the Support app never becomes one.

Invardia is a brand owned and operated by 2LINKIT, a company founded and owned by Morten Knudsen. All agreements,
licences and invoices for SecurityInsight and PIM Manager are issued by 2LINKIT, Strandvejen 21A, 6000 Kolding, Denmark
(VAT no. DK39208032).

### Support

| Edition | Where |
|---|---|
| **Community (free)** | Community support: GitHub issues on the public repository. |
| **Pro and trial** | **[portal.invardia.com](https://portal.invardia.com/)** > Support, or mail **[support@invardia.com](mailto:support@invardia.com)** (every mail gets a ticket number) — with an agreed response time for licensed customers. |

### What PIM sends to Invardia

Two jobs talk to Invardia. Both are **on by default** in a new installation, and each has its own switch under
**Settings > Features**, so you can turn either off at any time:

- **Request the licence automatically** -- asks Invardia for this installation's licence when none is valid or yours ends
  within 30 days, then installs the signed file only after checking it here. It sends the tenant, the version and an
  installation id.
- **Invardia support link** (the setting and the job on the Jobs page share the name) -- sends PIM Manager's health
  and run results to Invardia support, so support can see problems and updates can roll out. Every hour it sends which
  jobs ran and whether they succeeded, and the version, edition and licence state. Without a Pro install key it is **anonymous**: no tenant, no server name, no error text -- only a
  failure class and rounded counts, under a random id of its own. With a Pro install key the reports also carry the error
  text, with secrets removed, so support can see a failure before you call. Switch it off at any time: turning it off
  stops all reports to Invardia support.
  With an install key the report also lists which guards hold something right now, and says when a
  guard is clear again, so the status support sees follows your installation. It names the guard, its outcome, its
  severity and since when — not the accounts, groups or policies that are held.
  With an install key the heartbeat also says how many finished runs are still waiting to be reported, and since when.
  ✅ 2026-11-22 (3.1) — It also names the version the shipped documentation describes, the
  database's size tier, space used, statistics state and whether its size is pinned, and the state of the first
  SuperAdmin hand-over. No names or object ids are sent.
  🟡 3.1.121 — It also says whether PIM Manager has written down which groups are its own, and since when (`GroupsRecord`).
  No name, no object id and no number of groups is sent.

Apart from these two jobs, a Pro installation pulls its updates from Invardia at the nightly update, and the **Get
support** button sends a ticket — only when a person presses it, and only what that person saw and confirmed.
---

## Getting started — install the community edition

The community edition installs **into your own Azure subscription** with one
command. What you end up with:

| Component | What it is | Why it is cheap |
|---|---|---|
| **PIM Manager** | an Azure Container App behind Microsoft Entra sign-in | scales to **zero** when nobody is using it |
| **Engine** | one scheduled Container Apps job (every 5 minutes); a commit or **Run now** wakes it through the wake queue, usually within a minute (PIM Manager itself holds no right on any job) | paid for only while it runs |
| **Database** | Azure SQL (S0), passwordless (managed identities only) | the one always-on part |
| **Registry + logs** | Azure Container Registry (Basic) and a Log Analytics workspace | builds the image from the downloaded release |

Everything is created in **one resource group** you name. To remove the
installation, first run `.\tools\setup\Remove-PimContainerStack.ps1 -SubscriptionId
<subscription-id> -ResourceGroup <rg> -Apply` — it removes the containers **and** the
subscription-level role assignments their identities were given, which a
resource-group delete alone leaves behind — then delete the resource group, and
finally the two app registrations (the Manager sign-in and the deploy identity).

### What you need

- **PowerShell 7** -- Azure Cloud Shell has it, or PowerShell 7 on Windows, macOS or Linux. No Azure CLI, no PowerShell
  modules, no git: the installer talks to Azure and Microsoft Graph directly and signs you in through the browser.
- An Azure **subscription** in the tenant you want to govern.
- A sign-in that is **Owner** of the subscription and **Privileged Role Administrator** and **Application
  Administrator** in Microsoft Entra ID (Exchange Administrator only for the optional mail sender).
- **Private network installs (`-PrivateNetwork`): no TLS inspection for PIM Manager's hosts.** When
  your firewall decrypts (inspects) outbound HTTPS, the image build and the updates fail without a clear reason. Your
  firewall must allow certain hosts outbound from the build pool subnet and the Container Apps subnet, and must not
  inspect their TLS traffic: the hosts your firewall must allow are listed in your environment's page in the Invardia
  portal. The installation prints the same list, with your subnet names, before it creates anything, and again in the
  network hand-off. Both subnets must resolve these names (Azure DNS, or your DNS servers forwarding to it).

  When your network sends all outbound traffic (0.0.0.0/0) to a firewall appliance, the installation asks you to confirm
  the exemption, and the installation's setup status shows the step until the build pool has been created through it. If
  a call from inside the network still meets TLS inspection, PIM Manager says so in plain words -- "your firewall
  inspects or drops TLS to *host* - exempt these hosts" -- with the subnet the call came from, instead of a bare error.

### Install: two lines

The first line downloads the installer from Invardia; the second runs it with your tenant and subscription.

```powershell
Invoke-WebRequest https://invardia.com/support/pim/community/Start-PimManagerInstall.ps1 -OutFile Start-PimManagerInstall.ps1
.\Start-PimManagerInstall.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>'
```

The installer checks that it is the file published with its release, downloads the release into a new, empty folder,
checks the download against the release (a difference stops it and nothing is installed), and runs the guided
installation from that folder. Every other answer has a default. A Community installation asks one question:
"Connect this install to Invardia: health reports + updates on request". No answer means no: the installation then
sends nothing that identifies your tenant and still updates itself each night from the signed Community channel. A
scripted install answers with `-ConnectToInvardia` or `-NoConnectToInvardia`, and you can change the choice later
under **Settings > Licence**. A Pro installation is always connected. It creates everything in your subscription, including the updater job that keeps the
installation up to date (see *Keeping it up to date*). If it stops, run the same second line with `-Resume`: finished
steps are skipped.

### 4. Sign in and verify

The deploy prints the Manager's address. Open it, sign in with the administrator
you named, and check that:

- the header shows the **database (SQL) mode** and the version you deployed;
- **Jobs › Engine logs & errors** shows the engine job's runs completing;
- **Support › Run checks** is green for the database, Microsoft Graph and Azure.

Then build your model in the Manager (or import an existing one) and commit — the
engine applies it on its next run.

### Keeping it up to date

The installation updates itself: it also creates the updater job, which runs each night (03:00 UTC by default),
asks Invardia's Community channel which version is released for its ring (ring 3 unless you choose ring 2), checks the
signed release, builds it in your own registry and rolls it. Nothing else is needed.

You can also update by hand, at any time; one command brings the installation to the released version:

```powershell
.\tools\setup\Update-PimCommunity.ps1            # shows which version it would move to, and the plan
.\tools\setup\Update-PimCommunity.ps1 -Apply     # updates
```

A successful installation saves the parameters it ran with (never a secret) on the machine
that ran it, and prints where. The command reads the same signed release as the updater, checks its signature, its
sequence and the archive's SHA-256 and size, then re-runs the deploy from that verified archive with those parameters.
A re-run **is** the update: every step that is already current is skipped, and only what changed is rebuilt and rolled.

The database schema is upgraded additively before the new version rolls, and a
failed health check rolls the Manager back to the previous version.

**The re-run is what applies the new version's database changes.** The Manager and the
engine have only the data rights they use (one database role each, no right to change the
schema), so they never create or alter tables themselves. Every schema change of a release
-- new tables, columns and views, the empty demo tables, and the database permissions -- is
applied by the update's schema step, signed in as the deploy identity you set up in step 2.
That identity is made a database administrator for the length of the run only and is
removed again at the end. Until you run the update, a new version's objects are simply not
there yet; nothing breaks, and the Manager says that the next update creates them.

### Upgrading to Pro

Register the licence file you received under **Settings ▸ Licence** (pick the file or paste it). The Pro
features switch on at once -- nothing is redeployed -- and a licence for another tenant, or one that is not a Pro
licence, is refused without changing anything. The page then shows one last step: move the installation's updater
from the Community channel to the Pro update channel, so it receives the signed Pro releases by itself. Run the Pro
installer once, with the same values you installed with (add the same extra parameters, for example `-ResourceGroup` or
`-PrivateNetwork`, if you used them):

```powershell
Invoke-WebRequest https://invardia.com/support/pim/Start-PimManagerInstall.ps1 -OutFile Start-PimManagerInstall.ps1
.\Start-PimManagerInstall.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>'
```

It installs PIM Manager Pro over your installation: every step that is already in place is kept, your data and your
update ring stay as they are, and the updater now takes its releases from the Pro channel. An installation that was not
made with the installer can move its updater instead with `.\tools\setup\Deploy-PimUpdateJob.ps1` (from a copy of the
release) and `-UpdateSource Invardia`. Until the move, the Community updates keep arriving as before; after it, the
Licence page no longer shows the step.

An environment that updates itself does so **only forward**: before it builds
anything it compares the version its release ring approves with the highest version
it is known to have reached, and refuses to move backward — naming both versions and
the ring that proposed the older one. A deliberate rollback has to be switched on for
that environment, and a run that uses it says so. And the release ring you configure
is the one you get: it is carried through to the update job, an installation that
names no ring is told which default it is getting, and the installation reads the
ring back off the deployed job and fails if it did not take.

### What it costs to run

The on-demand shape is deliberately small: the Manager costs nothing while idle
(scale to zero), and the engine job is paid for only while it runs. Azure Container
Apps has a monthly free grant, but the engine normally uses more than that: the grant
covers about 21 seconds of each five-minute run at 1 CPU / 2 GiB, and a run often
takes longer. The recurring cost is the **Azure SQL S0 database**, the **Basic
container registry**, the engine's time above the free grant, and Log Analytics
ingestion. It depends on your region, on the size of your tenant and on how long the
runs take. Check the current prices for your region before you deploy.

---
