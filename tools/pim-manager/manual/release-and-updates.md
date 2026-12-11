# Releases, rings and updates

## From code to your installation

```text
build -> offline tests -> signed release -> ring 0 -> ring 1 -> APPROVED -> ring 2 (waves) -> ring 3
                                              |          |                      |
                                       per-environment checks after each ring: runs, failures, version, deletions
```

1. **Build and test.** Every release is built from a tagged source version and passes the offline test gate before it
   is published.
2. **Publish.** A dedicated publisher identity publishes the release with a fingerprint of the engine code and says
   whether the engine changed since the previous release. A publish whose answer is lost (a server error) is read back
   before anything is retried, so a release is never published twice.
3. **Rings.**

| Ring | Who | How a version gets there |
|---|---|---|
| 0 | The vendor's own installation | Every release, first |
| 1 | Test installations | Every release, after ring 0 |
| 2 | Design partners | Only a version the release owner marked **APPROVED** (with a reason, audited), and only after it ran in a lower ring |
| 3 | Everyone | The same approval |

   A fix reaches rings 0 and 1 through the product team; the support agent proposes it as a candidate, and the owner
   approves rings 2 and 3 -- an agent never does.
4. **Waves.** Inside ring 2 or 3, a version can be served first to a named group of installations (a wave), for
   example "Ring 2 - first group". Stopping a wave never moves an installation back.
5. **Evidence.** After a release that changed engine code, installations report more often for the first hours, and
   the release collects evidence (guard trips, the engine's own changes, run results) for the owner's decision on the
   next ring.
6. **Checks after each ring.** Per installation: the engine runs since the update, failures, the installed version and
   an audit of every removal in the directory.

## How your installation updates

- The **updater job** runs daily (03:00 UTC by default). It asks for the version approved for your ring, verifies the
  signed manifest (RS256, RSA 4096, public key embedded in the product), checks the archive's hash and size, builds
  the product from source **inside your own registry**, applies the database schema and grants (see
  [Database access](sql-access)) and rolls the portal and jobs. No pre-built vendor image is pulled.
- Every 15 minutes the updater of a Pro installation also asks whether a security update of the images has been
  released to your ring. Such an update keeps the same code and database, so it is applied at once, without waiting
  for the nightly run and without stopping running jobs. After each update only the images still in use are kept.
- **Urgent update.** Invardia can ask one installation to update at once. Its updater uses the same checks as every
  update and installs only the version your ring approves. Normally it waits for running PIM jobs to end and respects a
  hold. Only when Invardia's management orders it, with a recorded reason, does an urgent update stop the running PIM
  jobs first (checking that they stopped) and go past a hold. When **Pro updates from Invardia** or **Scheduled jobs**
  is off, or the updater job is disabled, nothing updates and Invardia is told at once.
- Replays are refused (each manifest carries a sequence number), and so are downgrades unless you allow them.
- After an update that changed the engine, **Strict mode** halves the guard limits for 24 hours (see
  [Guards and Strict mode](guards)).

## Your controls

| Control | Effect |
|---|---|
| Hold | `PIM_UPDATE_HOLD=1` freezes the installation at its version (only an urgent update ordered by Invardia's management goes past it) |
| Schedule | Change the updater's schedule |
| Manual only | Remove the update job; you update by hand |
| Minimum-from version | Prevents skipping a required step |
| Downgrades | Refused unless you allow them |

## Rollback

A release that misbehaves is fixed forward with a new release through the same rings. An installation can also be
re-pointed to an earlier approved version, which the updater rolls like any other.
