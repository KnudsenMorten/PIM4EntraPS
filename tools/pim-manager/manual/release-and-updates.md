# Releases, rings and updates

## From code to your installation

```text
build -> tests -> signed release -> runs at Invardia first -> approved by a person -> ring 2 (waves) -> ring 3
```

1. **Build and test.** Every release is built from a tagged source version and passes the offline test gate before it
   is published.
2. **Publish.** A dedicated publisher identity publishes the release with a fingerprint of the engine code and says
   whether the engine changed since the previous release. A publish whose answer is lost (a server error) is read back
   before anything is retried, so a release is never published twice.
3. **Rings.**

| Ring | Who | How a version gets there |
|---|---|---|
| 2 | The first customers | A version runs at Invardia first and is checked there. It reaches ring 2 only when a person at Invardia approves it for that ring |
| 3 | Everyone else | The same approval, after ring 2 |

   A person at Invardia approves every release to rings 2 and 3. An AI agent never does.
4. **Waves.** Inside ring 2 or 3, a version can be served first to a named group of installations (a wave), for
   example "Ring 2 - first group". Stopping a wave never moves an installation back.
5. **Evidence.** After a release that changed engine code, installations report more often for the first hours, and
   the release collects evidence (guard trips, the engine's own changes, run results) for the decision on the
   next ring.
6. **Checks after each ring.** Per installation: the engine runs since the update, failures, the installed version and
   an audit of every removal in the directory.

## How your installation updates

- The **updater job** runs daily (03:00 UTC by default). It asks for the version approved for your ring and verifies the
  signed manifest (RS256, RSA 4096, public key embedded in the product; product, ring and sequence number) and the
  archive (hash, size and version). Only then does it build the product from source **inside your own registry**. Before
  any app or job is updated, it applies the database schema and grants (see [Database access](sql-access)) and refuses a
  release that would change the default PIM policies until you accept it. Then it updates the portal, checks its health
  (a failed check puts the previous version back), updates the jobs and reads each one back on the new version. No
  pre-built vendor image is pulled, and the signed release is the only update source.
- Microsoft's security updates of the base images go to ring 0 first, and once they work there, to rings 1, 2 and 3 at
  once. Every 15 minutes the image-update job of an installation with an install key checks for Microsoft's security updates
  of the base images. Such an update keeps the same code and database, so it is applied at once, without waiting for the
  nightly run and without stopping running jobs; when a check fails, the previous image is put back. An installation
  without an install key gets these updates with its nightly run. After each update only the images still in use are kept.
- The **Updates** page shows whether the job that installs Microsoft's security updates is set up, when it last ran and how it ended. When something is wrong, the reason stands below it. If reports to Invardia are switched on, this job also reports its own result; it reads your setting at every run and sends nothing when reports are off.
- **Urgent update.** Invardia can ask one installation to update at once. Its updater uses the same checks as every
  update and installs only the version your ring approves. Normally it waits for running PIM jobs to end and respects a
  hold. When Invardia's management orders it, with a recorded reason, an urgent update goes first and past a hold, but
  it never stops a running PIM job: it waits a few minutes for it to end. If a job is still running then, nothing is
  updated, the result says `NOT updated: <job> still running`, and the next 15-minute check tries again. For an urgent update: when **Pro updates from Invardia** or
  **Scheduled jobs** is off, or the updater job is disabled, nothing updates and Invardia is told at once.
- Replays are refused (each manifest carries a sequence number). An older version is refused unless the signed release
  marks the rollback or you allow it on your update job.
- For 24 hours after an update that changed engine code, PIM Manager warns a SuperAdmin to check that its changes are what they expect. The limits stay as you set them. This is **Strict mode** (see
  [Guards and Strict mode](guards)).

## Your controls

| Control | Effect |
|---|---|
| Hold | `PIM_UPDATE_HOLD=1` keeps the installation at its version (only Microsoft's security updates of the base images, and an urgent update ordered by Invardia's management, go past it) |
| Schedule | Change the updater's schedule |
| Manual only | Remove the update job; you update by hand |
| Minimum-from version | Prevents skipping a required step |
| Older version | Refused unless the signed release marks the rollback or you allow it on your update job |

## Rollback

A release that misbehaves is fixed forward with a new release through the same rings. The updater installs an
earlier version only when Invardia's signed release marks the rollback, or when you allow it on your update job.
