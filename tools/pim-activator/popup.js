// PIM Activator -- popup logic
//
// Flow:
//   1. chrome.identity.launchWebAuthFlow + PKCE sign-in (delegated
//      PrivilegedAccess.ReadWrite.AzureADGroup + Group.Read.All + User.Read).
//      No third-party libraries -- vanilla JS + Web Crypto for the SHA-256.
//   2. GET eligibility schedule instances for the current user via filterByCurrentUser
//      (one tenant-side call, no per-group iteration needed for the SELF case).
//   3. Hydrate displayName via /groups/{id}?$select=displayName
//      (single $batch call, 20 ids per sub-request).
//   4. Multi-select + bulk POST assignmentScheduleRequests with the same
//      justification + duration.
//
// Persisted in chrome.storage.SESSION (SEC-40: memory only, cleared when the
// browser closes -- see popup-storage.js):
//   - refreshToken         (Entra-issued, used for silent reauth)
//   - accessToken          (last access token; kept only until it expires)
//   - accessTokenExpiry    (epoch ms; we refresh 60s before this)
//   - account              ({ username, localAccountId, tenantId })
// Persisted in chrome.storage.local (no secrets):
//   - lastJustification    (per user)
//   - lastDurationHours    (per user)
//   - selectedIds          (group ids the user typically activates -- pre-checked on load)

// Config is per-browser-profile only. The user runs the in-popup onboarding
// wizard once per profile (sign in once, tenant + app reg auto-discovered),
// and the resulting tenantId / clientId / defaultJustification /
// defaultDurationHours land in chrome.storage.local. v1.2.0 retired the
// legacy paths (window.PIM_CONFIG from config.js + chrome.storage.managed
// from Intune / GPO push) so there is exactly ONE source of truth and no
// silent override surprises.
// Obsolete sentinel (kept empty for back-compat with all the call sites
// that reference it). In v1.5.8 we listed the dev-tenant clientId here so
// stale chrome.storage.local entries from v1.4.x onboarding (which had a
// bug that saved the dev's clientId into customer tenants) were auto-
// purged. The v1.6+ catalog model binds tenantId+clientId together per
// entry, so the same clientId is legitimately valid in the tenant that
// owns it -- a global ban filters it out everywhere, which is wrong.
// Empty array keeps all the call-sites (loadConfig, readMergedCatalog,
// onboarding-save) running as no-ops. Add a GUID here only if a new
// global-ban scenario emerges.
const KNOWN_BAD_LEGACY_CLIENTIDS = []

// Pure config helpers (bulk-activate confirm threshold resolution + bounds).
// Kept in a separate, DOM/chrome-free module so they are unit-testable under
// Node; the render path is unchanged.
import { resolveBulkActivateConfirmThreshold, BULK_ACTIVATE_CONFIRM_THRESHOLD_DEFAULT, resolveAutoActivateMaxFromRead, selectAutoActivateTargets, canTickAutoActivateNow, pickAutoActivateCandidates, tickedGroupIdsNotListed, countAutoActivateInUse, graphRetryDelayMs, GRAPH_RETRY_MAX, classifyActivationAnswer, activationAnswerText, isApprovalPendingStatus, APPROVAL_PENDING_TEXT, isActivationFailedStatus, activationFailedText, normalizeEndTime, effectiveEndTime, capHoursToEndTime, markEndedToday, isEndedToday, pruneEndedMarkers, AUTO_ACTIVATE_ENDED_TEXT } from './popup-config.js'
import { deactivationFailure } from './popup-config.js'   // the deactivate answer is checked, not only its HTTP status

// Network resilience primitives (timeout + watchdog). Kept in a separate
// DOM/chrome-free module so they are unit-testable under Node. A bare fetch()
// has no timeout, so without these the popup can hang on "Loading..." forever
// when a Graph/token/ARM request stalls on a locked-down PAW.
import { LOAD_WATCHDOG_MS, SOURCE_WATCHDOG_MS, fetchWithTimeout, withWatchdog, settleWithin } from './popup-net.js'

// SEC-40 (operator 2026-09-18): sign-in tokens are SESSION-ONLY. Every persisted
// read/write goes through `store`, which sends the token keys (refresh/access
// tokens, account, the per-tenant tenantTokens cache) to chrome.storage.session
// -- memory only, gone when the browser closes -- and everything else (catalog,
// active tenant, preferences) to chrome.storage.local. See popup-storage.js.
import { makeStore } from './popup-storage.js'
// SEC-41: scrub identifiers out of the PUBLIC "Report bug" issue text.
import { redactForPublicReport, buildPublicReportBody } from './popup-report.js'
const store = makeStore(typeof chrome !== 'undefined' ? chrome : null)
// Migration: a previous version kept the tokens in chrome.storage.local (an
// unencrypted file in the browser profile). Delete whatever it left behind, on
// every load -- the first run of this version purges them, later runs are no-ops.
try {
  const purged = await withWatchdog(store.migrateTokensOutOfLocal(), 3000, 'token-migration')
  if (purged.length) console.log('[PIM Activator] SEC-40: removed ' + purged.length + ' sign-in key(s) an earlier version left in chrome.storage.local (' + purged.join(', ') + '). Sign-in is now kept for the browser session only.')
} catch (e) {
  console.warn('[PIM Activator] SEC-40: could not purge sign-in keys from chrome.storage.local this time (will retry on next open): ' + ((e && e.message) || e))
}

// v1.6.0+ multi-tenant catalog support.
// Catalog entry shape:
//   {
//     name:                  "Contoso",
//     tenantId:              "<GUID>",
//     clientId:              "<GUID>",
//     defaultJustification:  "Change in infrastructure",   // optional
//     defaultDurationHours:  8,                            // optional
//     // ----- Naming-convention shortcuts (v1.6.1+, admin-friendly) -----
//     // prefix / entraPrefix / azurePrefix accept either a literal string
//     // or a string[] of literal alternatives. Internally we escape the
//     // literals + wrap them as a regex. Pick whichever matches your
//     // tenant's naming convention; the regex fields below are advanced
//     // power-user overrides.
//     prefix:                "PIM-",                       // -> groupNameFilter = "^PIM-"
//     entraPrefix:           ["PIM-Entra","PIM-AAD"],      // -> entraGroupRegex = "(PIM-Entra|PIM-AAD)"
//     azurePrefix:           ["PIM-Azure","PIM-AzRes"],    // -> azureGroupRegex = "(PIM-Azure|PIM-AzRes)"
//     // ----- Advanced regex overrides (raw, win over the prefix shortcuts) -----
//     groupNameFilter:       "^PIM-",                      // optional regex; overrides `prefix`
//     entraGroupRegex:       "Entra",                      // optional regex
//     azureGroupRegex:       "(AzRes|Azure)"               // optional regex
//   }

// Build a regex string from either a literal prefix string OR a string[] of
// literals. Returns '' if input is empty/invalid.
function _prefixToRegex(p, anchorStart) {
  if (!p) return ''
  const arr = Array.isArray(p) ? p : [String(p)]
  const escaped = arr
    .map(s => String(s || '').trim())
    .filter(s => s.length > 0)
    .map(s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
  if (escaped.length === 0) return ''
  const body = escaped.length === 1 ? escaped[0] : '(' + escaped.join('|') + ')'
  return anchorStart ? '^' + body : body
}
//
// Sources, merged in order (later overrides earlier on the same tenantId):
//   1. chrome.storage.managed.tenantCatalog  (Intune / GPO / HKLM-pushed,
//      string of JSON-encoded array per Chromium policy schema)
//   2. chrome.storage.local.tenantCatalog    (manually imported via wizard,
//      array directly -- we control the writer)
//
// Active selection: chrome.storage.local.activeTenantId (tenantId of the
// currently-active entry). Set by the header dropdown / wizard picker.
//
// Per-customer token cache: tenantTokens (object, keyed by tenantId) in
// chrome.storage.SESSION (SEC-40 -- never local) -- holds { refreshToken,
// accessToken, accessTokenExpiry, armAccessToken, armAccessTokenExpiry, account }
// per customer so switching back to a customer signed in earlier in the same
// browser session is sub-second.
// chrome.storage.<area>.get wrapped in a per-call timeout. On a non-Intune /
// locked-down PAW, chrome.storage.managed.get's callback can NEVER fire (the
// managed-storage provider doesn't respond) -- a bare `await new Promise(r =>
// chrome.storage.managed.get(...,r))` then hangs FOREVER and the surrounding
// try/catch can't catch a never-resolving promise. This was the real "Loading..."
// hang. Race every storage read against a short timeout so a dead provider just
// yields {} and we fall back to local. (Fix 2026-06-17.)
function storageGet(area, keys, ms) {
  if (ms == null) ms = 3000
  return Promise.race([
    new Promise(r => { try { chrome.storage[area].get(keys, v => r(v || {})) } catch (_) { r({}) } }),
    new Promise(r => setTimeout(() => r({ __timedOut: true }), ms))
  ])
}

async function readMergedCatalog() {
  let managed = []
  let local   = []
  let managedErr = null
  let managedThreshold = null
  try {
    const m = await storageGet('managed', ['tenantCatalog', 'bulkActivateConfirmThreshold'])
    if (m && m.__timedOut) { managedErr = 'managed storage read timed out (no Intune policy / provider not responding)'; console.warn('[PIM Activator] ' + managedErr) }
    if (m && m.bulkActivateConfirmThreshold != null && m.bulkActivateConfirmThreshold !== '') {
      // Tenant-wide (non-per-entry) managed override. A per-entry value on the
      // active catalog tenant still wins over this in loadConfig().
      managedThreshold = m.bulkActivateConfirmThreshold
    }
    if (m && m.tenantCatalog) {
      let parsed = (typeof m.tenantCatalog === 'string')
        ? JSON.parse(m.tenantCatalog)
        : m.tenantCatalog
      // Defensive: PS 5.1's ConvertTo-Json had a single-element-array unwrap
      // bug that serialized 1-tenant catalogs as {...} instead of [{...}].
      // Accept both shapes so the popup works against pre-v2.4.96 Intune
      // pushes too. Wrap a single object in a 1-element array.
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && parsed.tenantId) {
        parsed = [parsed]
      }
      if (Array.isArray(parsed)) managed = parsed
    }
  } catch (e) {
    managedErr = e.message || String(e)
    console.warn('[PIM Activator] managed catalog read/parse failed:', managedErr)
  }
  try {
    const l = await storageGet('local', ['tenantCatalog'])
    if (Array.isArray(l.tenantCatalog)) local = l.tenantCatalog
  } catch (e) { /* ignore */ }
  const merged = []
  const seen = new Set()
  for (const entry of [...managed, ...local]) {
    if (!entry || typeof entry !== 'object') continue
    const tid = String(entry.tenantId || '').trim().toLowerCase()
    const cid = String(entry.clientId || '').trim().toLowerCase()
    if (!isGuidStr(tid) || !isGuidStr(cid)) continue
    if (KNOWN_BAD_LEGACY_CLIENTIDS.includes(cid)) continue
    if (seen.has(tid)) {
      const idx = merged.findIndex(e => String(e.tenantId).toLowerCase() === tid)
      if (idx >= 0) merged[idx] = entry
      continue
    }
    seen.add(tid)
    merged.push(entry)
  }
  // Stash source breakdown for the onboarding wizard "where did this come from?"
  // status line. Read by renderOnboarding without re-querying storage.
  merged._sources = {
    managedRaw: managed.length,
    localRaw:   local.length,
    managedErr
  }
  // Tenant-wide managed bulk-activate confirm threshold (per-entry overrides
  // this in loadConfig). Stashed on the array so loadConfig can read it.
  merged._managedBulkThreshold = managedThreshold
  return merged
}

// Owner 2026-10-21 (BRAND-2.6 / 2.10): Danish formats, never US -- a date a person reads is 'yyyy-MM-dd HH:mm' in local
// time, never toLocaleString (an English Edge prints "10/21/2026, 9:30 PM").
function fmtLocalDateTime(v) {
  const d = v instanceof Date ? v : new Date(v)
  if (isNaN(d.getTime())) return String(v == null ? '' : v)
  const p2 = (n) => String(n).padStart(2, '0')
  return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + ' ' + p2(d.getHours()) + ':' + p2(d.getMinutes())
}

function isGuidStr(s) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s || '')
}

function emptyConfig() {
  return { tenantId: '', clientId: '', defaultJustification: '', defaultDurationHours: 0,
           groupNameFilter: '', entraGroupRegex: '', azureGroupRegex: '',
           catalog: [], activeTenantId: '', tenantName: '',
           bulkActivateConfirmThreshold: BULK_ACTIVATE_CONFIRM_THRESHOLD_DEFAULT }
}

async function loadConfig() {
  const u = await storageGet('local',
    ['userTenantId','userClientId','userDefaultJustification','userDefaultDurationHours',
     'userGroupNameFilter','userEntraGroupRegex','userAzureGroupRegex',
     'activeTenantId'])
  // SEC-40: the per-tenant token cache lives in chrome.storage.session, not local.
  try {
    const t = await withWatchdog(store.get(['tenantTokens']), 3000, 'session-read')
    u.tenantTokens = t.tenantTokens
  } catch (_) { u.tenantTokens = null }

  // Defensive purge of the known-bad legacy upstream clientId (see comment
  // on KNOWN_BAD_LEGACY_CLIENTIDS above).
  if (u.userClientId && KNOWN_BAD_LEGACY_CLIENTIDS.includes(String(u.userClientId).toLowerCase())) {
    console.warn('[PIM Activator] purging legacy bad userClientId ' + u.userClientId + ' from chrome.storage.local + reloading extension to evict stale MV3 service worker')
    await store.remove([
      'userTenantId','userClientId',
      'refreshToken','accessToken','accessTokenExpiry',
      'armAccessToken','armAccessTokenExpiry','account'
    ])
    try { chrome.runtime.reload() } catch (e) { /* fall through */ }
    return emptyConfig()
  }

  const catalog = await readMergedCatalog()

  // ----- v1.6.25+: manual single-tenant entry always wins over managed catalog
  // If the user explicitly saved a tenantId + clientId via the onboarding
  // wizard's manual entry (chrome.storage.local.userTenantId / userClientId),
  // that is the authoritative config -- even if a stale managed catalog is
  // present in chrome.storage.managed (e.g. left over from a Deploy-Pim*-Client
  // run that wrote a different tenant's data, or from a pre-v2.4.111 cross-
  // tenant leak). Without this branch, the catalog path below shadows the
  // user's saved manual config on every reload, causing the "Save and continue"
  // button to appear broken (it saves, but the next reload shows onboarding
  // again because the catalog overrides it). Symptom reproed 2026-06-10
  // against a customer-tenant box whose registry still had another tenant's
  // catalog from before v2.4.111.
  const manualTid = String(u.userTenantId || '').trim().toLowerCase()
  const manualCid = String(u.userClientId || '').trim().toLowerCase()
  const manualSetExplicitly =
    isGuidStr(manualTid) && !manualTid.startsWith('00000000') &&
    isGuidStr(manualCid) && !manualCid.startsWith('00000000')
  if (manualSetExplicitly) {
    return {
      tenantId:             u.userTenantId,
      clientId:             u.userClientId,
      defaultJustification: u.userDefaultJustification || 'Change in infrastructure',
      defaultDurationHours: u.userDefaultDurationHours || 8,
      groupNameFilter:      u.userGroupNameFilter      || '',
      entraGroupRegex:      u.userEntraGroupRegex      || '',
      azureGroupRegex:      u.userAzureGroupRegex      || '',
      catalog,
      activeTenantId:       manualTid,
      tenantName:           '(manual entry)',
      bulkActivateConfirmThreshold: resolveBulkActivateConfirmThreshold(catalog && catalog._managedBulkThreshold),
    }
  }

  // ----- v1.6.0+ catalog path ------------------------------------------------
  if (catalog.length > 0) {
    let activeId = String(u.activeTenantId || '').trim().toLowerCase()
    let active = catalog.find(e => String(e.tenantId).toLowerCase() === activeId)
    // v1.6.15+: NO auto-pick on fresh deployment. Even with a single-tenant
    // catalog (typical Intune-pushed customer scenario), the wizard must
    // render so the user explicitly chooses 'Use centrally deployed' /
    // 'Import JSON' / 'Add manual'. Auto-picking the lone entry skipped
    // the wizard entirely and the user never got to see / approve where
    // the config came from.
    if (active) {
      // Resolve admin-friendly prefix shortcuts into the existing regex fields
      // (advanced regex always wins). Mutates a shallow copy of `active`.
      active = Object.assign({}, active)
      if (!active.groupNameFilter && active.prefix)      active.groupNameFilter = _prefixToRegex(active.prefix, true)
      if (!active.entraGroupRegex && active.entraPrefix) active.entraGroupRegex = _prefixToRegex(active.entraPrefix, false)
      if (!active.azureGroupRegex && active.azurePrefix) active.azureGroupRegex = _prefixToRegex(active.azurePrefix, false)

      // Restore this customer's cached token bundle into the legacy keys the
      // rest of popup.js already reads. Switching customers replaces these.
      const tokens = (u.tenantTokens && typeof u.tenantTokens === 'object')
        ? u.tenantTokens[String(active.tenantId).toLowerCase()] : null
      if (tokens) {
        await store.set({
          refreshToken:         tokens.refreshToken         || null,
          accessToken:          tokens.accessToken          || null,
          accessTokenExpiry:    tokens.accessTokenExpiry    || 0,
          armAccessToken:       tokens.armAccessToken       || null,
          armAccessTokenExpiry: tokens.armAccessTokenExpiry || 0,
          account:              tokens.account              || null,
        })
      } else {
        // No cached tokens for this customer -- clear stale ones from a
        // different customer's session so the sign-in flow runs cleanly.
        await store.remove(
          ['refreshToken','accessToken','accessTokenExpiry',
           'armAccessToken','armAccessTokenExpiry','account'])
      }
      // Per-entry threshold wins; else the tenant-wide managed override; else default.
      const _entryThreshold = (active.bulkActivateConfirmThreshold != null && active.bulkActivateConfirmThreshold !== '')
        ? active.bulkActivateConfirmThreshold
        : (catalog && catalog._managedBulkThreshold != null ? catalog._managedBulkThreshold : null)
      return {
        tenantId:             active.tenantId,
        clientId:             active.clientId,
        defaultJustification: active.defaultJustification || '',
        defaultDurationHours: active.defaultDurationHours || 0,
        groupNameFilter:      active.groupNameFilter      || '',
        entraGroupRegex:      active.entraGroupRegex      || '',
        azureGroupRegex:      active.azureGroupRegex      || '',
        catalog,
        activeTenantId:     String(active.tenantId).toLowerCase(),
        tenantName:         active.name || active.tenantId,
        bulkActivateConfirmThreshold: resolveBulkActivateConfirmThreshold(_entryThreshold),
      }
    }
    // Catalog exists but no active selection -- caller renders picker.
    return Object.assign(emptyConfig(), { catalog })
  }

  // ----- Legacy single-tenant path (pre-v1.6.0) ------------------------------
  return {
    tenantId:             u.userTenantId             || '',
    clientId:             u.userClientId             || '',
    defaultJustification: u.userDefaultJustification || '',
    defaultDurationHours: u.userDefaultDurationHours || 0,
    groupNameFilter:      u.userGroupNameFilter      || '',
    entraGroupRegex:      u.userEntraGroupRegex      || '',
    azureGroupRegex:      u.userAzureGroupRegex      || '',
    catalog:              [],
    activeTenantId:     '',
    tenantName:         '',
    bulkActivateConfirmThreshold: resolveBulkActivateConfirmThreshold(catalog && catalog._managedBulkThreshold),
  }
}

// Top-level await: this runs during module load, BEFORE boot() (and its
// watchdog) at the bottom of the file. If loadConfig() ever hangs -- e.g.
// chrome.storage.managed.get not responding on a locked-down/managed PAW, or a
// legacy-clientId purge/reload edge -- the whole module load stalls and the
// popup sits on "Loading..." forever, which is exactly the v1.6.30/.31 hang
// reported on fresh PAW machines. Guard it: config load can NEVER hang the
// popup; on timeout/failure fall back to an empty config so the UI always
// becomes interactive (sign-in / add-tenant screen) instead of an endless spinner.
let cfg
try {
  cfg = await withWatchdog(loadConfig(), 12000, 'config-load')
} catch (e) {
  const _why = (e && (e.name ? e.name + ': ' : '') + (e.message || e)) || String(e)
  console.error('[PIM Activator] config load failed: ' + _why)
  // Surface the ACTUAL error in the popup (not a generic "timed out") so a
  // failure is diagnosable without DevTools (managed Edge blocks DevTools).
  try { document.getElementById('status-bar').textContent = 'Settings load failed: ' + _why } catch (_) {}
  cfg = emptyConfig()
}
if (!cfg.tenantId || String(cfg.tenantId).startsWith('00000000') || !cfg.clientId || String(cfg.clientId).startsWith('00000000')) {
  // No active customer config. If the catalog has entries, render the
  // customer-picker first (v1.6.0+ MSP path). Otherwise render the
  // empty-catalog onboarding wizard which offers "import catalog" + the
  // legacy single-customer manual-entry path.
  renderOnboarding(cfg)
  await new Promise(() => {}) // park the rest of boot until reload
}

/**
 * Inline first-run wizard. Auto-discovers tenant + PIM Activator app reg
 * via the email-driven OIDC-discovery + service-worker sign-in flow, then
 * lets the user confirm default justification + duration and saves to
 * chrome.storage.local. Single source of truth (v1.2.0+).
 */
function renderOnboarding(currentCfg) {
  // Hide the main UI so the wizard is the only thing visible.
  for (const id of ['tabs', 'panel-activate', 'panel-myaccess']) {
    const el = document.getElementById(id)
    if (el) el.style.display = 'none'
  }
  const sb = document.getElementById('status-bar')
  if (sb) { sb.textContent = ''; sb.style.display = 'none' }

  const ob = document.getElementById('onboarding')
  if (!ob) return
  ob.style.display = ''

  // ----- v1.6.0+ catalog UI -------------------------------------------------
  // Injected at the TOP of the onboarding div, above the legacy auto-discover
  // + manual-entry panels. Two modes:
  //   A) catalog has entries -> render customer picker; user selects active
  //   B) catalog empty       -> render "Import catalog (paste JSON)" + a tip
  // Existing legacy single-customer wizard remains visible BELOW the catalog
  // panel as the fallback path -- still works for single-tenant deployments.
  const catalog = Array.isArray(currentCfg.catalog) ? currentCfg.catalog : []
  const sources = (catalog && catalog._sources) || { managedRaw: 0, localRaw: 0, managedErr: null }

  // ----- v1.6.14+ mode selector -------------------------------------------
  // Shown FIRST when the wizard has no usable catalog yet (post-reset or
  // first-run). Three cards: use centrally-deployed (Intune), import a
  // JSON catalog manually, or add a single tenant by hand. Picking one
  // reveals the relevant section + a "back" link to return to the picker.
  // Skipped entirely when catalog has >=1 entries -- we go straight to
  // the tenant picker (existing behavior).
  let modeSelector = document.getElementById('ob-mode-selector')
  if (!modeSelector) {
    modeSelector = document.createElement('div')
    modeSelector.id = 'ob-mode-selector'
    modeSelector.style.cssText = 'margin-bottom:14px;'
    // Insert as the FIRST child of #onboarding, before the Welcome heading,
    // so the mode selector is the first thing the user sees.
    ob.insertBefore(modeSelector, ob.firstChild)
  }
  let catalogPanel = document.getElementById('ob-catalog')
  if (!catalogPanel) {
    catalogPanel = document.createElement('div')
    catalogPanel.id = 'ob-catalog'
    catalogPanel.style.cssText = 'margin-bottom:14px;padding:10px;background:#f0fdf4;border:1px solid #86efac;border-radius:6px;'
    // Insert AFTER Welcome + subtitle (which are now child #2 and #3 after
    // the mode selector). Order: Mode selector -> Welcome -> Catalog -> Manual.
    const afterEl = ob.children.length >= 3 ? ob.children[2].nextSibling : null
    if (afterEl) ob.insertBefore(catalogPanel, afterEl)
    else         ob.appendChild(catalogPanel)
  }
  // Source-detection panel -- three labeled rows so the operator can tell at
  // a glance whether the Intune managed config landed, whether locally-
  // imported entries are present, and the total entries in catalog. Critical
  // for trouble-shooting "did my Intune policy land?" on a managed device.
  const _statusLine = (function () {
    const _row = function (label, ok, detail, errColor) {
      const icon = ok ? '<span style="color:#15803d;font-weight:700;">&#10003;</span>' :
                        '<span style="color:' + (errColor || '#9a3412') + ';font-weight:700;">&#10007;</span>'
      const value = ok ? '<span style="color:#15803d;font-weight:600;">' + detail + '</span>' :
                         '<span style="color:' + (errColor || '#9a3412') + ';">' + detail + '</span>'
      return '<div style="display:flex;align-items:baseline;gap:6px;font-size:10.5px;">' +
               '<span style="color:#57606a;flex:0 0 180px;">' + label + '</span>' +
               icon + ' ' + value +
             '</div>'
    }
    const managedOk = sources.managedRaw > 0 && !sources.managedErr
    const localOk   = sources.localRaw   > 0
    const total     = catalog.length
    const managedDetail = sources.managedErr
      ? 'READ FAILED: ' + escapeHtmlSafe(sources.managedErr)
      : (sources.managedRaw > 0 ? sources.managedRaw + ' entries (chrome.storage.managed.tenantCatalog)' : 'NOT DETECTED (chrome.storage.managed.tenantCatalog is empty)')
    const localDetail = sources.localRaw > 0
      ? sources.localRaw + ' entries (chrome.storage.local.tenantCatalog)'
      : 'none imported in this browser profile'
    const totalDetail = total > 0 ? total + ' tenant(s) available' : 'no tenants available yet'
    return _row('Intune managed config:', managedOk, managedDetail, sources.managedErr ? '#cf222e' : '#9a3412') +
           _row('Local imported config:', localOk,   localDetail) +
           _row('Total in catalog:',      total > 0, totalDetail)
  })()
  // v1.6.15+: catalogPanel ALWAYS renders both sub-views (picker + import)
  // and the mode-selector logic toggles which is visible. Lets the user
  // switch between "use the existing catalog" and "import a fresh JSON"
  // regardless of current catalog state.
  const pickerHtml = catalog.length > 0
    ? ('<div id="ob-catalog-picker">' +
         '<div style="font-size:12.5px;color:#166534;font-weight:600;margin-bottom:4px;">Pick a tenant (' + catalog.length + ' in catalog)</div>' +
         '<div style="font-size:10.5px;margin-bottom:6px;line-height:1.4;">' + _statusLine + '</div>' +
         '<div style="font-size:11px;color:#15803d;margin-bottom:8px;line-height:1.45;">Pick the tenant to activate now -- you can switch anytime from the header dropdown.</div>' +
         '<select id="ob-catalog-pick" style="width:100%;padding:6px 7px;font-size:12px;background:#ffffff;border:1px solid #86efac;border-radius:5px;margin-bottom:8px;">' +
           catalog.map(c => '<option value="' + escapeHtmlSafe(c.tenantId) + '">' + escapeHtmlSafe(c.name || c.tenantId) + ' (' + escapeHtmlSafe(c.tenantId) + ')</option>').join('') +
         '</select>' +
         '<button id="ob-catalog-go" class="primary" style="font-size:12px;">Use this tenant</button>' +
         '<button id="ob-catalog-clear" style="font-size:11px;margin-left:8px;padding:5px 10px;border:1px solid #d0d7de;border-radius:4px;background:#ffffff;cursor:pointer;">Clear local catalog</button>' +
       '</div>')
    : ''
  const importHtml =
    '<div id="ob-catalog-import-section">' +
      '<div style="font-size:12.5px;color:#166534;font-weight:600;margin-bottom:4px;">Import tenant catalog (MSP / multi-tenant)</div>' +
      '<div style="font-size:10.5px;margin-bottom:8px;line-height:1.4;">' + _statusLine + '</div>' +
      '<div style="font-size:11px;color:#15803d;margin-bottom:8px;line-height:1.45;">' +
        'Paste a JSON array of tenants below to bulk-onboard. Each entry: ' +
        '<code style="background:#ffffff;padding:1px 3px;border-radius:3px;">{name, tenantId, clientId, defaultJustification?, defaultDurationHours?, prefix?, entraPrefix?, azurePrefix?}</code>. ' +
        'Prefix fields accept a string OR string[]. ' +
        'After import the picker appears above. ' +
        '<strong>Tip:</strong> Intune admins can push the same catalog machine-wide via Settings Catalog -> Configure managed extensions -> key <code style="background:#ffffff;padding:1px 3px;border-radius:3px;">tenantCatalog</code>.' +
      '</div>' +
      '<textarea id="ob-catalog-json" rows="3" placeholder=\'[{"name":"Contoso","tenantId":"00000000-0000-0000-0000-000000000000","clientId":"00000000-0000-0000-0000-000000000000","prefix":"PIM-","entraPrefix":["PIM-Entra","PIM-AAD"],"azurePrefix":["PIM-Azure","PIM-AzRes"]}]\' style="width:100%;box-sizing:border-box;font-family:monospace;font-size:11px;background:#ffffff;border:1px solid #86efac;border-radius:5px;padding:6px 7px;margin-bottom:8px;resize:vertical;"></textarea>' +
      '<button id="ob-catalog-import" class="primary" style="font-size:12px;">Import tenant catalog</button>' +
    '</div>'
  catalogPanel.innerHTML = pickerHtml + importHtml
  // Picker wiring (only present when catalog has entries)
  const pickGoBtn = document.getElementById('ob-catalog-go')
  if (pickGoBtn) {
    pickGoBtn.onclick = async () => {
      const sel = document.getElementById('ob-catalog-pick')
      const tid = (sel && sel.value || '').toLowerCase()
      if (!tid) return
      await store.set({ activeTenantId: tid })
      await store.remove(
        ['refreshToken','accessToken','accessTokenExpiry','armAccessToken','armAccessTokenExpiry','account'])
      window.location.reload()
    }
    document.getElementById('ob-catalog-clear').onclick = async () => {
      if (!confirm('Clear the LOCAL customer catalog from this browser profile? Intune-pushed entries will be restored on next popup load.')) return
      await store.remove(['tenantCatalog','activeTenantId','tenantTokens'])
      window.location.reload()
    }
  }
  // Import wiring (always present)
  ;(function () {
    document.getElementById('ob-catalog-import').onclick = async () => {
      const ta = document.getElementById('ob-catalog-json')
      const raw = (ta && ta.value || '').trim()
      if (!raw) { showErr('Paste a JSON array first.'); ta && ta.focus(); return }
      let parsed
      try { parsed = JSON.parse(raw) }
      catch (e) { showErr('JSON parse failed: ' + e.message); return }
      if (!Array.isArray(parsed) || parsed.length === 0) { showErr('JSON must be a non-empty array of customer objects.'); return }
      const cleaned = []
      for (const entry of parsed) {
        if (!entry || typeof entry !== 'object') continue
        const tid = String(entry.tenantId || '').trim().toLowerCase()
        const cid = String(entry.clientId || '').trim().toLowerCase()
        if (!isGuidStr(tid) || !isGuidStr(cid)) { showErr('Entry "' + (entry.name || tid) + '" has invalid tenantId or clientId.'); return }
        if (KNOWN_BAD_LEGACY_CLIENTIDS.includes(cid)) { showErr('Entry "' + (entry.name || tid) + '" uses the known-bad upstream-dev clientId. Replace with your customer-tenant PIM Activator app reg appId.'); return }
        const _strOrArr = (v) => (typeof v === 'string' || Array.isArray(v)) ? v : undefined
        cleaned.push({
          name:                 String(entry.name || '').trim() || tid,
          tenantId:             tid,
          clientId:             cid,
          defaultJustification: typeof entry.defaultJustification === 'string' ? entry.defaultJustification : undefined,
          defaultDurationHours: typeof entry.defaultDurationHours === 'number' ? entry.defaultDurationHours : undefined,
          // Admin-friendly prefix shortcuts (v1.6.1+)
          prefix:               _strOrArr(entry.prefix),
          entraPrefix:          _strOrArr(entry.entraPrefix),
          azurePrefix:          _strOrArr(entry.azurePrefix),
          // Advanced raw-regex overrides
          groupNameFilter:      typeof entry.groupNameFilter      === 'string' ? entry.groupNameFilter      : undefined,
          entraGroupRegex:      typeof entry.entraGroupRegex      === 'string' ? entry.entraGroupRegex      : undefined,
          azureGroupRegex:      typeof entry.azureGroupRegex      === 'string' ? entry.azureGroupRegex      : undefined,
        })
      }
      await store.set({
        tenantCatalog: cleaned,
        activeTenantId: cleaned.length === 1 ? cleaned[0].tenantId : ''
      })
      window.location.reload()
    }
  })()

  // ----- v1.6.14+ mode-selector render + section show/hide ----------------
  // Identify the existing manual-entry section (the "SINGLE TENANT -- MANUAL
  // ENTRY" header + the grid + the Save-and-continue button) so the mode
  // selector can toggle them as one unit.
  const manualGrid    = document.querySelector('#onboarding div[style*="grid-template-columns:auto 1fr"]')
  const manualHeader  = manualGrid && manualGrid.previousElementSibling
  const manualSaveBtn = document.getElementById('onboarding-save')
  const manualSaveRow = manualSaveBtn && manualSaveBtn.parentElement
  // The Welcome heading + its subtitle (children #2 and #3 of #onboarding
  // after the mode-selector div) -- hidden alongside everything else when
  // the user drills into a mode.
  const welcomeHeading = ob.children[1] || null
  const welcomeSubtitle = ob.children[2] || null

  // v1.6.15+: 'menu' is the default top-level mode selector. ALWAYS shown
  // on fresh wizard render regardless of catalog state -- user explicitly
  // picks the source rather than being silently auto-routed when there
  // happens to be a single managed entry. Modes:
  //   'menu'    -> mode-selector card grid + Welcome
  //   'picker'  -> catalogPanel showing the tenant picker (when 2+ entries
  //                from managed/local catalog and user chose centrally-deployed)
  //   'json'    -> catalogPanel showing the import textarea
  //   'manual'  -> manual-entry grid + Save button
  function showSections(mode) {
    modeSelector.style.display    = (mode === 'menu') ? '' : 'none'
    if (welcomeHeading)  welcomeHeading.style.display  = (mode === 'menu') ? '' : 'none'
    if (welcomeSubtitle) welcomeSubtitle.style.display = (mode === 'menu') ? '' : 'none'
    catalogPanel.style.display    = (mode === 'json' || mode === 'picker') ? '' : 'none'
    // Inside catalogPanel, toggle the picker sub-div vs the import sub-div
    const pickerSub = document.getElementById('ob-catalog-picker')
    const importSub = document.getElementById('ob-catalog-import-section')
    if (pickerSub) pickerSub.style.display = (mode === 'picker') ? '' : 'none'
    if (importSub) importSub.style.display = (mode === 'json')   ? '' : 'none'
    // Manual entry section
    if (manualHeader)  manualHeader.style.display  = (mode === 'manual') ? '' : 'none'
    if (manualGrid)    manualGrid.style.display    = (mode === 'manual') ? 'grid' : 'none'
    if (manualSaveRow) manualSaveRow.style.display = (mode === 'manual') ? '' : 'none'
  }

  // Build the 3-card mode selector. Always rendered; visibility controlled
  // above. "Use centrally deployed" reflects the LIVE Intune-detection state
  // -- shows a green check + entry count when managed has content, gray X
  // when empty. Clicking it tries to use whatever's currently in chrome.
  // storage.managed; if empty, surfaces an actionable error.
  const _managedOk   = sources.managedRaw > 0 && !sources.managedErr
  const _managedNote = sources.managedErr
    ? '<span style="color:#cf222e;">Read failed: ' + escapeHtmlSafe(sources.managedErr) + '</span>'
    : (sources.managedRaw > 0
        ? '<span style="color:#15803d;font-weight:600;">&#10003; ' + sources.managedRaw + ' tenant(s) detected</span>'
        : '<span style="color:#9a3412;">&#10007; Not detected on this device yet</span>')
  const _cardCss = 'cursor:pointer;padding:12px;background:#ffffff;border:1px solid #d0d7de;border-radius:6px;text-align:left;transition:border-color 0.1s,background 0.1s;'
  modeSelector.innerHTML =
    '<div style="font-size:15px;font-weight:600;color:#1a1a1a;margin-bottom:6px;">Welcome to PIM Activator</div>' +
    '<div style="font-size:12.5px;color:#57606a;margin-bottom:14px;line-height:1.45;">How do you want to configure this browser profile?</div>' +
    '<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;">' +
      '<button class="ob-mode-card" data-mode="managed" style="' + _cardCss + '">' +
        '<div style="font-size:12.5px;font-weight:700;color:#166534;margin-bottom:4px;">Use centrally deployed</div>' +
        '<div style="font-size:11px;color:#57606a;line-height:1.4;margin-bottom:6px;">Read the Intune-pushed catalog (chrome.storage.managed.tenantCatalog).</div>' +
        '<div style="font-size:10.5px;">' + _managedNote + '</div>' +
      '</button>' +
      '<button class="ob-mode-card" data-mode="json" style="' + _cardCss + '">' +
        '<div style="font-size:12.5px;font-weight:700;color:#0969da;margin-bottom:4px;">Import JSON catalog</div>' +
        '<div style="font-size:11px;color:#57606a;line-height:1.4;">MSP / multi-tenant. Paste a JSON array of tenants -- bulk import.</div>' +
      '</button>' +
      '<button class="ob-mode-card" data-mode="manual" style="' + _cardCss + '">' +
        '<div style="font-size:12.5px;font-weight:700;color:#24292f;margin-bottom:4px;">Add single tenant</div>' +
        '<div style="font-size:11px;color:#57606a;line-height:1.4;">Type tenantId + clientId from Entra portal. One-tenant deployments.</div>' +
      '</button>' +
    '</div>'
  // Hover affordance
  modeSelector.querySelectorAll('.ob-mode-card').forEach(function (btn) {
    btn.addEventListener('mouseenter', function () { btn.style.borderColor = '#0969da'; btn.style.background = '#f6f8fa' })
    btn.addEventListener('mouseleave', function () { btn.style.borderColor = '#d0d7de'; btn.style.background = '#ffffff' })
    btn.addEventListener('click', async function () {
      const mode = btn.getAttribute('data-mode')
      if (mode === 'managed') {
        if (!_managedOk) {
          alert('No Intune managed config detected on this device.\n\n' +
                '1. Confirm the [PimActivator] All-in-one Intune profile is assigned to a group this device is in.\n' +
                '2. Force a sync: Settings -> Accounts -> Access work or school -> Info -> Sync.\n' +
                '3. Restart Edge.\n' +
                '4. Re-open this popup.')
          return
        }
        // Managed catalog detected. Single-tenant case: set activeTenantId to
        // the lone entry + reload. Multi-tenant case: show the catalog picker
        // (already rendered in catalogPanel via the catalog.length > 0 branch).
        if (catalog.length === 1) {
          await store.set({ activeTenantId: String(catalog[0].tenantId).toLowerCase() })
          window.location.reload()
        } else {
          showSections('picker')   // show the 2+ entry picker
        }
        return
      }
      if (mode === 'json')   { showSections('json') }
      if (mode === 'manual') { showSections('manual') }
    })
  })

  // Helper to insert a "back to menu" link inside catalog + manual sections.
  function addBackLink(target) {
    if (!target) return
    if (target.querySelector('.ob-back-link')) return
    const back = document.createElement('a')
    back.href = '#'
    back.className = 'ob-back-link'
    back.style.cssText = 'display:inline-block;margin-top:8px;font-size:11px;color:#0969da;text-decoration:none;'
    back.textContent = '\u2190 Back to setup options'
    back.onclick = function (e) { e.preventDefault(); showSections('menu') }
    target.appendChild(back)
  }
  addBackLink(catalogPanel)
  if (manualSaveRow) addBackLink(manualSaveRow)

  // Initial visibility: if catalog has entries, picker is shown (catalog panel
  // already rendered as picker above). Otherwise, mode selector takes over.
  showSections('menu')

  // Pre-fill any non-placeholder values we DID find (e.g. tenantId from
  // managed but clientId blank).
  const tenantInput = document.getElementById('ob-tenant')
  const clientInput = document.getElementById('ob-client')
  const justInput   = document.getElementById('ob-justification')
  const durInput    = document.getElementById('ob-duration')
  if (currentCfg.tenantId && !String(currentCfg.tenantId).startsWith('00000000')) {
    tenantInput.value = currentCfg.tenantId
  }
  if (currentCfg.clientId && !String(currentCfg.clientId).startsWith('00000000')) {
    clientInput.value = currentCfg.clientId
  }
  if (currentCfg.defaultJustification) justInput.value = currentCfg.defaultJustification
  if (currentCfg.defaultDurationHours) durInput.value  = currentCfg.defaultDurationHours

  const errBox = document.getElementById('onboarding-error')
  const showErr = (msg) => {
    if (!errBox) return
    errBox.textContent = msg
    errBox.style.display = msg ? '' : 'none'
  }

  const isGuid = (s) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test((s || '').trim())

  // v1.6.4+: auto-discover / well-known URI flow removed -- replaced by the
  // catalog model. The single-tenant manual-entry path below remains for
  // non-MSP deployments. Reads/writes only chrome.storage.local; no
  // background.js sign-in / discovery dependency.

  document.getElementById('onboarding-save').onclick = async () => {
    showErr('')
    const tenantId = (tenantInput.value || '').trim()
    const clientId = (clientInput.value || '').trim()
    const justification = (justInput.value || '').trim() || 'Change in infrastructure'
    const durationHours = Math.max(0.5, Math.min(24, Number(durInput.value) || 8))

    if (!isGuid(tenantId)) { showErr('Tenant id must be a GUID (e.g. 00000000-0000-0000-0000-000000000000).'); tenantInput.focus(); return }
    if (!isGuid(clientId)) { showErr('Client id must be a GUID. This is the Application (client) id of the PIM Activator app registration in your tenant.'); clientInput.focus(); return }

    await store.set({
      userTenantId:             tenantId,
      userClientId:             clientId,
      userDefaultJustification: justification,
      userDefaultDurationHours: durationHours,
      // The naming-convention regex fields default empty in the single-tenant
      // manual flow; admins who want them should use the catalog (which lets
      // them set prefix / entraPrefix / azurePrefix per entry).
      userGroupNameFilter:      '',
      userEntraGroupRegex:      '',
      userAzureGroupRegex:      '',
    })
    // Wipe any half-baked sign-in artifacts from a previous attempt so the
    // next boot signs in cleanly against the freshly-saved config.
    await store.remove(['refreshToken','accessToken','accessTokenExpiry','armAccessToken','armAccessTokenExpiry','account'])
    window.location.reload()
  }
}

const SCOPES = [
  'https://graph.microsoft.com/PrivilegedAccess.ReadWrite.AzureADGroup',
  'https://graph.microsoft.com/Group.Read.All',
  'https://graph.microsoft.com/User.Read',
  // RoleManagement.Read.Directory powers the "My Access" tab's resolution of
  // Entra role assignments attached to the active PIM-for-Groups memberships
  // (via roleManagement/directory/roleAssignments + roleDefinitions). Admin
  // consent required -- re-run Deploy-PimActivatorBackend.ps1 -GrantConsent
  // after upgrading the extension.
  'https://graph.microsoft.com/RoleManagement.Read.Directory',
  // RoleManagement.ReadWrite.Directory (v1.3.0+) -- activates DIRECT Entra
  // role assignments (role granted directly to the user, no PIM group in
  // between). POSTs roleAssignmentScheduleRequests with action=selfActivate.
  // Admin consent required.
  'https://graph.microsoft.com/RoleManagement.ReadWrite.Directory',
  // AdministrativeUnit.Read.All resolves AU displayNames (otherwise the My
  // Access tab shows "N Administrative Units" without names because the role
  // assignment exposes the AU id but reading the AU object requires this
  // separate scope). Admin consent required.
  'https://graph.microsoft.com/AdministrativeUnit.Read.All',
  // offline_access is required to receive a refresh_token from Entra v2.
  // The refresh_token is then used to mint a SEPARATE Azure Resource Manager
  // token (different audience: management.azure.com) for the Azure RBAC
  // queries on the My Access tab. Without offline_access we'd have to do
  // two interactive sign-ins to get both Graph + ARM tokens.
  'offline_access',
  // openid is required to receive an id_token (we decode it for account info).
  'openid',
  'profile'
]

const AUTHORITY    = `https://login.microsoftonline.com/${cfg.tenantId}`

// Populate the footer with the configured tenant id (the only source of
// truth in v1.2.0+). The "Reset" link wipes per-profile config so the user
// can re-run the onboarding wizard (e.g. when migrating profiles between
// tenants).
;(() => {
  const elId   = document.getElementById('footer-tenant-id')
  const elName = document.getElementById('footer-tenant-name')
  if ((!elId && !elName) || !cfg.tenantId) return
  // v1.6.16+ two-row footer (back from v1.6.13's single-row attempt):
  //   Row 1 right: full tenant ID (monospace, dim)
  //   Row 2 right: tenant friendly name (bold) + (reset) link
  if (elId)   elId.innerHTML   = `Tenant: <span style="color:#0969da;">${escapeHtmlSafe(cfg.tenantId)}</span>`
  if (elName) {
    const name = cfg.tenantName ? escapeHtmlSafe(cfg.tenantName) : '(legacy single-tenant)'
    elName.innerHTML = `${name} <a href="#" id="reset-config" style="color:#0969da;text-decoration:none;font-weight:400;margin-left:6px;">(reset)</a>`
  }
  const tipText = `Tenant: ${cfg.tenantName || '(legacy single-tenant install)'}\nTenant id: ${cfg.tenantId}\nClient id: ${cfg.clientId}\n\nClick 'reset' to clear this browser profile's saved config and re-run the wizard.`
  if (elId)   elId.title   = tipText
  if (elName) elName.title = tipText
  const link = document.getElementById('reset-config')
  if (link) link.onclick = async (e) => {
    e.preventDefault()
    if (!confirm('Clear PIM Activator config for THIS browser profile and start over? (Catalog + per-customer token cache will also be cleared.)')) return
    await store.remove([
      'userTenantId','userClientId','userDefaultJustification','userDefaultDurationHours',
      'userGroupNameFilter','userEntraGroupRegex','userAzureGroupRegex',
      'tenantCatalog','activeTenantId','tenantTokens',
      'refreshToken','accessToken','accessTokenExpiry','armAccessToken','armAccessTokenExpiry','account'
    ])
    window.location.reload()
  }
})()

// v1.6.0+ header customer-switcher. Visible only when catalog has >=2
// entries. Picking an entry sets activeTenantId, snapshots current
// tokens into tenantTokens[oldId], and reloads the popup.
;(() => {
  const sel = document.getElementById('customer-switcher')
  if (!sel) return
  const catalog = Array.isArray(cfg.catalog) ? cfg.catalog : []
  if (catalog.length < 2) return
  sel.innerHTML = catalog
    .map(c => {
      const tid = String(c.tenantId).toLowerCase()
      const sel = tid === cfg.activeTenantId ? ' selected' : ''
      return `<option value="${escapeHtmlSafe(tid)}"${sel}>${escapeHtmlSafe(c.name || tid)}</option>`
    })
    .join('')
  sel.style.display = ''
  sel.onchange = async () => {
    const newTid = (sel.value || '').toLowerCase()
    if (!newTid || newTid === cfg.activeTenantId) return
    // Snapshot current active customer's tokens into the per-customer cache
    // so switching back is instant. persistTokens already writes after every
    // sign-in, but in-memory token mutations between sign-ins live in the
    // legacy keys -- copy the latest state.
    const cur = await getStored(['refreshToken','accessToken','accessTokenExpiry','armAccessToken','armAccessTokenExpiry','account','tenantTokens'])
    const cache = (cur.tenantTokens && typeof cur.tenantTokens === 'object') ? cur.tenantTokens : {}
    if (cfg.activeTenantId) {
      cache[cfg.activeTenantId] = {
        refreshToken:         cur.refreshToken,
        accessToken:          cur.accessToken,
        accessTokenExpiry:    cur.accessTokenExpiry,
        armAccessToken:       cur.armAccessToken,
        armAccessTokenExpiry: cur.armAccessTokenExpiry,
        account:              cur.account,
      }
    }
    await setStored({ tenantTokens: cache, activeTenantId: newTid })
    // Clear in-flight token state; loadConfig on reload will restore the
    // new customer's cached tokens (or trigger sign-in if none).
    await clearStored(['refreshToken','accessToken','accessTokenExpiry','armAccessToken','armAccessTokenExpiry','account'])
    window.location.reload()
  }
})()

// Populate the version badge in the header banner at popup-load (independent
// of sign-in state, so it's visible on the Sign in screen too). Read from
// the running manifest so the badge always matches the actual installed
// extension version, not whatever was hard-coded at build time.
;(() => {
  try {
    const verEl = document.getElementById('version-badge')
    const m = chrome.runtime.getManifest()
    if (verEl && m) {
      verEl.textContent = `v${m.version}`
      verEl.title = `Extension ID: ${chrome.runtime.id}\nManifest version: ${m.manifest_version}\nName: ${m.name}`
    }
    console.log(`[PIM Activator] v${m.version} (id ${chrome.runtime.id})`)
  } catch { /* manifest read shouldn't fail in extension context */ }
})()
const AUTH_URL     = `${AUTHORITY}/oauth2/v2.0/authorize`
const TOKEN_URL    = `${AUTHORITY}/oauth2/v2.0/token`
const REDIRECT_URI = chrome.identity.getRedirectURL()  // https://<extId>.chromiumapp.org/

// ---------- UI elements ----------
const $ = (id) => document.getElementById(id)
const els = {
  signIn: $('sign-in'), signOut: $('sign-out'),
  me: $('me'), status: $('status-bar'),
  list: $('list'), footer: $('footer'), toolbar: $('toolbar'),
  search: $('search'), workloadFilter: $('workload-filter'), selectAll: $('select-all'), selectNone: $('select-none'), collapseAll: $('collapse-all'), expandAll: $('expand-all'), refresh: $('refresh'),
  just: $('justification'), dur: $('duration'), count: $('count'), activate: $('activate'),
  // Tabs
  tabs: $('tabs'),
  tabBtnActivate: $('tab-btn-activate'),
  tabBtnMyAccess: $('tab-btn-myaccess'),
  badgeActivate: $('badge-activate'),
  badgeMyAccess: $('badge-myaccess'),
  panelActivate: $('panel-activate'),
  panelMyAccess: $('panel-myaccess'),
  // My Access
  myAccessStatus: $('myaccess-status'),
  myAccessList: $('myaccess-list'),
  myAccessRefresh: $('myaccess-refresh'),
  myAccessAutofix: $('myaccess-autofix'),
  myAccessScopeStatus: $('myaccess-scope-status'),
  myAccessSelectAll:  $('myaccess-select-all'),
  myAccessSelectNone: $('myaccess-select-none'),
  myAccessDeactivateSelected: $('myaccess-deactivate-selected')
}

let currentAccount = null
let eligibleRows = []        // [{ id (instanceId), groupId, displayName, accessId, endDateTime }]
let lastActiveRawDiag = []   // diagnostics: raw (pre-filter) active group instances {g, accessId, at, end}
let lastDiagText = ''        // diagnostics: snapshot from the last load (what Graph returned)
let lastPreviewDiag = ''     // diagnostics: per-source result of the last GROUP role-preview expand
let lastLoadStatus = []      // diagnostics: per-source load outcome {name, ok, count, timedOut, error}
let lastEnvChecks = null     // diagnostics: last environment/connectivity self-check results [{label,status,detail}]
let envChecksRunning = false // diagnostics: a check run is in flight (so the panel shows "running…")
const sessionLog = []        // diagnostics: timestamped events during THIS popup session (activations, propagation, reloads)
// Append a timestamped event to the session log + refresh the panel if it's open.
function logDiag(msg) {
  try {
    sessionLog.push(`${new Date().toLocaleTimeString()}  ${msg}`)
    if (sessionLog.length > 80) sessionLog.shift()
    // Persist so the history survives a manual refresh (window.location.reload)
    // / popup reopen -- otherwise the in-memory log is wiped every refresh and
    // the Diagnostics panel always looks empty.
    try { store.set({ diagSessionLog: sessionLog.slice() }).catch(() => {}) } catch (_) {}
    refreshDiagnosticsPanel()
  } catch (_) { /* never let diagnostics logging break a flow */ }
}
// Restore the persisted session event log on popup load so Diagnostics shows the
// full timeline across reloads/reopens (call once at startup).
async function loadPersistedDiagLog() {
  try {
    const s = await getStored(['diagSessionLog'])
    if (Array.isArray(s.diagSessionLog) && s.diagSessionLog.length && !sessionLog.length) {
      sessionLog.push(...s.diagSessionLog)
      refreshDiagnosticsPanel()
    }
  } catch (_) {}
}
// The full text shown/copied: the latest snapshot + the running session event log.
function composeDiagText() {
  const snap = lastDiagText || '(no snapshot captured yet)'
  let env = ''
  if (envChecksRunning) {
    env = '\n\n=== Environment checks ===\nRunning checks…'
  } else if (lastEnvChecks && lastEnvChecks.length) {
    const g = s => s === 'ok' ? 'OK  ' : (s === 'warn' ? 'WARN' : 'FAIL')
    env = '\n\n=== Environment checks ===\n' + lastEnvChecks.map(c => `[${g(c.status)}] ${c.label}: ${c.detail}`).join('\n')
  }
  const prev = lastPreviewDiag ? ('\n\n=== Last group role-preview (expand) — per source ===\n' + lastPreviewDiag) : ''
  const log  = sessionLog.length ? ('\n\n=== Session events (latest last) ===\n' + sessionLog.join('\n')) : ''
  return snap + env + prev + log
}

// ---------------------------------------------------------------------------
// Environment / connectivity self-check (Diagnostics -> "Run checks").
// A browser extension can't read Windows services/ports directly, but it CAN
// prove what actually blocks PIMA on a locked-down machine: can it REACH each
// endpoint it calls over 443 (and how slow -> proxy inspection), is the device
// clock in sync (token validation fails on skew), is sign-in/scopes healthy, is
// the runtime wired, and is the extension current. Reachability-to-443 IS the
// effective "is the port open / is the proxy allowing it" check. Each probe is
// independently bounded so the check itself never hangs.
const ENV_CHECK_ENDPOINTS = [
  { key: 'login', label: 'Sign-in (login.microsoftonline.com:443)',          url: `${AUTHORITY}/v2.0/.well-known/openid-configuration`, readDate: true },
  { key: 'graph', label: 'Microsoft Graph (graph.microsoft.com:443)',         url: 'https://graph.microsoft.com/beta/$metadata' },
  { key: 'arm',   label: 'Azure Resource Manager (management.azure.com:443)', url: 'https://management.azure.com/subscriptions?api-version=2020-01-01' },
  // ACT-TEST-PROD-PARITY (2026-10-21): THIS build's own feed (manifest update_url -- each channel's build carries its own feed),
  // so the test channel is checked against the test feed, not production's. The fixed URL is only the fallback.
  { key: 'feed',  label: 'Extension update feed (gh-pages:443)',              url: ownUpdateUrl() || 'https://knudsenmorten.github.io/PIM4EntraPS/updates.xml', readVersion: true },
]
function ownUpdateUrl() {
  try { const u = chrome.runtime.getManifest().update_url; return (typeof u === 'string' && /^https:\/\//.test(u)) ? u : '' } catch (_) { return '' }
}

async function envProbe(ep) {
  const t0 = Date.now()
  try {
    const r = await fetchWithTimeout(ep.url, { method: 'GET', cache: 'no-store' }, 8000)
    const ms = Date.now() - t0
    let dateHeader = null, published = null
    try { dateHeader = (r.headers && r.headers.get) ? r.headers.get('date') : null } catch (_) {}
    // anchored on <updatecheck ...> -- the first version= in the file is the XML declaration's "1.0"
    if (ep.readVersion) { try { const tx = await r.text(); const m = tx.match(/updatecheck[^>]*version=['"]([0-9.]+)['"]/); if (m) published = m[1] } catch (_) {} }
    // ANY HTTP response (even 401/403) proves the host is reachable over 443.
    const status = ms > 4000 ? 'warn' : 'ok'
    let detail = `reachable — HTTP ${r.status}, ${ms} ms` + (ms > 4000 ? ' (slow; proxy inspection?)' : '')
    if (published) detail += ` · feed v${published}`
    return { key: ep.key, label: ep.label, status, detail, ms, dateHeader, published }
  } catch (e) {
    const ms = Date.now() - t0
    if (e && e.timedOut)     return { key: ep.key, label: ep.label, status: 'fail', detail: `no response in ${Math.round(ms / 1000)}s — blocked by firewall/proxy, or unreachable`, ms }
    if (e && e.networkError) return { key: ep.key, label: ep.label, status: 'fail', detail: 'cannot connect — DNS/proxy/firewall blocking 443 to this host', ms }
    return { key: ep.key, label: ep.label, status: 'fail', detail: (e && e.message) ? e.message : String(e), ms }
  }
}

async function runEnvironmentChecks() {
  const out = []
  const probes = await Promise.all(ENV_CHECK_ENDPOINTS.map(envProbe))
  for (const p of probes) out.push({ label: p.label, status: p.status, detail: p.detail })
  // Device clock vs Microsoft (token validation fails on skew) — from any Date header.
  const withDate = probes.find(p => p.dateHeader)
  if (withDate) {
    const skewMs = Math.abs(Date.now() - new Date(withDate.dateHeader).getTime())
    out.push(skewMs > 300000
      ? { label: 'Device clock vs Microsoft', status: 'fail', detail: `off by ${Math.round(skewMs / 1000)}s — token validation will fail; fix the device time/timezone` }
      : { label: 'Device clock vs Microsoft', status: 'ok', detail: `in sync (±${Math.round(skewMs / 1000)}s)` })
  }
  // Extension version currency (installed vs what the feed advertises).
  const feed = probes.find(p => p.key === 'feed')
  try {
    const installed = chrome.runtime.getManifest().version
    if (feed && feed.published) out.push({ label: 'Extension version', status: (feed.published === installed ? 'ok' : 'warn'), detail: `installed v${installed}` + (feed.published === installed ? ' (current)' : `, feed v${feed.published} — relaunch the browser to update`) })
    else out.push({ label: 'Extension version', status: 'ok', detail: `installed v${installed}` })
  } catch (_) {}
  // Runtime wiring.
  out.push({ label: 'Sign-in API (chrome.identity)',      status: (typeof chrome !== 'undefined' && chrome.identity) ? 'ok' : 'fail', detail: (typeof chrome !== 'undefined' && chrome.identity) ? 'available' : 'missing — cannot sign in' })
  out.push({ label: 'Extension storage (chrome.storage)', status: (typeof chrome !== 'undefined' && chrome.storage) ? 'ok' : 'fail', detail: (typeof chrome !== 'undefined' && chrome.storage) ? 'available' : 'missing' })
  try {
    const managed = await new Promise(res => { try { chrome.storage.managed.get(null, v => res(v || {})) } catch (_) { res({}) } })
    const n = managed ? Object.keys(managed).length : 0
    out.push({ label: 'Centrally-managed config (Intune/GPO)', status: 'ok', detail: n ? `${n} managed key(s)` : 'none — per-user onboarding config' })
  } catch (_) {}
  // Sign-in token + scopes (silent only — never pops an interactive prompt).
  try {
    const tok = await withWatchdog(acquireGraphToken({ interactive: false }), 8000, 'token').catch(() => null)
    if (tok) { const miss = missingScopes(tok); out.push({ label: 'Sign-in token + scopes', status: miss.length ? 'warn' : 'ok', detail: miss.length ? `missing scope(s): ${miss.join(', ')} — sign in again / admin consent` : 'token valid, all required scopes present' }) }
    else out.push({ label: 'Sign-in token', status: 'warn', detail: 'no silent token — sign in to validate scopes' })
  } catch (_) { out.push({ label: 'Sign-in token', status: 'warn', detail: 'not signed in' }) }
  out.push({ label: 'Browser', status: 'ok', detail: navigator.userAgent })
  lastEnvChecks = out
  return out
}

// My Access tab cache. Short TTL so switching to the tab reflects current state
// (the user expects a switch to refresh) without hammering on rapid toggles.
const MYACCESS_CACHE_MS = 10 * 1000
let myAccessCache = null      // { ts: epochMs, rows: [...] }
let myAccessLoading = false
// When the Activate tab's eligible list was last (re)loaded -- a switch to the
// Activate tab re-fetches if this is older than ACTIVATE_FRESH_MS (same intent
// as the My Access TTL: switching reflects current state, rapid toggles don't hammer).
let lastActivateLoadTs = 0
const ACTIVATE_FRESH_MS = 10 * 1000
let myAccessLoadedOnce = false

// Tick state for the My Access tab's bulk deactivate. Set of groupIds.
let myAccessSelected = new Set()
function updateBulkDeactivateButton() {
  const n = myAccessSelected.size
  if (els.myAccessDeactivateSelected) {
    els.myAccessDeactivateSelected.textContent = `Deactivate selected (${n})`
    els.myAccessDeactivateSelected.disabled = n === 0
  }
}

// ---------- Persisted state ----------
// All three route through `store` (popup-storage.js): token keys -> chrome.storage
// .session (SEC-40, memory only), everything else -> chrome.storage.local.
async function getStored(keys) { return store.get(keys) }
async function setStored(obj)  { return store.set(obj) }
async function clearStored(keys) { return store.remove(keys) }

// ---------- Token self-heal ----------
// Required short-name Graph scopes (the `scp` claim contains short names,
// not the full https://graph.microsoft.com/... URIs). Keep in sync with
// SCOPES above + Deploy-PimActivatorBackend.ps1.
const REQUIRED_GRAPH_SCOPES = [
  'PrivilegedAccess.ReadWrite.AzureADGroup',
  'Group.Read.All',
  'User.Read',
  'RoleManagement.Read.Directory',
  'RoleManagement.ReadWrite.Directory',
  'AdministrativeUnit.Read.All'
]

// decodeJwtPayload: parse an access token, return its payload object (or null).
// base64UrlDecode already returns a UTF-8-decoded string; wrapping the result
// in TextDecoder().decode() throws ("provided value cannot be converted to a
// sequence of bytes") which the try/catch silently swallows, making every
// token look like it has zero scopes -> infinite self-heal loop.
function decodeJwtPayload(token) {
  try {
    const parts = String(token || '').split('.')
    if (parts.length < 2) return null
    return JSON.parse(base64UrlDecode(parts[1]))
  } catch { return null }
}

// getTokenScopes: returns the array of short-name scopes from the JWT `scp` claim.
function getTokenScopes(token) {
  const p = decodeJwtPayload(token)
  if (!p || typeof p.scp !== 'string') return []
  return p.scp.split(/\s+/).filter(Boolean)
}

// missingScopes: returns required scopes not present in the token. Empty = healthy.
function missingScopes(token) {
  const have = new Set(getTokenScopes(token))
  return REQUIRED_GRAPH_SCOPES.filter(s => !have.has(s))
}

// triggerInteractiveReauth: wipe cached tokens + force a fresh interactive
// sign-in. Use this when the existing token is missing scopes (admin re-
// consented new perms), is rejected by Graph (401/403), or when the user
// switched browsers / tenants.
//
// Shows a visible banner explaining what's happening + why -- the popup
// reloads after a short delay so the user has time to read it.
async function triggerInteractiveReauth(reason) {
  console.log('[PIM Activator] triggerInteractiveReauth:', reason)
  // Show a full-popup banner so the user understands why the page is reloading
  // + why they'll be prompted to sign in again.
  const overlay = document.createElement('div')
  overlay.style.cssText = 'position:fixed;inset:0;z-index:9999;background:rgba(13,17,23,0.95);color:#e6edf3;padding:20px 22px;display:flex;flex-direction:column;justify-content:center;align-items:flex-start;font-family:inherit;font-size:13px;line-height:1.5;'
  overlay.innerHTML = `
    <div style="color:#58a6ff;font-weight:600;font-size:14px;margin-bottom:10px;">Your session expired -- signing you in again...</div>
    <div style="color:#e6edf3;margin-bottom:10px;">${escapeHtmlSafe(reason)}</div>
    <div style="color:#7d8590;margin-bottom:6px;">The cached sign-in is no longer valid. This usually happens when:</div>
    <ul style="color:#7d8590;margin:0 0 12px 18px;padding:0;">
      <li>A Conditional Access policy enforces a sign-in/session lifetime (token expired or was revoked)</li>
      <li>Admin re-consented new scopes (e.g. RoleManagement.Read.Directory)</li>
      <li>You switched browser (Edge -> Chrome or vice versa)</li>
    </ul>
    <div style="color:#3fb950;">You've been signed out automatically. The sign-in prompt opens in a moment -- after that, everything works.</div>
  `
  document.body.appendChild(overlay)
  // Wipe Graph + ARM tokens. Setting forceInteractive: true tells the next
  // popup-load to AUTOMATICALLY launch interactiveAuth (consent prompt) instead
  // of leaving the user staring at a Sign in button. Without this flag, user
  // clicks Re-sign in -> overlay -> reload -> Sign in screen -> they have to
  // click Sign in again to actually trigger the OAuth + consent flow. Two
  // clicks = bad UX, especially for an action labelled "Re-sign in".
  await clearStored(['refreshToken', 'accessToken', 'accessTokenExpiry', 'account', 'armAccessToken', 'armAccessTokenExpiry'])
  await setStored({ forceInteractive: true })
  // 2.5s pause so the user can read the banner before the popup reloads.
  await new Promise(r => setTimeout(r, 2500))
  window.location.reload()
}

// Local copy of escapeHtml (defined further down) for use before render() is reachable.
function escapeHtmlSafe(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))
}

// ---------- Diagnostics panel (opt-in, hidden from customers) ----------
// The diagnostics text (lastDiagText) is collected on every load but NEVER shown
// inline -- it appears only when the user clicks the footer "Diagnostics" button.
// refreshDiagnosticsPanel() keeps an OPEN panel's text current as background
// discovery (nested groups) lands; it's a no-op when the panel is closed.
function refreshDiagnosticsPanel() {
  const pre = document.getElementById('pim-diag-pre')
  if (pre) pre.textContent = composeDiagText()
}
function toggleDiagnosticsPanel() {
  const existing = document.getElementById('pim-diag-box')
  if (existing) { existing.remove(); return }   // second click closes it
  const panel  = (typeof els !== 'undefined' && els.activatePanel) || document.getElementById('activate-panel') || document.body
  const listEl = (typeof els !== 'undefined' && els.list) || document.getElementById('list')
  const box = document.createElement('div')
  box.id = 'pim-diag-box'
  box.style.cssText = 'position:relative;margin:4px 0 6px 0;padding:8px 24px 8px 9px;background:#fff8e1;' +
    'border:1px solid #f0c36d;border-radius:6px;font-size:10.5px;line-height:1.5;color:#5c4400;'
  box.innerHTML = '<strong>DIAGNOSTICS — what Graph returned for you:</strong>' +
    ' <button id="pim-diag-check" title="Test connectivity + environment for blockers (network/proxy, clock, scopes, version)" style="background:#fff;border:1px solid #4a8a5f;border-radius:4px;font-size:10px;line-height:1;color:#286b3f;cursor:pointer;padding:2px 7px;margin-left:6px;">Run checks</button>' +
    '<button id="pim-diag-copy" title="Copy all diagnostics to clipboard" style="position:absolute;top:3px;right:24px;' +
    'background:#fff;border:1px solid #d0a93e;border-radius:4px;font-size:10px;line-height:1;color:#8a6d00;cursor:pointer;padding:2px 7px;">Copy</button>' +
    '<button id="pim-diag-x" title="Close" aria-label="Close" style="position:absolute;top:3px;right:5px;' +
    'background:none;border:none;font-size:14px;line-height:1;color:#8a6d00;cursor:pointer;">&times;</button>' +
    '<pre id="pim-diag-pre" style="white-space:pre-wrap;word-break:break-word;margin:4px 0 0 0;font-size:10.5px;">' +
    escapeHtmlSafe(composeDiagText()) + '</pre>'
  if (listEl && listEl.parentNode) listEl.parentNode.insertBefore(box, listEl)
  else panel.insertBefore(box, panel.firstChild)
  const x = document.getElementById('pim-diag-x'); if (x) x.onclick = () => box.remove()
  const cp = document.getElementById('pim-diag-copy')
  if (cp) cp.onclick = async () => {
    const txt = composeDiagText()
    let ok = false
    try { await navigator.clipboard.writeText(txt); ok = true } catch (_) { /* fall through */ }
    if (!ok) {   // fallback for contexts where the async Clipboard API is blocked
      try {
        const ta = document.createElement('textarea')
        ta.value = txt; ta.style.cssText = 'position:fixed;top:0;left:0;opacity:0;'
        document.body.appendChild(ta); ta.focus(); ta.select()
        ok = document.execCommand('copy'); ta.remove()
      } catch (_) { /* give up gracefully */ }
    }
    cp.textContent = ok ? 'Copied!' : 'Press Ctrl+C'
    setTimeout(() => { cp.textContent = 'Copy' }, 1800)
  }
  const chk = document.getElementById('pim-diag-check')
  if (chk) chk.onclick = async () => {
    if (envChecksRunning) return
    envChecksRunning = true; chk.disabled = true; chk.textContent = 'Checking…'
    refreshDiagnosticsPanel()
    try { await runEnvironmentChecks() }
    catch (e) { lastEnvChecks = [{ label: 'Environment checks', status: 'fail', detail: (e && e.message) ? e.message : String(e) }] }
    envChecksRunning = false; chk.disabled = false; chk.textContent = 'Run checks'
    refreshDiagnosticsPanel()
  }
}

// Rebuild the Activate tab (eligible list + active-state badges + folded-out
// nested permission groups) after an activation OR deactivation, so the list
// always reflects current state -- e.g. a deactivated parent's nested permission
// groups disappear, and a freshly-activated role shows as active. Runs loaded()
// in the background; the Activate tab is current by the time the user switches
// to it. Best-effort -- a failure just leaves the prior list until next refresh.
async function reloadActivateTab(token, opts = {}) {
  // When confirmGroupIds is supplied, POLL Graph until the backend reflects the
  // change (group PRESENT in my active set after activation / ABSENT after
  // deactivation) before the final reload. PIM activation/deactivation is not
  // instant -- a single fixed delay races propagation, so the row would show the
  // stale state (e.g. activated role still listed as activatable). Polls with
  // backoff up to maxMs, then reloads regardless so the UI never gets stuck.
  const targets = new Set((opts.confirmGroupIds || []).filter(Boolean))
  if (targets.size) {
    const expectActive = !!opts.expectActive
    const deadline = opts.maxMs || 45000
    const startedAt = Date.now()
    let delay = 1500
    while ((Date.now() - startedAt) < deadline) {
      await new Promise(r => setTimeout(r, delay))
      delay = Math.min(delay + 1000, 5000)
      try {
        const fr = await acquireGraphToken({ interactive: false }).catch(() => null)
        const tk = fr?.accessToken
        if (!tk) continue
        const active = await listActiveGroupAssignmentsForMe(tk).catch(() => [])
        const activeSet = new Set(active.map(a => a.groupId))
        const satisfied = [...targets].every(g => expectActive ? activeSet.has(g) : !activeSet.has(g))
        if (satisfied) { await loaded(tk); return }
      } catch (_) { /* transient -- keep polling */ }
    }
  }
  // In-place reload via loaded() -- NOT window.location.reload(). v1.6.45 used a
  // full page reload, which WIPED the post-activation nested fold-out: after the
  // reload the background nested discovery re-ran on a fresh boot and came back
  // 403/empty, so the folded-out permission groups vanished ("worked 30 min
  // ago"). loaded() rebuilds in place and preserves the working discovery path.
  // (The "stale rows" that prompted the full reload were actually a permanent
  // admin-assigned membership rendering correctly, not a reload bug.) v1.6.47.
  try {
    let tk = token
    if (!tk) { const fr = await acquireGraphToken({ interactive: false }).catch(() => null); tk = fr?.accessToken }
    if (tk) await loaded(tk)
  } catch (e) { console.warn('[PIM Activator] Activate reload failed:', e?.message || e) }
}

// After activating a role group, Entra takes ~1-2 min to propagate the
// transitive eligibilities it unlocks. Those land in the user's OWN effective
// eligibility list (listEligibleForMe -> filterByCurrentUser, never 403 -- the
// group-schedule query does 403, but we don't need it). Poll that list every
// ~7s and live-update the UI as new groups arrive, with a readiness status, so
// the user KNOWS when it's ready instead of guessing / manually refreshing.
// Stops when the count holds steady across 2 polls (settled) or after maxMs.
// v1.6.47 (operator ask: "poll every 5-10s to see when groups are ready").
// Prominent "activating" box shown while we wait for Entra propagation. Inserted
// ABOVE the group list as a sibling, so loaded()/render() rebuilding #list does
// not remove it. text='' removes it; done=true => green "ready" style (no bar).
function setActivatingBanner(text, done, pct) {
  let box = document.getElementById('pim-activating-box')
  if (!text) { if (box) box.remove(); return }
  if (!box) {
    box = document.createElement('div')
    box.id = 'pim-activating-box'
    if (els.list && els.list.parentNode) els.list.parentNode.insertBefore(box, els.list)
    else document.body.insertBefore(box, document.body.firstChild)
  }
  box.style.cssText = 'margin:6px 12px;padding:8px 10px;border-radius:6px;font-size:11.5px;line-height:1.45;' +
    (done ? 'background:#dafbe1;border:1px solid #1a7f37;color:#1a7f37;' : 'background:#fff8e1;border:1px solid #f0c36d;color:#5c4400;')
  // Bar: determinate fill when a target % is known (X of N from last known
  // activation) -> a real progress bar; indeterminate stripe when no target yet.
  let bar = ''
  if (!done) {
    if (typeof pct === 'number' && isFinite(pct)) {
      const p = Math.max(0, Math.min(100, Math.round(pct)))
      bar = `<div class="progress-track"><div class="progress-fill" style="width:${p}%;"></div></div>`
    } else {
      bar = '<div class="progress-track"><div class="progress-fill indeterminate"></div></div>'
    }
  }
  box.innerHTML = '<div style="font-weight:600;' + (done ? '' : 'margin-bottom:5px;') + '">' +
    (done ? '&#10003; ' : '&#9203; ') + escapeHtmlSafe(text) + '</div>' + bar
}

// Learned-target memory: remember the SETTLED eligible-group count keyed by the
// SET of currently-active groups (e.g. active {ITSUPPORT} -> 50, active {} -> 2).
// Counts only -- no tokens/secrets -- so it changes nothing about security. Used
// to turn "the list stopped changing" (guess) into "you have X of your usual N"
// (a real match) from the 2nd time onward.
async function getPropMemory() {
  try { const s = await getStored(['propCountByActiveSet']); return (s && s.propCountByActiveSet) || {} } catch (_) { return {} }
}
async function setPropMemoryEntry(key, count) {
  try { const m = await getPropMemory(); m[key] = count; await setStored({ propCountByActiveSet: m }) } catch (_) {}
}
// Typical propagation DURATION (ms) per active-set -- learned like the count, used
// to creep the progress bar smoothly (Entra releases the groups atomically, so a
// count-based bar would jump 0->100%; a time-based bar moves every poll).
async function getPropDuration() {
  try { const s = await getStored(['propDurationByActiveSet']); return (s && s.propDurationByActiveSet) || {} } catch (_) { return {} }
}
async function setPropDurationEntry(key, ms) {
  try { const m = await getPropDuration(); m[key] = ms; await setStored({ propDurationByActiveSet: m }) } catch (_) {}
}

// Inline propagation status shown ON the in-scope group row(s) (the activated/
// deactivated group), instead of a top banner. Set by watchPropagation; rendered
// by renderActivateRow for any row whose groupId is in .ids. v1.6.55.
let propRowStatus = null   // { ids:Set<groupId>, text, pct:number|null, done:bool }
let propWatchActive = false // true while a watchPropagation loop is running (guards double-resume)
// Resume an in-flight propagation watch after a popup close/reopen: the watcher
// persists {mode, scopeIds, startedAt} to chrome.storage.local; on load we restart
// it with the ORIGINAL startedAt so the bar/elapsed continue. Cleared on settle.
async function maybeResumePropWatch() {
  try {
    if (propWatchActive) return
    const s = await getStored(['activePropWatch'])
    const w = s && s.activePropWatch
    if (!w || !Array.isArray(w.scopeIds) || !w.scopeIds.length || !w.startedAt) { logDiag('Resume: no in-flight watch to resume'); return }
    const ageS = Math.round((Date.now() - w.startedAt) / 1000)
    if (ageS >= 480) { logDiag(`Resume: persisted watch too old (${ageS}s) — clearing`); try { await clearStored(['activePropWatch']) } catch (_) {} ; return }
    logDiag(`Resume: continuing ${w.mode} watch (${ageS}s elapsed) for [${w.scopeIds.join(',')}]`)
    // Show an indicator IMMEDIATELY (the first watch poll is ~10s away).
    setPropRowStatus(w.scopeIds, 'Resuming — re-checking propagation after reopen…', null, false)
    watchPropagation(w.mode || 'activate', w.scopeIds, w.startedAt)
  } catch (e) { try { logDiag('Resume error: ' + ((e && e.message) || e)) } catch (_) {} }
}
// A little levity during the ACTIVATION wait (operator's idea). Shown ONLY while an
// activation is propagating; never on deactivate. Pure cosmetic — picks one line per run.
// Emojis render larger than the body text so they're actually visible (operator
// feedback: too small at the 13px box size). Static, hard-coded HTML — no injection.
const _fe = s => `<span style="font-size:1.6em;font-style:normal;vertical-align:-.12em;letter-spacing:1px">${s}</span>`
const FUN_LINES = [
  `Dear Microsoft ${_fe('💌')} — the concept of Just-in-Time, Just-Enough permissions is taking a little longer than… Just-in-Time ${_fe('😅⏳')}`,
  `PIM Activator is on it ${_fe('🦸')} — least privilege at most leisurely speed ${_fe('🐢☕')}`,
  `Just-in-Time is more of a vibe than a promise right now ${_fe('😎⏳')} Grab a coffee!`,
  `Granting Just-Enough access… Just-Eventually ${_fe('✨🙃')} Entra's thinking really hard.`,
  `Your permissions are propagating at the speed of enterprise ${_fe('🏢🐌💨')} Almost there!`,
  `Somewhere a token is being minted by hand, one bit at a time ${_fe('🪙⌨️')}`,
  `Counting to "just-in-time" in binary: 0, 1, 10, 11… nearly there ${_fe('🔢⏳')}`,
  `Your access is in the queue, right behind everyone else's access ${_fe('🎟️😅')}`,
  `PIM: with great privilege comes great expiry timers ${_fe('⏲️🦸')}`,
  `Brewing your permissions ${_fe('☕')} — fresh, scoped, and definitely not over-permissioned`,
  `Entra is shuffling electrons into the right groups ${_fe('🔀⚡')} Hang tight!`,
  `The privilege fairy is checking your justification twice ${_fe('🧚📝')}`,
  `Zero Trust says hi ${_fe('👋')} — it'll trust you in just a moment, conditionally ${_fe('🔐')}`,
]
// Wait 10s before the fun-box first appears (operator: don't distract immediately --
// only entertain once a wait is actually happening), THEN show a RANDOM line every 5s
// (no immediate repeat). Hide cancels both the start-delay and the rotation.
const FUN_START_DELAY_MS = 10000
const FUN_ROTATE_MS = 8000
let _funIdx = 0
let _funTimer = null
let _funDelay = null
function setFunBox(show) {
  const fb = document.getElementById('funBox')
  if (!fb) return
  if (show) {
    if (_funTimer || _funDelay) return                     // already pending or rotating
    _funDelay = setTimeout(() => {
      _funDelay = null
      _funIdx = Math.floor(Math.random() * FUN_LINES.length)  // random start, then cycle
      fb.innerHTML = FUN_LINES[_funIdx]
      fb.hidden = false
      _funTimer = setInterval(() => {
        let n = _funIdx
        if (FUN_LINES.length > 1) { while (n === _funIdx) n = Math.floor(Math.random() * FUN_LINES.length) }
        _funIdx = n   // random next, never an immediate repeat
        fb.innerHTML = FUN_LINES[_funIdx]
      }, FUN_ROTATE_MS)
    }, FUN_START_DELAY_MS)
  } else {
    fb.hidden = true
    if (_funDelay) { clearTimeout(_funDelay); _funDelay = null }
    if (_funTimer) { clearInterval(_funTimer); _funTimer = null }
  }
}

function setPropRowStatus(scopeIds, text, pct, done) {
  if (!scopeIds || !scopeIds.length || !text) propRowStatus = null
  else propRowStatus = { ids: new Set(scopeIds.filter(Boolean)), text, pct: (typeof pct === 'number' ? pct : null), done: !!done }
  // Two surfaces (NOT the top banner -- it duplicated the row on the Activate tab):
  //  (1) the inline group row (Activate tab, the "group in scope"), via render();
  //  (2) the My Access status line (where the user is during a deactivate).
  try { setActivatingBanner('') } catch (_) {}   // ensure no leftover top banner box
  try { if (els.myAccessStatus) { els.myAccessStatus.textContent = propRowStatus ? text : ''; els.myAccessStatus.classList.remove('err') } } catch (_) {}
  try { render() } catch (_) {}
}

let propagationWatchToken = 0
async function watchPropagation(mode = 'activate', scopeIds = [], resumeStartedAt = null) {
  const myRun = ++propagationWatchToken   // newest change wins; older loops exit
  propWatchActive = true
  setFunBox(mode === 'activate')   // cheeky "Dear Microsoft…" box — activations only
  // Persist so the watch survives a popup close/reopen (maybeResumePropWatch
  // restarts it with the ORIGINAL startedAt). Cleared on settle/end.
  try { await setStored({ activePropWatch: { mode, scopeIds, startedAt: resumeStartedAt || Date.now() } }) } catch (_) {}
  // DESIGN RULE (operator 2026-06-25): completion is NEVER a hardcoded timer. The watch POLLS
  // every 10s and decides only from what each poll OBSERVES. PIM-for-Groups propagation can sit
  // flat for 1-8 min then JUMP to the full set in one cycle (observed: count held at 3 for ~90s
  // then jumped to 50). So: keep polling while the count is unchanged (wait for the jump), and
  // only settle AFTER the count has CHANGED and then been IDENTICAL across STABLE_POLLS
  // consecutive polls. Never settle on a flat count, never finish on a fixed elapsed time.
  // Works both ways: count climbs on activate, falls on deactivate.
  // POLL every intervalMs (10s) and decide purely from what each poll OBSERVES — no hardcoded
  // settle timer. Completion uses STABLE_POLLS: the count must be IDENTICAL across that many
  // consecutive 10s polls AFTER it has moved (= the jump has fully landed). maxMs is only a
  // safety backstop so a never-ending propagation can't loop forever.
  const STABLE_POLLS = 2   // count must be identical across this many consecutive 10s polls (after a move) to settle
  // 🔴 THE BACKSTOP WAS SHORTER THAN THE THING IT WAS BACKING OFF. maxMs was 480000 -- EXACTLY 8
  // minutes -- and the operator measured Microsoft's backend taking 8-10 minutes to grant the roles
  // behind a group. So on a normal slow activation the watch gave up while the user was still
  // waiting: the progress row cleared, the fun box closed, and the popup went quiet at precisely
  // the moment it had something useful to say. Reported with a screenshot 2026-09-12:
  // "it stays here for long ... i expected some % timer counting when it is released".
  // 🔑 20 minutes is a BACKSTOP, not an estimate -- the watch still settles the instant the poll
  // OBSERVES the roles land (usually well under 4), and the design rule above is unchanged:
  // completion is never a hardcoded timer. This only stops us abandoning a propagation that is
  // still legitimately in flight.
  const maxMs = 1200000, intervalMs = 10000, startedAt = resumeStartedAt || Date.now()
  // Default the propagation estimate to 4 min so the bar creeps from the FIRST run
  // (cap 95% while waiting, jump to 100% once done); replaced by the learned
  // per-active-set duration on subsequent runs.
  let prev = null, start = null, target = null, activeKey = null, changed = false, stablePolls = 0, learnedDur = 240000
  // Per-scope DIRECT-vs-INDIRECT classification (operator 2026-06-26). Computed ONCE on the first
  // poll that has a token: a DIRECT role group settles on the count fan-out; an INDIRECT leaf group
  // settles on its role landing (it never grows the count). { gid: { indirect, entraRoleIds } }.
  let classified = null
  const mem = await getPropMemory()
  const durMem = await getPropDuration()
  // ARM token (best-effort, non-interactive, cached ~1h) so the signal can include DIRECT Azure
  // RBAC activations (PIM v1 "Azure role to the admin"). Null when Azure isn't consented — the
  // group counts still cover v2 Azure-via-groups. Acquired once; reused across polls.
  let armTk = null
  try { armTk = await getArmToken() } catch (_) { /* ARM optional */ }
  const banner = (t, done, pct) => { if (myRun === propagationWatchToken) setPropRowStatus(scopeIds, t, pct, done) }
  while ((Date.now() - startedAt) < maxMs && myRun === propagationWatchToken) {
    await new Promise(r => setTimeout(r, intervalMs))
    if (myRun !== propagationWatchToken) return       // superseded by a newer change
    const secs = Math.round((Date.now() - startedAt) / 1000)
    let tk = null
    try { const fr = await acquireGraphToken({ interactive: false }).catch(() => null); tk = fr?.accessToken } catch (_) {}
    if (!tk) continue
    // Classify the watched scope(s) ONCE now we have a token (operator 2026-06-26): DIRECT role
    // group (nests child PIM groups -> fans out -> count-settle) vs INDIRECT leaf group (no
    // fan-out -> completes on its role landing). See classifyWatchedGroup.
    if (classified === null) {
      classified = {}
      if (Array.isArray(scopeIds) && scopeIds.length) {
        for (const gid of scopeIds) {
          try { classified[gid] = await classifyWatchedGroup(tk, gid) } catch (_) { classified[gid] = { nesting: true, entraRoleIds: [] } }
        }
        try { logDiag(`Propagation classify (${mode}): ` + scopeIds.map(g => { const c = classified[g] || {}; return `${String(g).slice(0,8)}=${c.nesting ? 'nesting' : 'leaf'}[${((c.entraRoleIds||[]).length)} entra]` }).join(', ')) } catch (_) {}
      }
    }
    let count = null, activeIds = null
    // COMBINED permissions signal — PIM v2 group nesting (operator 2026-06-25).
    // Activating the DIRECT role group fans out via nesting to
    // INDIRECT groups that grant permissions across MANY planes — Entra (role-assignable group -> Entra role),
    // Azure RBAC (SQL VM / Cosmos), and workloads (AzDevOps, Power BI). Every indirect target is itself a GROUP,
    // so the group counts below capture them ALL regardless of plane. Watching ONLY eligible PIM groups misses
    // role-granting activations (eligible stays flat). Track the TOTAL of:
    //   - eligible PIM groups        -> v2 nesting: climbs as you become eligible for the nested (indirect) PIM groups
    //   - active group assignments   -> the direct role group + any group you activate (v1 "role to a group")
    //   - active direct Entra roles  -> v1 "Entra role to the admin"
    //   - active direct Azure RBAC   -> v1 "Azure role to the admin" (when an ARM token is available)
    // Covers ALL PIM v1 + v2 scenarios (workloads like AzDevOps / Power BI arrive via PIM-for-Groups, i.e. groups,
    // so they're in the group counts). Entra releases the set in ~one cycle, so this total JUMPS once; we settle on
    // it (poll-driven, no timer).
    let eligN = null, actGN = null, actEN = null, actAzN = null
    try { const e = await listEligibleForMe(tk).catch(() => null); if (e) eligN = e.length } catch (_) {}
    try { const a = await listActiveGroupAssignmentsForMe(tk).catch(() => null); if (a) { actGN = a.length; activeIds = a.map(x => x.groupId).filter(Boolean).sort() } } catch (_) {}
    try { const r = await listActiveDirectEntraRolesForMe(tk).catch(() => null); if (r) actEN = r.length } catch (_) {}
    try { if (armTk) { const z = await listActiveDirectAzureRbacForMe(armTk).catch(() => null); if (z) actAzN = z.length } } catch (_) {}
    if (eligN == null && actGN == null && actEN == null && actAzN == null) continue
    count = (eligN || 0) + (actGN || 0) + (actEN || 0) + (actAzN || 0)
    if (activeIds) { activeKey = activeIds.join(','); if (mem[activeKey] != null) target = mem[activeKey]; if (durMem[activeKey] != null) learnedDur = durMem[activeKey] }   // learned target + duration for this active-set
    // Drop a stale cached target the moment the live count clearly overshoots it.
    if (target != null && ((mode === 'activate' && count > target) || (mode === 'deactivate' && count < target))) target = null
    // Track count movement + WHEN it last moved (for settle detection). The count is the
    // user's eligible/active group set: it CLIMBS on activate and FALLS on deactivate as the
    // 40+ transitive (nested) groups/permissions propagate over MINUTES.
    if (prev === null) { prev = count; start = count }
    if (count !== prev) {
      logDiag(`Propagation: ${mode} groups ${prev} -> ${count} (${secs}s)`)
      prev = count; changed = true; stablePolls = 0
      // Reload on each change so the folded-out groups appear/disappear AS they propagate
      // (the operator's "it never reloads the folded-out groups" complaint).
      try { await loaded(tk) } catch (_) {}
    } else {
      stablePolls++   // this 10s poll saw the SAME count as the last — one more stable poll
    }

    const countLabel = (mode === 'deactivate') ? 'Deactivated Groups' : 'Activated Groups'
    const workMsg    = (mode === 'deactivate') ? 'removing the permissions' : 'assigning the nested group permissions'
    const everyS     = Math.round(intervalMs / 1000)
    let frac = '0'
    if (start != null) {
      const soFar = Math.max(0, (mode === 'deactivate') ? (start - count) : (count - start))
      frac = (target != null && target !== start) ? `${Math.min(soFar, Math.abs(target - start))}/${Math.abs(target - start)}` : `${soFar}`
    }

    // COMPLETION (operator 2026-06-25). The nested groups/roles normally arrive in ONE cycle:
    // the COMBINED count (eligible groups + active group assignments + active Entra roles) stays
    // flat for 1–8 min while Entra works, then JUMPS to the full set (climbs on activate / falls
    // on deactivate). So: keep polling while the count is unchanged ("poll until released"); once
    // it HAS moved, confirm it holds for a short window before declaring done (guards against
    // finishing on a partial mid-jump read). Two extra gates: the directly-activated group(s)
    // must be in their final state (active on activate / gone on deactivate), and a learned
    // target lets a repeat finish the instant the count reaches the known full size.
    // PER-SCOPE completion (operator 2026-06-26). Each watched scope completes by ITS OWN rule, so a
    // mixed batch can never let one scope prematurely settle another:
    //   ACTIVATE:
    //     - a detectable Entra role   -> wait until it is actually ASSIGNED to the user (transitive)
    //     - else if the group NESTS   -> it fans out; use the locked COUNT-settle (climb + settle)
    //     - else (true leaf, no role) -> release as soon as the user is a member
    //   DEACTIVATE (must be FAST — operator 2026-06-26 "deactivation is slow / should not take this
    //   long"): do NOT wait for the directory to clear the role. Entra role REMOVAL propagates slowly
    //   (minutes), but once the user's MEMBERSHIP is dropped the access is already being torn down, so
    //   release immediately. Nesting groups still use the falling COUNT-settle so a fan-out's children
    //   are confirmed gone; a leaf releases the instant membership is gone.
    const activeSet = new Set(activeIds || [])
    // Settled = the count MOVED and has since been identical across STABLE_POLLS consecutive 10s
    // polls (poll-driven, not a hardcoded duration). The DIRECT / fan-out role-group path.
    const settledAfterChange = changed && stablePolls >= STABLE_POLLS
    const reachedTarget = (target != null) && (mode === 'deactivate' ? count <= target : count >= target)

    // Entra "is it assigned to me yet" set — fetched lazily, ACTIVATE-only (deactivation never waits
    // on role removal), and only when a scope actually has an Entra role to verify.
    let myEntraSet = undefined
    const needEntra = (mode !== 'deactivate') && Array.isArray(scopeIds) &&
      scopeIds.some(g => (classified[g]?.entraRoleIds?.length))
    if (needEntra) { try { myEntraSet = await listMyActiveEntraRoleDefIdsTransitive(tk) } catch (_) { myEntraSet = null } }
    const scopeDone = (gid) => {
      const c = classified[gid] || { nesting: true, entraRoleIds: [] }
      const ids = c.entraRoleIds || []
      const member = activeSet.has(gid)
      if (mode === 'deactivate') {
        if (member) return false                          // still a member -> not gone yet
        if (c.nesting) return settledAfterChange || reachedTarget   // fan-out: confirm children fell + settled
        return true                                       // leaf: membership gone is enough (role clears in bg)
      }
      if (!member) return false                           // ACTIVATE: must be an active member first
      // NESTING role group (incl. azure-via-nesting like an AzRes group) -> the locked COUNT-settle.
      // Checked BEFORE the Entra path: a nesting group's detected Entra roles can land slowly (or be
      // incidental to an Azure grant), so gating on them hangs (operator 2026-06-26: azure activation
      // "still running after 120s"). The count moves fast and IS the fan-out signal.
      if (c.nesting) return settledAfterChange || reachedTarget
      // TRUE LEAF that grants an Entra role (e.g. securityadmin) -> verify it actually landed.
      if (ids.length) return (myEntraSet == null) ? true : ids.every(id => myEntraSet.has(id))
      return true                                         // leaf, no detectable role -> release on membership
    }
    const allScopesDone = (Array.isArray(scopeIds) && scopeIds.length)
      ? scopeIds.every(scopeDone)
      : (settledAfterChange || reachedTarget)

    let pct = allScopesDone ? 100
            : ((learnedDur && learnedDur > 0) ? Math.min(95, Math.round(100 * (Date.now() - startedAt) / learnedDur)) : null)
    if (allScopesDone) {
      if (activeKey != null) { await setPropMemoryEntry(activeKey, count); if (changed) await setPropDurationEntry(activeKey, Math.max(1000, Date.now() - startedAt)) }
      try { await clearStored(['activePropWatch']) } catch (_) {}   // done -> nothing to resume
      propWatchActive = false
      setFunBox(false)
      logDiag(`Propagation SETTLED (${mode}) at ${count} for [${activeKey}] (${secs}s) — done=${allScopesDone} changed=${changed} target=${target}`)
      banner(`✓ ${countLabel}: ${frac} — all permissions ${mode === 'deactivate' ? 'removed' : 'assigned'} (${secs}s).`, true, 100)
      try { await loaded(tk) } catch (_) {}
      setTimeout(() => { if (myRun === propagationWatchToken) setPropRowStatus(null) }, 12000)
      return
    }
    // 🔑 SAY THAT A LONG WAIT IS NORMAL, BECAUSE IT IS. Microsoft's backend routinely takes several
    // minutes to grant the roles behind a group, and the operator measured 8-10. Without saying so,
    // a bar creeping past the learned estimate reads as "stuck" and the user starts clicking things
    // -- which is what the % was added to prevent. Past ~4 min, name the cause.
    const pctTxt = (pct != null) ? `${pct}% — ` : ''
    const slowNote = (secs >= 240)
      ? ` Microsoft's backend can take 8-10 min to release these; this keeps watching and will say when they land.`
      : ''
    banner(`${countLabel}: ${frac} ⏳ Auto-refreshing every ${everyS}s [${pctTxt}${secs}s] - Entra PIM is working on ${workMsg}.${slowNote}`, false, pct)
  }
  if (myRun === propagationWatchToken) {
    logDiag(`Propagation watch ended after ${Math.round((Date.now() - startedAt) / 1000)}s at ${prev == null ? '?' : prev} group(s)`)
    try { await clearStored(['activePropWatch']) } catch (_) {}
    propWatchActive = false
    setFunBox(false)
    try { const fr = await acquireGraphToken({ interactive: false }).catch(() => null); if (fr?.accessToken) await loaded(fr.accessToken) } catch (_) {}
    if (activeKey != null && prev != null) await setPropMemoryEntry(activeKey, prev)
    // 🪤 GIVING UP IS NOT THE SAME AS FINISHING, and the old message read like finishing:
    // "Auto-refresh stopped ... Click refresh to re-check" says nothing about whether the roles
    // ever landed. If we reach the backstop the honest statement is that the permissions were NOT
    // observed to arrive -- so say that, and leave the row showing it rather than wiping it after
    // 12 seconds as the success path does.
    banner(`⚠ Still not propagated after ${Math.round(maxMs / 60000)} min — the permissions have NOT been seen to land yet. ` +
           `Microsoft's backend is still working; reopen the popup or click refresh to resume watching.`, true)
    // Deliberately NO auto-clear here: the success path clears after 12s because the news is good
    // and short-lived. An unfinished propagation is exactly the state the user must still see.
  }
}

// ---------- PKCE helpers ----------
function base64UrlEncode(bytes) {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function base64UrlDecode(str) {
  // Pad to multiple of 4, swap URL-safe chars back.
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4))
  const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/')
  const bin = atob(b64)
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
  return new TextDecoder().decode(bytes)
}

function randomUrlSafe(byteLen) {
  const bytes = new Uint8Array(byteLen)
  crypto.getRandomValues(bytes)
  return base64UrlEncode(bytes)
}

function newGuid() {
  // RFC 4122 v4 from crypto.getRandomValues.
  const b = new Uint8Array(16)
  crypto.getRandomValues(b)
  b[6] = (b[6] & 0x0f) | 0x40
  b[8] = (b[8] & 0x3f) | 0x80
  const hex = [...b].map(x => x.toString(16).padStart(2, '0')).join('')
  return `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20,32)}`
}

async function sha256(text) {
  const enc = new TextEncoder().encode(text)
  const buf = await crypto.subtle.digest('SHA-256', enc)
  return new Uint8Array(buf)
}

async function pkcePair() {
  // 43-128 char URL-safe verifier; 64 bytes -> 86 base64url chars (within spec).
  const verifier = randomUrlSafe(64)
  const challenge = base64UrlEncode(await sha256(verifier))
  return { verifier, challenge }
}

function decodeIdToken(idToken) {
  // Header.Payload.Signature -- we only need the payload, and we trust it
  // because Entra issued it directly via our PKCE handshake (not user-supplied).
  const parts = String(idToken || '').split('.')
  if (parts.length < 2) return {}
  try { return JSON.parse(base64UrlDecode(parts[1])) } catch { return {} }
}

function buildAccount(claims) {
  return {
    username:       claims.preferred_username || claims.upn || claims.email || claims.sub || '',
    localAccountId: claims.oid || claims.sub || '',
    tenantId:       claims.tid || cfg.tenantId
  }
}

// ---------- Auth core ----------
async function exchangeToken(form) {
  // form is a URLSearchParams or plain object of token-endpoint parameters.
  const body = form instanceof URLSearchParams ? form : new URLSearchParams(form)
  const r = await fetchWithTimeout(TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
    body: body.toString()
  })
  const text = await r.text()
  let json = null
  try { json = text ? JSON.parse(text) : null } catch {}
  if (!r.ok) {
    const msg = json?.error_description || json?.error || text || r.statusText
    const err = new Error(`token endpoint -> ${r.status}: ${msg}`)
    err.status = r.status
    err.body = json
    err.code = json?.error
    throw err
  }
  return json
}

async function persistTokens(tok) {
  const claims = decodeIdToken(tok.id_token)
  const account = buildAccount(claims)
  // Entra's `expires_in` is seconds; refresh ~60s before to absorb clock skew.
  const expiry = Date.now() + (Number(tok.expires_in || 3600) - 60) * 1000
  await setStored({
    refreshToken:       tok.refresh_token || null,
    accessToken:        tok.access_token,
    accessTokenExpiry:  expiry,
    account
  })
  // v1.6.0+ catalog: also stash into per-customer token cache keyed by
  // active tenantId, so switching back to this customer later (via the
  // header switcher) restores tokens without re-running launchWebAuthFlow.
  if (cfg.activeTenantId) {
    const stored = await getStored(['tenantTokens'])
    const cache = (stored.tenantTokens && typeof stored.tenantTokens === 'object') ? stored.tenantTokens : {}
    cache[cfg.activeTenantId] = {
      refreshToken:      tok.refresh_token || null,
      accessToken:       tok.access_token,
      accessTokenExpiry: expiry,
      account
    }
    await setStored({ tenantTokens: cache })
  }
  return { accessToken: tok.access_token, account }
}

async function tryRefresh() {
  const stored = await getStored(['refreshToken', 'accessToken', 'accessTokenExpiry', 'account'])
  if (stored.accessToken && stored.accessTokenExpiry && Date.now() < stored.accessTokenExpiry) {
    return { accessToken: stored.accessToken, account: stored.account || null }
  }
  if (!stored.refreshToken) return null
  try {
    const tok = await exchangeToken({
      client_id:     cfg.clientId,
      grant_type:    'refresh_token',
      refresh_token: stored.refreshToken,
      scope:         SCOPES.join(' '),
      redirect_uri:  REDIRECT_URI
    })
    return await persistTokens(tok)
  } catch (e) {
    // invalid_grant / interaction_required / consent_required -> drop cache, force interactive.
    await clearStored(['refreshToken', 'accessToken', 'accessTokenExpiry'])
    return null
  }
}

async function interactiveAuth(scopes) {
  const { verifier, challenge } = await pkcePair()
  const state = newGuid()
  const nonce = newGuid()

  const params = new URLSearchParams({
    client_id:             cfg.clientId,
    response_type:         'code',
    response_mode:         'query',
    redirect_uri:          REDIRECT_URI,
    scope:                 scopes.join(' '),
    code_challenge:        challenge,
    code_challenge_method: 'S256',
    state,
    nonce,
    prompt:                'select_account'
  })

  const redirected = await new Promise((resolve, reject) => {
    chrome.identity.launchWebAuthFlow(
      { url: `${AUTH_URL}?${params.toString()}`, interactive: true },
      (resp) => {
        if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message))
        if (!resp) return reject(new Error('Sign-in cancelled.'))
        resolve(resp)
      }
    )
  })

  // launchWebAuthFlow returns the full redirect URL (or Entra error appended as query).
  const parsed = new URL(redirected)
  const err = parsed.searchParams.get('error')
  if (err) {
    throw new Error(`${err}: ${parsed.searchParams.get('error_description') || 'sign-in failed'}`)
  }
  const code         = parsed.searchParams.get('code')
  const returnedState = parsed.searchParams.get('state')
  if (!code) throw new Error('No authorization code returned from Entra.')
  if (returnedState !== state) throw new Error('OAuth state mismatch -- possible CSRF, aborting.')

  const tok = await exchangeToken({
    client_id:     cfg.clientId,
    grant_type:    'authorization_code',
    code,
    redirect_uri:  REDIRECT_URI,
    code_verifier: verifier,
    scope:         scopes.join(' ')
  })
  return await persistTokens(tok)
}

// Public auth entry point.
//   { interactive: false } -> silent only; returns null if no valid token.
//   { interactive: true  } -> silent first, then launch interactive flow.
async function acquireGraphToken({ interactive = false, scopes = SCOPES } = {}) {
  const silent = await tryRefresh()
  if (silent) return silent
  if (!interactive) return null
  return await interactiveAuth(scopes)
}

async function signOut() {
  // Clear the legacy single-tenant token keys + the ARM token bundle.
  await clearStored(['refreshToken', 'accessToken', 'accessTokenExpiry',
                     'armAccessToken', 'armAccessTokenExpiry', 'account'])
  // v1.6.x: per-tenant token cache (tenantTokens[<tid>]) survives in
  // chrome.storage.session (SEC-40; was local) so switching tenants from the header dropdown is
  // sub-second. On sign-out we MUST also evict the active tenant's entry
  // from that cache -- otherwise loadConfig on next popup load restores
  // its tokens into the legacy keys and the user is silently signed back
  // in despite clicking "Sign out". Bug shipped pre-v1.6.14.
  if (cfg && cfg.activeTenantId) {
    const stored = await getStored(['tenantTokens'])
    const cache = (stored.tenantTokens && typeof stored.tenantTokens === 'object') ? stored.tenantTokens : {}
    if (cache[cfg.activeTenantId]) {
      delete cache[cfg.activeTenantId]
      await setStored({ tenantTokens: cache })
    }
  }
  // Open Microsoft's logout page in a new tab so the Edge-side session
  // cookies are killed too (otherwise the next sign-in is silent because
  // the browser still has a valid ESTSAUTH cookie for this account).
  // Use window.open (no extra permission needed; chrome.tabs would require
  // declaring the "tabs" permission in manifest, scary on install).
  try {
    window.open('https://login.microsoftonline.com/common/oauth2/v2.0/logout', '_blank')
  } catch (e) { /* ignore -- local clear above is enough to force re-auth */ }
  currentAccount = null
  window.location.reload()
}

// ---------- Graph ----------
// Throttling (2026-09-30): the latest "Graph is throttling" wait, so a long-running action can show it (onGraphThrottle).
let onGraphThrottle = null
async function graph(token, method, url, body) {
  let r = null
  for (let attempt = 1; ; attempt++) {
    r = await fetchWithTimeout(`https://graph.microsoft.com/beta${url}`, {
      method,
      cache: 'no-store',   // never serve a stale cached GET -- the propagation poll must see live counts (else the bar sticks at 95% / count never updates)
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json; charset=utf-8'
      },
      body: body ? JSON.stringify(body) : undefined
    })
    // 429 (any method) / 503-504 (GET): wait what Graph asks (Retry-After) or back off, then repeat -- see graphRetryDelayMs
    const wait = r.ok ? null : graphRetryDelayMs(r.status, method, r.headers && r.headers.get ? r.headers.get('Retry-After') : null, attempt)
    if (wait == null) break
    console.warn(`[PIM Activator] Graph ${r.status} on ${method} ${url} -- retry ${attempt}/${GRAPH_RETRY_MAX} in ${Math.round(wait / 1000)} s`)
    try { if (typeof onGraphThrottle === 'function') onGraphThrottle(Math.round(wait / 1000), attempt) } catch (_) {}
    await new Promise(res => setTimeout(res, wait))
  }
  const text = await r.text()
  let json = null
  try { json = text ? JSON.parse(text) : null } catch {}
  if (!r.ok) {
    let msg = json?.error?.message || text || r.statusText
    if (r.status === 429) msg += ` -- Microsoft Graph is still throttling your account after ${GRAPH_RETRY_MAX} retries (about 1 minute); wait a minute and try again`
    const err = new Error(`${method} ${url} -> ${r.status}: ${msg}`)
    err.status = r.status
    err.body = json
    // Self-heal: 401 InvalidAuthenticationToken / 403 with the
    // "AccessDenied" code on a delegated scope path usually means the
    // token is stale (admin re-consented after sign-in, or token signed
    // before scope was added). Force a reauth — the new token will pick
    // up the latest consented scope set.
    const errCode = json?.error?.code || ''
    const looksStale = r.status === 401 ||
        (r.status === 403 && /Authorization_RequestDenied|InvalidAuthenticationToken|TokenNotFound|MissingClaim|InsufficientScopes?/i.test(errCode + ' ' + msg))
    if (looksStale) {
      err.stale = true
    }
    throw err
  }
  return json
}

async function listEligibleForMe(token) {
  // Single call: returns ALL eligible PIM-for-Groups instances for the signed-in user.
  // No per-group iteration needed for the self case.
  const url = "/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances/filterByCurrentUser(on='principal')"
  const out = []
  let next = url
  while (next) {
    const res = await graph(token, 'GET', next)
    out.push(...(res.value || []))
    next = res['@odata.nextLink'] ? res['@odata.nextLink'].replace('https://graph.microsoft.com/beta', '') : null
  }
  return out
}

async function hydrateGroupNames(token, groupIds) {
  // $batch up to 20 GET /groups/{id}?$select=id,displayName per call.
  const out = {}
  for (let i = 0; i < groupIds.length; i += 20) {
    const slice = groupIds.slice(i, i + 20)
    const reqs = slice.map((gid, idx) => ({
      id: String(idx),
      method: 'GET',
      url: `/groups/${gid}?$select=id,displayName`
    }))
    const res = await graph(token, 'POST', '/$batch', { requests: reqs })
    for (const resp of (res.responses || [])) {
      if (resp.status === 200 && resp.body) out[resp.body.id] = resp.body.displayName
    }
  }
  return out
}

// ---------------------------------------------------------------------------
// Nested permission groups (two-tier PIM-for-Groups nesting).
// PIM Manager nests a role group inside permission groups ("PIM-Entra-ID-...",
// "PIM-AzRes-...", "PIM-PowerBI-..."). Those second-tier permission groups need
// NO separate discovery call: once a role group is active the user is the
// transitive eligible member of its permission groups, and they surface in the
// user's OWN eligibility list (listEligibleForMe -> filterByCurrentUser, which
// never 403s) like any other eligible group.
//
// The former per-parent discovery (discoverNestedRows -- querying each active
// role group AS a principal via assignment/eligibilityScheduleInstances) was
// REMOVED 2026-06-22: for a delegated admin it 403'd on every parent (reading
// another principal's PIM schedules needs a privileged directory role), so it
// contributed nothing the eligibility list didn't already carry, and only
// produced confusing "unauthorized" diagnostics that admins read as a bug.

// ---------- BUG-127: the requested duration must respect the target's PIM policy ----------
// Reported from a live customer on v1.6.124:
//   POST .../assignmentScheduleRequests -> 400: The following policy rules failed:
//   ExpirationRule - The duration in the request is greater than maximum allowed duration
// It read as stale permissions -- it named a "policy rule", it appeared while role permissions
// were being changed, and the portal activated the same group without complaint.
//
// The real cause: this extension never read ANY activation policy. It sent whatever the Duration
// box said, the box is pre-filled from `lastDurationHours` in storage, and nothing ever expires
// that value. So once someone activated at 10h against a role whose policy caps at 8h, EVERY
// later activation of that target failed identically and forever -- and the one input responsible
// was the one the user never touched. Waiting could not help. The portal succeeds because it
// clamps to the policy maximum.
//
// 🪤 The 400 does NOT say what the maximum is, so it cannot be acted on without opening the
// portal. That is why this resolves the number rather than just re-wording the error.

// ISO-8601 duration -> hours. Entra returns the cap as e.g. 'PT8H', 'PT8H30M', 'P1D'.
// Deliberately tolerant: an unparseable value returns null (= "unknown"), never 0, because a 0
// would clamp every activation to nothing while looking like a successful policy read.
function parseIsoDurationHours(s) {
  const m = /^P(?:(\d+)D)?(?:T(?:(\d+(?:\.\d+)?)H)?(?:(\d+(?:\.\d+)?)M)?(?:(\d+(?:\.\d+)?)S)?)?$/.exec(String(s || '').trim())
  if (!m) return null
  const d = parseFloat(m[1] || 0), h = parseFloat(m[2] || 0), mi = parseFloat(m[3] || 0), sec = parseFloat(m[4] || 0)
  const hours = d * 24 + h + mi / 60 + sec / 3600
  return hours > 0 ? hours : null
}

// The effective activation cap for one target, or null when it cannot be determined.
// 🪤 Returning null on ANY doubt is deliberate: a wrong cap silently shortens someone's
// elevation, which is worse than the error this fixes.
async function getActivationMaxHours(token, r) {
  try {
    let url = null
    if (r.kind === 'entraDirect') {
      // Directory roles: policy is assigned at the tenant scope, keyed by role definition.
      url = `/policies/roleManagementPolicyAssignments?$filter=scopeId eq '/' and scopeType eq 'DirectoryRole' and roleDefinitionId eq '${r.roleDefinitionId}'&$expand=policy($expand=rules)`
    } else if (r.kind === 'azureDirect') {
      // Azure RBAC policies live in ARM, not Graph, and need the ARM token. Not resolved here --
      // the caller reports the requested duration and the policy's own words instead of guessing.
      return null
    } else {
      url = `/policies/roleManagementPolicyAssignments?$filter=scopeId eq '${r.groupId}' and scopeType eq 'Group'&$expand=policy($expand=rules)`
    }
    const res = await graph(token, 'GET', url)
    const assignments = res?.value || []
    let best = null
    for (const a of assignments) {
      for (const rule of (a?.policy?.rules || [])) {
        // The cap lives on the ENABLEMENT/expiration rule for the assignment being activated.
        const t = String(rule?.['@odata.type'] || '')
        if (!/ExpirationRule/i.test(t)) continue
        const hrs = parseIsoDurationHours(rule?.maximumDuration)
        if (hrs && (best === null || hrs < best)) best = hrs   // most restrictive wins
      }
    }
    return best
  } catch {
    return null   // never let a policy read failure block an activation attempt
  }
}

// Is this the specific 400 that means "you asked for too long"?
function isDurationPolicyError(e) {
  if (!e || e.status !== 400) return false
  const msg = String(e.message || '') + ' ' + JSON.stringify(e.body || {})
  return /ExpirationRule/i.test(msg) && /duration/i.test(msg)
}

async function activateGroup(token, groupId, justification, durationHours) {
  // POST assignmentScheduleRequest -- selfActivate, member access, after-MFA per CA policy.
  durationHours = await applyActivationEndTime(durationHours)   // ACT-ENDTIME: no later than the end-of-day time
  const totalMin = Math.round(durationHours * 60)
  const h = Math.floor(totalMin / 60)
  const m = totalMin % 60
  const duration = `PT${h}H${m}M`
  const body = {
    accessId: 'member',
    principalId: currentAccount.localAccountId,
    groupId: groupId,
    action: 'selfActivate',
    justification: justification,
    scheduleInfo: {
      startDateTime: new Date().toISOString(),
      expiration: { type: 'afterDuration', duration }
    }
  }
  return graph(token, 'POST', '/identityGovernance/privilegedAccess/group/assignmentScheduleRequests', body)
}

// Self-deactivate: user voluntarily drops an active PIM-for-Groups membership
// early (before its scheduled expiry). Uses the same assignmentScheduleRequests
// endpoint with action=selfDeactivate. No scheduleInfo required (Entra applies
// "deactivate now"). The user can always do this for their OWN active
// memberships -- admin/elevated roles aren't required because it's "self"
// (the principalId on the body must match the signed-in user).
async function deactivateGroup(token, groupId, justification) {
  const body = {
    accessId: 'member',
    principalId: currentAccount.localAccountId,
    groupId: groupId,
    action: 'selfDeactivate',
    justification: justification || 'User-initiated deactivation from PIM Activator'
  }
  const out = await graph(token, 'POST', '/identityGovernance/privilegedAccess/group/assignmentScheduleRequests', body)
  try { provisionedAt.delete(String(groupId).toLowerCase()) } catch (_) {}   // no longer shown active by the grace window
  return out
}

// ---------- Direct (PIM v1) Entra role eligibilities ----------
// Lists eligible Entra DIRECTORY roles that are assigned to the user
// DIRECTLY (not via a PIM-for-Groups membership). These are the "PIM v1"
// assignments many tenants still use alongside PIM-for-Groups (v2).
// Requires RoleManagement.Read.Directory (read) + RoleManagement.ReadWrite.Directory
// (activate).
async function listEligibleDirectEntraRolesForMe(token) {
  if (!currentAccount?.localAccountId) return []
  // $expand=roleDefinition to get the displayName in one round trip; saves us
  // the per-id /roleDefinitions/{id} call.
  const filter = encodeURIComponent(`principalId eq '${currentAccount.localAccountId}'`)
  const url = `/roleManagement/directory/roleEligibilityScheduleInstances?$filter=${filter}&$expand=roleDefinition($select=id,displayName)`
  const out = []
  let next = url
  while (next) {
    const res = await graph(token, 'GET', next)
    out.push(...(res.value || []))
    next = res['@odata.nextLink'] ? res['@odata.nextLink'].replace('https://graph.microsoft.com/beta', '') : null
  }
  return out
}

// List CURRENTLY-ACTIVE direct Entra role assignments (the user already
// activated this role) so we can grey-out the Activate row and surface it
// on My Access. Mirrors listActiveGroupAssignmentsForMe for the v1 path.
async function listActiveDirectEntraRolesForMe(token) {
  if (!currentAccount?.localAccountId) return []
  const filter = encodeURIComponent(`principalId eq '${currentAccount.localAccountId}' and assignmentType eq 'Activated'`)
  const url = `/roleManagement/directory/roleAssignmentScheduleInstances?$filter=${filter}&$expand=roleDefinition($select=id,displayName)`
  const out = []
  let next = url
  while (next) {
    const res = await graph(token, 'GET', next)
    out.push(...(res.value || []))
    next = res['@odata.nextLink'] ? res['@odata.nextLink'].replace('https://graph.microsoft.com/beta', '') : null
  }
  return out
}

// The roleDefinitionIds the signed-in user currently holds TRANSITIVELY — i.e.
// INCLUDING Entra directory roles granted via a GROUP membership (PIM v2 indirect
// groups), not only roles assigned to the user directly. This is the "is the role
// actually assigned to me yet?" check the propagation watch uses to release the
// interface for an INDIRECT-group activation (operator 2026-06-26): an indirect
// (leaf) group never grows the group COUNT (it just flips eligible -> active), so
// completion is decided by whether its Entra role has LANDED for the user. Beta
// transitiveRoleAssignments expands group-derived assignments; it is an advanced
// query (needs $count=true + ConsistencyLevel:eventual), so it goes via $batch
// (graph() can't set per-request headers). Returns a Set of roleDefinitionIds, or
// null if the query could not run (caller then falls back to membership-only).
async function listMyActiveEntraRoleDefIdsTransitive(token) {
  const me = currentAccount?.localAccountId
  if (!me) return null
  const f = encodeURIComponent(`principalId eq '${me}'`)
  const req = [{
    id: 'me::transitiveRoleAssignments',
    method: 'GET',
    url: `/roleManagement/directory/transitiveRoleAssignments?$filter=${f}&$top=999&$count=true`,
    headers: { ConsistencyLevel: 'eventual' }
  }]
  const out = new Set()
  let ok = false
  for (const resp of await graphBatch(token, req)) {
    if (resp.status >= 200 && resp.status < 300 && resp.body && Array.isArray(resp.body.value)) {
      ok = true
      for (const a of resp.body.value) if (a.roleDefinitionId) out.add(a.roleDefinitionId)
    }
  }
  return ok ? out : null
}

// Classify a watched group so the propagation watch can pick the right completion rule:
//   { nesting, entraRoleIds }
//   - nesting=true  => a "role group" that FANS OUT (nests child PIM groups DOWN, and/or is a member
//                      of role-bearing groups UP); the group count jumps as the chain propagates ->
//                      use the locked COUNT-settle.
//   - nesting=false => a true LEAF that grants a role but nests no further; activating it never grows
//                      the count -> complete on the role landing (entraRoleIds verified assigned) or,
//                      when no role is detectable, on membership.
// (operator 2026-06-26: an INDIRECT-group activation completes on ROLE-LANDED.)
// entraRoleIds = the Entra role(s) the group grants, enumerated via the Show-Roles fan-out
// (session-cached). On any query failure we default nesting=true — the SAFE default keeps the locked
// count-settle and never releases a fan-out early.
async function classifyWatchedGroup(token, gid) {
  // "nesting" = the group is part of a group-in-group chain — it CONTAINS child PIM groups
  // (DOWN, transitiveMembers) OR is a MEMBER OF role-bearing groups (UP, transitiveMemberOf).
  // EITHER shape means activating it can FAN OUT (more eligible/active group assignments appear
  // over 1-8 min), so the locked COUNT-settle is the right completion. A group with NO nesting in
  // EITHER direction is a true LEAF: activating it never grows the count, so it completes on its
  // role landing / membership. CRITICAL (observed 2026-06-26 in a live tenant): role groups here
  // fan out UPWARD (Security_Admin = down 0 / up 4), so a DOWN-only check wrongly calls them leaves
  // and settles them ~10s early -> we MUST check up AND down.
  // Enumerate the Entra role(s) the group grants via the Show-Roles fan-out FIRST (session-cached).
  // Side effect: it populates `_previewNestedByParent[gid]` with the RELATED nested-group set it
  // discovered (down members + up memberOf) — the SAME proven traversal Show Roles uses, which a
  // standalone probe was found to under-report (553f056b: Show Roles saw 1, a $top=1 probe saw 0).
  let entraRoleIds = []
  try {
    const be = await bulkLoadEntraRolesForGroups(token, [gid])
    entraRoleIds = [...new Set((be.get(gid) || []).map(x => x.roleDefinitionId).filter(Boolean))]
  } catch (_) { entraRoleIds = [] }
  // "nesting" = the group is in a group-in-group chain (CONTAINS child PIM groups [down] OR is a
  // MEMBER OF role-bearing groups [up]). EITHER shape means it can FAN OUT -> use the locked
  // COUNT-settle. No nesting = a true LEAF (activating never grows the count). Prefer the fan-out's
  // related set; fall back to a direct up+down probe when it isn't populated (e.g. role cache hit
  // after a popup reload). Default = nesting (DIRECT/count-settle) when undeterminable — never
  // release a fan-out early.
  let nesting = true
  const related = _previewNestedByParent[gid]
  if (Array.isArray(related)) {
    nesting = related.length > 0
  } else {
    try {
      const reqs = [
        { id: 'down', method: 'GET', url: `/groups/${gid}/transitiveMembers/microsoft.graph.group?$select=id&$top=999` },
        { id: 'up',   method: 'GET', url: `/groups/${gid}/transitiveMemberOf/microsoft.graph.group?$select=id&$top=999` },
      ]
      let has = false, ok = false
      for (const resp of await graphBatch(token, reqs)) {
        if (resp.status >= 200 && resp.status < 300 && resp.body && Array.isArray(resp.body.value)) {
          ok = true
          if (resp.body.value.length > 0) has = true
        }
      }
      if (ok) nesting = has
    } catch (_) { nesting = true }
  }
  return { nesting, entraRoleIds }
}

async function activateDirectEntraRole(token, roleDefinitionId, directoryScopeId, justification, durationHours) {
  durationHours = await applyActivationEndTime(durationHours)   // ACT-ENDTIME: no later than the end-of-day time
  const totalMin = Math.round(durationHours * 60)
  const h = Math.floor(totalMin / 60)
  const m = totalMin % 60
  const duration = `PT${h}H${m}M`
  const body = {
    action: 'selfActivate',
    principalId: currentAccount.localAccountId,
    roleDefinitionId,
    directoryScopeId: directoryScopeId || '/',
    justification,
    scheduleInfo: {
      startDateTime: new Date().toISOString(),
      expiration: { type: 'afterDuration', duration }
    }
  }
  return graph(token, 'POST', '/roleManagement/directory/roleAssignmentScheduleRequests', body)
}

async function deactivateDirectEntraRole(token, roleDefinitionId, directoryScopeId, justification) {
  const body = {
    action: 'selfDeactivate',
    principalId: currentAccount.localAccountId,
    roleDefinitionId,
    directoryScopeId: directoryScopeId || '/',
    justification: justification || 'User-initiated deactivation from PIM Activator'
  }
  return graph(token, 'POST', '/roleManagement/directory/roleAssignmentScheduleRequests', body)
}

// ---------- Direct (PIM v1) Azure RBAC eligibilities ----------
// Lists eligible Azure RBAC role assignments via ARM. Iterates subscriptions
// the caller can see (asTarget() filter scopes to "for me"). Each subscription
// is hit independently so a 403 on one (CA restrictions, sub deleted) does
// not abort the whole list.
async function listEligibleDirectAzureRbacForMe(armToken) {
  if (!armToken) return []
  // Reuse the cached subscription list (listUserSubscriptions) instead of
  // re-listing every load.
  const subs = (await listUserSubscriptions(armToken)).map(s => s.id).filter(Boolean)
  const apiVersion = '2020-10-01'
  // Per-subscription eligibility queries run in PARALLEL. A serial for-loop here
  // was the dominant load cost on a high-latency host (proxy/Defender/TLS
  // inspection on a server): N subs x ~700ms-1s serial = ~30s on Win Server 2022
  // vs ~6s on Win11. Fanning out collapses that to roughly one round-trip wide.
  // A 403 on a single sub (CA restriction, sub deleted) still degrades to [] for
  // that sub without aborting the rest.
  const perSub = await Promise.all(subs.map(async (subId) => {
    try {
      const url = `https://management.azure.com/subscriptions/${subId}/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=${apiVersion}&$filter=asTarget()`
      const r = await fetchWithTimeout(url, { headers: { Authorization: 'Bearer ' + armToken } })
      if (!r.ok) return []
      const j = await r.json()
      return (j.value || []).map(inst => ({ ...inst, _subscriptionId: subId }))
    } catch { return [] }
  }))
  return perSub.flat()
}

async function listActiveDirectAzureRbacForMe(armToken) {
  if (!armToken) return []
  const subs = (await listUserSubscriptions(armToken)).map(s => s.id).filter(Boolean)
  const apiVersion = '2020-10-01'
  // Parallel per-subscription sweep (same rationale as the eligible variant).
  const perSub = await Promise.all(subs.map(async (subId) => {
    try {
      const url = `https://management.azure.com/subscriptions/${subId}/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version=${apiVersion}&$filter=asTarget()`
      const r = await fetchWithTimeout(url, { headers: { Authorization: 'Bearer ' + armToken } })
      if (!r.ok) return []
      const j = await r.json()
      // Only count ACTIVATED rows (PIM "Activated" assignmentType). Permanent
      // assignments show up too and would clutter the UI.
      return (j.value || [])
        .filter(inst => (inst.properties?.assignmentType || '').toLowerCase() === 'activated')
        .map(inst => ({ ...inst, _subscriptionId: subId }))
    } catch { return [] }
  }))
  return perSub.flat()
}

// ARM write with the same throttling policy as graph() (2026-09-30): a 429 is repeated after Retry-After / backoff. The
// request id (GUID in the URL) stays the SAME on every attempt, so ARM de-duplicates -- a retry never creates a second request.
async function armPutWithRetry(url, armToken, body) {
  for (let attempt = 1; ; attempt++) {
    const resp = await fetchWithTimeout(url, {
      method: 'PUT',
      headers: { Authorization: 'Bearer ' + armToken, 'Content-Type': 'application/json; charset=utf-8' },
      body: JSON.stringify(body)
    })
    const wait = resp.ok ? null : graphRetryDelayMs(resp.status, 'PUT', resp.headers && resp.headers.get ? resp.headers.get('Retry-After') : null, attempt)
    if (wait == null) return resp
    console.warn(`[PIM Activator] ARM ${resp.status} on PUT ${url.split('?')[0]} -- retry ${attempt}/${GRAPH_RETRY_MAX} in ${Math.round(wait / 1000)} s`)
    try { if (typeof onGraphThrottle === 'function') onGraphThrottle(Math.round(wait / 1000), attempt) } catch (_) {}
    await new Promise(res => setTimeout(res, wait))
  }
}

async function activateDirectAzureRbac(armToken, scope, roleDefinitionId, principalId, justification, durationHours) {
  // ARM uses PUT with a client-generated GUID for the request id (the
  // server side dedups via that id; resending the same GUID is a retry).
  durationHours = await applyActivationEndTime(durationHours)   // ACT-ENDTIME: no later than the end-of-day time
  const guid = ([1e7]+-1e3+-4e3+-8e3+-1e11).replace(/[018]/g, c =>
    (c ^ crypto.getRandomValues(new Uint8Array(1))[0] & 15 >> c/4).toString(16))
  const totalMin = Math.round(durationHours * 60)
  const h = Math.floor(totalMin / 60)
  const m = totalMin % 60
  const duration = `PT${h}H${m}M`
  const url = `https://management.azure.com${scope}/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/${guid}?api-version=2020-10-01`
  const body = {
    properties: {
      principalId,
      roleDefinitionId, // full ARM resource id e.g. /providers/Microsoft.Authorization/roleDefinitions/{guid}
      requestType: 'SelfActivate',
      justification,
      scheduleInfo: {
        startDateTime: new Date().toISOString(),
        expiration: { type: 'AfterDuration', duration }
      }
    }
  }
  const resp = await armPutWithRetry(url, armToken, body)
  if (!resp.ok) {
    const err = await resp.text().catch(() => '')
    throw new Error(`ARM activate failed (${resp.status}): ${err.slice(0, 300)}`)
  }
  return resp.json()
}

async function deactivateDirectAzureRbac(armToken, scope, roleDefinitionId, principalId, justification) {
  const guid = ([1e7]+-1e3+-4e3+-8e3+-1e11).replace(/[018]/g, c =>
    (c ^ crypto.getRandomValues(new Uint8Array(1))[0] & 15 >> c/4).toString(16))
  const url = `https://management.azure.com${scope}/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/${guid}?api-version=2020-10-01`
  const body = {
    properties: {
      principalId,
      roleDefinitionId,
      requestType: 'SelfDeactivate',
      justification: justification || 'User-initiated deactivation from PIM Activator'
    }
  }
  const resp = await armPutWithRetry(url, armToken, body)
  if (!resp.ok) {
    const err = await resp.text().catch(() => '')
    throw new Error(`ARM deactivate failed (${resp.status}): ${err.slice(0, 300)}`)
  }
  return resp.json()
}

// ---------- My Access (active assignments) ----------
//
// Lists what the signed-in user CURRENTLY has active in this tenant:
//   1. Active PIM-for-Groups memberships (assignmentScheduleInstances filtered by principalId)
//   2. Entra role assignments attached to each active group
//      (roleManagement/directory/roleAssignments?$filter=principalId eq '<gid>')
//   3. (Deferred) Azure RBAC assignments -- shown as a static "see Azure portal" line
//
// Strategy:
//   - Fetch instances once.
//   - Hydrate group displayNames via $batch (reuse hydrateGroupNames).
//   - Pre-fetch the entire roleDefinitions table (one cached call -- ~120 rows in
//     a typical tenant; cheap, avoids N lookups).
//   - For each active group, query role assignments and resolve scope.
//   - Each lookup is wrapped in try/catch -- a 403 on the role assignment call
//     (typical when admin hasn't re-consented yet) renders inline rather than
//     killing the whole tab.

let roleDefinitionsCache = null     // { idToName: { roleDefId: displayName } }
let auNameCache = {}                // { auId: displayName | null (lookup failed) }

// Hydrate AU name cache from chrome.storage.local on popup load so we don't
// re-look-up the same AUs every time the popup opens. AU names rarely change;
// stale entries get re-validated lazily as the popup queries each AU and
// overwrites the cache entry. 24-hour TTL on individual entries to age out
// renamed/deleted AUs.
const AU_CACHE_TTL_MS = 24 * 60 * 60 * 1000   // 24h
;(async () => {
  try {
    const stored = await getStored(['auNameCache'])
    if (stored?.auNameCache && typeof stored.auNameCache === 'object') {
      const now = Date.now()
      for (const [id, entry] of Object.entries(stored.auNameCache)) {
        // Entry can be either raw name string (legacy v2.4.x) or { name, ts }
        if (typeof entry === 'string' || entry === null) {
          auNameCache[id] = entry   // legacy format
        } else if (entry?.ts && (now - entry.ts) < AU_CACHE_TTL_MS) {
          auNameCache[id] = entry.name
        }
      }
    }
  } catch { /* missing or corrupt cache; start fresh */ }
})()

// Activation history: per-group counter + last-activated timestamp, persisted
// in chrome.storage.local. Used to sort the Activate tab so the user's most-
// used groups bubble to the top of each bucket. Recency wins over raw count
// (a group activated yesterday ranks higher than one activated 50 times last
// year). Set in recordActivation() on every successful activation; loaded at
// boot into the in-memory `activationHistory` map.
let activationHistory = {}   // { groupId: { count, lastActivated: epochMs } }

;(async () => {
  try {
    const stored = await getStored(['activationHistory'])
    if (stored?.activationHistory && typeof stored.activationHistory === 'object') {
      activationHistory = stored.activationHistory
    }
  } catch { /* missing or corrupt; start fresh */ }
})()

// User-pinned favorite rows on the Activate tab. Keyed by rowKey (covers
// group rows + direct Entra rows + direct Azure RBAC rows uniformly).
// Persisted to chrome.storage.local so the choice survives popup close +
// Edge restart. Favorites sort to the TOP of their section (above the
// recency/frequency sort below) so the user's "daily click" rows are
// always one click away.
let favorites = {}   // { rowKey: true }

// Per-row collapse state for the transitive-role preview under each group row.
// Session-only (not persisted) -- the preview default is expanded, the user
// clicks the toggle to hide a busy row's role list. Keyed by rowKey so the
// state survives a re-render (favourite toggle, sort change, etc.).
let collapsedRows = new Set()

;(async () => {
  try {
    const stored = await getStored(['favorites'])
    if (stored?.favorites && typeof stored.favorites === 'object') {
      favorites = stored.favorites
    }
  } catch { /* missing or corrupt; start fresh */ }
})()

function isFavorite(rowKey) { return !!(rowKey && favorites[rowKey]) }
function toggleFavorite(rowKey) {
  if (!rowKey) return
  if (favorites[rowKey]) delete favorites[rowKey]
  else favorites[rowKey] = true
  setStored({ favorites }).catch(() => {})
}

// Per-group AUTO-ACTIVATE opt-in (operator 2026-06-18). When ON for a DIRECT
// group, that group is activated automatically when the popup opens -- the group
// ITSELF only, NO chaining to linked/indirect groups (that's a separate, future
// feature). Off by default. Stored in chrome.storage.local, keyed by rowKey like
// favorites. The on-open sweep (runAutoActivations) runs at most once per session.
let autoActivate = {}            // { rowKey: true }
// Per popup session: the group ids the sweep already tried (never retried in the same session), whether a sweep is
// running, whether a list load asked for another pass meanwhile, and the wait-for-sub-groups re-read loop.
const autoActivateAttempted = new Set()
// Group ids activated (or found already pending) in THIS session, by the sweep or by ticking -- counted against the
// per-device cap until they show as active (else a later pass, while they still propagate, could exceed autoActivateMaxGroups),
// and the only reason to wait for ticked sub-groups (something was just activated whose children may now surface).
const autoActivateStarted = new Set()
// Group ids whose request WAITS FOR APPROVAL (response PendingApproval, or "already pending"): they hold a cap slot, but are
// never watched and never start the sub-group wait -- nothing is provisioned until an approver acts.
const autoActivateAwaitingApproval = new Set()
// Groups this popup activated and Microsoft answered 'Provisioned' (groupId -> ms). Shown as ACTIVE at once and through every
// reload for up to 10 min, until Graph's active list catches up; a deactivation removes the entry. (2026-09-30: after a tick
// activation the row stayed "not active" until a tab switch.)
const provisionedAt = new Map()
const PROVISIONED_GRACE_MS = 10 * 60 * 1000
function markProvisioned(groupId) { if (groupId) provisionedAt.set(String(groupId).toLowerCase(), Date.now()) }
function isRecentlyProvisioned(groupId) {
  const t = groupId ? provisionedAt.get(String(groupId).toLowerCase()) : null
  return !!(t && (Date.now() - t) < PROVISIONED_GRACE_MS)
}
function showRowActive(groupId) {
  // flip the row now (no Graph round-trip): active, unchecked, re-rendered
  for (const r of (eligibleRows || [])) { if (r && r.kind === 'group' && String(r.groupId).toLowerCase() === String(groupId).toLowerCase()) { r.isActive = true; r.checked = false } }
  try { render() } catch (_) {}
}
let autoActivateRunning = false
let autoActivateRerun = false
let autoActivateWait = { timer: null, tries: 0 }
;(async () => {
  try { const s = await getStored(['autoActivate']); if (s && s.autoActivate && typeof s.autoActivate === 'object') autoActivate = s.autoActivate } catch (_) {}
})()
// Per-DEVICE cap (managed policy 'autoActivateMaxGroups', see popup-config.js). null = no limit,
// 0 = auto-activation off on this device, N = at most N groups. Read once per popup; the sweep and
// the tick handler both wait for it. 2026-10-21: the read FAILS CLOSED -- a managed-storage read that times out
// used to mean "no limit" for the whole popup session (resolveAutoActivateMaxFromRead): now the last value the
// policy gave on this device, or auto-activation paused when none is known. A late answer still lands (re-read
// in the background; the sweep runs again on the next list load).
const AUTO_MAX_LAST_KNOWN_KEY = 'managedCapLastKnown'   // ONLY ever written from a real managed-policy answer
let autoActivateMax = 0
let autoActivateMaxSource = 'unavailable'
async function applyAutoActivateMaxRead(m) {
  let last = null
  try { const s = await getStored([AUTO_MAX_LAST_KNOWN_KEY]); last = s ? s[AUTO_MAX_LAST_KNOWN_KEY] : null } catch (_) {}
  const r = resolveAutoActivateMaxFromRead(m, last)
  autoActivateMax = r.max; autoActivateMaxSource = r.source
  if (r.remember) { try { await setStored({ [AUTO_MAX_LAST_KNOWN_KEY]: r.remember }) } catch (_) {} }
  if (r.source !== 'policy') console.warn('[PIM Activator] auto-activate limit: managed storage did not answer -- using ' + (r.source === 'last-known' ? 'the last known value (' + (r.max == null ? 'no limit' : r.max) + ')' : 'auto-activation PAUSED (no value known yet)'))
  return r
}
const autoActivateMaxReady = (async () => {
  let m = null
  try { m = await storageGet('managed', ['autoActivateMaxGroups']) } catch (_) { m = null }
  const r = await applyAutoActivateMaxRead(m)
  if (r.source !== 'policy') {
    // keep asking in the background: a slow provider's answer replaces the fallback for the next sweep / tick
    storageGet('managed', ['autoActivateMaxGroups'], 60000).then(late => { if (late && !late.__timedOut) applyAutoActivateMaxRead(late) }).catch(() => {})
  }
})()
function autoActivateMaxText() {
  if (autoActivateMaxSource === 'unavailable') return 'Auto-activation is paused: your organisation\'s limit could not be read yet. Reopen PIM Activator in a moment.'
  return autoActivateMax === 0
    ? 'Auto-activation is turned off on this device by your organisation.'
    : 'Your organisation allows at most ' + autoActivateMax + ' auto-activated group(s) on this device.'
}
// (The tick gate counts the CURRENTLY LISTED direct groups ticked 'auto' -- not every key ever stored, so a stale key
// for a group that has gone never blocks a new tick the user has no way to free -- plus the slots in use:
// canTickAutoActivateNow in popup-config.js.)
function isAutoActivate(rowKey) { return !!(rowKey && autoActivate[rowKey]) }
function toggleAutoActivate(rowKey) {
  if (!rowKey) return
  if (autoActivate[rowKey]) delete autoActivate[rowKey]
  else autoActivate[rowKey] = true
  setStored({ autoActivate }).catch(() => {})
}

// ACT-REAUTO (customer bug, owner 2026-10-31): a group the user ENDED BY HAND is not auto-activated again until the next
// local day. Persisted per device in 'autoActivateEndedToday' ({ groupIdLower: 'YYYY-MM-DD' }), pruned on every read/write.
let autoActivateEnded = {}
const autoActivateEndedReady = (async () => {
  try { const s = await getStored(['autoActivateEndedToday']); if (s && s.autoActivateEndedToday && typeof s.autoActivateEndedToday === 'object') autoActivateEnded = pruneEndedMarkers(s.autoActivateEndedToday, new Date()) } catch (_) {}
})()
function isAutoActivateEndedToday(groupId) { return isEndedToday(autoActivateEnded, groupId, new Date()) }
async function rememberManualEnd(groupId) {
  await autoActivateEndedReady
  autoActivateEnded = pruneEndedMarkers(markEndedToday(autoActivateEnded, groupId, new Date()), new Date())
  try { await setStored({ autoActivateEndedToday: autoActivateEnded }) } catch (_) {}
}
async function clearManualEnd(groupId) {
  if (!groupId) return
  await autoActivateEndedReady
  const k = String(groupId).toLowerCase()
  if (!Object.prototype.hasOwnProperty.call(autoActivateEnded, k)) return
  const next = Object.assign({}, autoActivateEnded); delete next[k]
  autoActivateEnded = pruneEndedMarkers(next, new Date())
  try { await setStored({ autoActivateEndedToday: autoActivateEnded }) } catch (_) {}
}

// ACT-ENDTIME (customer request, owner 2026-10-31): every activation ends no later than the end-of-day time -- the admin's
// managed 'activationEndTime' ('HH:MM', device policy), or the user's own EARLIER 'userActivationEndTime'. After that time the
// normal length applies. Read like autoActivateMaxGroups (a slow managed provider's late answer still lands).
let adminActivationEndTime = ''
let userActivationEndTime = ''
let lastEndTimeCap = ''   // 'HH:MM' when the last activation was shortened by it (one calm line in the status)
const activationEndTimeReady = (async () => {
  try { const s = await getStored(['userActivationEndTime']); userActivationEndTime = normalizeEndTime(s && s.userActivationEndTime) } catch (_) {}
  let m = null
  try { m = await storageGet('managed', ['activationEndTime']) } catch (_) { m = null }
  if (m && !m.__timedOut) adminActivationEndTime = normalizeEndTime(m.activationEndTime)
  else storageGet('managed', ['activationEndTime'], 60000).then(late => { if (late && !late.__timedOut) adminActivationEndTime = normalizeEndTime(late.activationEndTime) }).catch(() => {})
})()
function currentActivationEndTime() { return effectiveEndTime(adminActivationEndTime, userActivationEndTime) }
// Every activate* function starts here: the requested hours, capped to the end-of-day time.
async function applyActivationEndTime(durationHours) {
  await activationEndTimeReady
  const end = currentActivationEndTime()
  const capped = capHoursToEndTime(durationHours, new Date(), end)
  if (capped !== durationHours) lastEndTimeCap = end
  return capped
}
function endTimeCapText() { return lastEndTimeCap ? ('Ends ' + lastEndTimeCap + ' (end-of-day time).') : '' }
// The optional 'End by' input next to Duration: the user's own end time, never later than the admin's (refused in one line).
let endByWired = false
async function wireEndByInput() {
  const inp = document.getElementById('end-by'), note = document.getElementById('end-by-note')
  if (!inp) return
  await activationEndTimeReady
  const say = (t) => { if (note) { note.textContent = t || ''; note.style.display = t ? '' : 'none' } }
  const show = () => {
    inp.value = userActivationEndTime || adminActivationEndTime || ''
    if (adminActivationEndTime) inp.max = adminActivationEndTime; else inp.removeAttribute('max')
    const end = currentActivationEndTime()
    say(end ? ('Activations end no later than ' + end + ' today' + (adminActivationEndTime && end === adminActivationEndTime ? ' (your organisation).' : '.')) : '')
  }
  show()
  if (endByWired) return
  endByWired = true
  inp.addEventListener('change', async () => {
    const v = normalizeEndTime(inp.value)
    if (v && adminActivationEndTime && v > adminActivationEndTime) {
      say('Your organisation ends activations at ' + adminActivationEndTime + ' -- choose that time or earlier.')
      inp.value = userActivationEndTime || adminActivationEndTime
      return
    }
    // the admin's own time typed back in = no personal time of its own
    userActivationEndTime = (v && v !== adminActivationEndTime) ? v : ''
    try { await setStored({ userActivationEndTime }) } catch (_) {}
    show()
  })
}

function recordActivation(groupId) {
  if (!groupId) return
  const e = activationHistory[groupId] || { count: 0, lastActivated: 0 }
  e.count++
  e.lastActivated = Date.now()
  activationHistory[groupId] = e
  // Fire-and-forget persistence
  setStored({ activationHistory }).catch(() => {})
}

// Composite sort score: recency dominates, count tiebreaks. Returns higher =
// "more frequent / recent" so we use it with descending sort.
function activationRank(groupId) {
  const e = activationHistory[groupId]
  if (!e) return 0
  // Recency component: 1.0 for "right now", decays linearly to 0 over 30 days.
  const ageMs = Date.now() - (e.lastActivated || 0)
  const days = ageMs / (1000 * 60 * 60 * 24)
  const recencyScore = Math.max(0, 1 - days / 30)   // 0..1
  // Count component, capped so 50+ activations don't completely outrank
  // a recent one-off.
  const countScore = Math.min(e.count, 20) / 20      // 0..1
  // Weighted blend: recency twice as influential as raw count.
  return recencyScore * 2 + countScore
}

// Persist the cache after each successful lookup so the data outlives the popup.
async function persistAuCache() {
  try {
    const wrapped = {}
    for (const [id, name] of Object.entries(auNameCache)) {
      wrapped[id] = { name, ts: Date.now() }
    }
    await setStored({ auNameCache: wrapped })
  } catch { /* storage quota or shutdown; ignore */ }
}

async function listActiveGroupAssignmentsForMe(token) {
  if (!currentAccount?.localAccountId) return []
  const principalId = currentAccount.localAccountId
  // assignmentScheduleInstances supports $filter on principalId.
  const url = `/identityGovernance/privilegedAccess/group/assignmentScheduleInstances?$filter=principalId eq '${principalId}'`
  const out = []
  let next = url
  while (next) {
    const res = await graph(token, 'GET', next)
    out.push(...(res.value || []))
    next = res['@odata.nextLink'] ? res['@odata.nextLink'].replace('https://graph.microsoft.com/beta', '') : null
  }
  // Capture the RAW (pre-filter) shape for the diagnostics panel so we can read
  // off exactly what Graph returns for THIS account without DevTools.
  lastActiveRawDiag = out.map(x => ({
    g: x.groupId, accessId: x.accessId, at: x.assignmentType || '(none)', end: x.endDateTime || '(none)'
  }))
  // An ACTIVE, self-deactivatable membership is the one that is TIME-BOUND: it has
  // a finite endDateTime. That is the real discriminator -- NOT assignmentType.
  // A permanent/admin-assigned membership has NO endDateTime, so it is excluded
  // (which is what fixed the earlier selfDeactivate-404 on permanent memberships).
  // The previous `assignmentType === 'Activated'` test over-filtered: some tenants
  // return a self-activated PIM-for-Groups membership as assignmentType 'Assigned'
  // WITH a finite endDateTime, so it was wrongly dropped (My Access showed 0 and
  // the Activate tab let you re-activate -> 400 "already exists"). Fixed v1.6.41.
  return out.filter(x => x.accessId === 'member' && !!x.endDateTime)
}

async function loadRoleDefinitions(token) {
  if (roleDefinitionsCache) return roleDefinitionsCache
  const idToName = {}
  let next = '/roleManagement/directory/roleDefinitions?$select=id,displayName'
  while (next) {
    const res = await graph(token, 'GET', next)
    for (const rd of (res.value || [])) idToName[rd.id] = rd.displayName
    next = res['@odata.nextLink'] ? res['@odata.nextLink'].replace('https://graph.microsoft.com/beta', '') : null
  }
  roleDefinitionsCache = { idToName }
  return roleDefinitionsCache
}

async function listRoleAssignmentsForGroup(token, groupId) {
  // Both active (roleAssignments) and eligible-via-group entries arrive via
  // roleAssignments because the group's PIM-for-Groups membership makes the
  // user effectively a member, and any roleAssignment whose principalId is the
  // group's object id grants the role to current members.
  const url = `/roleManagement/directory/roleAssignments?$filter=principalId eq '${groupId}'`
  const out = []
  let next = url
  while (next) {
    const res = await graph(token, 'GET', next)
    out.push(...(res.value || []))
    next = res['@odata.nextLink'] ? res['@odata.nextLink'].replace('https://graph.microsoft.com/beta', '') : null
  }
  return out
}

// Turn a list of { kind, name, auId, raw } scope descriptors into ONE
// human-readable summary string. Replaces the v2.4.15 behaviour that printed
// raw AU GUIDs (which end-users can't act on) and one row per identical entry.
function summariseScopes(scopes) {
  if (!scopes || !scopes.length) return ''
  if (scopes.some(s => s.kind === 'tenant')) return '(tenant-wide)'
  const namedAus    = scopes.filter(s => s.kind === 'au' && s.name).map(s => s.name)
  const unnamedAus  = scopes.filter(s => s.kind === 'au' && !s.name).length
  const others      = scopes.filter(s => s.kind === 'other').length
  const unique      = [...new Set(namedAus)].sort((a, b) => a.localeCompare(b))
  const parts = []
  if (unique.length) {
    // Show up to 4 names inline; cap the rest with "+N more"
    const head = unique.slice(0, 4).map(n => `'${n}'`).join(', ')
    const tail = unique.length > 4 ? ` + ${unique.length - 4} more` : ''
    parts.push(`in AU ${head}${tail}`)
  }
  if (unnamedAus) parts.push(`scoped to ${unnamedAus} Administrative Unit${unnamedAus === 1 ? '' : 's'} (admin must grant AdministrativeUnit.Read.All to show names)`)
  if (others)     parts.push(`${others} other scope${others === 1 ? '' : 's'}`)
  if (!parts.length) return '(scope unavailable)'
  return parts.join(' + ')
}

// ---------- Azure RBAC (ARM) ----------
//
// Azure RBAC lives in ARM (management.azure.com), NOT in Microsoft Graph. We
// mint a separate token with the ARM audience by exchanging the same
// refresh_token we already have (works because the user granted us
// offline_access at sign-in). The ARM token is cached separately so we don't
// re-mint on every popup open.

const ARM_SCOPE = 'https://management.azure.com/user_impersonation'

async function getArmToken() {
  const stored = await getStored(['refreshToken', 'armAccessToken', 'armAccessTokenExpiry'])
  if (stored.armAccessToken && stored.armAccessTokenExpiry && Date.now() < stored.armAccessTokenExpiry) {
    return stored.armAccessToken
  }
  if (!stored.refreshToken) return null
  try {
    const tok = await exchangeToken({
      client_id:     cfg.clientId,
      grant_type:    'refresh_token',
      refresh_token: stored.refreshToken,
      scope:         `${ARM_SCOPE} offline_access`,
      redirect_uri:  REDIRECT_URI
    })
    const expiry = Date.now() + (Number(tok.expires_in || 3600) - 60) * 1000
    await setStored({
      armAccessToken:       tok.access_token,
      armAccessTokenExpiry: expiry,
      // Entra rotates refresh_tokens on each redeem; persist the new one.
      ...(tok.refresh_token ? { refreshToken: tok.refresh_token } : {})
    })
    return tok.access_token
  } catch (e) {
    console.warn('[PIM Activator] ARM token acquisition failed:', e?.message || e)
    return null
  }
}

// Cache of subscriptions the user can read (populated on first ARM query)
let armSubscriptionsCache = null
async function listUserSubscriptions(armToken) {
  if (armSubscriptionsCache) return armSubscriptionsCache
  try {
    const res = await fetchWithTimeout('https://management.azure.com/subscriptions?api-version=2022-12-01', {
      headers: { Authorization: `Bearer ${armToken}` }
    })
    if (!res.ok) {
      armSubscriptionsCache = []   // 403 or similar -> empty
      return armSubscriptionsCache
    }
    const j = await res.json()
    armSubscriptionsCache = (j.value || []).map(s => ({ id: s.subscriptionId, name: s.displayName }))
    return armSubscriptionsCache
  } catch {
    armSubscriptionsCache = []
    return armSubscriptionsCache
  }
}

// Bulk Entra role assignments. Fires ONE Graph call per group, in parallel
// via Promise.all (~50 concurrent requests; browser fetch queues + drains
// without blocking the UI). Uses `transitiveRoleAssignments` per group so
// nested-group inheritance is included (Group A member of Group B -> Group
// B's roles flow through).
//
// Why per-group + parallel instead of $filter=principalId in (...): the
// roleAssignments + transitiveRoleAssignments endpoints have restricted
// $filter support; `in` is not a documented operator there. `eq` works,
// and 50 parallel `eq` queries complete in roughly the time of one batched
// call thanks to HTTP/2 multiplexing.
//
// ---- Role-preview cache (survives popup close/reopen) ----------------------
// An in-memory Map would be wiped every time the popup closes (its JS context is
// torn down). chrome.storage.session persists for the BROWSER session and auto-
// clears on browser restart, so re-expanding a group AND closing+reopening the
// popup both serve instantly, while a restart guarantees fresh data. Falls back to
// chrome.storage.local, then a module object (tests / no chrome).
const ROLE_PREVIEW_CACHE_KEY = 'pima_role_preview_cache_v1'
const ROLE_PREVIEW_CACHE_TTL_MS = 4 * 60 * 60 * 1000   // freshness bound within a session
const _rolePreviewCacheMem = {}
// parentGroupId -> [nested (transitive member) group ids], populated by the Entra fan-out so the
// Azure RBAC + workload passes can query the SAME nested set (PIM v2 group nesting).
const _previewNestedByParent = {}
function _roleCacheStore() {
  try { if (typeof chrome !== 'undefined' && chrome.storage) return chrome.storage.session || chrome.storage.local } catch (_) {}
  return null
}
async function roleCacheRead() {
  const store = _roleCacheStore()
  if (store) { try { const o = await store.get(ROLE_PREVIEW_CACHE_KEY); return (o && o[ROLE_PREVIEW_CACHE_KEY]) || {} } catch (_) {} }
  return { ..._rolePreviewCacheMem }
}
async function roleCacheWrite(obj) {
  const store = _roleCacheStore()
  if (store) { try { await store.set({ [ROLE_PREVIEW_CACHE_KEY]: obj }); return } catch (_) {} }
  for (const k in _rolePreviewCacheMem) delete _rolePreviewCacheMem[k]
  Object.assign(_rolePreviewCacheMem, obj)
}

// Graph $batch: POST /$batch in chunks of 20 (the per-batch limit); returns a flat
// array of sub-responses. A whole-chunk failure is surfaced as status:0 responses so
// callers degrade gracefully instead of throwing.
async function graphBatch(token, requests) {
  const all = []
  for (let i = 0; i < requests.length; i += 20) {
    let chunk = requests.slice(i, i + 20)
    // 2026-09-30: a sub-request can be throttled (429) INSIDE a successful batch -- re-send only those, honouring the
    // largest Retry-After among them (graphRetryDelayMs), up to GRAPH_RETRY_MAX rounds; the rest are kept as answered.
    for (let round = 1; chunk.length; round++) {
      let res = null
      try { res = await graph(token, 'POST', '/$batch', { requests: chunk }) }
      catch (e) {
        for (const req of chunk) all.push({ id: req.id, status: 0, body: { error: { message: e?.message || String(e) } } })
        break
      }
      const resp = (res && Array.isArray(res.responses)) ? res.responses : []
      const throttled = resp.filter(x => x && x.status === 429)
      const waits = throttled.map(x => graphRetryDelayMs(429, (chunk.find(q => q.id === x.id) || {}).method || 'GET', x.headers && (x.headers['Retry-After'] || x.headers['retry-after']), round)).filter(w => w != null)
      if (!throttled.length || waits.length < throttled.length) { all.push(...resp); break }
      all.push(...resp.filter(x => !(x && x.status === 429)))
      const ids = new Set(throttled.map(x => x.id))
      chunk = chunk.filter(q => ids.has(q.id))
      await new Promise(r2 => setTimeout(r2, Math.max(...waits)))
    }
  }
  return all
}

// The role-management sub-requests for ONE principal, id-tagged "ownerGid::pid::endpoint"
// so a batched response routes back to the owning group. $top=999 (no in-batch paging --
// a single role group never approaches that). transitiveRoleAssignments is BETA-only.
function roleSubRequests(pid, ownerGid) {
  const f = encodeURIComponent(`principalId eq '${pid}'`)
  const mk = (endpoint, { expand = false, advanced = false } = {}) => {
    const req = {
      id: `${ownerGid}::${pid}::${endpoint}`,
      method: 'GET',
      url: `/roleManagement/directory/${endpoint}?$filter=${f}&$top=999`
         + (advanced ? '&$count=true' : '')
         + (expand ? '&$expand=roleDefinition($select=id,displayName)' : ''),
    }
    if (advanced) req.headers = { ConsistencyLevel: 'eventual' }
    return req
  }
  return [
    mk('roleAssignments'),
    mk('transitiveRoleAssignments', { advanced: true }),
    mk('roleEligibilityScheduleInstances', { expand: true }),
    mk('roleAssignmentScheduleInstances', { expand: true }),
  ]
}

// Progress callback fires as groups resolve so the popup can show a progress bar.
// Returns Map<groupId, [{ roleDefinitionId, directoryScopeId, roleName }]>.
//
// PERF: role-management queries go through Graph $batch (up to 20 sub-requests per HTTP
// call) instead of one request per (group x endpoint) -- e.g. 50 groups x 4 endpoints =
// 200 requests collapse to ~10 batch calls. Results are cached in chrome.storage.session
// so re-expanding a group, and closing+reopening the popup, serve instantly.
async function bulkLoadEntraRolesForGroups(token, groupIds, onProgress) {
  const out = new Map()
  if (!groupIds || !groupIds.length) return out
  const ids = [...new Set(groupIds.filter(Boolean))]
  const total = ids.length
  let done = 0

  // SESSION CACHE: serve fresh entries instantly (survives re-expand AND popup
  // close/reopen within the browser session); fetch only the misses.
  const cache = await roleCacheRead()
  const now = Date.now()
  const toFetch = []
  for (const gid of ids) {
    const hit = cache[gid]
    if (hit && Array.isArray(hit.items) && (now - (hit.ts || 0)) < ROLE_PREVIEW_CACHE_TTL_MS) {
      out.set(gid, hit.items); done++
    } else { toFetch.push(gid) }
  }
  if (onProgress && done) onProgress(done, total, 'entra')
  if (!toFetch.length) return out

  // Per-group accumulator (dedup by role+scope).
  const acc = new Map()
  for (const gid of toFetch) acc.set(gid, { items: [], seen: new Set() })
  const addTo = (gid, a) => {
    if (!a || !a.roleDefinitionId) return
    const b = acc.get(gid); if (!b) return
    const k = `${a.roleDefinitionId}|${a.directoryScopeId || ''}`
    if (b.seen.has(k)) return
    b.seen.add(k)
    b.items.push({ roleDefinitionId: a.roleDefinitionId, directoryScopeId: a.directoryScopeId, roleName: (a.roleDefinition && a.roleDefinition.displayName) || null })
  }
  const ingest = (responses) => {
    for (const resp of responses) {
      const ownerGid = String(resp.id || '').split('::')[0]
      if (resp.status >= 200 && resp.status < 300 && resp.body && Array.isArray(resp.body.value)) {
        for (const a of resp.body.value) addTo(ownerGid, a)
      }
    }
  }

  // Diagnostics for a single-group "Show Roles" expand: log per-endpoint + per-direction so an
  // empty result is explainable, not a mystery (operator 2026-06-25: "log in diag what happens
  // when people do show roles").
  const diagGid = (toFetch.length === 1) ? toFetch[0] : null
  const diag = []

  // FAST PATH: batch the 4 self-queries for EVERY group at once.
  const fastResp = await graphBatch(token, toFetch.flatMap(gid => roleSubRequests(gid, gid)))
  ingest(fastResp)
  if (diagGid) {
    for (const resp of fastResp) {
      const p = String(resp.id || '').split('::')
      if (p[0] === diagGid) diag.push(`self ${p[2]}: HTTP ${resp.status}, ${(resp.body && Array.isArray(resp.body.value)) ? resp.body.value.length : '-'} item(s)`)
    }
    diag.push(`direct roles found: ${acc.get(diagGid).items.length}`)
  }

  // FAN-OUT (ALWAYS) — traverse group nesting in BOTH directions so the ACTUAL role is found
  // on the platform (only fall back to the name-guess when the platform truly returns nothing):
  //   DOWN (transitiveMembers): groups nested INSIDE this group (this group is a container).
  //   UP   (transitiveMemberOf): role-assignable groups this group is a MEMBER of — this is
  //         where the granted Entra/Azure role usually lives in PIM v2 (the PIM group is a
  //         member of the role-bearing group), which the down-only fan-out missed -> the
  //         "(from group name)" guess fired. We query every related group's roles + MERGE
  //         (dedup) into the parent. Remember the related set for the Azure + workload passes.
  // (operator 2026-06-25)
  {
    const memReq = []
    for (const gid of toFetch) {
      memReq.push({ id: `down::${gid}`, method: 'GET', url: `/groups/${gid}/transitiveMembers/microsoft.graph.group?$select=id&$top=999` })
      memReq.push({ id: `up::${gid}`,   method: 'GET', url: `/groups/${gid}/transitiveMemberOf/microsoft.graph.group?$select=id&$top=999` })
    }
    const relatedByParent = new Map()
    let dDown = 0, dUp = 0
    for (const resp of await graphBatch(token, memReq)) {
      const parts = String(resp.id || '').split('::')
      const dir = parts[0], parent = parts[1] || parts[0]
      if (resp.status >= 200 && resp.status < 300 && resp.body && Array.isArray(resp.body.value)) {
        const set = relatedByParent.get(parent) || new Set()
        for (const m of resp.body.value) if (m.id && m.id !== parent) set.add(m.id)
        relatedByParent.set(parent, set)
        if (diagGid && parent === diagGid) { if (dir === 'down') dDown += resp.body.value.length; else dUp += resp.body.value.length }
      } else if (diagGid && parent === diagGid) {
        diag.push(`${dir} member discovery: HTTP ${resp.status} (failed)`)
      }
    }
    const nestedReq = []
    for (const [parent, set] of relatedByParent) {
      const kids = [...set]
      _previewNestedByParent[parent] = kids   // related set for the Azure RBAC + workload passes
      for (const kid of kids) nestedReq.push(...roleSubRequests(kid, parent))
    }
    if (diagGid) diag.push(`fan-out: down members=${dDown}, up memberOf=${dUp}, related groups queried=${(relatedByParent.get(diagGid) || new Set()).size}`)
    if (nestedReq.length) ingest(await graphBatch(token, nestedReq))
  }

  // Finalize + persist the cache.
  for (const gid of toFetch) {
    const items = acc.get(gid).items
    out.set(gid, items)
    cache[gid] = { items, ts: now }
    done++
    if (onProgress) onProgress(done, total, 'entra')
  }
  try { await roleCacheWrite(cache) } catch (_) {}

  // Detailed single-group diagnostics (per endpoint + per fan-out direction + total).
  if (diagGid) {
    diag.push(`TOTAL Entra roles: ${(out.get(diagGid) || []).length}`)
    lastPreviewDiag = `SHOW ROLES (Entra) ${diagGid}\n  ` + diag.join('\n  ')
    try { logDiag(lastPreviewDiag) } catch (_) {}
    try { refreshDiagnosticsPanel() } catch (_) {}
  }
  return out
}

// Bulk Azure RBAC via Azure Resource Graph. One KQL query, all subscriptions
// the user can read, filtered by principalId. Joins roleDefinitions inline so
// the role NAME comes back with the result -- no per-role lookup needed.
// Returns Map<groupId, [{ roleName, scope }]>.
async function bulkLoadAzureRolesForGroups(armToken, groupIds) {
  const out = new Map()
  if (!armToken || !groupIds || !groupIds.length) return out
  const inList = groupIds.map(g => `'${g}'`).join(',')
  // Cover BOTH active role assignments AND PIM-eligible Azure assignments (the design's
  // indirect links can be "Eligible / Active"), so an Azure role a (nested) group is ELIGIBLE
  // for shows in Show Roles too — not only active ones. Same property shape (principalId /
  // roleDefinitionId / scope) across both resource types.
  const query = `
    authorizationresources
    | where type in~ ("microsoft.authorization/roleassignments", "microsoft.authorization/roleeligibilityscheduleinstances")
    | extend principalId = tostring(properties.principalId)
    | extend roleDefinitionId = tostring(properties.roleDefinitionId)
    | extend scope = tostring(properties.scope)
    | where principalId in (${inList})
    | join kind=leftouter (
        authorizationresources
        | where type =~ "microsoft.authorization/roledefinitions"
        | extend roleName = tostring(properties.roleName)
        | project roleDefId = id, roleName
      ) on $left.roleDefinitionId == $right.roleDefId
    | project principalId, roleName, scope
  `.trim()

  try {
    const res = await fetchWithTimeout('https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01', {
      method: 'POST',
      headers: { Authorization: `Bearer ${armToken}`, 'Content-Type': 'application/json; charset=utf-8' },
      body: JSON.stringify({ query, options: { resultFormat: 'objectArray' } })
    })
    if (!res.ok) {
      const t = await res.text()
      console.warn(`[PIM Activator] Azure Resource Graph query failed: ${res.status} ${t.substring(0, 300)}`)
      return out
    }
    const j = await res.json()
    for (const row of (j.data || [])) {
      const arr = out.get(row.principalId) || []
      arr.push({ roleName: row.roleName || '(unknown)', scope: row.scope || '/' })
      out.set(row.principalId, arr)
    }
  } catch (e) {
    console.warn('[PIM Activator] Azure Resource Graph call failed:', e?.message || e)
  }
  return out
}

// ---- Plan A: lazy per-group role preview (load ON EXPAND, not at startup) ----
// Startup used to eagerly fetch the transitive role preview for EVERY eligible
// group (N Entra roleAssignments calls + role-definitions + an ARG query) and
// show "Loading roles..." for 10-15s. Those rows are collapsed by default, so
// the work was wasted until the user expanded a group. Now the previews load
// per group, on first expand, via loadRolePreviewForGroup().
let _previewRoleDefs = null   // role-definition id->name map, fetched once, reused
function buildEntraPreviewLazy(items, roleDefsMap) {
  const seen = new Set(); const out = []
  for (const a of (items || [])) {
    // Prefer the real name from the $expand=roleDefinition enumeration; fall back
    // to the shared role-def map, then the raw id (last resort).
    const roleName = a.roleName || (roleDefsMap && roleDefsMap[a.roleDefinitionId]) || a.roleDefinitionId
    const scopeObj = parseDirectoryScopeSync(a.directoryScopeId)
    const scopeKey = scopeObj.kind === 'au'     ? `au:${scopeObj.auId}` :
                     scopeObj.kind === 'tenant' ? 'tenant' :
                     scopeObj.kind === 'other'  ? `other:${scopeObj.raw}` : 'unknown'
    const k = `${roleName}|${scopeKey}`
    if (seen.has(k)) continue
    seen.add(k)
    out.push({ roleName, scope: summariseScopes([scopeObj]) })
  }
  out.sort((a, b) => (a.roleName || '').localeCompare(b.roleName || '')
                   || (a.scope || '').localeCompare(b.scope || ''))
  return out
}
function buildAzurePreviewLazy(items, subNameById) {
  const seen = new Set(); const out = []
  for (const a of (items || [])) {
    const roleName = a.roleName || '(unknown role)'
    const rawScope = a.scope || '/'
    const k = `${roleName}|${rawScope}`
    if (seen.has(k)) continue
    seen.add(k)
    out.push({ roleName, scope: describeArmScope(rawScope, subNameById) })
  }
  out.sort((a, b) => (a.roleName || '').localeCompare(b.roleName || '')
                   || (a.scope || '').localeCompare(b.scope || ''))
  return out
}
// Fetch ONE group's Entra + Azure transitive role preview, set it on the row,
// and re-render. Idempotent + guarded: no-op if already loaded or in flight.
// Fail-soft: on any error the row settles to an empty preview (never stuck).
async function loadRolePreviewForGroup(r) {
  if (!r || r.kind !== 'group') return
  if (r._previewFetching) return
  if (r.previewEntraRoles !== undefined || r.previewAzureRoles !== undefined) return  // already loaded
  r._previewFetching = true
  r._previewError = false
  let gotAnyToken = false
  try { render() } catch (_) {}
  try {
    // The user explicitly clicked, so an interactive sign-in is acceptable if the
    // silent refresh has expired -- otherwise the preview would silently come back
    // empty (a stale/expired token => no roles => blank box, the reported bug).
    // acquireGraphToken returns an OBJECT { accessToken, account, ... } -- the Graph
    // helpers want the raw JWT STRING. Passing the object here made every preview
    // query send "Bearer [object Object]" => 401 "JWT is not well formed (no dots)",
    // so the row fell back to the name guess. THIS is the regression introduced when
    // the eager fanout was made lazy. Extract the access-token string (as every other
    // caller does) before any Graph call.
    let tokenObj = await acquireGraphToken({ interactive: false }).catch(() => null)
    if (!tokenObj) tokenObj = await acquireGraphToken({ interactive: true }).catch(() => null)
    const token = (tokenObj && tokenObj.accessToken) ? tokenObj.accessToken : null
    if (token) {
      gotAnyToken = true
      if (!_previewRoleDefs) {
        const rd = await loadRoleDefinitions(token).catch(() => ({ idToName: {} }))
        _previewRoleDefs = rd.idToName || {}
      }
      const be = await bulkLoadEntraRolesForGroups(token, [r.groupId]).catch(() => new Map())
      r.previewEntraRoles = buildEntraPreviewLazy(be.get(r.groupId) || [], _previewRoleDefs)
    }
    if (r.previewEntraRoles === undefined) r.previewEntraRoles = []
    const armToken = await getArmToken().catch(() => null)
    if (armToken) {
      gotAnyToken = true
      // Query Azure RBAC for the group AND its nested (indirect) groups (PIM v2 nesting) — the
      // nested set was discovered by the Entra fan-out above — so Azure roles granted via a
      // nested group show too, not only roles assigned to the group directly.
      const nested = _previewNestedByParent[r.groupId] || []
      const azIds = [r.groupId, ...nested]
      const ba = await bulkLoadAzureRolesForGroups(armToken, azIds).catch(() => new Map())
      const subNameById = Object.fromEntries((armSubscriptionsCache || []).map(s => [s.id, s.name]))
      const azAll = []
      for (const id of azIds) for (const x of (ba.get(id) || [])) azAll.push(x)
      r.previewAzureRoles = buildAzurePreviewLazy(azAll, subNameById)
      // Azure diagnostics (operator 2026-06-25): make an empty Azure result explainable. Note
      // Resource Graph indexes role assignments within subscriptions/management groups — an
      // assignment at TENANT ROOT ("/") scope (e.g. Tenant Root Owner) is NOT indexed there and
      // is unreadable without access at "/", so a legit 0 there falls back to the name guess.
      try {
        logDiag(`SHOW ROLES (Azure) ${r.groupId}\n  ARM token: present`
          + `\n  subscriptions readable: ${(armSubscriptionsCache || []).length}`
          + `\n  groups queried (self+nested): ${azIds.length}`
          + `\n  Azure assignments found: ${azAll.length}`)
        refreshDiagnosticsPanel()
      } catch (_) {}
    } else {
      try { logDiag(`SHOW ROLES (Azure) ${r.groupId}\n  ARM token: NONE (Azure not consented for this profile) — Azure roles can't be enumerated`); refreshDiagnosticsPanel() } catch (_) {}
    }
    if (r.previewAzureRoles === undefined) r.previewAzureRoles = []
    // Couldn't authenticate to EITHER plane => this is an error, not a genuine
    // "this group grants nothing". Flagging it lets render() offer a retry
    // instead of a misleading "no roles" (and never a blank box).
    if (!gotAnyToken) r._previewError = true
  } catch (e) {
    console.warn('[PIM Activator] lazy role preview failed:', e?.message || e)
    if (r.previewEntraRoles === undefined) r.previewEntraRoles = []
    if (r.previewAzureRoles === undefined) r.previewAzureRoles = []
    r._previewError = true
  } finally {
    r._previewFetching = false
    try { render() } catch (_) {}
  }
}

async function listAzureRoleAssignmentsForGroup(armToken, groupId) {
  // Querying at tenant root (/providers/Microsoft.Authorization/...) requires
  // the caller to have read permission at tenant root scope, which most users
  // DO NOT have (you'd need to be Global Admin with elevated access, or have
  // a role at tenant root). For everyone else that returns 403 AuthorizationFailed.
  //
  // Workaround: enumerate the subscriptions the user can read, then query
  // roleAssignments at each subscription scope (which the user CAN read if
  // they have at least Reader on that subscription). Aggregate + dedupe by
  // assignment id. Misses tenant-root and management-group assignments for
  // users who aren't tenant-level readers, but catches every assignment in
  // the subscriptions they actually touch.

  const subs = await listUserSubscriptions(armToken)
  if (!subs.length) {
    // Fallback: try the tenant-root query anyway in case the user IS a
    // tenant-level reader. If that 403s, surface a cleaner message.
    const url = `https://management.azure.com/providers/Microsoft.Authorization/roleAssignments?$filter=principalId+eq+%27${groupId}%27&api-version=2022-04-01`
    const res = await fetchWithTimeout(url, { headers: { Authorization: `Bearer ${armToken}` } })
    if (!res.ok) {
      const err = new Error('Account lacks Azure read permission at tenant root scope')
      err.status = res.status
      throw err
    }
    const j = await res.json()
    return j.value || []
  }

  const seen = new Set()
  const out  = []
  for (const sub of subs) {
    const url = `https://management.azure.com/subscriptions/${sub.id}/providers/Microsoft.Authorization/roleAssignments?$filter=principalId+eq+%27${groupId}%27&api-version=2022-04-01`
    try {
      const res = await fetchWithTimeout(url, { headers: { Authorization: `Bearer ${armToken}` } })
      if (!res.ok) continue   // skip subs the user can't list roleAssignments in
      const j = await res.json()
      for (const a of (j.value || [])) {
        if (seen.has(a.id)) continue
        seen.add(a.id)
        // Stash the subscription display name so the renderer can show it
        a._subscriptionName = sub.name
        out.push(a)
      }
    } catch {
      // ignore per-sub failures; aggregate what we can
    }
  }
  return out
}

let armRoleNameCache = {}   // { fullRoleDefinitionId: displayName }
async function resolveArmRoleName(armToken, roleDefinitionId) {
  if (!roleDefinitionId) return '(unknown role)'
  if (roleDefinitionId in armRoleNameCache) return armRoleNameCache[roleDefinitionId]
  try {
    const url = `https://management.azure.com${roleDefinitionId}?api-version=2022-04-01`
    const res = await fetchWithTimeout(url, { headers: { Authorization: `Bearer ${armToken}` } })
    if (res.ok) {
      const j = await res.json()
      armRoleNameCache[roleDefinitionId] = j?.properties?.roleName || roleDefinitionId
    } else {
      armRoleNameCache[roleDefinitionId] = roleDefinitionId.split('/').pop()   // GUID fallback
    }
  } catch {
    armRoleNameCache[roleDefinitionId] = '(lookup failed)'
  }
  return armRoleNameCache[roleDefinitionId]
}

// Turn /subscriptions/<sub>/resourceGroups/<rg>/providers/... -> human-readable
function describeArmScope(scopeStr, subNameById) {
  if (!scopeStr || scopeStr === '/')                  return '(tenant root)'
  if (scopeStr.startsWith('/providers/Microsoft.Management/managementGroups/')) {
    return `Management Group '${scopeStr.split('/').pop()}'`
  }
  // Show subscription friendly name when available
  const subMatch = scopeStr.match(/^\/subscriptions\/([^/]+)$/)
  if (subMatch) {
    const name = subNameById ? subNameById[subMatch[1]] : null
    return name ? `Subscription '${name}'` : `Subscription '${subMatch[1]}'`
  }
  const rg = scopeStr.match(/^\/subscriptions\/([^/]+)\/resourceGroups\/([^/]+)$/)
  if (rg) {
    const subName = subNameById ? subNameById[rg[1]] : null
    return subName ? `Resource group '${rg[2]}' in '${subName}'` : `Resource group '${rg[2]}'`
  }
  return scopeStr   // resource-scoped or something unusual; show raw
}

async function resolveAuDisplayName(token, auId) {
  if (auId in auNameCache) return auNameCache[auId]
  try {
    const res = await graph(token, 'GET', `/directory/administrativeUnits/${auId}?$select=id,displayName`)
    auNameCache[auId] = res?.displayName || null
  } catch (e) {
    // 404 (stale) or 403 (insufficient consent) -> cache the failure as null
    // so the renderer can degrade to a friendly "N Administrative Units"
    // label instead of showing a GUID or "__err".
    auNameCache[auId] = null
  }
  // Fire-and-forget persistence so subsequent popup-opens reuse the cached
  // names without round-tripping to Graph.
  persistAuCache()
  return auNameCache[auId]
}

// Synchronous variant for the bulk-fetch path -- uses whatever's already in
// auNameCache (populated lazily as the user opens popups over time). AU
// names that aren't cached yet return name=null and the renderer degrades
// gracefully to "scoped to N Administrative Units".
function parseDirectoryScopeSync(directoryScopeId) {
  if (!directoryScopeId)         return { kind: 'unknown' }
  if (directoryScopeId === '/')  return { kind: 'tenant' }
  const m = directoryScopeId.match(/^\/administrativeUnits\/([0-9a-fA-F-]{36})$/)
  if (m) return { kind: 'au', auId: m[1], name: (m[1] in auNameCache ? auNameCache[m[1]] : null) }
  return { kind: 'other', raw: directoryScopeId }
}

// Returns structured scope info so the renderer can group/summarise instead of
// showing raw GUIDs (which end-users cannot act on or interpret).
async function describeDirectoryScope(token, directoryScopeId) {
  if (!directoryScopeId)         return { kind: 'unknown' }
  if (directoryScopeId === '/')  return { kind: 'tenant' }
  const auMatch = directoryScopeId.match(/^\/administrativeUnits\/([0-9a-fA-F-]{36})$/)
  if (auMatch) {
    const name = await resolveAuDisplayName(token, auMatch[1])
    return { kind: 'au', auId: auMatch[1], name }   // name is null when lookup fails
  }
  return { kind: 'other', raw: directoryScopeId }
}

async function loadMyAccessTab(token, { force = false } = {}) {
  if (myAccessLoading) return
  // Cache hit?
  if (!force && myAccessCache && (Date.now() - myAccessCache.ts) < MYACCESS_CACHE_MS) {
    renderMyAccess(myAccessCache.rows)
    return
  }

  myAccessLoading = true
  // Single loading indicator only -- the progress-bar label below
  // ('Loading active PIM memberships...') is the one shown; keep this status
  // line blank so the two don't appear stacked/redundant. 2026-06-17.
  els.myAccessStatus.textContent = ''
  els.myAccessStatus.classList.remove('err')
  els.myAccessList.innerHTML = ''

  // Show the My Access progress bar in INDETERMINATE mode straight away --
  // gives the user a visible "we're working" cue during the initial Graph
  // call (paginated assignmentScheduleInstances + name hydration) before we
  // know totals. Mode flips to determinate once the per-group role fetch
  // starts (handled lower down by tickMyAccessProgress).
  const maBp     = document.getElementById('myaccess-progress')
  const maBpLbl  = document.getElementById('myaccess-progress-label')
  const maBpCnt  = document.getElementById('myaccess-progress-count')
  const maBpBar  = document.getElementById('myaccess-progress-bar')
  if (maBp) maBp.style.display = ''
  if (maBpLbl) maBpLbl.textContent = 'Loading active PIM assignments...'
  if (maBpCnt) maBpCnt.textContent = ''
  if (maBpBar) maBpBar.classList.add('indeterminate')

  try {
    // 1. Active PIM-for-Groups memberships + active direct (PIM v1) Entra
    //    roles + active direct Azure RBAC roles. All three fetched in
    //    parallel; each has its own catch so a permission or 404 on one
    //    surface can't blank the whole tab.
    let armTokenEarly = null
    try { armTokenEarly = await getArmToken() } catch { /* ARM optional */ }

    const [instances, directEntraActive, directAzureActive] = await Promise.all([
      listActiveGroupAssignmentsForMe(token).catch(() => []),
      listActiveDirectEntraRolesForMe(token).catch(() => []),
      armTokenEarly ? listActiveDirectAzureRbacForMe(armTokenEarly).catch(() => []) : Promise.resolve([]),
    ])

    if (!instances.length && !directEntraActive.length && !directAzureActive.length) {
      myAccessCache = { ts: Date.now(), rows: [] }
      els.myAccessStatus.textContent = ''
      els.myAccessList.innerHTML = '<div class="empty">No active PIM assignments right now. Activate one from the Activate tab.</div>'
      if (maBp) maBp.style.display = 'none'   // hide the "Loading active PIM memberships..." bar (it looked stuck)
      myAccessLoading = false                 // release the load lock so a later refresh isn't blocked
      updateBadges()
      myAccessLoadedOnce = true
      return
    }

    // 2. Hydrate group names + role definitions in parallel.
    const groupIds = [...new Set(instances.map(x => x.groupId))]
    let names = {}
    let roleDefs = { idToName: {} }
    try {
      [names, roleDefs] = await Promise.all([
        hydrateGroupNames(token, groupIds),
        loadRoleDefinitions(token).catch(e => {
          console.warn('roleDefinitions load failed:', e)
          return { idToName: {} }
        })
      ])
    } catch (e) {
      console.warn('myAccess preload failed:', e)
    }

    // 3. Build rows (no per-group role lookup yet -- defer to render so each
    //    row can show a per-group loading state + per-group error). Three
    //    kinds: 'group' (existing PIM v2 path), 'entraDirect' (PIM v1
    //    direct Entra role), 'azureDirect' (PIM v1 direct Azure RBAC).
    const groupRows = instances.map(x => ({
      kind: 'group',
      rowKey: `group:${x.groupId}`,
      groupId: x.groupId,
      displayName: names[x.groupId] || x.groupId,
      startDateTime: x.startDateTime,
      endDateTime: x.endDateTime,
      accessId: x.accessId,
      roles: null,            // Entra: null = not loaded yet
      rolesError: null,
      azureRoles: null,       // Azure RBAC: null = not loaded yet
      azureRolesError: null
    }))

    const entraDirectRows = (directEntraActive || []).map(x => ({
      kind: 'entraDirect',
      rowKey: `entraDirect:${x.roleDefinitionId}:${x.directoryScopeId || '/'}`,
      roleDefinitionId: x.roleDefinitionId,
      directoryScopeId: x.directoryScopeId || '/',
      displayName: x.roleDefinition?.displayName || x.roleDefinitionId,
      startDateTime: x.startDateTime,
      endDateTime: x.endDateTime,
    }))

    // Pre-resolve AU display names referenced by direct (PIM v1) Entra rows so
    // the scope label renders as the AU name instead of a raw GUID. Mirrors the
    // same pattern in the Activate tab loader.
    {
      const auIds = new Set()
      const auRe  = /^\/administrativeUnits\/([0-9a-fA-F-]{36})$/
      for (const r of entraDirectRows) {
        const m = (r.directoryScopeId || '').match(auRe)
        if (m && !(m[1] in auNameCache)) auIds.add(m[1])
      }
      if (auIds.size) {
        await Promise.all([...auIds].map(id => resolveAuDisplayName(token, id).catch(() => null)))
      }
    }

    const azureDirectRows = (directAzureActive || []).map(x => {
      const p = x.properties || {}
      const scope = p.scope || `/subscriptions/${x._subscriptionId}`
      const roleName = p.expandedProperties?.roleDefinition?.displayName
        || p.roleDefinitionId?.split('/').pop()
        || '(unknown role)'
      const scopeName = p.expandedProperties?.scope?.displayName || scope
      return {
        kind: 'azureDirect',
        rowKey: `azureDirect:${p.roleDefinitionId}:${scope}`,
        roleDefinitionId: p.roleDefinitionId,
        armScope: scope,
        principalId: p.principalId || currentAccount.localAccountId,
        displayName: `${roleName} @ ${scopeName}`,
        startDateTime: p.startDateTime,
        endDateTime: p.endDateTime,
      }
    })

    const rows = [...groupRows, ...entraDirectRows, ...azureDirectRows].sort((a, b) => {
      // Newest activation first -- user sees what they just activated at the
      // top, long-standing eligibilities (months-old memberships) at the
      // bottom. Prevents the "mix of active permissions" confusion where
      // recent activations got buried alphabetically.
      const ta = a.startDateTime ? Date.parse(a.startDateTime) : 0
      const tb = b.startDateTime ? Date.parse(b.startDateTime) : 0
      return tb - ta
    })

    myAccessCache = { ts: Date.now(), rows }
    const cntGroups = rows.filter(r => r.kind === 'group').length
    const cntED     = rows.filter(r => r.kind === 'entraDirect').length
    const cntAD     = rows.filter(r => r.kind === 'azureDirect').length
    const parts = []
    if (cntGroups) parts.push(`${cntGroups} group membership${cntGroups === 1 ? '' : 's'}`)
    if (cntED)     parts.push(`${cntED} direct Entra role${cntED === 1 ? '' : 's'}`)
    if (cntAD)     parts.push(`${cntAD} direct Azure RBAC role${cntAD === 1 ? '' : 's'}`)
    els.myAccessStatus.textContent = parts.length ? `Active: ${parts.join(', ')}.` : ''
    renderMyAccess(rows)
    updateBadges()
    myAccessLoadedOnce = true

    // 4. Bulk role fetch. ONE Graph $filter-in call (chunked + parallel) for
    //    Entra; ONE Azure Resource Graph KQL for Azure RBAC. Both fire at
    //    the same time + render independently as each completes -- user sees
    //    Entra roles first (faster), Azure roles arrive seconds later.
    //    Replaces v2.4.27's per-row sequential loop (1 call per group per
    //    type = 30+ Graph calls for 15 groups; now 2-3 total).
    // (groupIds already declared at the top of this function from instances.)
    const armToken = await getArmToken()

    function attachEntra(bulkEntra) {
      // Only group rows need bulk-Entra hydration (the "this group grants
      // these Entra roles" data). Direct rows ARE the role and skip this.
      for (const r of rows) {
        if (r.kind !== 'group') continue
        const entra = bulkEntra.get(r.groupId) || []
        r.roles = entra.map(a => ({
          roleName: roleDefs.idToName[a.roleDefinitionId] || a.roleDefinitionId,
          // For My Access we keep the structured scope descriptor (for the
          // "in AU X" grouping etc.) -- it's resolved synchronously off the
          // already-populated auNameCache and directoryScopeId string match.
          scope: parseDirectoryScopeSync(a.directoryScopeId)
        }))
        r.rolesError = null
      }
      renderMyAccess(rows)
    }
    function attachAzure(bulkAzure) {
      const subNameById = Object.fromEntries((armSubscriptionsCache || []).map(s => [s.id, s.name]))
      for (const r of rows) {
        if (r.kind !== 'group') continue
        const azure = bulkAzure.get(r.groupId) || []
        r.azureRoles = azure.map(a => ({
          roleName: a.roleName,
          scope:    describeArmScope(a.scope, subNameById)
        }))
        r.azureRolesError = null
      }
      renderMyAccess(rows)
    }

    if (!armToken) {
      for (const r of rows) {
        if (r.kind !== 'group') continue
        r.azureRoles = []
        r.azureRolesNeedConsent = true
      }
    }

    // Progress bar -- same UX as the Activate tab. N per-group Entra calls
    // plus 1 ARG call (or 0 if no ARM token). Counters tracked separately
    // so an Azure tick can never get overwritten by a later Entra callback.
    const maProgressTotal = groupIds.length + (armToken ? 1 : 0)
    let maEntraDone = 0
    let maAzureDone = 0
    const mbp      = document.getElementById('myaccess-progress')
    const mbpLabel = document.getElementById('myaccess-progress-label')
    const mbpCount = document.getElementById('myaccess-progress-count')
    const mbpBar   = document.getElementById('myaccess-progress-bar')
    const mbpShownAt = Date.now()
    function tickMyAccessProgress(label) {
      if (!mbp) return
      mbp.style.display = ''
      if (mbpBar) mbpBar.classList.remove('indeterminate')
      const done = maEntraDone + maAzureDone
      const pct = maProgressTotal ? Math.round((done / maProgressTotal) * 100) : 0
      if (mbpLabel) mbpLabel.textContent = label ? `${label} ${pct}%` : `Fetching role assignments... ${pct}%`
      if (mbpCount) mbpCount.textContent = `${done} / ${maProgressTotal}`
      if (mbpBar)   mbpBar.style.width   = `${pct}%`
      if (done >= maProgressTotal) {
        const elapsed = Date.now() - mbpShownAt
        const hideDelay = Math.max(800, 1500 - elapsed)
        setTimeout(() => { if (mbp) mbp.style.display = 'none' }, hideDelay)
      }
    }
    tickMyAccessProgress('Fetching role assignments...')

    const tasks = []
    tasks.push((async () => {
      try {
        const be = await bulkLoadEntraRolesForGroups(token, groupIds, (done) => {
          maEntraDone = done
          tickMyAccessProgress('Fetching Entra roles...')
        })
        attachEntra(be)
      } catch (e) { console.warn('bulk Entra (my access):', e?.message || e) }
    })())
    if (armToken) {
      tasks.push((async () => {
        try {
          const ba = await bulkLoadAzureRolesForGroups(armToken, groupIds)
          attachAzure(ba)
        } catch (e) { console.warn('bulk Azure (my access):', e?.message || e) }
        finally { maAzureDone = 1; tickMyAccessProgress('Fetching Azure RBAC...') }
      })())
    }
    await Promise.all(tasks)
  } catch (e) {
    console.error('My Access load failed:', e)
    if (e.stale) {
      els.myAccessStatus.textContent = 'Session expired -- signing in again...'
      return triggerInteractiveReauth(`Your session expired while loading My Access (${e.message}).`)
    }
    els.myAccessStatus.textContent = `Failed to load: ${e.message}`
    els.myAccessStatus.classList.add('err')
  } finally {
    myAccessLoading = false
  }
}

// Categorise a group by its NAME (cheap, instant, predictable -- the
// customer owns the naming convention). Doesn't depend on Graph data so
// section headers + group rows render immediately. Each customer's naming
// convention is different; customisation is on the roadmap (would extend
// the onboarding wizard's saved config):
//
//   entraGroupRegex   -- match for the "Entra" bucket   (default: "Entra")
//   azureGroupRegex   -- match for the "Azure" bucket   (default: "AzRes|Azure")
//
// Groups that match neither pattern land in the "PIM for Groups (Workload
// RBAC delegations)" bucket. Both patterns are case-insensitive.
let __cachedCategoriseRegexes = null
function getCategoriseRegexes() {
  if (__cachedCategoriseRegexes) return __cachedCategoriseRegexes
  function tryCompile(pattern, fallback) {
    try { return new RegExp(pattern, 'i') }
    catch (e) {
      console.warn(`[PIM Activator] invalid regex "${pattern}", using default "${fallback}"`)
      return new RegExp(fallback, 'i')
    }
  }
  // Defaults match common naming patterns from real tenants:
  //   "Entra"        -- substring match, case-insensitive
  //   "AzRes|Azure"  -- substring match, case-insensitive
  // Customers without these substrings get the defaults; per-tenant regex
  // overrides are future work (would be added to the onboarding wizard).
  __cachedCategoriseRegexes = {
    entra: tryCompile(cfg.entraGroupRegex || 'Entra', 'Entra'),
    azure: tryCompile(cfg.azureGroupRegex || '(AzRes|Azure)', '(AzRes|Azure)')
  }
  return __cachedCategoriseRegexes
}

// Categorise a row -- prefers naming convention (instant, customer-configured
// regex), falls back to role data (accurate but requires Graph calls). Pass
// the full row when available so the fallback can inspect roles/azureRoles;
// pass just the name string from the Activate tab where role data isn't
// queried.
function categoriseGroupByName(nameOrRow) {
  const row  = (typeof nameOrRow === 'object' && nameOrRow) ? nameOrRow : null
  const name = row ? row.displayName : nameOrRow
  const n = String(name || '')
  const r = getCategoriseRegexes()
  if (r.entra.test(n)) return 'entra'
  if (r.azure.test(n)) return 'azure'
  // Fallback: customer without a naming convention -- use whatever role data
  // we have for the row to make a best-effort placement. If no role data yet
  // (still loading, or Activate tab where we don't query roles), default to
  // workload.
  if (row) {
    if (row.azureRoles && row.azureRoles.length > 0) return 'azure'
    if (row.roles      && row.roles.length      > 0) return 'entra'
  }
  return 'workload'   // Defender, Intune, PowerBI, custom apps, or unknown.
}

// Derive the granted role from the GROUP NAME using the PIM Manager naming
// convention (e.g. "PIM-Entra-ID-ApplicationAdministrator-L1-T0-CP-ID" ->
// "Application Administrator"). This is the authoritative fallback when the
// Graph role query returns nothing -- a role group is usually only ELIGIBLE
// (not actively assigned) for its directory role via PIM-for-Groups, and that
// eligibility can be invisible to a non-privileged token; the role it grants is
// nevertheless encoded in the name by design. Returns null when the name does
// NOT match the convention (so we never invent a role for an arbitrary group).
function deriveRoleFromGroupName(name) {
  const orig = String(name || '').trim()
  if (!orig) return null
  // Strip the "PIM-<plane>-" prefix (Entra ID / Entra / AzRes / Azure).
  let s = orig.replace(/^PIM[-_\s]+(?:Entra[-_\s]*ID|Entra|AzRes|Azure)[-_\s]+/i, '')
  const stripped = s !== orig
  // Cut everything from the first tier/level marker (-L1 / -T0 / ...).
  const cut = s.search(/[-_\s][LT]\d/i)
  const hasMarker = cut > 0
  if (!stripped && !hasMarker) return null   // not our convention -- don't guess
  if (hasMarker) s = s.slice(0, cut)
  // Hyphens/underscores -> spaces, then split PascalCase into words.
  s = s.replace(/[-_]+/g, ' ')
       .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
       .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
       .replace(/\s+/g, ' ')
       .trim()
  return s || null
}

function renderMyAccess(rows) {
  els.myAccessList.innerHTML = ''
  if (!rows.length) {
    els.myAccessList.innerHTML = '<div class="empty">No active PIM assignments right now. Activate one from the Activate tab.</div>'
    return
  }

  // Global banner when Azure RBAC consent is missing -- replaces per-row
  // "needs user_impersonation consent" repetition. Also calls out the
  // 1-3 min propagation delay that catches users between "consent accepted"
  // and "ARM actually returns role assignments instead of 403".
  if (rows.some(r => r.azureRolesNeedConsent)) {
    const banner = document.createElement('div')
    banner.style.cssText = 'background:#fff8c5;border:1px solid #d4a72c;border-radius:6px;padding:8px 10px;margin:6px 0 10px 0;font-size:12px;color:#633c01;line-height:1.4;'
    banner.innerHTML = `
      Azure RBAC roles not visible yet. Click <strong>Re-sign in</strong>, wait 1-3 min for Azure to propagate, then <strong>Refresh</strong>.
    `
    els.myAccessList.appendChild(banner)
  }

  // Pull starred rows into a top-level Favorites section spanning every
  // category -- mirrors the Activate tab. Favorites are keyed by rowKey,
  // which is shared between tabs (group:{gid} / entraDirect:... /
  // azureDirect:...), so starring a row anywhere highlights it everywhere.
  const favs           = rows.filter(r => isFavorite(r.rowKey || r.groupId))
  const nonFavs        = rows.filter(r => !isFavorite(r.rowKey || r.groupId))

  // Categorise. Direct (PIM v1) rows know their surface directly from the
  // API; group rows (PIM v2) fall back to regex-by-name categorisation.
  const entraDirect    = nonFavs.filter(r => r.kind === 'entraDirect')
  const azureDirect    = nonFavs.filter(r => r.kind === 'azureDirect')
  const entraGroups    = nonFavs.filter(r => r.kind === 'group' && categoriseGroupByName(r.displayName) === 'entra')
  const azureGroups    = nonFavs.filter(r => r.kind === 'group' && categoriseGroupByName(r.displayName) === 'azure')
  const workloadGroups = nonFavs.filter(r => r.kind === 'group' && categoriseGroupByName(r.displayName) === 'workload')

  const sectionHelp = {
    entraDirect: 'Role assigned directly to the user (no PIM group in between).',
    azureDirect: 'Azure RBAC role assigned directly to the user at the listed scope.',
    entra:       'Groups that grant Entra admin roles. Roles listed under each row.',
    azure:       'Groups that grant Azure RBAC roles. Roles listed under each row.',
    workload:    ''
  }

  function renderSection(title, help, members) {
    if (!members.length) return
    const sec = document.createElement('div')
    sec.className = 'ma-section'
    sec.innerHTML = `${escapeHtml(title)} (${members.length})` +
      (help ? ` <span style="font-weight:400;color:#7d8590;font-size:11px;">&mdash; ${escapeHtml(help)}</span>` : '')
    els.myAccessList.appendChild(sec)
    for (const r of members) renderOneMyAccessRow(r)
  }

  // Favorites first (spans all categories). Bottom divider for visual break.
  renderSection('\u2605 Favorites',                            'Starred from the Activate tab. Click \u2605 to unfavorite.', favs)
  if (favs.length) {
    const div = document.createElement('div')
    div.style.cssText = 'border-top:3px double #d0d7de;margin:6px 0 0 0;'
    els.myAccessList.appendChild(div)
  }
  renderSection('Entra roles (direct)',                       sectionHelp.entraDirect, entraDirect)
  renderSection('Azure RBAC (direct)',                        sectionHelp.azureDirect, azureDirect)
  renderSection('Entra (via PIM group)',                      sectionHelp.entra,       entraGroups)
  renderSection('Azure RBAC (via PIM group)',                 sectionHelp.azure,       azureGroups)
  renderSection('PIM for Groups (Workload RBAC)', sectionHelp.workload,    workloadGroups)
}

function renderOneMyAccessRow(r) {
  const fmt = (iso) => iso ? fmtLocalDateTime(iso) : null
  const start = fmt(r.startDateTime)
  const end   = fmt(r.endDateTime) || 'permanent'
  const times = start ? `${start} &rarr; ${end}` : `ends ${end}`
  const row = document.createElement('div')
  row.className = 'ma-row'
  const rk = r.rowKey || r.groupId
  row.dataset.rk = rk
  const ticked = myAccessSelected.has(rk) ? 'checked' : ''
  const isFav = isFavorite(rk)
  const starColor = isFav ? '#d4a72c' : '#bbb'
  const starChar  = isFav ? '\u2605' : '\u2606'
  row.innerHTML = `
    <div class="ma-head" style="display:flex;align-items:flex-start;gap:8px;">
      <input type="checkbox" class="ma-pick" data-pick-rk="${escapeHtml(rk)}" ${ticked} title="Tick to include in bulk deactivate." style="margin-top:3px;flex-shrink:0;">
      <span class="ma-fav-toggle" data-fav-rk="${escapeHtml(rk)}" title="${isFav ? 'Unfavorite' : 'Favorite -- pins this row to the top'}" style="cursor:pointer;color:${starColor};font-size:15px;line-height:1;margin-top:2px;flex-shrink:0;user-select:none;">${starChar}</span>
      <div style="flex:1;min-width:0;">
        <div class="ma-name">${escapeHtml(r.displayName || rk)}</div>
        <div class="ma-times">${times}</div>
      </div>
      <button class="ma-deactivate" data-deact-rk="${escapeHtml(rk)}" title="Drop this assignment early -- you'll lose access immediately. Confirm prompt before it runs."
        style="background:#ffffff;color:#cf222e;border:1px solid #cf222e;border-radius:4px;padding:3px 10px;font-size:11px;font-weight:600;cursor:pointer;flex-shrink:0;">Deactivate</button>
    </div>
    <div class="ma-roles" data-roles-for="${escapeHtml(rk)}"></div>
  `
  els.myAccessList.appendChild(row)
  const star = row.querySelector('.ma-fav-toggle')
  if (star) star.onclick = (e) => {
    e.stopPropagation()
    toggleFavorite(rk)
    if (myAccessCache?.rows) renderMyAccess(myAccessCache.rows)
  }
  // Wire the tick checkbox
  const pick = row.querySelector('.ma-pick')
  if (pick) {
    pick.addEventListener('change', (e) => {
      if (e.target.checked) myAccessSelected.add(rk)
      else myAccessSelected.delete(rk)
      updateBulkDeactivateButton()
    })
  }
  // Wire the deactivate button (single row) -- two-click confirm because
  // window.confirm() is silently suppressed inside MV3 action popups.
  const btn = row.querySelector('.ma-deactivate')
  if (btn) {
    let armed = false
    let armTimer = null
    const originalText = btn.textContent
    const originalStyle = btn.style.cssText
    btn.addEventListener('click', async (e) => {
      e.stopPropagation()
      if (!armed) {
        armed = true
        btn.textContent = 'Click again to confirm'
        btn.style.cssText = `${originalStyle};background:#cf222e;color:#ffffff;border-color:#cf222e;`
        armTimer = setTimeout(() => {
          armed = false
          btn.textContent = originalText
          btn.style.cssText = originalStyle
        }, 5000)
        return
      }
      if (armTimer) { clearTimeout(armTimer); armTimer = null }
      armed = false
      btn.style.cssText = originalStyle
      btn.disabled = true
      btn.textContent = 'Deactivating...'
      try {
        const fresh = await acquireGraphToken({ interactive: false })
        const tk = fresh?.accessToken
        if (!tk) throw new Error('Not signed in')
        // A 2xx answer can still carry a Failed / Denied / Canceled request: check the answer before saying "Deactivated".
        let deactAnswer = null
        if (r.kind === 'entraDirect') {
          deactAnswer = await deactivateDirectEntraRole(tk, r.roleDefinitionId, r.directoryScopeId, 'User-initiated deactivation from PIM Activator')
        } else if (r.kind === 'azureDirect') {
          const arm = await getArmToken().catch(() => null)
          if (!arm) throw new Error('Azure RBAC deactivate needs an ARM token; re-sign in.')
          deactAnswer = await deactivateDirectAzureRbac(arm, r.armScope, r.roleDefinitionId, r.principalId, 'User-initiated deactivation from PIM Activator')
        } else {
          deactAnswer = await deactivateGroup(tk, r.groupId, 'User-initiated deactivation from PIM Activator')
        }
        const deactFail = deactivationFailure(deactAnswer)
        if (deactFail) throw new Error(deactFail)
        if (r.kind !== 'entraDirect' && r.kind !== 'azureDirect') {
          await rememberManualEnd(r.groupId)   // ACT-REAUTO: not auto-activated again until tomorrow
        }
        logDiag('Deactivated: ' + (r.displayName || r.groupName || r.groupId || r.rowKey || '(row)'))
        btn.textContent = 'Deactivated'
        btn.style.background = '#dafbe1'
        btn.style.color = '#1a7f37'
        btn.style.borderColor = '#1a7f37'
        // Show the "deactivating" box immediately (so the user sees it's working)
        // and refresh My Access now; then run the propagation watcher to settle
        // the Activate eligibility count as Entra revokes the unlocked access
        // (1-3 min). One watcher reflects the change up OR down. 2026-06-17.
        const scopeIds = r.groupId ? [r.groupId] : []
        setPropRowStatus(scopeIds, 'Deactivating — waiting for Entra PIM to revoke the permissions…', null, false)
        setTimeout(async () => {
          myAccessCache = null
          const fr = await acquireGraphToken({ interactive: false }).catch(() => null)
          if (fr?.accessToken) await loadMyAccessTab(fr.accessToken, { force: true })
          watchPropagation('deactivate', scopeIds)
        }, 800)
      } catch (err) {
        btn.disabled = false
        btn.textContent = 'Deactivate'
        if (err?.stale) {
          return triggerInteractiveReauth(`Your session expired while deactivating (${err.message}).`)
        }
        const m = (err && err.message) ? err.message : String(err)
        // A 404 "role assignment does not exist" means there is no time-bound
        // activation to drop -- typically a permanent/admin-assigned membership.
        // Don't show a scary failure; explain + refresh so the list reconciles.
        if (/404/.test(m) && /does not exist/i.test(m)) {
          alert('This assignment is permanent / admin-assigned, so it has no PIM activation to deactivate. To remove it, an administrator must change the assignment. Refreshing the list.')
          myAccessCache = null
          const fr2 = await acquireGraphToken({ interactive: false }).catch(() => null)
          if (fr2?.accessToken) await loadMyAccessTab(fr2.accessToken, { force: true })
          return
        }
        alert(`Deactivation failed: ${m}`)
      }
    })
  }
  updateMyAccessRoleSlot(r)
}

function updateMyAccessRoleSlot(r) {
  // A group can appear in TWO sections (Entra + Azure) once renderMyAccess
  // switches to the 3-category view, so update every matching slot.
  const slots = els.myAccessList.querySelectorAll(`[data-roles-for="${CSS.escape(r.groupId)}"]`)
  if (!slots.length) return
  for (const slot of slots) updateOneMyAccessRoleSlot(r, slot)
}

function updateOneMyAccessRoleSlot(r, slot) {
  if (!slot) return
  slot.innerHTML = ''
  if (r.roles === null) {
    const d = document.createElement('div')
    d.className = 'ma-role ma-loading'
    d.textContent = 'Loading role assignments...'
    slot.appendChild(d)
    return
  }
  if (r.rolesError) {
    const d = document.createElement('div')
    d.className = 'ma-role ma-err'
    d.textContent = `(could not load Entra roles: ${r.rolesError})`
    slot.appendChild(d)
  } else if (!r.roles.length) {
    // Skip rendering -- user explicitly asked to not show "no X assigned"
    // lines. Three permission types in this popup: PIM-for-Groups (the
    // parent row itself), Entra roles (this section), Azure RBAC (next).
    // If a section has nothing, the cleanest UX is silence.
  } else {
    // Collapse 8 "Groups Administrator AU <guid>" rows into one tidy row.
    // Group by roleName, summarise scopes. Then if there are MORE than 3
    // distinct role names (bundle groups can have 80+ roles),
    // default-collapse the list behind a "Show all N Entra roles" toggle so
    // the popup is readable.
    const byRole = new Map()
    for (const role of r.roles) {
      if (!byRole.has(role.roleName)) byRole.set(role.roleName, [])
      byRole.get(role.roleName).push(role.scope)
    }
    const roleEntries = [...byRole]
    const COLLAPSE_THRESHOLD = 3

    if (roleEntries.length > COLLAPSE_THRESHOLD) {
      // Collapsed summary line
      const summary = document.createElement('div')
      summary.className = 'ma-role ma-collapsed'
      summary.style.cursor = 'pointer'
      summary.innerHTML = `&#x21B3; <strong>${roleEntries.length} Entra roles granted by this group</strong> <span class="ma-scope">(click to expand)</span>`
      slot.appendChild(summary)

      const detail = document.createElement('div')
      detail.style.display = 'none'
      detail.style.marginLeft = '0'
      for (const [roleName, scopes] of roleEntries) {
        const s = summariseScopes(scopes)
        const d = document.createElement('div')
        d.className = 'ma-role'
        d.innerHTML = `&#x21B3; Entra role: <strong>${escapeHtml(roleName)}</strong> <span class="ma-scope">${escapeHtml(s)}</span>`
        detail.appendChild(d)
      }
      slot.appendChild(detail)

      summary.addEventListener('click', () => {
        const isOpen = detail.style.display !== 'none'
        detail.style.display = isOpen ? 'none' : 'block'
        summary.innerHTML = isOpen
          ? `&#x21B3; <strong>${roleEntries.length} Entra roles granted by this group</strong> <span class="ma-scope">(click to expand)</span>`
          : `&#x21B3; <strong>${roleEntries.length} Entra roles granted by this group</strong> <span class="ma-scope">(click to collapse)</span>`
      })
    } else {
      for (const [roleName, scopes] of roleEntries) {
        const summary = summariseScopes(scopes)
        const d = document.createElement('div')
        d.className = 'ma-role'
        d.innerHTML = `&#x21B3; Entra role: <strong>${escapeHtml(roleName)}</strong> <span class="ma-scope">${escapeHtml(summary)}</span>`
        slot.appendChild(d)
      }
    }
  }
  // Azure RBAC roles -- v2.4.18 onwards we actually query ARM for these.
  if (r.azureRoles === null) {
    const d = document.createElement('div')
    d.className = 'ma-role ma-loading'
    d.textContent = 'Loading Azure RBAC...'
    slot.appendChild(d)
  } else if (r.azureRolesNeedConsent) {
    // Suppress per-row consent message; one global banner at top of My Access
    // tab covers this (see renderMyAccess). Showing it per-row was spammy
    // when user hadn't yet consented to user_impersonation.
  } else if (r.azureRolesError) {
    const d = document.createElement('div')
    d.className = 'ma-role ma-err'
    d.innerHTML = `&#x21B3; Azure RBAC: <span class="ma-scope">${escapeHtml(r.azureRolesError)}</span>`
    slot.appendChild(d)
  } else if (!r.azureRoles.length) {
    // Skip rendering -- same rationale as the Entra section above. If this
    // group doesn't grant any Azure roles, just don't say anything.
  } else {
    // Group by Azure role name + scope summary
    const byRole = new Map()
    for (const role of r.azureRoles) {
      if (!byRole.has(role.roleName)) byRole.set(role.roleName, [])
      byRole.get(role.roleName).push(role.scope)
    }
    for (const [roleName, scopes] of byRole) {
      const unique = [...new Set(scopes)]
      const summary = unique.length === 1 ? unique[0] : `${unique.length} scopes (${unique.slice(0,3).join(', ')}${unique.length > 3 ? '...' : ''})`
      const d = document.createElement('div')
      d.className = 'ma-role ma-rbac'
      d.innerHTML = `&#x21B3; Azure RBAC: <strong>${escapeHtml(roleName)}</strong> <span class="ma-scope">at ${escapeHtml(summary)}</span>`
      slot.appendChild(d)
    }
  }
}

// ---------- Tabs ----------
function setActiveTab(name) {
  const isActivate = name === 'activate'
  els.tabBtnActivate.classList.toggle('active', isActivate)
  els.tabBtnMyAccess.classList.toggle('active', !isActivate)
  els.panelActivate.hidden = !isActivate
  els.panelMyAccess.hidden = isActivate
}

function updateBadges() {
  els.badgeActivate.textContent = String(eligibleRows.length || 0)
  // My Access count is meaningful only AFTER the tab has been loaded at
  // least once (cache is populated). Until then, show no number rather than
  // a misleading "0" -- the user opens the tab, sees the real count, and
  // the badge stays accurate from then on.
  if (myAccessCache?.rows) {
    els.badgeMyAccess.textContent = String(myAccessCache.rows.length)
    els.badgeMyAccess.style.display = ''
  } else {
    els.badgeMyAccess.textContent = ''
    els.badgeMyAccess.style.display = 'none'
  }
}

// ---------- Render ----------
function render() {
  els.list.innerHTML = ''
  const filter = els.search.value.trim().toLowerCase()
  const wl = els.workloadFilter ? els.workloadFilter.value : 'all'   // all|entra|azure|workload

  // The plane a row belongs to: direct (PIM v1) rows carry it in .kind; group
  // (PIM v2) rows are categorised by naming convention / role data.
  const rowPlane = (r) =>
    r.kind === 'entraDirect' ? 'entra' :
    r.kind === 'azureDirect' ? 'azure' :
    r.kind === 'group'       ? categoriseGroupByName(r.displayName) : 'workload'

  // Apply the workload + free-text filters first, then bucket by naming
  // convention so the section headers show counts of FILTERED rows.
  // BUGFIX 2026-06-20: the old free-text test indexed groupId WITHOUT a null guard,
  // which THREW on direct (PIM v1) rows that have no groupId -- aborting the whole
  // .filter() so typing anything (e.g. "az") silently broke the list. Now null-safe
  // (search displayName + groupId + rowKey), CONTAINS (not startsWith), multi-term.
  const terms = filter ? filter.split(/\s+/).filter(Boolean) : []
  const filtered = eligibleRows.filter(r => {
    if (wl !== 'all' && rowPlane(r) !== wl) return false
    if (!terms.length) return true
    const hay = `${r.displayName || ''} ${r.groupId || ''} ${r.rowKey || ''}`.toLowerCase()
    return terms.every(t => hay.includes(t))
  })

  if (!filtered.length) {
    els.list.innerHTML = `<div class="empty">${eligibleRows.length ? 'No rows match the filter.' : 'No eligible PIM assignments for your account.'}</div>`
    updateCount()
    return
  }

  // Pull starred rows out into a top-level "Favorites" section that spans
  // ALL categories. Inside the per-category sections below, favorites are
  // skipped (they already appear at the top) so the same row doesn't show
  // twice. v1.4.2+ -- replaces the per-section favorites pinning that the
  // earlier 1.4.0 ship used.
  // Nested permission-group rows (depth 1) render UNDER their parent role group
  // via a fold-out, NOT in the top-level buckets. Split them out here and index
  // them by parent so renderActivateRow can emit them beneath their parent.
  const topLevel = filtered.filter(r => !r.parentGroupId)
  const childrenByParent = new Map()
  for (const r of filtered) {
    if (!r.parentGroupId) continue
    if (!childrenByParent.has(r.parentGroupId)) childrenByParent.set(r.parentGroupId, [])
    childrenByParent.get(r.parentGroupId).push(r)
  }

  const favRows    = topLevel.filter(r => isFavorite(r.rowKey || r.groupId))
  const nonFavRows = topLevel.filter(r => !isFavorite(r.rowKey || r.groupId))

  // Direct (PIM v1) rows are categorised by their own .kind -- no regex
  // needed because the API tells us directly which surface they came from.
  // Group rows (PIM v2) keep the regex-driven categorisation since the only
  // signal we have is the displayName.
  const buckets = {
    favorites:   favRows,
    entraDirect: nonFavRows.filter(r => r.kind === 'entraDirect'),
    azureDirect: nonFavRows.filter(r => r.kind === 'azureDirect'),
    entra:       nonFavRows.filter(r => r.kind === 'group' && categoriseGroupByName(r.displayName) === 'entra'),
    azure:       nonFavRows.filter(r => r.kind === 'group' && categoriseGroupByName(r.displayName) === 'azure'),
    workload:    nonFavRows.filter(r => r.kind === 'group' && categoriseGroupByName(r.displayName) === 'workload')
  }

  function renderActivateRow(r) {
    const row = document.createElement('div')
    row.className = r.isActive ? 'row row-active-already' : 'row'
    if (r.isActive) row.style.cssText = 'opacity:0.55;background:#f6f8fa;'
    // Nested (depth 1) permission-group rows are indented + left-ruled so they
    // read as children of the role group they fold out from. Set individual
    // style props (not cssText) so this coexists with the active-row style.
    if (r.depth) { row.style.marginLeft = '26px'; row.style.borderLeft = '2px solid #d0d7de'; row.style.paddingLeft = '6px' }
    // While this row's propagation is still in flight, suppress the "already
    // active" badge -- the membership may be active but its effect hasn't fully
    // propagated yet; the progress line conveys the real state. Badge returns
    // once propagation settles (propRowStatus.done) or clears.
    const propInFlight = propRowStatus && r.groupId && propRowStatus.ids.has(r.groupId) && !propRowStatus.done
    const activeBadge = (r.isActive && !propInFlight)
      ? ' <span style="background:#dafbe1;color:#1a7f37;padding:1px 6px;border-radius:8px;font-size:10.5px;font-weight:600;margin-left:6px;">already active</span>'
      : ''
    // Only show "ends ..." for rows that are CURRENTLY ACTIVE -- that timer
    // is the activation expiry the user can extend or surrender. For ELIGIBLE
    // (not-yet-activated) rows, r.endDateTime is the eligibility expiry (when
    // PIM removes the entitlement entirely -- typically months/years out and
    // irrelevant to the activation decision). Showing it misled users into
    // thinking they were already activated.
    const endLabel = r.isActive
      ? (r.endDateTime
          ? fmtLocalDateTime(r.endDateTime)
          : 'permanent')
      : null
    // Role preview: lines render once bulk pre-fetch attaches the data.
    // null = bulk fetch hasn't completed; show no line yet (silent loading).
    // [] = fetch done, group grants no roles of that type; skip.
    // v1.4.6+: show ALL roles + scopes per group, no roll-up. Role groups
    // in PIM Manager routinely have 10-30+ nested task-group grants and
    // the operator needs to see every line to evaluate the activation.
    const entraPreview = (r.previewEntraRoles || [])
    const entraExtra   = 0
    const azurePreview = (r.previewAzureRoles || [])
    const azureExtra   = 0

    function roleLines(items, extra, label, color) {
      if (!items.length) return ''
      const lines = items.map(x => `<div style="color:${color};font-size:11px;line-height:1.4;">&#x21B3; ${escapeHtml(label)}: <strong>${escapeHtml(x.roleName)}</strong> <span style="color:#7d8590;">${escapeHtml(typeof x.scope === 'string' ? x.scope : '')}</span></div>`)
      if (extra > 0) lines.push(`<div style="color:#7d8590;font-size:11px;">&#x21B3; +${extra} more</div>`)
      return lines.join('')
    }

    // Show "Loading roles..." while bulk fetch is in progress so the user
    // can tell "background fetch happening" vs "this group genuinely has no
    // roles". Bulk fetch sets previewEntraRoles + previewAzureRoles to an
    // array (possibly empty) when it completes; both undefined means the
    // fetch hasn't fired yet for this row.
    // Direct (PIM v1) rows ARE the role -- no preview lines needed (those
    // were a "this group grants these roles" hint, irrelevant when the row
    // is the role itself). Group rows keep the bulk-fetched preview.
    const idAttr = r.rowKey || `group:${r.groupId}`
    let rolesHtml = ''
    if (r.kind === 'group') {
      // Plan A: three states -- (1) fetching now -> "Loading roles...";
      // (2) not loaded yet -> a click-to-load affordance (count unknown until
      // the user expands, since we no longer prefetch); (3) loaded -> the
      // existing collapsed/expanded role list.
      const previewLoaded = r.previewEntraRoles !== undefined || r.previewAzureRoles !== undefined
      if (r._previewFetching) {
        // Operator: must say "Getting roles..." until collected, never go blank.
        rolesHtml = `<div style="color:#7d8590;font-size:11px;font-style:italic;">&#x21B3; Getting roles...</div>`
      } else if (!previewLoaded) {
        rolesHtml = `<div class="role-toggle" data-toggle-rk="${escapeHtml(idAttr)}" style="color:#0969da;font-size:11px;line-height:1.4;cursor:pointer;user-select:none;" title="Load and show the roles this group grants.">&#x25B6; <strong>Show Roles</strong> <span style="color:#7d8590;">(click to load)</span></div>`
      } else if (r._previewError) {
        // Load failed (e.g. token expired / Graph error). NEVER a blank box --
        // offer a retry. The toggle handler re-fetches a not-loaded row, so we
        // clear the loaded markers on click (see role-toggle handler).
        rolesHtml = `<div class="role-toggle role-retry" data-toggle-rk="${escapeHtml(idAttr)}" style="color:#cf222e;font-size:11px;line-height:1.4;cursor:pointer;user-select:none;" title="Couldn't load the roles. Click to try again.">&#x21BB; <strong>Couldn't load roles</strong> <span style="color:#7d8590;">(click to retry)</span></div>`
      } else {
        const totalLines = entraPreview.length + azurePreview.length
        const isCollapsed = collapsedRows.has(idAttr)
        if (totalLines === 0) {
          // No directly-resolvable Entra/Azure roles. This is NORMAL for a
          // PIM-for-Groups / workload group: it grants access via GROUP MEMBERSHIP
          // (Defender/Intune/PowerBI/custom apps), not a directory role or Azure
          // RBAC role, so the transitive role query is legitimately empty. Label it
          // by plane (operator: "write RBAC Assignment in Workload") instead of a
          // blank box or a misleading "no roles".
          const plane = categoriseGroupByName(r.displayName)
          const planeLabel = plane === 'azure' ? 'Azure' : (plane === 'entra' ? 'Entra ID' : 'Workload')
          // The Graph query came back empty, but for an Entra/Azure role group the
          // granted role is encoded in the name -- show it (e.g. "Application
          // Administrator") instead of a generic line. Falls through to the plane
          // label only when the name doesn't match the naming convention.
          const derivedRole = (plane === 'entra' || plane === 'azure') ? deriveRoleFromGroupName(r.displayName) : null
          if (derivedRole) {
            rolesHtml = `<div style="color:#57606a;font-size:11px;line-height:1.4;">&#x21B3; grants <strong>${escapeHtml(derivedRole)}</strong> <span style="color:#7d8590;">(${escapeHtml(planeLabel)} role &mdash; from group name)</span></div>`
          } else {
            rolesHtml = `<div style="color:#7d8590;font-size:11px;font-style:italic;">&#x21B3; RBAC Assignment in ${escapeHtml(planeLabel)}</div>`
          }
        } else if (isCollapsed) {
          rolesHtml = `<div class="role-toggle" data-toggle-rk="${escapeHtml(idAttr)}" style="color:#0969da;font-size:11px;line-height:1.4;cursor:pointer;user-select:none;" title="Show the roles this group grants.">&#x25B6; <strong>${totalLines} role${totalLines === 1 ? '' : 's'}</strong> <span style="color:#7d8590;">(click to expand)</span></div>`
        } else {
          const toggle = `<div class="role-toggle" data-toggle-rk="${escapeHtml(idAttr)}" style="color:#0969da;font-size:11px;line-height:1.4;cursor:pointer;user-select:none;" title="Hide the role list.">&#x25BC; <span style="color:#7d8590;">hide ${totalLines} role${totalLines === 1 ? '' : 's'}</span></div>`
          rolesHtml = toggle +
            roleLines(entraPreview, entraExtra, 'Entra',      '#0969da') +
            roleLines(azurePreview, azureExtra, 'Azure RBAC', '#0969da')
        }
      }
    } else if (r.kind === 'entraDirect' && r.directoryScopeId && r.directoryScopeId !== '/') {
      // Resolve "/administrativeUnits/{guid}" to the AU display name when the
      // pre-resolve pass populated auNameCache. Falls back to the raw scope
      // when the lookup failed (e.g. permission denied on Directory.Read.All
      // for that AU) so the operator can still see what scope the eligibility
      // targets even if we can't name it.
      const scopeObj = parseDirectoryScopeSync(r.directoryScopeId)
      const scopeLabel = summariseScopes([scopeObj])
      rolesHtml = `<div style="color:#7d8590;font-size:11px;line-height:1.4;">&#x21B3; scope: <strong>${escapeHtml(scopeLabel)}</strong></div>`
    }

    const isFav = isFavorite(idAttr)
    // Filled star = favorite, outline star = not. Clicking toggles + persists.
    // Sort uses isFavorite() so favorited rows pin to the top of their section.
    const starColor = isFav ? '#d4a72c' : '#bbb'
    const starChar  = isFav ? '\u2605' : '\u2606'
    // Auto-activate opt-in (DIRECT groups only -- no chain). A labelled checkbox
    // (not an icon) so the choice is self-explanatory; UNCHECKED by default.
    const canAuto = (r.kind === 'group' && !r.depth)
    const isAuto  = canAuto ? isAutoActivate(idAttr) : false
    // No state suffix on the 'auto' label -- it widened the row (horizontal scroll) and
    // the state is already visible (the inline propagation bar for activating, the
    // "already active" badge for active). Operator 2026-06-18.
    // Inline propagation indicator ON the in-scope group row (set by
    // watchPropagation): the X/N (%) + status appears under THIS group's name,
    // with a determinate bar when a target is known, else an indeterminate stripe.
    let propHtml = ''
    if (propRowStatus && r.groupId && propRowStatus.ids.has(r.groupId)) {
      const ps = propRowStatus
      const barCol = ps.done ? '#1a7f37' : '#d0a93e'
      const barHtml = (typeof ps.pct === 'number')
        ? `<div style="background:#eef0f2;border-radius:3px;height:5px;margin-top:3px;overflow:hidden;"><div style="background:${barCol};height:100%;width:${Math.max(0, Math.min(100, ps.pct))}%;transition:width .3s;"></div></div>`
        : `<div class="progress-track" style="margin-top:3px;"><div class="progress-fill indeterminate"></div></div>`
      propHtml = `<div style="font-size:10.5px;font-weight:600;color:${ps.done ? '#1a7f37' : '#8a6d00'};margin-top:3px;">${escapeHtml(ps.text)}</div>${barHtml}`
    }
    row.innerHTML = `
      <input type="checkbox" data-rk="${escapeHtml(idAttr)}" ${r.checked ? 'checked' : ''} ${r.isActive ? 'disabled' : ''}>
      <span class="fav-toggle" data-fav-rk="${escapeHtml(idAttr)}" title="${isFav ? 'Unfavorite' : 'Favorite -- pins this row to the top of its section'}" style="cursor:pointer;color:${starColor};font-size:15px;line-height:1;margin:1px 4px 0 0;user-select:none;">${starChar}</span>
      ${canAuto ? `<label class="auto-toggle" title="${isAuto ? 'Auto-activate is ON for this group: it activates automatically when you open PIM Activator (this group only -- NO linked/indirect groups). Untick to turn off.' : 'Tick to auto-activate this group when you open PIM Activator (this group only, no chain). Off by default -- least privilege: only enable for access you need every day.'}" style="display:inline-flex;align-items:center;gap:3px;font-size:10px;color:#57606a;cursor:pointer;margin:2px 6px 0 0;user-select:none;white-space:nowrap;"><input type="checkbox" class="auto-cb" data-auto-rk="${escapeHtml(idAttr)}" ${isAuto ? 'checked' : ''} style="margin:0;width:12px;height:12px;cursor:pointer;">auto</label>` : ''}
      <div class="body">
        <div class="name" title="${escapeHtml(r.displayName || idAttr)}">${escapeHtml(r.displayName || idAttr)}${activeBadge}</div>
        ${endLabel ? `<div class="meta">ends ${escapeHtml(endLabel)}</div>` : ''}
        ${propHtml}
        ${rolesHtml}
        <div class="status" data-rk-status="${escapeHtml(idAttr)}"></div>
      </div>
    `
    if (!r.isActive) {
      row.querySelector('input').onchange = (e) => { r.checked = e.target.checked; updateCount() }
    }
    const star = row.querySelector('.fav-toggle')
    if (star) star.onclick = (e) => {
      e.stopPropagation()
      toggleFavorite(idAttr)
      render() // re-render so the row jumps to the top of its section
    }
    const autoCb = row.querySelector('.auto-cb')
    if (autoCb) autoCb.onchange = async (e) => {
      e.stopPropagation()
      // Per-device cap (autoActivateMaxGroups): a NEW tick past the cap is refused and reverted, and
      // nothing is activated. Unticking is always allowed -- that is how a user gets back under it.
      if (autoCb.checked && !isAutoActivate(idAttr)) {
        await autoActivateMaxReady
        // ticked AND in use (ticked + active + activated / sent for approval this session) -- the sweep's own count
        if (!canTickAutoActivateNow(eligibleRows || [], isAutoActivate, new Set([...autoActivateStarted, ...autoActivateAwaitingApproval]), autoActivateMax)) {
          autoCb.checked = false
          const st0 = row.querySelector('.status')
          if (st0) st0.textContent = autoActivateMaxText() + (autoActivateMax ? ' Untick another group first.' : '')
          return
        }
      }
      toggleAutoActivate(idAttr)   // persist the auto-on-open preference (OFF by default)
      if (autoCb.checked && r.groupId) await clearManualEnd(r.groupId)   // ACT-REAUTO: a fresh tick is the user asking again
      // Ticking 'auto' STARTS the activation now (operator expectation) -- this group
      // ONLY, no chain. Unticking just stops auto-on-open; it never deactivates.
      if (autoCb.checked && !r.isActive && r.groupId) {
        const just = (els.just && els.just.value && String(els.just.value).trim()) || 'Change in infrastructure'
        const durRaw = els.dur ? parseInt(els.dur.value, 10) : NaN
        const dur = (durRaw > 0 && durRaw <= 24) ? durRaw : 8
        const st = row.querySelector('.status')
        autoCb.disabled = true
        let tok = null   // outside the try: the catch schedules the sub-group wait with it
        try {
          if (st) st.textContent = 'Activating...'
          const fr  = await acquireGraphToken({ interactive: false }).catch(() => null)
          tok = (fr && fr.accessToken) ? fr.accessToken : null
          if (!tok) { if (st) st.textContent = 'Sign in first, then tick auto.'; return }
          const resp = await activateGroup(tok, r.groupId, just, dur)
          autoActivateAttempted.add(r.groupId)   // the sweep knows it (no second try)
          if (isActivationFailedStatus(resp && resp.status)) {
            // R2-08: Microsoft answered Denied / Failed / Canceled -- nothing was activated: say so, no watch, not 'started'
            if (st) st.textContent = activationFailedText(resp.status)
          } else if (isApprovalPendingStatus(resp && resp.status)) {
            // requires approval: nothing is provisioned yet -- say so; NO propagation watch (it would run 20 min for nothing)
            autoActivateAwaitingApproval.add(r.groupId)
            if (st) st.textContent = APPROVAL_PENDING_TEXT
          } else {
            autoActivateStarted.add(r.groupId)
            if (st) st.textContent = ''
            // granted: show the row as ACTIVE now (Graph's list lags); render first, THEN the watch paints on the new row
            if (/^(Provisioned|Granted)$/i.test(String((resp && resp.status) || ''))) { markProvisioned(r.groupId); showRowActive(r.groupId) }
            try { watchPropagation('activate', [r.groupId]) } catch (_) {}   // inline activating state
            scheduleAutoActivateWait(tok)   // a ticked PARENT: its ticked sub-groups follow as soon as they surface
          }
        } catch (err) {
          // "already pending" (= waiting for approval) / "already exists" is not a failure -- say so. Pending is NEVER watched.
          const kind = classifyActivationAnswer(err)
          if (kind === 'pending') {
            autoActivateAttempted.add(r.groupId); autoActivateAwaitingApproval.add(r.groupId)
            if (st) st.textContent = activationAnswerText(kind)
          } else if (kind === 'active') {
            autoActivateAttempted.add(r.groupId); autoActivateStarted.add(r.groupId)
            if (st) st.textContent = activationAnswerText(kind)
            if (tok) scheduleAutoActivateWait(tok)   // active parent: its ticked sub-groups may surface
          }
          else if (st) st.textContent = 'Activation failed: ' + ((err && err.message) ? err.message : String(err))
        } finally { autoCb.disabled = false }
      }
    }
    const tog = row.querySelector('.role-toggle')
    if (tog) tog.onclick = (e) => {
      e.stopPropagation()
      const rk = tog.dataset.toggleRk
      // Retry: a prior load errored (row "loaded" with empty arrays + _previewError).
      // Reset the markers so loadRolePreviewForGroup runs again on this click.
      if (r.kind === 'group' && r._previewError && !r._previewFetching) {
        r.previewEntraRoles = undefined
        r.previewAzureRoles = undefined
        r._previewError = false
        collapsedRows.delete(rk)
        loadRolePreviewForGroup(r)
        return
      }
      // Plan A: first click on a not-yet-loaded group FETCHES its preview
      // (loadRolePreviewForGroup re-renders: "Getting roles..." -> the roles,
      // shown expanded). Subsequent clicks just collapse/expand the loaded list.
      const notLoaded = r.kind === 'group'
        && r.previewEntraRoles === undefined && r.previewAzureRoles === undefined
        && !r._previewFetching
      if (notLoaded) {
        collapsedRows.delete(rk)          // show expanded once it lands
        loadRolePreviewForGroup(r)        // fetch + re-render
        return
      }
      if (collapsedRows.has(rk)) collapsedRows.delete(rk); else collapsedRows.add(rk)
      render()
    }
    els.list.appendChild(row)

    // Fold-out: nested permission groups this role group exposes for self-
    // activation. Only top-level rows have children; default EXPANDED so the
    // groups are visible the moment the role group is active (the operator's
    // "it should fold out" requirement). Each child is a normal activatable row.
    if (!r.parentGroupId && childrenByParent.has(r.groupId)) {
      const kids = childrenByParent.get(r.groupId)
      const foldKey = `nestedfold:${r.groupId}`
      const collapsed = collapsedRows.has(foldKey)
      const readyKids = kids.filter(k => !k.isActive).length
      const hdr = document.createElement('div')
      hdr.className = 'nested-fold-toggle'
      hdr.style.cssText = 'margin:2px 0 2px 26px;color:#0969da;font-size:11px;line-height:1.4;cursor:pointer;user-select:none;'
      hdr.title = 'Eligible permission groups this role group lets you activate. Activate each one independently, when you need it.'
      hdr.innerHTML = `${collapsed ? '▶' : '▼'} <strong>${kids.length} eligible permission group${kids.length === 1 ? '' : 's'}</strong> <span style="color:#7d8590;">${readyKids} ready to activate · click to ${collapsed ? 'expand' : 'collapse'}</span>`
      els.list.appendChild(hdr)
      hdr.onclick = (e) => {
        e.stopPropagation()
        if (collapsedRows.has(foldKey)) collapsedRows.delete(foldKey); else collapsedRows.add(foldKey)
        render()
      }
      if (!collapsed) {
        const sortedKids = kids.slice().sort((a, b) => {
          if (!!a.isActive !== !!b.isActive) return a.isActive ? 1 : -1
          return (a.displayName || '').localeCompare(b.displayName || '')
        })
        for (const k of sortedKids) renderActivateRow(k)
      }
    }
  }

  function renderActivateSection(title, members) {
    if (!members.length) return
    const sec = document.createElement('div')
    sec.style.cssText = 'background:#f6f8fa;color:#0969da;padding:6px 10px;font-size:11.5px;font-weight:600;border-top:1px solid #d0d7de;border-bottom:1px solid #d0d7de;margin-top:8px;letter-spacing:0.3px;'
    sec.textContent = `${title} (${members.length})`
    els.list.appendChild(sec)
    // Within each section: ready-to-activate first, then already-active at
    // the bottom. Within the "ready" rows, sort by activation history -- the
    // groups the user activates most recently/frequently bubble to the top
    // (so daily-use groups stay reachable, never-used ones fall to the bottom
    // of the bucket but stay above any already-active rows). Within "ready
    // rows with zero history", alphabetical.
    const sorted = members.slice().sort((a, b) => {
      // 1) Active rows sink to the bottom (existing behaviour).
      if (!!a.isActive !== !!b.isActive) return a.isActive ? 1 : -1
      // 2) Recency/frequency. Direct rows have no groupId; rank by rowKey
      //    so the same sort still works without throwing on undefined.
      //    (Favorites no longer pin per-section -- they live in their own
      //    top-level "Favorites" section spanning every category.)
      const rank = activationRank(b.groupId || b.rowKey) - activationRank(a.groupId || a.rowKey)
      if (rank !== 0) return rank
      return (a.displayName || '').localeCompare(b.displayName || '')
    })
    for (const r of sorted) renderActivateRow(r)
  }

  // Favorites first -- single section spanning every category. Visually
  // separated from the rest by the existing section-header band. A bottom
  // divider is added below to make the break extra clear.
  renderActivateSection('\u2605 Favorites',                              buckets.favorites)
  if (buckets.favorites.length) {
    const div = document.createElement('div')
    div.style.cssText = 'border-top:3px double #d0d7de;margin:6px 0 0 0;'
    els.list.appendChild(div)
  }
  renderActivateSection('Entra roles (direct)',                          buckets.entraDirect)
  renderActivateSection('Azure RBAC (direct)',                           buckets.azureDirect)
  renderActivateSection('Entra roles (via PIM Group)',                   buckets.entra)
  renderActivateSection('Azure RBAC (via PIM Group)',                    buckets.azure)
  renderActivateSection('PIM for Groups (Workload RBAC)',    buckets.workload)

  updateCount()
}
function updateCount() {
  const n = eligibleRows.filter(r => r.checked).length
  els.count.textContent = n ? `${n} selected` : 'Select one or more groups'
  els.activate.disabled = n === 0
}
function setStatus(rowKey, text, cls) {
  // v1.3.0+: rows render with data-rk-status (rowKey) instead of the
  // group-only data-gid-status. Accept either so callers that still pass a
  // bare groupId resolve correctly when given a "group:{gid}:member" rowKey.
  const el = document.querySelector(`[data-rk-status="${CSS.escape(rowKey)}"]`)
                || document.querySelector(`[data-gid-status="${CSS.escape(rowKey)}"]`)
  if (!el) return
  el.textContent = text
  el.className = `status ${cls}`
}
function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))
}

// ---------- Boot ----------
// One-time, dismissible "getting started" tip on the Activate tab.
// Shown the first time a freshly-onboarded user lands on a populated Activate
// list; explains the two things that aren't obvious from the chrome: you can
// tick several roles and activate them in one click, and the My Access tab is
// where you see/manage/deactivate what's currently active. Dismiss (X or the
// "Got it" button) sets gettingStartedTipDismissed so it never reappears.
// Self-contained: builds its own node, wires its own handlers, no dependency
// on render() internals.
async function maybeShowGettingStartedTip(readyCount) {
  try {
    if (document.getElementById('getting-started-tip')) return  // already on screen
    const flag = await getStored(['gettingStartedTipDismissed'])
    if (flag && flag.gettingStartedTipDismissed) return
    const panel = els.panelActivate || document.getElementById('panel-activate')
    const list  = els.list || document.getElementById('list')
    if (!panel || !list) return

    const tip = document.createElement('div')
    tip.id = 'getting-started-tip'
    tip.setAttribute('role', 'note')
    // Compact single-line tip: keeps the role list + "Activate selected" button
    // visible without scrolling (v1.6.36 -- the old multi-line + "Got it" block
    // pushed the activate boxes below the fold on the default popup height).
    tip.style.cssText =
      'position:relative;margin:4px 0 6px 0;padding:6px 24px 6px 9px;' +
      'background:#eff6ff;border:1px solid #93c5fd;border-radius:6px;' +
      'font-size:11px;line-height:1.4;color:#1e3a5f;'
    tip.innerHTML =
      '<strong style="color:#1d4ed8;">Getting started:</strong> tick the roles you need, then ' +
      '<strong>Activate selected</strong>. Manage active ones on <strong>My Access</strong>. ' +
      '<a id="getting-started-tip-ok" href="#" style="color:#2563eb;font-weight:600;text-decoration:none;">Got it</a>' +
      '<button id="getting-started-tip-x" title="Dismiss" aria-label="Dismiss" ' +
        'style="position:absolute;top:3px;right:5px;background:none;border:none;' +
        'font-size:14px;line-height:1;color:#64748b;cursor:pointer;">&times;</button>'

    // Insert directly above the group list so it reads as a lead-in, not a modal.
    panel.insertBefore(tip, list)

    const dismiss = async () => {
      try { await setStored({ gettingStartedTipDismissed: true }) } catch (e) { /* best effort */ }
      if (tip && tip.parentNode) tip.parentNode.removeChild(tip)
    }
    const okBtn = document.getElementById('getting-started-tip-ok')
    const xBtn  = document.getElementById('getting-started-tip-x')
    if (okBtn) okBtn.onclick = (e) => { if (e && e.preventDefault) e.preventDefault(); dismiss() }
    if (xBtn)  xBtn.onclick  = dismiss
  } catch (e) {
    // The tip is purely additive; never let it break the popup.
    console.warn('[PIM Activator] getting-started tip skipped:', e && e.message ? e.message : e)
  }
}

// Render a visible, self-explaining failure state instead of leaving the
// popup stuck on "Loading...". `phase` is a short tag (token / graph / arm /
// network / timeout) that classifies what failed so the user (and a support
// engineer reading a screenshot) can act. Adds a "Report bug" link that copies
// the scrubbed diagnostic and opens the support portal, and dumps the full
// error to the console so a hang is always diagnosable.
function showLoadFailure(phase, err, opts = {}) {
  const msg = (err && err.message) ? err.message : String(err || 'Unknown error')
  console.error(`[PIM Activator] load failed (${phase}):`, err)
  try { document.getElementById('activate-boot-progress').style.display = 'none' } catch { /* */ }

  const human = ({
    token:   'Could not get a sign-in token from Microsoft Entra.',
    graph:   'Could not load your eligible PIM assignments from Microsoft Graph.',
    arm:     'Could not load your Azure resource roles.',
    network: 'Could not reach Microsoft (network / proxy / firewall).',
    timeout: 'Loading your PIM assignments took too long and was stopped.',
    consent: 'Admin consent for the required permissions is missing.',
  })[phase] || 'Something went wrong while loading your PIM assignments.'

  const hint = (err && err.timedOut)
      ? 'The request did not respond in time. This is usually a network/proxy issue on this device, a Conditional-Access prompt that did not complete, or Microsoft being slow. Try again; if it persists, check connectivity and that login.microsoftonline.com / graph.microsoft.com / management.azure.com are reachable.'
    : (err && err.networkError)
      ? 'The browser could not reach the Microsoft endpoint at all. Check internet/VPN/proxy and that the PAW allows login.microsoftonline.com, graph.microsoft.com and management.azure.com.'
      : 'Open the browser console (F12) for the full error, retry, or report it.'

  if (els.status) {
    els.status.textContent = `${human}`
    els.status.classList.add('err')
  }
  // Replace the (empty) list area with an actionable error card.
  if (els.list) {
    // SEC-41: the report leaves the device (pasted into a support request). It carries NO tenant id, the
    // error text is scrubbed of ids / UPNs / e-mails / tokens (popup-report.js), and
    // the user reviews (and can edit) the exact text before anything is opened.
    const reportBody = buildPublicReportBody({
      phase,
      version: (chrome.runtime.getManifest && chrome.runtime.getManifest().version) || '?',
      error: msg
    })
    els.list.innerHTML =
      '<div style="margin:8px 4px;padding:12px 14px;background:#fff8f0;border:1px solid #f0c08a;border-radius:6px;font-size:12px;line-height:1.5;color:#7a3b00;">' +
        '<div style="font-weight:700;margin-bottom:6px;">' + escapeHtmlSafe(human) + '</div>' +
        '<div style="margin-bottom:8px;color:#9a4d10;">' + escapeHtmlSafe(hint) + '</div>' +
        '<div style="font-family:monospace;font-size:10.5px;color:#8a5a2a;background:#fff;border:1px solid #f0d8b8;border-radius:4px;padding:6px 7px;margin-bottom:10px;word-break:break-word;">' + escapeHtmlSafe(msg) + '</div>' +
        '<button id="load-retry" class="primary" style="font-size:12px;">Retry</button>' +
        '<a id="load-report" href="#" style="margin-left:10px;font-size:11.5px;color:#0969da;text-decoration:none;">Report bug</a>' +
        '<div id="load-report-review" style="display:none;margin-top:10px;">' +
          '<div style="font-weight:700;margin-bottom:4px;">Send this to PIM Manager support.</div>' +
          '<div style="margin-bottom:6px;">Tenant and object ids, e-mail addresses and tokens have been replaced with placeholders. Check the text below and remove anything else that identifies your organisation. The button copies it and opens the support portal -- paste it into your support request.</div>' +
          '<textarea id="load-report-text" rows="7" style="width:100%;box-sizing:border-box;font-family:monospace;font-size:10.5px;border:1px solid #f0c08a;border-radius:4px;padding:6px 7px;margin-bottom:8px;resize:vertical;"></textarea>' +
          '<button id="load-report-open" class="primary" style="font-size:12px;">Copy and open support portal</button>' +
          '<button id="load-report-cancel" style="font-size:11.5px;margin-left:8px;">Cancel</button>' +
        '</div>' +
      '</div>'
    const retry = document.getElementById('load-retry')
    if (retry) retry.onclick = () => window.location.reload()
    const report = document.getElementById('load-report')
    const review = document.getElementById('load-report-review')
    const reviewText = document.getElementById('load-report-text')
    if (report && review && reviewText) report.onclick = (e) => {
      e.preventDefault()
      // Step 1: SHOW the scrubbed text; nothing leaves the popup yet.
      reviewText.value = reportBody
      review.style.display = ''
      try { reviewText.focus() } catch { /* */ }
    }
    const cancel = document.getElementById('load-report-cancel')
    if (cancel && review) cancel.onclick = () => { review.style.display = 'none' }
    const openBtn = document.getElementById('load-report-open')
    if (openBtn && reviewText) openBtn.onclick = () => {
      // Step 2: the user's reviewed text -- scrubbed once more in case something
      // identifying was pasted in -- is what is copied for the support request.
      const title = '[PIM Activator] PIM assignments failed to load (' + redactForPublicReport(phase) + ')'
      const bodyTxt = title + '\n\n' + redactForPublicReport(reviewText.value)
      try { reviewText.value = bodyTxt; reviewText.select() } catch { /* */ }
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(bodyTxt).catch(() => { /* the text stays selected in the box */ })
      } catch { /* the text is still selected in the review box */ }
      try {
        window.open('https://portal.invardia.com', '_blank')
      } catch { /* popups blocked -- the console diagnostic above is still available */ }
    }
  }
}

async function boot() {
  // Honour the forceInteractive flag set by triggerInteractiveReauth so the
  // "Re-sign in" button triggers OAuth + consent prompt automatically instead
  // of leaving the user on the Sign in screen needing a second click.
  const stored = await getStored(['forceInteractive'])
  const forceInteractive = !!stored?.forceInteractive
  if (forceInteractive) {
    await clearStored(['forceInteractive'])
  }

  let result = forceInteractive ? null : await acquireGraphToken({ interactive: false })
  if (!result) {
    if (forceInteractive) {
      // Auto-launch the interactive flow (consent prompt for any newly-added
      // scopes lands here).
      els.signIn.style.display = 'none'
      els.status.textContent = 'Signing in...'
      try {
        result = await acquireGraphToken({ interactive: true })
      } catch (e) {
        els.signIn.style.display = ''
        els.status.textContent = `Sign-in failed: ${e.message}`
        els.status.classList.add('err')
        els.signIn.onclick = async () => { window.location.reload() }
        return
      }
      currentAccount = result.account
      await loaded(result.accessToken)
      return
    }

    els.signIn.style.display = ''
    els.status.textContent = 'Sign in to load your eligible PIM groups.'
    els.signIn.onclick = async () => {
      try {
        result = await acquireGraphToken({ interactive: true })
      } catch (e) {
        els.status.textContent = e.message
        els.status.classList.add('err')
        return
      }
      currentAccount = result.account
      await loaded(result.accessToken)
    }
    return
  }
  currentAccount = result.account
  await loaded(result.accessToken)
}

// On-open auto-activate sweep. Activates each DIRECT group the user opted in
// (per-row bolt) -- the group ITSELF only, never its linked/indirect groups (no
// chain). Opt-in, off by default, runs at most once per popup session. Each is a
// normal single-group activation via the same activateGroup path; failures are
// per-group and never block the rest or the UI.
async function runAutoActivations(token) {
  // Runs on EVERY list load (was: once per session -- a ticked SUB-group, listed only after its parent role group is
  // active, was never reached; operator 2026-09-30). Re-entrant loads while a sweep runs ask for one more pass.
  if (autoActivateRunning) { autoActivateRerun = true; return }
  autoActivateRunning = true
  try {
    do {
      autoActivateRerun = false
      await runAutoActivationsOnce(token)
    } while (autoActivateRerun)
  } finally { autoActivateRunning = false }
  scheduleAutoActivateWait(token)
}

// Ticked groups that are not listed yet are sub-groups waiting for their parent to become active: while any wait (and
// something was activated this session, or a parent is still activating), re-read the list every 30 s for up to 10 min,
// so each one is activated as soon as it surfaces. Nothing is re-read when nothing waits.
function scheduleAutoActivateWait(token) {
  if (autoActivateWait.timer) { clearTimeout(autoActivateWait.timer); autoActivateWait.timer = null }
  const waiting = tickedGroupIdsNotListed(autoActivate, eligibleRows || [])
  const st = els.status
  if (!waiting.length || autoActivateWait.tries >= 20) {
    if (waiting.length && st) st.textContent = waiting.length + ' ticked sub-group(s) did not become available within 10 minutes -- is their parent group active? Reopen PIM Activator to try again.'
    return
  }
  // Wait ONLY when something was activated in this session (a parent whose sub-groups surface once it is active). A ticked
  // group that is simply no longer eligible, with nothing activating, must not start 30-second reloads (Graph load, 429s).
  if (!autoActivateStarted.size) return
  // Once every group started this session shows as active, their sub-groups should be listed within a few minutes:
  // allow 6 more reads (3 min) after that point, not the full 10.
  const rowsById = new Map((eligibleRows || []).filter(r => r && r.groupId).map(r => [String(r.groupId).toLowerCase(), r]))
  const allStartedActive = [...autoActivateStarted].every(id => { const x = rowsById.get(String(id).toLowerCase()); return !!(x && x.isActive) })
  if (allStartedActive) { autoActivateWait.afterActive = (autoActivateWait.afterActive || 0) + 1; if (autoActivateWait.afterActive > 6) { if (st) st.textContent = waiting.length + ' ticked sub-group(s) did not appear 3 minutes after their parent became active -- you may no longer be eligible for them.'; return } }
  if (st) st.textContent = 'Waiting for ' + waiting.length + ' ticked sub-group(s) -- they appear once their parent group is active; auto-activating as soon as they do...'
  autoActivateWait.timer = setTimeout(async () => {
    autoActivateWait.timer = null
    autoActivateWait.tries++
    try {
      const fr = await acquireGraphToken({ interactive: false }).catch(() => null)   // a fresh token: the wait can run 10 min
      await loaded((fr && fr.accessToken) || token)
    } catch (e) { console.warn('[PIM Activator] auto-activate wait: reload failed', e && e.message ? e.message : e) }
  }, 30000)
}

async function runAutoActivationsOnce(token) {
  // ACT-REAUTO: groups the user ended by hand today are skipped (until the next local day) and say why on their row
  await autoActivateEndedReady
  for (const r of (eligibleRows || [])) {
    if (r && r.kind === 'group' && !r.depth && !r.isActive && r.groupId && isAutoActivate(r.rowKey || ('group:' + r.groupId)) && isAutoActivateEndedToday(r.groupId)) {
      try { setStatus(r.rowKey || ('group:' + r.groupId), AUTO_ACTIVATE_ENDED_TEXT, '') } catch (_) {}
    }
  }
  const marked = pickAutoActivateCandidates(eligibleRows || [], isAutoActivate, autoActivateAttempted, isAutoActivateEndedToday)
  if (!marked.length) return
  // Per-device cap (autoActivateMaxGroups). Ticks made before the cap was lowered are kept, but only
  // the first N run; the rest are named on their rows after the reload, never activated.
  await autoActivateMaxReady
  // in use = ticked + active, PLUS what this session already started and is still propagating (countAutoActivateInUse)
  const alreadyOn = countAutoActivateInUse(eligibleRows || [], isAutoActivate, new Set([...autoActivateStarted, ...autoActivateAwaitingApproval]))   // a request waiting for approval holds its slot too
  const room = (autoActivateMax == null) ? null : Math.max(0, autoActivateMax - alreadyOn)
  const sel = selectAutoActivateTargets(marked, room)
  const targets = sel.run
  if (sel.skipped.length) console.warn('[PIM Activator] auto-activate: ' + sel.skipped.length + ' marked group(s) skipped -- device limit autoActivateMaxGroups=' + autoActivateMax)
  const showSkipped = () => { for (const r of sel.skipped) { try { setStatus(r.rowKey || ('group:' + r.groupId), 'Not auto-activated: ' + autoActivateMaxText(), 'err') } catch (_) {} } }
  if (!targets.length) { showSkipped(); return }
  const just = (els.just && els.just.value && String(els.just.value).trim()) || 'Change in infrastructure'
  const durRaw = els.dur ? parseInt(els.dur.value, 10) : NaN
  const dur = (durRaw > 0 && durRaw <= 24) ? durRaw : 8
  try { setActivatingBanner('Auto-activating ' + targets.length + ' group(s) you marked — this group only, no linked groups…') } catch (_) {}
  // 🔴 ONE WATCH FOR THE WHOLE SET, STARTED AFTER THE LOOP. Calling watchPropagation per group
  // inside the loop starts N watches, and its first line is `++propagationWatchToken` -- "newest
  // change wins; older loops exit". So activating three groups silently CANCELLED the first two
  // watches and only monitored the last, while the user watched a row that was not the one still
  // propagating. The bulk "Activate selected" path already does this correctly (one call with all
  // scopeIds); this path did not.
  let done = 0
  const watched = []
  for (const r of targets) {
    autoActivateAttempted.add(r.groupId)   // tried once per session, success or not -- never a retry loop
    // a 429 is retried inside graph(); show the wait in the banner (2026-09-30)
    onGraphThrottle = (s, n) => { try { setActivatingBanner(`Microsoft is throttling -- retrying ${r.displayName || 'the group'} in ${s} s (${n}/${GRAPH_RETRY_MAX})...`) } catch (_) {} }
    try {
      const resp = await activateGroup(token, r.groupId, just, dur)
      // R2-08: Microsoft answered Denied / Failed / Canceled -- a failure: not counted, not started, not watched
      if (isActivationFailedStatus(resp && resp.status)) { console.warn('[PIM Activator] auto-activate failed for', r.displayName || r.groupId, 'status ' + resp.status); continue }
      done++
      // WATCH ONLY WHAT WAS PROVISIONED: a request waiting for approval never lands, so watching it ran 20 min and ended
      // "Still not propagated" (operator screenshot 2026-09-30)
      if (isApprovalPendingStatus(resp && resp.status)) autoActivateAwaitingApproval.add(r.groupId)
      else {
        watched.push(r.groupId); autoActivateStarted.add(r.groupId)
        if (/^(Provisioned|Granted)$/i.test(String((resp && resp.status) || ''))) markProvisioned(r.groupId)   // the reload below shows it active
      }
    } catch (e) {
      const kind = classifyActivationAnswer(e)   // already pending (= approval) / already active = not a failure
      if (kind === 'pending') { done++; autoActivateAwaitingApproval.add(r.groupId); console.log('[PIM Activator] auto-activate: ' + (r.displayName || r.groupId) + ' is waiting for approval') }
      else if (kind === 'active') { done++; autoActivateStarted.add(r.groupId) }
      else console.warn('[PIM Activator] auto-activate failed for', r.displayName || r.groupId, e && e.message ? e.message : e)
    }
  }
  onGraphThrottle = null
  try { setActivatingBanner('') } catch (_) {}
  console.log('[PIM Activator] auto-activated ' + done + '/' + targets.length + ' marked group(s) (no chain)')
  try { await loaded(token) } catch (_) {}   // refresh so activated rows show active (the reload's own sweep call only sets autoActivateRerun; attempted ids are skipped)
  showSkipped()   // after the reload, which would otherwise wipe the per-row notes
  for (const r of targets) { if (autoActivateAwaitingApproval.has(r.groupId)) { try { setStatus(r.rowKey || ('group:' + r.groupId), APPROVAL_PENDING_TEXT, 'pending') } catch (_) {} } }
  // 🪤 AFTER loaded(), NOT BEFORE. loaded() re-renders the whole list, which wipes any per-row
  // status written before it -- so a watch started first would paint its progress onto rows that
  // are about to be replaced, and the user would see nothing. The bulk path gets this right by
  // calling render() before it starts the watch; this path has to wait for the reload to finish.
  if (watched.length) {
    try {
      setPropRowStatus(watched, 'Activating — waiting for Entra PIM to propagate the permissions…', null, false)
      watchPropagation('activate', watched)
    } catch (_) {}
  }
}

async function loaded(token) {
  els.signIn.style.display = 'none'
  els.signOut.style.display = ''
  els.signOut.onclick = signOut
  els.me.textContent = currentAccount?.username || ''
  // Single loading indicator: keep this status line blank during boot so it
  // doesn't stack with the boot progress-bar label below ('Loading eligible PIM
  // delegations...'). 2026-06-17 (matches the My Access de-dupe).
  els.status.textContent = ''

  // Boot-phase progress bar -- indeterminate striped animation until we know
  // total groups. Hidden once the list renders (or on early-return error).
  const bootBp = document.getElementById('activate-boot-progress')
  const bootLabel = document.getElementById('activate-boot-progress-label')
  if (bootBp) bootBp.style.display = ''
  function setBootLabel(t) { if (bootLabel) bootLabel.textContent = t }
  function hideBootProgress() { if (bootBp) bootBp.style.display = 'none' }

  // Version badge is populated at popup-load now (top of file) so it's
  // visible on the sign-in screen too, not just after loaded() runs.

  // Self-heal: if the cached token is missing required scopes (admin re-
  // consented new perms after the user last signed in), force a reauth
  // before doing anything else. Avoids mysterious 403s later.
  const miss = missingScopes(token)
  if (miss.length) {
    els.status.textContent = `Token is missing ${miss.length} scope(s); refreshing sign-in...`
    hideBootProgress()
    return triggerInteractiveReauth(`Missing scopes: ${miss.join(', ')}`)
  }

  // Parallel: PIM-for-Groups eligibilities + currently-active memberships +
  // direct (PIM v1) Entra eligibilities + active direct Entra + Azure RBAC
  // eligibilities + active Azure RBAC. Some sources may 403 / 404 (tenant
  // doesn't use that path, or permission still propagating); each gets its
  // own catch so a single failure cannot wipe the whole list.
  setBootLabel('Loading your eligible PIM assignments…')
  let raw, activeRows, directEntra, activeDirectEntra, directAzure, activeDirectAzure
  let armTok = null
  try { armTok = await getArmToken() } catch { /* ARM optional -- Entra still works */ }
  // Each source is bounded INDEPENDENTLY (settleWithin) and the load renders
  // whatever succeeds. The 5 enrichment sources are optional, so a slow/throttled
  // one -- e.g. the sequential Azure-RBAC subscription sweep, or a Graph page that
  // throttles -- degrades to empty instead of tripping a single whole-path
  // watchdog and wiping the entire list (the v1.6.70 "did not complete within 75s"
  // customer report). Per-source status is captured for the Diagnostics panel even
  // when something fails, so a timeout no longer shows "no snapshot captured yet".
  const _src = await Promise.all([
    settleWithin(listEligibleForMe(token),                       SOURCE_WATCHDOG_MS, 'PIM-for-Groups eligible'),
    settleWithin(listActiveGroupAssignmentsForMe(token),         SOURCE_WATCHDOG_MS, 'active group assignments'),
    settleWithin(listEligibleDirectEntraRolesForMe(token),       SOURCE_WATCHDOG_MS, 'direct Entra eligible'),
    settleWithin(listActiveDirectEntraRolesForMe(token),         SOURCE_WATCHDOG_MS, 'active direct Entra'),
    settleWithin(armTok ? listEligibleDirectAzureRbacForMe(armTok) : Promise.resolve([]), SOURCE_WATCHDOG_MS, 'direct Azure RBAC eligible'),
    settleWithin(armTok ? listActiveDirectAzureRbacForMe(armTok)   : Promise.resolve([]), SOURCE_WATCHDOG_MS, 'active direct Azure RBAC'),
  ])
  raw               = _src[0].ok ? _src[0].value : []
  activeRows        = _src[1].ok ? _src[1].value : []
  directEntra       = _src[2].ok ? _src[2].value : []
  activeDirectEntra = _src[3].ok ? _src[3].value : []
  directAzure       = _src[4].ok ? _src[4].value : []
  activeDirectAzure = _src[5].ok ? _src[5].value : []

  // Per-source load status -> Diagnostics, captured NOW (before any early return)
  // so even a failed/partial load produces a copy-able snapshot.
  lastLoadStatus = _src.map(s => ({ name: s.name, ok: s.ok, count: s.ok ? (s.value || []).length : 0, timedOut: s.timedOut, error: s.ok ? null : (s.error && s.error.message ? s.error.message : String(s.error)) }))
  lastDiagText = 'LOAD STATUS (per source):\n' + lastLoadStatus.map(s => `  ${s.ok ? 'OK     ' : (s.timedOut ? 'TIMEOUT' : 'FAIL   ')}  ${s.name}: ${s.ok ? s.count + ' item(s)' : s.error}`).join('\n')
  try { refreshDiagnosticsPanel() } catch (_) {}

  // A stale/rejected token on the PRIMARY Graph source means re-auth, not a data error.
  const _rawErr = _src[0].ok ? null : _src[0].error
  if (_rawErr && _rawErr.stale) {
    hideBootProgress()
    els.status.textContent = `Token rejected by Graph; refreshing sign-in...`
    return triggerInteractiveReauth(`Graph error: ${_rawErr.message}`)
  }
  // FAIL only when EVERY primary (eligibility) source failed -- i.e. we genuinely
  // could not read any eligibilities. If at least one primary source returned
  // (even empty), proceed and render what we have; a failed enrichment source
  // (active lists / Azure RBAC) just means a few rows aren't decorated.
  const _primary = [_src[0], _src[2], _src[4]]   // PIM-for-Groups / direct Entra / direct Azure eligibles
  if (_primary.every(s => !s.ok)) {
    hideBootProgress()
    const _errs = _primary.map(s => s.error).filter(Boolean)
    const phase = _errs.some(e => e && e.timedOut) ? 'timeout' : (_errs.some(e => e && e.networkError) ? 'network' : 'graph')
    showLoadFailure(phase, _errs[0] || new Error('Loading your PIM assignments did not complete.'))
    return
  }

  // ---- DIAGNOSTICS (v1.6.38) -------------------------------------------------
  // Temporary, dismissible panel that prints exactly what each Graph/ARM
  // eligibility query returned for THIS account, so an eligibility-count bug
  // (e.g. "92 Entra roles I'm not eligible for") can be read off the popup
  // without DevTools / without tenant access from our side.
  try {
    const sample = (arr, nameFn, n = 8) =>
      (arr || []).slice(0, n).map(nameFn).filter(Boolean).join(', ') + ((arr || []).length > n ? ', ...' : '')
    const diag =
      'Snapshot captured: ' + fmtLocalDateTime(new Date()) + '\n' +
      'principalId (filter): ' + (currentAccount && currentAccount.localAccountId || '(none)') + '\n' +
      'account: ' + (currentAccount && currentAccount.username || '(none)') + '\n' +
      'PIM-for-Groups eligible (raw): ' + (raw || []).length +
        '  [' + sample(raw, x => x.group?.displayName || x.groupId) + ']\n' +
      'Active group assignments (kept): ' + (activeRows || []).length + '\n' +
      'Active group instances (raw, pre-filter): ' + (lastActiveRawDiag || []).length + '\n' +
        (lastActiveRawDiag || []).slice(0, 8).map(d =>
          '   - ' + d.g + '  accessId=' + d.accessId + '  assignmentType=' + d.at + '  end=' + d.end).join('\n') +
        ((lastActiveRawDiag || []).length ? '\n' : '') +
      'Direct Entra eligible: ' + (directEntra || []).length +
        '  [' + sample(directEntra, x => x.roleDefinition?.displayName || x.roleDefinitionId) + ']\n' +
      '  query: GET /roleManagement/directory/roleEligibilityScheduleInstances?$filter=principalId eq \'' +
        (currentAccount && currentAccount.localAccountId || '') + '\'\n' +
      'Direct Azure RBAC eligible: ' + (directAzure || []).length +
        '  [' + sample(directAzure, x => (x.roleName || x.roleDefinitionId) + ' @ ' + (x.scopeName || x.armScope || x.scope || '')) + ']'
    console.log('[PIM Activator DIAGNOSTICS]\n' + diag)
    // Store the diagnostics text; do NOT render it inline. Customers see a clean
    // UI -- the data is revealed only when the user clicks the footer
    // "Diagnostics" button (toggleDiagnosticsPanel). 2026-06-17.
    lastDiagText = diag
    refreshDiagnosticsPanel()   // no-op unless the panel is currently open
  } catch (e) { console.warn('[PIM Activator] diagnostics block failed:', e && e.message ? e.message : e) }

  // Only early-return when ALL three sources are empty -- a user who has
  // zero PIM-for-Groups eligibilities (raw) might still have direct
  // (PIM v1) Entra or Azure RBAC eligibilities to display.
  if (!raw.length && !directEntra.length && !directAzure.length) {
    hideBootProgress()
    els.status.textContent = 'No eligible PIM assignments for your account.'
    return
  }

  // Build "active key" set so we can hide already-active eligibilities.
  const activeKeys = new Set(
    (activeRows || [])
      .filter(a => a.accessId === 'member')
      .map(a => `${a.groupId}|${a.accessId}`)
  )

  const uniqueGroupIds = [...new Set(raw.map(x => x.groupId))]
  setBootLabel(`Resolving ${uniqueGroupIds.length} group name(s)...`)
  let names
  try {
    names = await withWatchdog(hydrateGroupNames(token, uniqueGroupIds), LOAD_WATCHDOG_MS, 'Resolving group names')
  } catch (e) {
    hideBootProgress()
    if (e.stale) {
      els.status.textContent = `Token rejected by Graph; refreshing sign-in...`
      return triggerInteractiveReauth(`Graph error: ${e.message}`)
    }
    const phase = e.timedOut ? 'timeout' : (e.networkError ? 'network' : 'graph')
    showLoadFailure(phase, e)
    return
  }

  // IMP-49 q: groupNameFilter comes from the catalog (Intune / GPO / an imported
  // JSON). An invalid pattern used to THROW here and fail the whole boot; now it is
  // reported and the list is shown UNFILTERED -- loudly, so the admin fixes the
  // catalog instead of wondering where the groups went.
  let filterRe = null
  let invalidGroupFilterNote = ''
  if (cfg.groupNameFilter) {
    try { filterRe = new RegExp(cfg.groupNameFilter, 'i') }
    catch (e) {
      filterRe = null
      console.warn(`[PIM Activator] invalid groupNameFilter "${cfg.groupNameFilter}" -- showing all groups: ${e && e.message}`)
      logDiag(`Invalid groupNameFilter in the tenant catalog -- list shown unfiltered (${e && e.message})`)
      invalidGroupFilterNote = ' Group-name filter in the tenant catalog is not a valid pattern -- showing ALL groups; ask your admin to fix it.'
    }
  }
  const stored = await getStored(['selectedIds', 'lastJustification', 'lastDurationHours', 'justificationHistory'])
  const preSelected = new Set(stored.selectedIds || [])

  // Populate the justification datalist (dropdown autocomplete) with the
  // user's most-recent reasons. Newest at the top -- the input itself is
  // pre-filled with the last one used so a single Enter re-uses it.
  const history = Array.isArray(stored.justificationHistory) ? stored.justificationHistory : []
  const dlist = document.getElementById('justification-history')
  if (dlist) {
    dlist.innerHTML = ''
    for (const h of history) {
      const opt = document.createElement('option')
      opt.value = h
      dlist.appendChild(opt)
    }
  }

  const groupRows = raw.map(x => ({
    kind: 'group',
    id: x.id,
    // rowKey deliberately drops accessId so favorites match the same row on
    // the My Access tab (which uses "group:{groupId}" too). In practice
    // PIM-for-Groups eligibilities are always accessId=member.
    rowKey: `group:${x.groupId}`,
    groupId: x.groupId,
    displayName: names[x.groupId] || x.groupId,
    accessId: x.accessId,
    endDateTime: x.endDateTime,
    // isActive = the user is already in this group; row gets greyed out at
    // the bottom of the list + the checkbox is disabled (no re-activation
    // path; user goes to My Access tab to see/extend it).
    // OR provisioned by THIS popup moments ago: Graph's active list lags the grant, so the row read "not active" until a
    // tab switch reloaded it (operator 2026-09-30). Microsoft's 'Provisioned' answer is the grant itself.
    isActive: activeKeys.has(`${x.groupId}|${x.accessId}`) || isRecentlyProvisioned(x.groupId),
    checked: preSelected.has(x.groupId) && !activeKeys.has(`${x.groupId}|${x.accessId}`) && !isRecentlyProvisioned(x.groupId)
  }))

  // Direct (PIM v1) Entra role eligibilities. Each row carries the role
  // definition id + the scope id we need for activation; the displayName is
  // the role's displayName (e.g. "Global Reader") so the bucket already has
  // a meaningful name without a regex pass.
  const activeDirectEntraKeys = new Set(
    (activeDirectEntra || []).map(a => `${a.roleDefinitionId}|${a.directoryScopeId || '/'}`)
  )
  const directEntraRows = (directEntra || []).map(x => ({
    kind: 'entraDirect',
    id: x.id,
    rowKey: `entraDirect:${x.roleDefinitionId}:${x.directoryScopeId || '/'}`,
    roleDefinitionId: x.roleDefinitionId,
    directoryScopeId: x.directoryScopeId || '/',
    displayName: x.roleDefinition?.displayName || x.roleDefinitionId,
    endDateTime: x.endDateTime,
    isActive: activeDirectEntraKeys.has(`${x.roleDefinitionId}|${x.directoryScopeId || '/'}`),
    checked: false
  }))

  // Pre-resolve any AU display names referenced by direct (PIM v1) Entra rows
  // -- otherwise the scope line renders as a raw "/administrativeUnits/{guid}"
  // path. Resolved names land in auNameCache; the render path picks them up
  // synchronously via parseDirectoryScopeSync.
  {
    const auIds = new Set()
    const auRe  = /^\/administrativeUnits\/([0-9a-fA-F-]{36})$/
    for (const r of [...directEntraRows, ...(directEntra || []).map(x => ({ directoryScopeId: x.directoryScopeId }))]) {
      const m = (r.directoryScopeId || '').match(auRe)
      if (m && !(m[1] in auNameCache)) auIds.add(m[1])
    }
    if (auIds.size) {
      await Promise.all([...auIds].map(id => resolveAuDisplayName(token, id).catch(() => null)))
    }
  }

  // Direct Azure RBAC role eligibilities. Each row carries the ARM scope +
  // role definition id (ARM-style fully-qualified ids). principalId comes
  // from the eligibility instance itself, not from currentAccount, because
  // the same eligibility might be granted to a group the user is in (group-
  // eligibility) -- the activate body wants the eligibility's principalId.
  const activeDirectAzureKeys = new Set(
    (activeDirectAzure || []).map(a => `${a.properties?.roleDefinitionId}|${a.properties?.scope || a._subscriptionId}`)
  )
  const directAzureRows = (directAzure || []).map(x => {
    const p = x.properties || {}
    const scope = p.scope || `/subscriptions/${x._subscriptionId}`
    const roleName = p.expandedProperties?.roleDefinition?.displayName
      || p.roleDefinitionId?.split('/').pop()
      || '(unknown role)'
    const scopeName = p.expandedProperties?.scope?.displayName || scope
    return {
      kind: 'azureDirect',
      id: x.name || x.id,
      rowKey: `azureDirect:${p.roleDefinitionId}:${scope}`,
      roleDefinitionId: p.roleDefinitionId,
      armScope: scope,
      principalId: p.principalId || currentAccount.localAccountId,
      displayName: `${roleName} @ ${scopeName}`,
      endDateTime: p.endDateTime,
      isActive: activeDirectAzureKeys.has(`${p.roleDefinitionId}|${scope}`),
      checked: false
    }
  })

  const allMapped = [...groupRows, ...directEntraRows, ...directAzureRows]
  const afterNameFilter = allMapped.filter(r => !filterRe || filterRe.test(r.displayName))
  // Sort: inactive (ready-to-activate) first, alphabetical; then active rows
  // at the bottom, also alphabetical. Lets the user see "what I already have"
  // without burying the actionable rows.
  eligibleRows = afterNameFilter.sort((a, b) => {
    if (!!a.isActive !== !!b.isActive) return a.isActive ? 1 : -1
    return (a.displayName || '').localeCompare(b.displayName || '')
  })

  els.just.value = stored.lastJustification ?? (cfg.defaultJustification || '')
  els.dur.value  = stored.lastDurationHours ?? (cfg.defaultDurationHours || 8)
  wireEndByInput()   // ACT-ENDTIME

  const readyCount  = eligibleRows.filter(r => !r.isActive).length
  const activeCount = eligibleRows.filter(r =>  r.isActive).length
  const activeNote  = activeCount > 0 ? ` (${activeCount} already active -- shown at bottom)` : ''
  els.status.textContent = `${readyCount} ready to activate${activeNote}.${invalidGroupFilterNote}`
  els.toolbar.style.display = 'flex'
  els.footer.style.display = ''
  els.tabs.style.display = 'flex'
  hideBootProgress()   // group list is now visible; footer bulk-fetch bar takes over
  lastActivateLoadTs = Date.now()   // mark Activate data fresh (drives tab-switch refresh TTL)
  updateBadges()
  render()
  maybeResumePropWatch()   // if the popup was closed mid-propagation, pick the watch back up

  // (Nested permission groups need no extra discovery here -- once their parent
  // role group is active they surface in the user's own eligibility list via
  // filterByCurrentUser. The former per-parent discoverNestedRows was removed
  // 2026-06-22; see the note at its old definition site.)

  // One-time "getting started" tip. Isolated, self-contained overlay shown the
  // first time the Activate tab renders with real eligible rows after
  // onboarding -- points the new user at bulk-activate + the My Access tab,
  // then never shows again (dismiss flag in chrome.storage.local). Kept out of
  // the mature render path: a single injected banner above #list, no coupling
  // to render() internals.
  maybeShowGettingStartedTip(readyCount)

  // Auto-activate (operator 2026-06-18): activate -- THIS GROUP ONLY, no chain --
  // any DIRECT group the user opted in via the per-row bolt toggle. Runs once per
  // popup open; opt-in + off by default. After the initial render so the list
  // paints first; fire-and-forget so a slow activation never blocks the UI.
  runAutoActivations(token)

  // Role previews: Plan A (lazy previews) -- NOT eagerly fetched for every eligible
  // group at startup (that was the 10-15s "Loading roles" cost on a list that renders
  // collapsed anyway). Each group loads its preview on first expand via
  // loadRolePreviewForGroup() (see render() + the role-toggle handler). The old eager
  // bulk-fetch block that used to sit here was unreachable (it began with `return`) and
  // was removed (IMP-49 q); git history has it if the eager path is ever wanted back.

  // Tab switching -- switching to a tab REFRESHES its data so it reflects current
  // state (short TTL avoids hammering on rapid toggles). The user expects a switch
  // to re-fetch (especially during propagation). 2026-06-17.
  els.tabBtnActivate.onclick = async () => {
    setActiveTab('activate')
    if (Date.now() - lastActivateLoadTs > ACTIVATE_FRESH_MS) {
      const fresh = await acquireGraphToken({ interactive: false }).catch(() => null)
      const tk = fresh?.accessToken || token
      if (tk) await loaded(tk)
    }
  }
  els.tabBtnMyAccess.onclick = async () => {
    setActiveTab('myaccess')
    // loadMyAccessTab serves cache only within MYACCESS_CACHE_MS (10s); older -> re-fetch.
    const fresh = await acquireGraphToken({ interactive: false })
    const tk = fresh?.accessToken || token
    await loadMyAccessTab(tk)
  }
  // "Reload Permissions" -- manual full re-fetch of eligible + active PIM (use
  // after activate/deactivate to pull the latest propagated state). v1.6.57.
  const reloadBtn = document.getElementById('reload-perms')
  if (reloadBtn) reloadBtn.onclick = async () => {
    const orig = reloadBtn.textContent
    reloadBtn.disabled = true; reloadBtn.textContent = '↻ Reloading…'
    try {
      const fresh = await acquireGraphToken({ interactive: false }).catch(() => null)
      const tk = fresh?.accessToken || token
      if (tk) {
        myAccessCache = null
        await loaded(tk)                                   // re-fetch eligible + active -> Activate tab
        if (els.panelMyAccess && !els.panelMyAccess.hidden) await loadMyAccessTab(tk, { force: true })
      }
    } catch (e) { console.warn('[PIM Activator] Reload Permissions failed:', e?.message || e) }
    finally { reloadBtn.disabled = false; reloadBtn.textContent = orig }
  }
  // Re-sign in button: unconditionally trigger a fresh interactive sign-in.
  // Previously labelled "Auto-fix permissions" which confused end users (sounds
  // like file/ACL repair). Renamed to "Re-sign in" -- describes the action,
  // not the implementation detail (scope validation).
  if (els.myAccessAutofix) {
    els.myAccessAutofix.onclick = async () => {
      const fresh = await acquireGraphToken({ interactive: false })
      const tk = fresh?.accessToken || token
      const miss = missingScopes(tk)
      if (miss.length === 0) {
        // Token is healthy -- user clicked anyway. Force a fresh sign-in so
        // they can switch accounts or pick up admin-consented updates.
        els.myAccessScopeStatus.textContent = 'Signing you out + back in to refresh permissions...'
        els.myAccessScopeStatus.style.color = '#0969da'
        return triggerInteractiveReauth('User requested re-sign-in')
      } else {
        els.myAccessScopeStatus.textContent = 'Permissions out of date - refreshing sign-in...'
        els.myAccessScopeStatus.style.color = '#cf222e'
        return triggerInteractiveReauth(`Token missing: ${miss.join(', ')}`)
      }
    }
    // Initial scope status: keep the label SHORT + hide it entirely when fine.
    // Old "4/4 scopes" leaked developer-speak; users don't know what a scope
    // is. Only surface a message when something needs attention.
    const initialMiss = missingScopes(token)
    if (initialMiss.length === 0) {
      els.myAccessScopeStatus.textContent = ''   // healthy: silent
    } else {
      els.myAccessScopeStatus.textContent = `Permissions out of date - click Re-sign in`
      els.myAccessScopeStatus.style.color = '#9a6700'
    }
  }

  els.myAccessRefresh.onclick = async () => {
    const fresh = await acquireGraphToken({ interactive: false })
    const tk = fresh?.accessToken || token
    await loadMyAccessTab(tk, { force: true })
  }

  // ---- My Access bulk deactivate -----------------------------------------
  if (els.myAccessSelectAll) {
    els.myAccessSelectAll.onclick = () => {
      const rows = myAccessCache?.rows || []
      // Use rowKey (covers all kinds); fall back to groupId for older cache.
      for (const r of rows) myAccessSelected.add(r.rowKey || r.groupId)
      for (const cb of document.querySelectorAll('.ma-pick')) cb.checked = true
      updateBulkDeactivateButton()
    }
  }
  if (els.myAccessSelectNone) {
    els.myAccessSelectNone.onclick = () => {
      myAccessSelected.clear()
      for (const cb of document.querySelectorAll('.ma-pick')) cb.checked = false
      updateBulkDeactivateButton()
    }
  }
  if (els.myAccessDeactivateSelected) {
    // Two-click confirm (no native confirm() -- Chromium silently suppresses
    // window.confirm() in MV3 action popups, which made the button feel dead).
    // First click flips the label to "Click again to confirm"; second click
    // within 5s runs the bulk deactivate. Click outside / 5s timeout reverts.
    let bulkArmed = false
    let bulkArmTimer = null
    const bulkOriginalStyle = els.myAccessDeactivateSelected.style.cssText
    function disarmBulk() {
      bulkArmed = false
      if (bulkArmTimer) { clearTimeout(bulkArmTimer); bulkArmTimer = null }
      updateBulkDeactivateButton()
      els.myAccessDeactivateSelected.style.cssText = bulkOriginalStyle
    }
    els.myAccessDeactivateSelected.onclick = async () => {
      if (myAccessSelected.size === 0) return
      const rows = (myAccessCache?.rows || []).filter(r => myAccessSelected.has(r.rowKey || r.groupId))
      if (!bulkArmed) {
        bulkArmed = true
        els.myAccessDeactivateSelected.textContent = `Click again to confirm (${rows.length})`
        els.myAccessDeactivateSelected.style.cssText = `${bulkOriginalStyle};background:#cf222e;color:#ffffff;border-color:#cf222e;`
        bulkArmTimer = setTimeout(disarmBulk, 5000)
        return
      }
      if (bulkArmTimer) { clearTimeout(bulkArmTimer); bulkArmTimer = null }
      bulkArmed = false
      els.myAccessDeactivateSelected.style.cssText = bulkOriginalStyle
      els.myAccessDeactivateSelected.disabled = true
      els.myAccessDeactivateSelected.textContent = `Deactivating ${rows.length}...`
      let ok2 = 0, failed = 0
      const deactErrs = []
      // show a Graph throttle wait on the button instead of looking hung (graph() retries 429 itself)
      onGraphThrottle = (s, n) => { els.myAccessDeactivateSelected.textContent = `Graph is throttling -- retrying in ${s} s (${n}/${GRAPH_RETRY_MAX})...` }
      try {
      for (const r of rows) {
        // Reflect per-row status on the button by writing the row name in the toolbar.
        try {
          const fresh = await acquireGraphToken({ interactive: false })
          const tk = fresh?.accessToken
          if (!tk) throw new Error('Not signed in')
          let bulkAnswer = null
          if (r.kind === 'entraDirect') {
            bulkAnswer = await deactivateDirectEntraRole(tk, r.roleDefinitionId, r.directoryScopeId, 'User-initiated bulk deactivation from PIM Activator')
          } else if (r.kind === 'azureDirect') {
            const arm = await getArmToken().catch(() => null)
            if (!arm) throw new Error('Azure RBAC deactivate needs an ARM token')
            bulkAnswer = await deactivateDirectAzureRbac(arm, r.armScope, r.roleDefinitionId, r.principalId, 'User-initiated bulk deactivation from PIM Activator')
          } else {
            bulkAnswer = await deactivateGroup(tk, r.groupId, 'User-initiated bulk deactivation from PIM Activator')
          }
          const bulkFail = deactivationFailure(bulkAnswer)   // a Failed / Denied / Canceled answer is counted as failed
          if (bulkFail) throw new Error(bulkFail)
          if (r.kind !== 'entraDirect' && r.kind !== 'azureDirect') {
            await rememberManualEnd(r.groupId)   // ACT-REAUTO: not auto-activated again until tomorrow
          }
          ok2++
          logDiag('Deactivated (bulk): ' + (r.displayName || r.groupName || r.groupId || r.rowKey || '(row)'))
          // Mark the row's per-row button as deactivated for visual feedback.
          // v1.3.0 changed the attribute from data-deact-gid (group only) to
          // data-deact-rk (rowKey) so direct rows also get visual feedback.
          const rk = r.rowKey || r.groupId
          const btn = document.querySelector(`button.ma-deactivate[data-deact-rk="${CSS.escape(rk)}"]`)
          if (btn) {
            btn.textContent = 'Deactivated'
            btn.disabled = true
            btn.style.background = '#dafbe1'
            btn.style.color = '#1a7f37'
            btn.style.borderColor = '#1a7f37'
          }
        } catch (e) {
          failed++
          const msg = (e && e.message) ? e.message : String(e)
          deactErrs.push(`${r.tenantName || r.groupName || r.groupId || 'row'}: ${msg}`)
          console.warn(`bulk deactivate failed for ${r.groupId}:`, msg)
        }
      }
      } finally { onGraphThrottle = null }
      els.myAccessDeactivateSelected.textContent = `${ok2} deactivated${failed ? `, ${failed} failed` : ''}`
      // Surface the ACTUAL failure reason(s) -- a bare "N failed" count is not
      // diagnosable (managed Edge hides DevTools). Show the first few errors.
      if (deactErrs.length) {
        alert('Deactivation: ' + ok2 + ' ok, ' + failed + ' failed.\n\n' + deactErrs.slice(0, 5).join('\n'))
      }
      // Show the "deactivating" box immediately, refresh My Access now, then run
      // the propagation watcher to settle the Activate eligibility count as Entra
      // revokes the unlocked access (1-3 min). 2026-06-17.
      const scopeIds = rows.filter(x => x.kind === 'group' && x.groupId).map(x => x.groupId)
      setPropRowStatus(scopeIds, 'Deactivating — waiting for Entra PIM to revoke the permissions…', null, false)
      setTimeout(async () => {
        myAccessSelected.clear()
        myAccessCache = null
        const fr = await acquireGraphToken({ interactive: false }).catch(() => null)
        if (fr?.accessToken) await loadMyAccessTab(fr.accessToken, { force: true })
        updateBulkDeactivateButton()
        watchPropagation('deactivate', scopeIds)
      }, 800)
    }
  }

  els.search.oninput  = render
  if (els.workloadFilter) els.workloadFilter.onchange = render
  els.selectAll.onclick  = () => { eligibleRows.forEach(r => { if (!r.isActive) r.checked = true }); render() }
  els.selectNone.onclick = () => { eligibleRows.forEach(r => r.checked = false); render() }
  els.collapseAll.onclick = () => {
    // Add every group row's rowKey to the collapsed set. Per-row toggle keeps
    // working afterwards -- this is a bulk preset, not an exclusive mode.
    for (const r of eligibleRows) {
      if (r.kind === 'group') collapsedRows.add(r.rowKey || `group:${r.groupId}`)
    }
    render()
  }
  els.expandAll.onclick = () => { collapsedRows.clear(); render() }
  els.refresh.onclick = () => window.location.reload()

  // ---- Bulk-activate confirmation guard ----------------------------------
  // Activating many eligible roles in one click is powerful; a fat-finger on a
  // pre-checked list could elevate far more than intended. Mirror the My Access
  // bulk-deactivate "click again to confirm" pattern: when the selection is at
  // or above the threshold, the first click arms a confirm state instead of
  // firing. A second click within the window proceeds. Small selections (below
  // the threshold) activate immediately as before -- no behaviour change for
  // the common 1-3 role case.
  //
  // The threshold is configurable per tenant via the managed catalog entry
  // (bulkActivateConfirmThreshold) or a tenant-wide managed config key -- never
  // via free-text user entry (security: confirm strength is an admin policy
  // decision). resolveBulkActivateConfirmThreshold clamps + defaults it; cfg
  // already carries the resolved number, so just read it here.
  const BULK_ACTIVATE_CONFIRM_THRESHOLD = resolveBulkActivateConfirmThreshold(
    (typeof cfg !== 'undefined' && cfg) ? cfg.bulkActivateConfirmThreshold : null)
  let bulkActivateArmed = false
  let bulkActivateArmTimer = null
  const activateOriginalLabel = els.activate.textContent
  function disarmBulkActivate() {
    bulkActivateArmed = false
    if (bulkActivateArmTimer) { clearTimeout(bulkActivateArmTimer); bulkActivateArmTimer = null }
    els.activate.classList.remove('confirm-armed')
    // Restore the button label; updateCount() only manages disabled/count state.
    els.activate.textContent = activateOriginalLabel
    if (typeof updateCount === 'function') updateCount()
  }

  // Changing the selection (toggling a row, select-all/none, re-render) must
  // cancel an armed confirm so the second click always reflects the CURRENT
  // selection. A delegated listener on the list covers per-row toggles; the
  // select-all/none/refresh buttons re-render and call updateCount() anyway.
  if (els.list) {
    els.list.addEventListener('change', () => { if (bulkActivateArmed) disarmBulkActivate() }, true)
  }
  if (els.selectNone) {
    const _prevSelectNone = els.selectNone.onclick
    els.selectNone.onclick = (e) => { if (bulkActivateArmed) disarmBulkActivate(); if (_prevSelectNone) return _prevSelectNone(e) }
  }

  els.activate.onclick = async () => {
    const just = els.just.value.trim()
    const dur  = parseFloat(els.dur.value)
    if (!just) { alert('Justification required.'); return }
    if (!(dur > 0)) { alert('Duration must be > 0.'); return }

    const selected = eligibleRows.filter(r => r.checked)
    if (selected.length === 0) { return }

    // Two-step confirm for large selections.
    if (selected.length >= BULK_ACTIVATE_CONFIRM_THRESHOLD && !bulkActivateArmed) {
      bulkActivateArmed = true
      els.activate.classList.add('confirm-armed')
      els.activate.textContent = `Activate ${selected.length} roles — click again to confirm`
      // Auto-disarm after a short window so a stale armed button can't fire a
      // later accidental click.
      bulkActivateArmTimer = setTimeout(disarmBulkActivate, 4000)
      return
    }
    // Proceeding: clear the armed state and restore the button label
    // (updateCount() only manages disabled/count, not the button text).
    if (bulkActivateArmTimer) { clearTimeout(bulkActivateArmTimer); bulkActivateArmTimer = null }
    bulkActivateArmed = false
    els.activate.classList.remove('confirm-armed')
    els.activate.textContent = activateOriginalLabel

    // Push this justification to the top of the history (dedupe, max 10).
    // Datalist hydrates from this on next popup open.
    const histPrev = await getStored(['justificationHistory'])
    const prior = Array.isArray(histPrev.justificationHistory) ? histPrev.justificationHistory : []
    const nextHistory = [just, ...prior.filter(x => x && x !== just)].slice(0, 10)
    await setStored({
      selectedIds: selected.map(r => r.groupId),
      lastJustification: just,
      lastDurationHours: dur,
      justificationHistory: nextHistory
    })
    // Refresh the dropdown live so a second activation in the same session
    // sees the updated list without reopening the popup.
    const dlist2 = document.getElementById('justification-history')
    if (dlist2) {
      dlist2.innerHTML = ''
      for (const h of nextHistory) {
        const opt = document.createElement('option')
        opt.value = h
        dlist2.appendChild(opt)
      }
    }

    els.activate.disabled = true
    selected.forEach(r => setStatus(r.rowKey || r.groupId, 'queued...', 'pending'))

    let anySucceeded = false
    const bulkWatch = new Set()   // groups actually PROVISIONED -- the only ones the propagation watch follows

    // Activate sequentially to be gentle on PIM / ARM throttling. The
    // dispatcher switches on r.kind:
    //   group       -> Graph POST assignmentScheduleRequests (PIM-for-Groups, v2)
    //   entraDirect -> Graph POST roleAssignmentScheduleRequests (PIM v1 direct)
    //   azureDirect -> ARM   PUT  roleAssignmentScheduleRequests/{guid} (PIM v1 direct Azure RBAC)
    for (const r of selected) {
      const rk = r.rowKey || r.groupId
      setStatus(rk, 'activating...', 'pending')
      // a Graph / ARM 429 is retried inside graph() / armPutWithRetry -- show the wait on THIS row (2026-09-30)
      onGraphThrottle = (s, n) => setStatus(rk, `Microsoft is throttling -- retrying in ${s} s (${n}/${GRAPH_RETRY_MAX})...`, 'pending')
      try {
        // Re-acquire token per round in case the previous one expired mid-loop.
        const fresh = await acquireGraphToken({ interactive: false })
        const tk = fresh?.accessToken || token

        let res, statusOk, statusPending

        // BUG-127: one attempt at the requested duration; if the target's policy caps lower,
        // resolve the cap, clamp, and retry ONCE. See getActivationMaxHours for why.
        const attempt = async (hours) => {
          if (r.kind === 'entraDirect') {
            const x = await activateDirectEntraRole(tk, r.roleDefinitionId, r.directoryScopeId, just, hours)
            return { res: x, ok: x?.status === 'Provisioned' || x?.status === 'Granted' }
          } else if (r.kind === 'azureDirect') {
            const arm = await getArmToken().catch(() => null)
            if (!arm) throw new Error('Azure RBAC activation needs an ARM token; re-sign in.')
            const x = await activateDirectAzureRbac(arm, r.armScope, r.roleDefinitionId, r.principalId, just, hours)
            return { res: x, ok: x?.properties?.status === 'Provisioned' }
          }
          const x = await activateGroup(tk, r.groupId, just, hours)
          return { res: x, ok: x?.status === 'Provisioned' || x?.status === 'Granted' }
        }

        let usedHours = dur
        let out
        lastEndTimeCap = ''   // ACT-ENDTIME: set by applyActivationEndTime when this activation is shortened
        try {
          out = await attempt(dur)
        } catch (e) {
          if (!isDurationPolicyError(e)) throw e
          const maxH = await getActivationMaxHours(tk, r)
          if (!maxH || maxH >= dur) {
            // Could not resolve the cap (or it is not actually lower). Fail with BOTH numbers
            // rather than relaying Graph's wording, which names no maximum and so cannot be
            // acted on without opening the portal.
            throw new Error(
              `the policy for this role does not allow ${dur}h` +
              (maxH ? ` (maximum ${maxH}h)` : ' and its maximum could not be read') +
              ' - lower the Duration box and try again.')
          }
          setStatus(rk, `policy caps this at ${maxH}h - retrying...`, 'pending')
          out = await attempt(maxH)
          usedHours = maxH
        }
        res = out.res; statusOk = out.ok; statusPending = !out.ok
        // R2-08: a response that says Denied / Failed / Canceled is a FAILURE -- not 'submitted', not a success, not watched,
        // not recorded as an activation; the row stays ticked so the user can retry.
        const rawStatus = res && (res.status || (res.properties && res.properties.status))
        if (!statusOk && isActivationFailedStatus(rawStatus)) {
          setStatus(rk, activationFailedText(rawStatus), 'err')
          continue
        }

        if (statusOk) {
          setStatus(rk,
            lastEndTimeCap
              ? `active - ${endTimeCapText()} See My Access tab`
              : usedHours === dur
              ? `active for ${dur}h - see My Access tab`
              : `active for ${usedHours}h (policy maximum; you asked for ${dur}h) - see My Access tab`,
            'ok')
        } else if (isApprovalPendingStatus(res && (res.status || (res.properties && res.properties.status)))) {
          setStatus(rk, APPROVAL_PENDING_TEXT, 'pending')
        } else {
          setStatus(rk, `submitted - check My Access tab in a few seconds`, 'pending')
        }
        r.checked = false
        anySucceeded = true
        // only a PROVISIONED group is watched and can bring its sub-groups (an approval request provisions nothing yet)
        if (r.kind === 'group' && r.groupId) { if (statusOk) { autoActivateStarted.add(r.groupId); bulkWatch.add(r.groupId); markProvisioned(r.groupId) } else autoActivateAwaitingApproval.add(r.groupId) }
        // Group activations recorded against groupId; direct activations
        // recorded against rowKey so the activation-history sort still works
        // (groups vs direct rows live in different buckets, no key collision).
        recordActivation(r.kind === 'group' ? r.groupId : rk)
      } catch (e) {
        // v1.6.x: a DEAD session (Conditional Access sign-in frequency /
        // session lifetime killed the token mid-popup) must not surface as a
        // cryptic per-row error -- sign the user out + relaunch sign-in.
        if (e.stale) {
          setStatus(rk, 'session expired -- signing in again...', 'pending')
          return triggerInteractiveReauth(`Your session expired while activating (${e.message}). Re-select the rows after signing in.`)
        }
        // "already pending" / "already exists" is not a failure (2026-09-30)
        const kind = classifyActivationAnswer(e)
        if (kind) { setStatus(rk, activationAnswerText(kind), kind === 'active' ? 'ok' : 'pending'); r.checked = false; anySucceeded = true; if (r.kind === 'group' && r.groupId) { if (kind === 'active') autoActivateStarted.add(r.groupId); else autoActivateAwaitingApproval.add(r.groupId) }; continue }
        setStatus(rk, e.message, 'err')
        // leave r.checked = true so user can retry
      }
    }
    onGraphThrottle = null
    // the morning flow ("auto-activate the indirect chain"): a parent activated by hand -> its ticked
    // sub-groups are auto-activated as soon as they surface
    if (anySucceeded) { try { scheduleAutoActivateWait(token) } catch (_) {} }
    els.activate.disabled = false

    // Invalidate My Access cache so the badge + tab content reflect the new
    // active memberships on next view (or immediately if the tab is open).
    if (anySucceeded) {
      myAccessCache = null
      // Persist the cleared selection so a popup re-open doesn't re-check the
      // groups we just activated.
      await setStored({ selectedIds: eligibleRows.filter(r => r.checked && r.groupId).map(r => r.groupId) })

      // Nested permission groups a just-activated role group exposes
      // are picked up by the propagation poll below, which re-fetches the
      // user's own eligibility list (filterByCurrentUser) as Entra propagates the
      // new membership's transitive eligibilities -- so the new permission groups
      // appear in-place with no separate per-parent discovery. (The former
      // discoverNestedRows was removed 2026-06-22; it 403'd for delegated admins.)
      render()   // refresh checkbox state + "N selected" footer count

      // ALWAYS stay on the Activate tab. The typical admin flow is to activate a
      // role group and then activate MORE -- including the nested permission
      // groups a just-activated role group exposes (the second PIM tier). Auto-
      // switching to My Access hid those. Instead we RELOAD the eligible groups
      // (full re-fetch: eligibilities + active memberships + nested discovery)
      // after a short delay so Entra can propagate the new membership's
      // transitive eligibilities, so the new permission groups appear in-place.
      const activatedNames = selected.filter(r => r.kind === 'group').map(r => r.displayName || r.groupId)
      logDiag('Activated: ' + (activatedNames.join(', ') || '(none)'))
      els.status.textContent = ''
      // Show the prominent "activating" box and POLL the user's effective
      // eligibility list every ~7s, live-updating as Entra propagates the access
      // the role group unlocks (can be slow), until it settles -- so the user
      // KNOWS when it's ready instead of guessing / manually refreshing. v1.6.47.
      // Show the propagation status INLINE on the activated group row(s) (the
      // "group in scope") + poll until it settles. v1.6.55.
      // only the groups Microsoft PROVISIONED (2026-09-30): a request waiting for approval -- or one that failed -- never
      // lands, and watching it ran 20 min and ended "Still not propagated"
      const scopeIds = [...bulkWatch]
      if (scopeIds.length) {
        setPropRowStatus(scopeIds, 'Activating — waiting for Entra PIM to propagate the permissions…', null, false)
        watchPropagation('activate', scopeIds)
      }
    }
  }
}

// Wire the footer "Diagnostics" button (static markup; DOM is ready because this
// module is loaded at the end of <body>). Hidden-by-default panel toggles open
// on click so customers never see raw Graph output during a live demo.
{
  const diagBtn = document.getElementById('diag-toggle')
  if (diagBtn) diagBtn.onclick = (e) => { e.preventDefault(); toggleDiagnosticsPanel() }
  // Restore the persisted session-event log so Diagnostics shows the full timeline
  // even after a manual refresh (window.location.reload) wiped the in-memory copy.
  loadPersistedDiagLog()
}

// Last-resort net: if boot() ever rejects (an unexpected throw outside the
// inner try/catches), surface a visible error instead of leaving the popup on
// "Loading...". Without this, a rejected boot() is a silent unhandled
// rejection and the user just sees the spinner forever.
boot().catch((e) => {
  try { showLoadFailure('graph', e) }
  catch {
    const sb = document.getElementById('status-bar')
    if (sb) { sb.textContent = 'Failed to start: ' + (e && e.message ? e.message : String(e)); sb.classList.add('err') }
  }
})

// Global guards so any stray rejected promise / thrown error in an async path
// (e.g. a background re-render that hits a timeout) is logged with context
// rather than vanishing -- makes a future hang diagnosable from the console.
self.addEventListener('unhandledrejection', (ev) => {
  console.error('[PIM Activator] unhandled promise rejection:', ev.reason)
})
self.addEventListener('error', (ev) => {
  console.error('[PIM Activator] uncaught error:', ev.error || ev.message)
})
