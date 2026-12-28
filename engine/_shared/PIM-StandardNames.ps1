#Requires -Version 5.1
<#
  PIM-StandardNames.ps1 -- IDENTITY-NAMES-STANDARD-1: PIM's roles with their job / app and identity names, as the naming standard
  has them. THE one list: PIM-IdentitySplit.ps1 (the setup step 'identity-names') and PIM-InstallNames.ps1 (which identity can never be
  an old pull / SQL setup identity) read it. A data file as code, so the published one-file scripts carry it like every other helper.
  A changed standard is changed HERE and nowhere else. PURE; literal; ASCII; PS 5.1-safe.
#>
function Get-PimStandardNameTable {
    <#
      PURE. One row per role: role; jobs (every job the role runs as); app ('' = none); identity ('' = no identity with a PIM name: the
      hybrid worker signs in as its server's own identity).
    #>
    $row = { param($role, $jobs, $app, $identity) [pscustomobject]@{ role = $role; jobs = @($jobs); app = $app; identity = $identity } }
    return @(
        (& $row 'engine'        @('caj-pim-engine', 'caj-pim-wake') '' 'id-pim-engine')
        (& $row 'web'           @() 'ca-pim-manager' 'id-pim-web')
        (& $row 'updater'       @('caj-pim-updater') '' 'id-pim-updater')
        (& $row 'dbinit'        @('caj-pim-dbinit', 'caj-pim-supportsql', 'caj-pim-supportconsent', 'caj-pim-renamesql') '' 'id-pim-dbinit')
        (& $row 'docs'          @('caj-pim-docs') '' 'id-pim-docs')
        (& $row 'publish'       @('caj-pim-publish') '' 'id-pim-publish')
        (& $row 'downlink'      @('caj-pim-downlink') '' 'id-pim-downlink')
        (& $row 'requests'      @() 'ca-pim-rfa' 'id-pim-requests')
        (& $row 'image-patch'   @('caj-pim-image-patch') '' 'id-pim-image-patch')
        (& $row 'events'        @('caj-pim-events') '' 'id-pim-events')
        (& $row 'pull'          @() '' 'id-pim-pull')
        (& $row 'sqlsetup'      @() '' 'id-pim-sqlsetup')
        (& $row 'hybrid-worker' @() '' '')
        (& $row 'support'       @('caj-pim-support-query') '' 'id-pim-support-read')
    )
}
