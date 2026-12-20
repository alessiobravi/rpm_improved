# Endpoint reference

Generated from the route table by `scripts/gen-docs.py` on 2026-12-20.
Do not edit by hand: re-run the script instead.

225 routes across 63 groups. Everything under `/api/v1`
needs a session that has cleared its second factor, or a bearer token
with the right scope, **except** the handful marked **public** — each
exists to work for somebody who cannot sign in, and each is off unless
switched on.

Narrative, worked examples and the authentication model are in
[API.md](API.md). This file is the index.


## about

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/about` | `about` |  |

## access-lists

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/access-lists` | `listAccessLists` |  |
| `POST` | `/api/v1/access-lists` | `createAccessList` |  |
| `DELETE` | `/api/v1/access-lists/{id}` | `deleteAccessList` |  |
| `PUT` | `/api/v1/access-lists/{id}` | `updateAccessList` |  |

## address

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/address` | `addressReport` |  |

## alerts

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/alerts/kinds` | `alertKinds` |  |
| `GET` | `/api/v1/alerts/smtp` | `smtpGet` |  |
| `PUT` | `/api/v1/alerts/smtp` | `smtpSave` |  |
| `POST` | `/api/v1/alerts/smtp/test` | `smtpTest` |  |

## apply

| Method | Path | Handler | |
|---|---|---|---|
| `POST` | `/api/v1/apply` | `apply` |  |
| `POST` | `/api/v1/apply/cancel` | `applyCancel` |  |
| `POST` | `/api/v1/apply/keep` | `applyKeep` |  |
| `GET` | `/api/v1/apply/plan` | `applyPlan` |  |
| `POST` | `/api/v1/apply/rollback` | `applyRollback` |  |
| `GET` | `/api/v1/apply/state` | `applySnapshot` |  |
| `GET` | `/api/v1/apply/trial` | `applyTrialState` |  |
| `PUT` | `/api/v1/apply/trial-settings` | `trialSettingsSave` |  |

## appsec-agents

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/appsec-agents` | `agentsList` |  |
| `POST` | `/api/v1/appsec-agents/bind` | `agentBind` |  |

## attacks

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/attacks/by-country` | `attacksByCountry` |  |
| `GET` | `/api/v1/attacks/geo` | `attackGeo` |  |
| `GET` | `/api/v1/attacks/hosts` | `attackFeedHosts` |  |

## audit

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/audit` | `listAudit` |  |

## auth

| Method | Path | Handler | |
|---|---|---|---|
| `POST` | `/api/v1/auth/bootstrap` | `authBootstrap` | **public** |
| `POST` | `/api/v1/auth/login` | `authLogin` | **public** |
| `POST` | `/api/v1/auth/logout` | `authLogout` |  |
| `GET` | `/api/v1/auth/me` | `authMe` |  |
| `GET` | `/api/v1/auth/oidc/callback` | `oidcCallback` | **public** |
| `GET` | `/api/v1/auth/oidc/start` | `oidcStart` | **public** |
| `GET` | `/api/v1/auth/oidc/status` | `oidcStatus` | **public** |
| `POST` | `/api/v1/auth/passkey/login/begin` | `pkLoginBegin` | **public** |
| `POST` | `/api/v1/auth/passkey/login/finish` | `pkLoginFinish` | **public** |
| `GET` | `/api/v1/auth/passkeys` | `pkList` |  |
| `POST` | `/api/v1/auth/passkeys/register/begin` | `pkRegBegin` |  |
| `POST` | `/api/v1/auth/passkeys/register/finish` | `pkRegFinish` |  |
| `DELETE` | `/api/v1/auth/passkeys/{id}` | `pkDelete` |  |
| `POST` | `/api/v1/auth/password` | `changePassword` |  |
| `GET` | `/api/v1/auth/profile` | `profileGet` |  |
| `PUT` | `/api/v1/auth/profile` | `profileSave` |  |
| `GET` | `/api/v1/auth/state` | `authState` | **public** |
| `POST` | `/api/v1/auth/totp` | `authTOTP` |  |
| `POST` | `/api/v1/auth/totp/confirm` | `totpConfirm` |  |
| `POST` | `/api/v1/auth/totp/enrol` | `totpEnrol` |  |

## backup

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/backup/archives` | `backupArchives` |  |
| `POST` | `/api/v1/backup/archives` | `backupUpload` |  |
| `GET` | `/api/v1/backup/archives/{name}` | `backupDownload` |  |
| `POST` | `/api/v1/backup/run` | `backupRun` |  |
| `GET` | `/api/v1/backup/schedule` | `backupGet` |  |
| `PUT` | `/api/v1/backup/schedule` | `backupSave` |  |

## blocklists

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/blocklists` | `blList` |  |
| `POST` | `/api/v1/blocklists` | `blSave` |  |
| `DELETE` | `/api/v1/blocklists/{id}` | `blDelete` |  |
| `POST` | `/api/v1/blocklists/{id}/refresh` | `blRefresh` |  |

## cache-profiles

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/cache-profiles` | `listCacheProfiles` |  |
| `POST` | `/api/v1/cache-profiles` | `createCacheProfile` |  |
| `DELETE` | `/api/v1/cache-profiles/{id}` | `deleteCacheProfile` |  |
| `PUT` | `/api/v1/cache-profiles/{id}` | `updateCacheProfile` |  |

## capabilities

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/capabilities` | `listCapabilities` |  |

## capacity

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/capacity` | `capacity` |  |

## certificates

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/certificates` | `listCerts` |  |
| `POST` | `/api/v1/certificates/request` | `requestCert` |  |
| `POST` | `/api/v1/certificates/upload` | `uploadCert` |  |
| `DELETE` | `/api/v1/certificates/{id}` | `deleteCert` |  |
| `PATCH` | `/api/v1/certificates/{id}` | `renameCert` |  |
| `PUT` | `/api/v1/certificates/{id}` | `replaceCert` |  |
| `GET` | `/api/v1/certificates/{id}/attempts` | `certAttempts` |  |
| `POST` | `/api/v1/certificates/{id}/renew` | `renewCert` |  |

## client-cas

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/client-cas` | `listClientCAs` |  |
| `POST` | `/api/v1/client-cas` | `createClientCA` |  |
| `DELETE` | `/api/v1/client-cas/{id}` | `deleteClientCA` |  |
| `PUT` | `/api/v1/client-cas/{id}` | `updateClientCA` |  |

## conflicts

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/conflicts` | `conflicts` |  |

## crowdsec

| Method | Path | Handler | |
|---|---|---|---|
| `POST` | `/api/v1/crowdsec/ban` | `csBan` |  |
| `GET` | `/api/v1/crowdsec/blocklist` | `csBlocklist` |  |
| `DELETE` | `/api/v1/crowdsec/console` | `csConsoleForget` |  |
| `GET` | `/api/v1/crowdsec/console` | `csConsoleGet` |  |
| `PUT` | `/api/v1/crowdsec/console` | `csConsoleSave` |  |
| `POST` | `/api/v1/crowdsec/console/quick` | `csConsoleQuick` |  |
| `GET` | `/api/v1/crowdsec/decisions` | `csDecisions` |  |
| `GET` | `/api/v1/crowdsec/exemptions` | `crsExemptList` |  |
| `POST` | `/api/v1/crowdsec/exemptions` | `crsExemptAdd` |  |
| `DELETE` | `/api/v1/crowdsec/exemptions/{id}` | `crsExemptDelete` |  |
| `GET` | `/api/v1/crowdsec/installed` | `csInstalled` |  |
| `GET` | `/api/v1/crowdsec/lists` | `csLists` |  |
| `POST` | `/api/v1/crowdsec/origin` | `csMute` |  |
| `POST` | `/api/v1/crowdsec/origin/clear` | `csClearOrigin` |  |
| `POST` | `/api/v1/crowdsec/restart` | `csRestart` |  |
| `GET` | `/api/v1/crowdsec/status` | `csStatus` |  |
| `POST` | `/api/v1/crowdsec/unban` | `csUnban` |  |
| `GET` | `/api/v1/crowdsec/why` | `csWhy` |  |

## dashboard

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/dashboard` | `dashboard` |  |
| `GET` | `/api/v1/dashboard/fleet` | `dashFleet` |  |
| `GET` | `/api/v1/dashboard/trend` | `dashTrend` |  |

## dns-providers

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/dns-providers` | `listDNSProviders` |  |
| `POST` | `/api/v1/dns-providers` | `createDNSProvider` |  |
| `GET` | `/api/v1/dns-providers/kinds` | `dnsProviderKinds` |  |
| `DELETE` | `/api/v1/dns-providers/{id}` | `deleteDNSProvider` |  |
| `PUT` | `/api/v1/dns-providers/{id}` | `updateDNSProvider` |  |
| `POST` | `/api/v1/dns-providers/{id}/test` | `testDNSProvider` |  |

## enrol

| Method | Path | Handler | |
|---|---|---|---|
| `POST` | `/api/v1/enrol` | `redeemEnrolment` |  |

## entitlements

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/entitlements` | `myEntitlements` |  |

## events

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/events` | `listEvents` |  |
| `GET` | `/api/v1/events/daily` | `listDaily` |  |

## exceptions

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/exceptions` | `listExceptions` |  |
| `POST` | `/api/v1/exceptions` | `createException` |  |
| `DELETE` | `/api/v1/exceptions/{id}` | `deleteException` |  |
| `PUT` | `/api/v1/exceptions/{id}` | `updateException` |  |

## export

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/export` | `exportConfig` |  |

## fleet

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/fleet/geocode` | `geocode` |  |
| `GET` | `/api/v1/fleet/location` | `fleetLocation` |  |
| `PUT` | `/api/v1/fleet/location` | `fleetLocationSave` |  |

## geoip

| Method | Path | Handler | |
|---|---|---|---|
| `DELETE` | `/api/v1/geoip` | `geoipDelete` |  |
| `GET` | `/api/v1/geoip` | `geoipInfo` |  |
| `POST` | `/api/v1/geoip` | `geoipUpload` |  |
| `GET` | `/api/v1/geoip/lookup` | `geoLookup` |  |
| `PUT` | `/api/v1/geoip/provider` | `geoipSetProvider` |  |
| `GET` | `/api/v1/geoip/providers` | `geoipProviders` |  |
| `POST` | `/api/v1/geoip/refresh` | `geoipRefresh` |  |
| `GET` | `/api/v1/geoip/source` | `geoipSource` |  |
| `PUT` | `/api/v1/geoip/source` | `geoipSourceSave` |  |

## health

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/health` | `health` |  |
| `GET` | `/api/v1/health/system` | `systemHealth` |  |
| `GET` | `/api/v1/health/systems` | `systemsHealth` |  |

## health-checks

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/health-checks` | `listHealth` |  |

## hosts

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/hosts` | `listHosts` |  |
| `POST` | `/api/v1/hosts` | `createHost` |  |
| `DELETE` | `/api/v1/hosts/{id}` | `deleteHost` |  |
| `GET` | `/api/v1/hosts/{id}` | `getHost` |  |
| `PATCH` | `/api/v1/hosts/{id}` | `patchHost` |  |
| `PUT` | `/api/v1/hosts/{id}` | `updateHost` |  |
| `GET` | `/api/v1/hosts/{id}/backends` | `hostBackends` |  |
| `GET` | `/api/v1/hosts/{id}/flow` | `hostFlow` |  |
| `GET` | `/api/v1/hosts/{id}/flow/layout` | `flowLayout` |  |
| `PUT` | `/api/v1/hosts/{id}/flow/layout` | `saveFlowLayout` |  |
| `GET` | `/api/v1/hosts/{id}/history` | `hostHistory` |  |
| `POST` | `/api/v1/hosts/{id}/move` | `moveSite` |  |
| `GET` | `/api/v1/hosts/{id}/placements` | `listPlacements` |  |
| `PUT` | `/api/v1/hosts/{id}/placements` | `setPlacements` |  |
| `POST` | `/api/v1/hosts/{id}/purge` | `purgeHost` |  |

## import

| Method | Path | Handler | |
|---|---|---|---|
| `POST` | `/api/v1/import/apply` | `importApply` |  |
| `POST` | `/api/v1/import/npm/apply` | `npmApply` |  |
| `POST` | `/api/v1/import/npm/plan` | `npmPlan` |  |
| `POST` | `/api/v1/import/plan` | `importPlan` |  |

## my

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/my/tenants` | `myTenants` |  |

## nodes

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/nodes` | `listNodes` |  |
| `POST` | `/api/v1/nodes` | `createNode` |  |
| `POST` | `/api/v1/nodes/enrol` | `enrolNode` |  |
| `POST` | `/api/v1/nodes/enrol-token` | `mintEnrolment` |  |
| `POST` | `/api/v1/nodes/test` | `testNode` |  |
| `DELETE` | `/api/v1/nodes/{id}` | `deleteNode` |  |
| `PUT` | `/api/v1/nodes/{id}` | `updateNode` |  |
| `GET` | `/api/v1/nodes/{id}/history` | `nodeHistory` |  |

## notifications

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/notifications` | `listTargets` |  |
| `POST` | `/api/v1/notifications` | `createTarget` |  |
| `DELETE` | `/api/v1/notifications/{id}` | `deleteTarget` |  |
| `PUT` | `/api/v1/notifications/{id}` | `updateTarget` |  |
| `POST` | `/api/v1/notifications/{id}/test` | `testTarget` |  |

## organisations

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/organisations` | `listOrgs` |  |
| `POST` | `/api/v1/organisations` | `createOrg` |  |

## outages

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/outages` | `outages` |  |

## perf

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/perf` | `hostPerf` |  |

## placements

| Method | Path | Handler | |
|---|---|---|---|
| `POST` | `/api/v1/placements/{id}/drain` | `drainPlacement` |  |
| `POST` | `/api/v1/placements/{id}/resume` | `resumePlacement` |  |

## preflight

| Method | Path | Handler | |
|---|---|---|---|
| `POST` | `/api/v1/preflight` | `preflight` |  |

## presence

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/presence` | `presenceList` |  |
| `POST` | `/api/v1/presence` | `presenceBeat` |  |

## protection

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/protection` | `listProtection` |  |

## redirects

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/redirects` | `listRedirects` |  |
| `POST` | `/api/v1/redirects` | `saveRedirect` |  |
| `DELETE` | `/api/v1/redirects/{id}` | `deleteRedirect` |  |
| `PUT` | `/api/v1/redirects/{id}` | `saveRedirect` |  |

## revisions

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/revisions` | `listRevisions` |  |
| `GET` | `/api/v1/revisions/{id}` | `revisionDetail` |  |

## roles

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/roles` | `listRoles` |  |

## root

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/.well-known/acme-challenge/{token}` | `acmeChallenge` | **public** |
| `GET` | `/status` | `statusPage` | **public** |
| `GET` | `/status.json` | `statusJSON` | **public** |
| `GET` | `/unblock` | `unblockForm` | **public** |
| `POST` | `/unblock` | `unblockSubmit` | **public** |

## search

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/search` | `search` |  |

## settings

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/settings` | `getSettings` |  |
| `PUT` | `/api/v1/settings` | `putSettings` |  |

## siem

| Method | Path | Handler | |
|---|---|---|---|
| `POST` | `/api/v1/siem/test` | `siemTest` |  |

## sources

| Method | Path | Handler | |
|---|---|---|---|
| `POST` | `/api/v1/sources/allow` | `sourceAllow` |  |
| `POST` | `/api/v1/sources/ban` | `sourceBan` |  |

## stats

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/stats` | `stats` |  |
| `GET` | `/api/v1/stats/site/{id}/trend` | `siteTrend` |  |

## stream

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/stream` | `stream` |  |

## streams

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/streams` | `listStreams` |  |
| `POST` | `/api/v1/streams` | `saveStream` |  |
| `DELETE` | `/api/v1/streams/{id}` | `deleteStream` |  |
| `PUT` | `/api/v1/streams/{id}` | `saveStream` |  |

## tenants

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/tenants` | `listOrgs` |  |
| `POST` | `/api/v1/tenants` | `createOrg` |  |
| `GET` | `/api/v1/tenants/{id}/capabilities` | `tenantCapabilities` |  |
| `PUT` | `/api/v1/tenants/{id}/capabilities` | `setTenantCapabilities` |  |
| `GET` | `/api/v1/tenants/{id}/engines` | `tenantEngines` |  |
| `PUT` | `/api/v1/tenants/{id}/engines` | `setTenantEngines` |  |

## ui-build

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/ui-build` | `uiBuild` |  |

## unblock-requests

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/unblock-requests` | `listUnblock` |  |
| `POST` | `/api/v1/unblock-requests/{id}/decide` | `decideUnblock` |  |

## update

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/update` | `updateState` |  |

## uptime

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/uptime` | `uptime` |  |

## usage.csv

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/usage.csv` | `usageCSV` |  |

## users

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/users` | `listUsers` |  |
| `POST` | `/api/v1/users` | `createUser` |  |
| `DELETE` | `/api/v1/users/{id}` | `deleteUser` |  |
| `POST` | `/api/v1/users/{id}/disable` | `disableUser` |  |
| `POST` | `/api/v1/users/{id}/enable` | `enableUser` |  |
| `PUT` | `/api/v1/users/{id}/platform-owner` | `setPlatformOwner` |  |
| `PUT` | `/api/v1/users/{id}/roles` | `setRoles` |  |
| `GET` | `/api/v1/users/{id}/tenants` | `userTenants` |  |
| `PUT` | `/api/v1/users/{id}/tenants` | `setUserTenants` |  |

## validate-snippet

| Method | Path | Handler | |
|---|---|---|---|
| `POST` | `/api/v1/validate-snippet` | `validateSnippet` |  |

## views

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/views` | `listViews` |  |
| `POST` | `/api/v1/views` | `saveView` |  |
| `DELETE` | `/api/v1/views/{id}` | `deleteView` |  |

## waf-presets

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/waf-presets` | `listPresets` |  |
| `POST` | `/api/v1/waf-presets/{key}/hosts/{id}` | `presetSet` |  |

## waf-profiles

| Method | Path | Handler | |
|---|---|---|---|
| `GET` | `/api/v1/waf-profiles` | `listProfiles` |  |
| `POST` | `/api/v1/waf-profiles` | `saveProfileNew` |  |
| `DELETE` | `/api/v1/waf-profiles/{id}` | `deleteProfile` |  |
| `PUT` | `/api/v1/waf-profiles/{id}` | `saveProfileExisting` |  |
| `GET` | `/api/v1/waf-profiles/{id}/impact` | `profileImpact` |  |
