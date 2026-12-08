# Changelog

All notable changes to PSADDS are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the module follows
[semantic versioning](https://semver.org/).

## [0.4.11] - 2026-12-08

### Added

- `Get-ADUserPasswordInfo`: `SyncedHybridUser` column, `$true` when the account has an `mS-DS-ConsistencyGuid`
  (written by Microsoft Entra Connect when it is the source anchor).
- `Get-ADUserPasswordInfo -SyncedHybridUserOnly`: reports only the users with an `mS-DS-ConsistencyGuid`, filtered in
  the LDAP query when no identity is given.
- `Get-ADUserPasswordInfo -SimulatedPolicyDate`: the activation date of the simulated policy, the `Simulated*Expired`
  columns are computed for that date instead of today (new column `SimulatedPolicyDateUTC`).

## [0.4.10] - 2026-11-26

### Added

- `Get-ADSubnetReverseZone`: checks that every subnet of AD Sites and Services has a DNS reverse lookup zone. Subnets
  not aligned on an octet (IPv4) or a nibble (IPv6) are split into aligned blocks, each matched against the most
  specific zone. `Status` is `Covered`, `Partial` or `Missing`, with the zones to create in `MissingZones`.
  `-MissingOnly`, `-Site` and `-DnsServer` narrow the check.

## [0.4.8] - 2026-11-12

### Added
- `Get-ADObjectReplicationStatus`: compares an object across every domain controller (or the ones given with
  `-DomainController`). One row per DC with presence (`Present`, `Missing` or `Unreachable`), `WhenCreatedUTC`, the
  local `USNCreatedLocal` and `WhenChangedOnDCUTC`, the latest originating change (`LatestOriginatingChangeUTC`) with its originating DC, and
  `ReplicationDelay`, the time the latest change took to reach that DC.

## [0.4.8] - 2026-11-02

### Added

- `Get-ADOUTree`: lists the organizational units of a domain, or of one branch (`-SearchBase`), in tree order with
  an indented `Tree` property. `-IncludeObjectCount` adds the number of objects directly in each OU. One object per
  OU, so the result exports to CSV with its distinguished name and depth.

## [0.4.6] - 2026-10-06

### Added

- `Get-ADGroupMemberWinNT`: lists group member names through the WinNT ADSI provider without requiring RSAT
  or the ActiveDirectory PowerShell module.

## [0.4.5] - 2026-09-03

### Added

- `Get-ADUserPasswordInfo`: `-SimulatedMaxPasswordAgeDays` now also adds
  `SimulatedPasswordExpirationDateUTCRespectingNeverExpires` / `SimulatedPasswordExpiredRespectingNeverExpires`.
  The existing `SimulatedPasswordExpirationDateUTC` / `SimulatedPasswordExpired` assume `PasswordNeverExpires`
  is cleared everywhere at the same time as the policy change; the new pair simulates a policy-only rollout,
  where accounts with `PasswordNeverExpires` stay unaffected since that flag overrides the policy.

### Fixed

- `Get-ADUserPasswordInfo`: the simulated columns were not reset per user, so a user for which the simulation
  did not apply (no `pwdLastSet`) could silently show the values computed for the previous user in the loop.

## [0.4.4] - 2026-09-03

### Fixed

- `Get-ADUserPasswordInfo`: the "never expires" reason reported in `PasswordExpirationDateUTC` no longer depends
  on whether the password was ever set. Both cases (`pwdLastSet` set or `= 0`) now read the same
  "Never (no maximum password age in the effective policy)", and the check uses the user's effective policy
  (default domain policy or FGPP) instead of always the default domain policy.

## [0.4.3] - 2026-09-03

### Added

- `Get-ADUserPasswordInfo`: adds `PasswordNeverExpires` as a dedicated column, previously only reflected in the
  text of `PasswordExpirationDateUTC`.
- `Get-ADUserPasswordInfo`: two `Export-Excel` examples (ImportExcel module, not a dependency of PSADDS), one of
  them adding a 'Stats' worksheet with a few counts alongside the raw data.

## [0.4.2] - 2026-09-03

### Changed

- `Get-ADUserPasswordInfo`: `-SamAccountName` is replaced by `-Identity`, which accepts a distinguished name, a
  GUID, a SID, a sAMAccountName or a user object, exactly like `Get-ADUser -Identity`. It also now accepts
  pipeline input (`Get-ADGroupMember -Identity 'Helpdesk' | Get-ADUserPasswordInfo`). `SamAccountName` is kept
  as a parameter alias.
- `Get-ADUserPasswordInfo`: warns when the PowerShell session is not elevated. Some calculated properties of
  `Get-ADUser`, `Enabled` and `CannotChangePassword` among them, silently come back empty in a non elevated
  session, most commonly seen when running directly on a domain controller. The function cannot work around
  this ActiveDirectory module quirk, only flag it before the results are misread as "account disabled" or
  "can change password".

## [0.4.1] - 2026-09-03

### Changed

- `Get-ADComputerJoinedByUser`: returns only the non compliant computers, those created or owned by anyone other
  than `Domain Admins` or `BUILTIN\Administrators`. Previously returned every computer of the domain, requiring
  a manual `Where-Object` on `OwnerSID` to find the interesting ones. There is no option to get the full list
  back, this is now the only thing the function does.
- `Get-ADUserPasswordInfo`: adds `CannotChangePassword` to the output.

### Fixed

- `Get-ADUserPasswordInfo`: a user with `PasswordNeverExpires` set but who never had a password set (`pwdLastSet`
  = 0, typically a never logged in account) reported "Password is set to be changed at 'next logon'" instead of
  "Never expires". `PasswordNeverExpires` is now checked first, ahead of `msDS-UserPasswordExpiryTimeComputed`.

## [0.4.0] - 2026-09-03

### Added

- `Set-ADSchemaAttributeConfidential`: marks a schema attribute as confidential (bit 128 of `searchFlags`), or
  removes the mark. Validates first that the bit will actually be honoured: base schema attributes
  (`systemFlags` 0x10) and constructed attributes (`systemFlags` 0x4) are refused, since the bit is stored and
  ignored on those, which is worse than not setting it. Writes on the schema master by default, preserves the
  other `searchFlags` bits, and supports `-WhatIf`.

## [0.3.1] - 2026-09-02

### Added

- `Get-ADUserPasswordInfo`: password state of the users, with the policy that actually applies to each of them,
  the default domain policy or the Fine Grained Password Policy that wins over it. `-SimulatedMaxPasswordAgeDays`
  measures the impact of a policy change before it is applied.
- `Get-ADObjectMetadata`: replication metadata of the attributes of an object, that is, which attribute changed,
  when, and on which domain controller. Answers questions that `whenChanged` cannot, long after it has been
  overwritten.
- `Get-ADGroupMembershipMetadata`: replication metadata of the members of a group, including the members that
  were removed, which remain visible until the tombstone lifetime has elapsed. Group membership is a linked
  value, carried by `msDS-ReplValueMetaData` and not by `msDS-ReplAttributeMetaData`, hence a function of its
  own: asking `Get-ADObjectMetadata` for `member` warns and points here.

### Notes

The three functions come from the
[ActiveDirectory-Toolbox](https://github.com/bastienperez/ActiveDirectory-Toolbox) repository, where they were
standalone scripts. What changed on the way:

**`Get-ADUserPasswordInfo`**

- the `Get-ADPasswordSettingsByUser` alias was dropped;
- `-DomainController` became `-Server`, kept as a parameter alias;
- `LockoutObservationWindow` returned the value of `LockoutDuration`;
- `Get-ADUserResultantPasswordPolicy` was called once per user, which dominated the runtime on a large domain.
  The domain is now checked for Fine Grained Password Policies first, and the per user call is skipped entirely
  when there is none.

**`Get-ADObjectMetadata`**

- `-DomainController` became `-Server`, kept as a parameter alias, and `-ObjectDN` is an alias of `-Identity`;
- an attribute passed to `-Attributes` that carried no metadata produced a row with every field empty. It now
  warns, and names the right function when the attribute is a linked one;
- the error paths returned `1`, which ended up in the pipeline and in any export;
- the ambiguous name resolution fallback checked `.Count` on a result that is not always an array, so two
  matching objects could go through unnoticed;
- `ObjectDN` and `FromDomainController` were added to the output, since the metadata differs from one domain
  controller to another.

**`Get-ADGroupMembershipMetadata`**

- gained `-Server`, which it did not have at all;
- the output was one object holding a nested `Members` collection, which does not export and does not filter.
  It is now one flat object per member, with `GroupDN` on each row;
- gained `IsDeleted`, `-DeletedOnly` and `-CurrentOnly`. Removed members are the reason this metadata is read
  in the first place, and they were indistinguishable in the previous output;
- entries are filtered on `member`, since `msDS-ReplValueMetaData` covers every linked attribute of the object;
- accepts pipeline input by property name, so `Get-ADGroup ... | Get-ADGroupMembershipMetadata` works.

**Both metadata functions**

- the normalization of the raw metadata, wrapping the XML fragments in a root element and stripping the null
  padding, was copy pasted in four scripts of the source repository. It is now a single private helper;
- `ftimeCreated`, `ftimeDeleted` and `ftimeLastOriginatingChange` were returned as strings, so sorting and
  comparing them were string operations, and a value that was never set was reported as `1601-01-01`, the zero
  of a Windows FILETIME. They are now `[datetime]` in UTC, or `$null` when never set.

## [0.3.0] - 2026-08-31

### Added

- `Get-ADSchemaAttribute`, `Get-ADSchemaClassAttribute`, `Get-ADSchemaClassPossibleChildren`,
  `Get-ADSchemaRelatedClass` and `Get-ADSchemaVersion`: the schema reporting functions, migrated from the
  [ActiveDirectory-Toolbox](https://github.com/bastienperez/ActiveDirectory-Toolbox) repository and grouped
  under a common `Get-ADSchema` prefix.
- `ConvertFrom-ADSearchFlags`, a private helper decoding the `searchFlags` bit field once for every function
  that reports on it.

### Changed

- the schema queries filter server side and stream their results, instead of collecting the whole schema
  partition first.

## [0.1.1]

`Get-ADComputerJoinedByUser`, `Reset-ADComputerAccountSecurity`, `Set-ADUserCommonName`.
