# Security group rule quota (L-0EA8095F) and AWS-managed prefix list weights

- **Status:** Approved
- **Job type:** feat (secondary: fix)
- **Date:** 2026-12-01
- **Source:** https://github.com/floci-io/floci/issues/8790

## Goal

AWS refuses `AuthorizeSecurityGroupIngress` / `AuthorizeSecurityGroupEgress` with `RulesPerSecurityGroupLimitExceeded` when a group would hold more rules than the **Rule quota** "Inbound or outbound rules per security group" (`vpc` / `L-0EA8095F`, default 60) in any **Rule bucket**. A prefix list reference costs its `MaxEntries` (customer-managed) or its **Prefix list weight** (AWS-managed), not 1. Floci enforces nothing today, does not list the quota in Service Quotas, and reports `maxEntries` (entry count) and `version` (1) on AWS-managed lists where AWS returns neither.

Outcome: an opt-in check, backed by a configurable quota that Service Quotas reports, that refuses the whole request before anything is stored. Built-in and catalog AWS-managed lists carry a weight. `DescribeManagedPrefixLists` stops emitting `maxEntries` and `version` for AWS-managed lists.

## Scope

- **In:**
  - Rule quota check on `AuthorizeSecurityGroupIngress` and `AuthorizeSecurityGroupEgress`, which also covers the CloudFormation and EKS callers.
  - Opt-in flag `floci.services.ec2.enforce-security-group-rule-quotas`.
  - Applied value `floci.services.servicequotas.rules-per-security-group`, with startup validation.
  - `L-0EA8095F` in the Service Quotas `vpc` catalog.
  - **Prefix list weight** on built-in AWS-managed lists (S3 1, DynamoDB 1, CloudFront origin-facing 55) and an optional `weight` in the managed prefix list catalog.
  - `DescribeManagedPrefixLists` leaves out `maxEntries` and `version` for AWS-managed lists.
  - Docs and tests.
- **Out:**
  - "Security groups per network interface" (`L-2AFB9258`) and the quota-product ≤ 1,000 rule.
  - Refusing `ModifyManagedPrefixList` when a larger `MaxEntries` would push a referencing group over the quota.
  - Refusing `DeleteManagedPrefixList` for a list a group still references.
  - New built-in AWS-managed lists from the AWS weight table (s3express, ec2-instance-connect, route53-healthchecks, vpc-lattice, groundstation, secretsmanager, CloudFront IPv6). Users declare them through the catalog.
  - IPv6 AWS-managed lists.
  - `InvalidPermission.Duplicate` detection.
  - Any check on `CreateSecurityGroup`'s default egress rule.
  - `RequestServiceQuotaIncrease` changing a value: it stays record-only.
  - New `compatibility-tests` cases.

## Context

- Guidelines: `AGENTS.md`. Service logic lives in `Ec2Service` and throws `AwsException`; `Ec2QueryHandler` stays thin. Config changes follow the order `EmulatorConfig` → main `application.yml` → test `application.yml` → docs.
- Pattern followed: the Standard On-Demand vCPU quota.
  - `EmulatorConfig.Ec2ServiceConfig.enforceVcpuQuotas()` gates the check.
  - `ServiceQuotasServiceConfig.standardOnDemandVcpus()` supplies the applied value.
  - `ServiceQuotasStartupValidator.validateStandardOnDemandVcpus` validates it.
  - `ServiceQuotasService.quotaNode` overrides the applied `Value` for `ec2/L-1216C47A`.
  - `Ec2Service.enforceStandardOnDemandQuota` / `vcpuLimitExceeded` run the check and throw before any state change.
  - `docs/services/ec2.md#standard-on-demand-admission` documents it.
- Write path: `src/main/java/io/floci/aws/services/ec2/Ec2Service.java`.
  - `authorizeSecurityGroupIngress` / `authorizeSecurityGroupEgress` (~line 9315 / 9348) take the region topology lock and the group lock.
  - They then call `getRequiredSecurityGroup` and `requireKnownPrefixLists`, then the `dryRun` short-circuit, then `createRules` and `securityGroups.put`.
- Prefix lists, in the same file:
  - `defaultAwsManagedPrefixLists` (~2430) builds S3, DynamoDB and CloudFront.
  - `loadManagedPrefixListCatalog` (~2361) reads the catalog into `model/PrefixList`.
  - `awsManagedPrefixList` (~2448) sets `maxEntries = cidrs.size()` and `version = 1`.
  - AWS-managed lists are rebuilt in memory on every describe and never persisted.
- Wire output: `Ec2QueryHandler.managedPrefixListXml` (~3497) always writes `maxEntries` (0 if null) and `version`.
- Context reports: `new-context` (vCPU quota pattern, authorize integration area, data model).

## Architecture

```mermaid
flowchart TD
    CLI["AWS CLI / SDK"] --> H["Ec2QueryHandler<br/>(changed: managedPrefixListXml)"]
    CFN["Ec2SecurityGroupCfnProvisioner<br/>Ec2SecurityGroupRuleCfnProvisioner"] --> AUTH
    EKS["EksService"] --> AUTH
    H --> AUTH["Ec2Service.authorizeSecurityGroupIngress / Egress<br/>(changed: calls rule quota check)"]
    AUTH --> RKP["requireKnownPrefixLists<br/>(changed: returns resolved lists)"]
    AUTH --> RQ["Rule quota check<br/>(new, in Ec2Service)"]
    RQ --> COST["Rule cost per source<br/>(new)"]
    COST --> MPL["describeManagedPrefixLists"]
    MPL --> AML["awsManagedPrefixLists<br/>(changed: weight, maxEntries null)"]
    AML --> CAT["loadManagedPrefixListCatalog<br/>(changed: reads weight)"]
    RQ --> CFG1["EmulatorConfig ec2.enforceSecurityGroupRuleQuotas (new)"]
    RQ --> CFG2["EmulatorConfig servicequotas.rulesPerSecurityGroup (new)"]
    SQ["ServiceQuotasService<br/>(changed: vpc L-0EA8095F)"] --> CFG2
    VAL["ServiceQuotasStartupValidator<br/>(changed)"] --> CFG2
    AUTH --> SGS[("securityGroups / securityGroupRules")]
```

## Components

### EmulatorConfig (changed): `src/main/java/io/floci/aws/config/EmulatorConfig.java`
- **Responsibility:** declare the two new settings.
- **Interface:**
  - `Ec2ServiceConfig.enforceSecurityGroupRuleQuotas()`: `@WithDefault("false") boolean`. Env `FLOCI_SERVICES_EC2_ENFORCE_SECURITY_GROUP_RULE_QUOTAS`.
  - `ServiceQuotasServiceConfig.rulesPerSecurityGroup()`: `@WithDefault("60") int`. Env `FLOCI_SERVICES_SERVICEQUOTAS_RULES_PER_SECURITY_GROUP`.
- **Depends on:** none.
- **Notes:** add both to `src/main/resources/application.yml` (next to `enforce-vcpu-quotas` and `standard-on-demand-vcpus`, with a one-line comment like the vCPU flag's) and to `src/test/resources/application.yml`.

### ServiceQuotasStartupValidator (changed): `src/main/java/io/floci/aws/config/ServiceQuotasStartupValidator.java`
- **Responsibility:** refuse to start when `rules-per-security-group` is below 1.
- **Interface:** `public static void validateRulesPerSecurityGroup(int value)` throws `IllegalArgumentException("floci.services.servicequotas.rules-per-security-group must be at least 1")`. It is called from `onStart` and from `ServiceQuotasService`'s constructor, like the vCPU check.
- **Notes:** with a minimum of 1, `CreateSecurityGroup`'s default egress rule always fits, so creation needs no check. There is no upper bound.

### ServiceQuotasService (changed): `src/main/java/io/floci/aws/services/servicequotas/ServiceQuotasService.java`
- **Responsibility:** list `L-0EA8095F` and report its applied value.
- **Interface:** no new public method. `CURATED_QUOTAS["vpc"]` gains `new QuotaDefinition("L-0EA8095F", "Inbound or outbound rules per security group", 60.0, false)`. `quotaNode` returns the configured `rulesPerSecurityGroup` as the applied `Value` for `vpc/L-0EA8095F`. AWS-default reads keep 60.
- **Depends on:** `EmulatorConfig.services().servicequotas().rulesPerSecurityGroup()`.
- **Notes:** this is the same override shape as `ec2/L-1216C47A`. Keep the two overrides readable; a small lookup by `serviceCode/quotaCode` is fine if the conditional grows awkward. Update the class Javadoc sentence about applied values.

### PrefixList catalog model (changed): `src/main/java/io/floci/aws/services/ec2/model/PrefixList.java`
- **Responsibility:** carry an optional `weight` per catalog list.
- **Interface:** `Integer weight` with getter/setter (JSON key `weight`).
- **Notes:** optional. The catalog loader refuses a value below 1 with the existing `IllegalStateException("Invalid EC2 managed prefix list catalog: …")`, so an invalid value stops startup. When `weight` is absent, the weight is the number of (canonicalized) CIDRs.

### ManagedPrefixList (changed): `src/main/java/io/floci/aws/services/ec2/model/ManagedPrefixList.java`
- **Responsibility:** carry the **Prefix list weight** for AWS-managed lists.
- **Interface:** `Integer weight` (nullable, getter/setter). Set only on AWS-managed lists. Never serialized on the wire.
- **Notes:** `maxEntries` becomes `null` for AWS-managed lists. `version` stays (primitive), because `GetManagedPrefixListEntries` and `TargetVersion` read it.

### Ec2Service: AWS-managed prefix lists (changed): `src/main/java/io/floci/aws/services/ec2/Ec2Service.java`
- **Responsibility:** build AWS-managed lists with a weight and without `maxEntries`.
- **Interface (private):** `awsManagedPrefixList(region, id, name, cidrs, weight)`.
- **Notes:**
  - Built-in weights: `pl-63a5400a` S3 = 1, `pl-02cd2c6b` DynamoDB = 1, `pl-3b927c52` CloudFront origin-facing = 55.
  - Catalog lists take the declared weight or default to the number of CIDRs.
  - Check for any other place that unboxes `getMaxEntries()` on an AWS-managed list. `modifyManagedPrefixList` does it only after `requireCustomerManaged`.

### Ec2Service: rule quota check (new): `src/main/java/io/floci/aws/services/ec2/Ec2Service.java`
- **Responsibility:** refuse an authorize that would put any **Rule bucket** it adds to above the **Rule quota**.
- **Interface (private):**
  - `requireRuleQuota(String region, SecurityGroup group, List<IpPermission> requested, boolean egress, Map<String, ManagedPrefixList> resolvedLists)`, which throws `rulesPerSecurityGroupLimitExceeded()`.
  - `rulesPerSecurityGroupLimitExceeded()` returns `new AwsException("RulesPerSecurityGroupLimitExceeded", "The maximum number of rules per security group has been reached.", 400)`.
  - `requireKnownPrefixLists` changes to return the lists it resolved (id → list), so the check reuses them.
- **Depends on:** `config.services().ec2().enforceSecurityGroupRuleQuotas()` and `config.services().servicequotas().rulesPerSecurityGroup()`. Guard against a null `servicequotas()`, falling back to 60, like `appliedStandardOnDemandLimit`. Also depends on `describeManagedPrefixLists`.
- **Notes:**
  - **Placement.** In both authorize methods the order is: `getRequiredSecurityGroup` → `requireKnownPrefixLists` → `dryRun` short-circuit → **rule quota check (only when the flag is on)** → existing write loop. It runs under the existing group lock.
  - **Buckets.** Only the direction being authorized is counted: `ipPermissions` for ingress, `ipPermissionsEgress` for egress. Within that direction, IPv4 and IPv6 are counted separately.
  - **Rule cost per source**, applied to both the group's stored permissions and the requested ones:

    | Source | Rule cost |
    |---|---|
    | `IpRanges` entry | 1 IPv4 |
    | `Ipv6Ranges` entry | 1 IPv6 |
    | `UserIdGroupPairs` entry | 1 IPv4 **and** 1 IPv6 |
    | Customer-managed prefix list | current `MaxEntries`, in its `AddressFamily` |
    | AWS-managed prefix list | its `weight`, in IPv4 |
    | Stored reference to a prefix list that no longer exists | 1 IPv4 |
    | Permission with no source at all | 1 IPv4 |

  - **Refusal.** The request is refused when `existing + requested > quota` in a bucket the request adds to (its requested cost there is above 0). A bucket that is already over the quota but not added to does not block the request.
  - **Existing count.** It is read from the stored `IpPermission` lists, not from `securityGroupRules`. Duplicates count once per stored copy.
  - **Resize races.** A concurrent `ModifyManagedPrefixList` resize can change a `MaxEntries` between resolution and write. This is accepted: the group lock and the prefix list lock are different monitors, the same trade-off `createRules` documents.

### Ec2QueryHandler (changed): `src/main/java/io/floci/aws/services/ec2/Ec2QueryHandler.java`
- **Responsibility:** match AWS's shape for AWS-managed lists.
- **Interface:** `managedPrefixListXml` leaves out `maxEntries` when `getMaxEntries()` is null, and leaves out `version` when `isAwsManaged()`.
- **Notes:** customer-managed output doesn't change. The same writer serves Create/Modify/Delete responses, which only ever carry customer-managed lists.

### Docs (changed)
- `docs/services/ec2.md`:
  - New section "Security group rule quota", next to "Standard On-Demand admission". It covers the opt-in flag, the applied value, the four buckets, the rule cost table, the weights (built-ins and catalog `weight`) and the refusal error.
  - It also lists the deviations: no resize or delete protection for referenced lists, DryRun skips the quota, and groups already over the quota keep their rules.
  - Update the Prefix Lists section: the catalog example gets `weight`; AWS-managed lists report no `MaxEntries` or `Version`.
- `docs/services/servicequotas.md`: add `L-0EA8095F` (default 60, configurable applied value, link to the EC2 section).
- Run `make docs-check`. No em-dashes.

### Test profile (changed): `src/test/java/io/floci/aws/testing/ServicesOffSettingsProfile.java`
- **Responsibility:** host the integration test's settings without a new Quarkus build.
- **Notes:** add `floci.services.ec2.enforce-security-group-rule-quotas=true` and a small `floci.services.servicequotas.rules-per-security-group` (for example 5). Document them in the class Javadoc list like the vCPU entries. Check that the other classes on this profile never authorize more than that many rules in a bucket. If one does, create a dedicated profile instead.

## Data

- No persisted schema change. `ManagedPrefixList.weight` is set only on AWS-managed lists, which are rebuilt in memory and never stored. Customer-managed lists persist as before; a new nullable field is harmless thanks to `@JsonIgnoreProperties(ignoreUnknown = true)`.
- Catalog file format: optional `weight` (integer ≥ 1) per list. Existing catalogs stay valid.
- Persisted security groups are read as they are. A group already above the quota is not changed.

## Workflows

### Authorize with enforcement on (ingress shown; egress is the same against `ipPermissionsEgress`)

```mermaid
sequenceDiagram
    participant C as Client (CLI / SDK / CFN / EKS)
    participant S as Ec2Service.authorizeSecurityGroupIngress
    participant PL as describeManagedPrefixLists
    participant ST as securityGroups / securityGroupRules

    C->>S: authorize(region, groupId, permissions, dryRun)
    S->>S: lock topology + group
    S->>ST: getRequiredSecurityGroup
    alt group missing
        S-->>C: InvalidGroup.NotFound
    end
    S->>PL: requireKnownPrefixLists (resolve every requested list)
    alt unknown list
        S-->>C: InvalidPrefixListID.NotFound
    end
    alt dryRun
        S-->>C: DryRunOperation (quota not evaluated)
    end
    opt enforce-security-group-rule-quotas
        S->>PL: resolve lists named by stored ingress permissions (missing = 1 IPv4)
        S->>S: existing[IPv4, IPv6] + requested[IPv4, IPv6]
        alt any bucket with requested > 0 ends above quota
            S-->>C: 400 RulesPerSecurityGroupLimitExceeded, nothing stored
        end
    end
    S->>ST: createRules + securityGroups.put
    S-->>C: rules
```

The check runs after every existence error and after the dry run, and before the first write. A refusal therefore leaves both the group's permissions and the flattened rules untouched.

### Enforcement off

Behaviour stays the same as today: no counting and no refusal. Service Quotas still reports the configured value.

## Decisions

| # | Decision | Chosen | Alternatives considered | Reason | ADR |
|---|----------|--------|-------------------------|--------|-----|
| D1 | Enforcement default | Opt-in flag `floci.services.ec2.enforce-security-group-rule-quotas`, default `false` | Always on | Keeps existing setups that exceed 60 working (AGENTS.md: preserve behaviour); mirrors `enforce-vcpu-quotas` | None |
| D2 | Applied value | `floci.services.servicequotas.rules-per-security-group`, default 60, must be ≥ 1, no maximum | Hard-coded 60; nonnegative like vCPU | Follows `standard-on-demand-vcpus`; ≥ 1 means the default egress rule always fits, so `CreateSecurityGroup` needs no check | None |
| D3 | Counting model | 4 **Rule buckets**; **Rule cost** table above; existing count from stored `IpPermission`s; refuse if any bucket the request adds to exceeds the quota | Count from `securityGroupRules`; one combined count | Matches AWS's documented per-direction, per-family quota; stored permissions are read under the group lock already held | None |
| D4 | DryRun | Quota not evaluated on DryRun; existence errors keep their current priority | Check before the DryRun short-circuit | AWS documents DryRun as a permission check | None |
| D5 | Catalog weight | Optional `weight` ≥ 1; default is the number of CIDRs; invalid stops startup | Default 1; required field | Cautious default equal to what Floci reported as `MaxEntries`; existing catalogs keep loading | None |
| D6 | Built-in weights and coverage | S3 1, DynamoDB 1, CloudFront origin-facing 55; no new built-in lists | Add every list in the AWS weight table | Keeps the change narrow; the catalog covers the rest | None |
| D7 | AWS-managed `maxEntries` / `version` | Left out on the wire; `maxEntries` null in the model; internal `version` kept | Keep emitting; drop `version` from the model | Matches AWS; `GetManagedPrefixListEntries` needs the internal version | None |
| D8 | Referenced-list resize and delete | Out of scope, documented as deviations | Refuse resize or delete that breaks a referencing group | Not requested; needs a reverse index of references | None |
| D9 | Groups already over quota | Left as they are; further adds to that bucket refused; revokes and other buckets unaffected | Refuse at startup; trim | No data loss; AWS-like from the next write | None |
| D10 | Service Quotas entry | `vpc/L-0EA8095F` "Inbound or outbound rules per security group", default 60, applied value from config, `RequestServiceQuotaIncrease` stays record-only | Make increases change the value | Same as `L-1216C47A` | None |
| D11 | Test and docs scope | Unit tests, one SDK-based integration test on `ServicesOffSettingsProfile`, ec2 and servicequotas docs; no compat-tests | Add a compatibility-tests case | Follows the vCPU quota's coverage | None |

## Behaviours to test

**Rule quota, enforcement on, quota 60** (unit tests with mocked config, as in `Ec2VcpuQuotaTest`):
- Given an empty group, when one ingress permission with 60 IPv4 CIDRs is authorized, then it succeeds and the group has 60 inbound IPv4 rules.
- Given a group with 60 inbound IPv4 rules, when one more IPv4 CIDR is authorized on ingress, then `RulesPerSecurityGroupLimitExceeded` (400) with message "The maximum number of rules per security group has been reached." is returned, and `DescribeSecurityGroups` / `DescribeSecurityGroupRules` still show 60 inbound rules.
- Given a group with 60 inbound IPv4 rules, when an IPv6 CIDR is authorized on ingress, then it succeeds (separate bucket).
- Given a group with 60 inbound IPv4 rules, when an IPv4 CIDR is authorized on egress, then it succeeds (separate direction).
- Given a group with 59 inbound IPv4 rules, when the S3 list `pl-63a5400a` is authorized, then it succeeds; with 60 rules, it is refused.
- Given a group with 5 inbound IPv4 rules, when the CloudFront list `pl-3b927c52` is authorized, then it succeeds, and any further IPv4 CIDR is refused.
- Given a group with 6 inbound IPv4 rules, when the CloudFront list is authorized, then it is refused.
- Given an empty group and a customer-managed IPv4 list with `MaxEntries` 61 and one entry, when that list is authorized, then it is refused and the group stays empty.
- Given a customer-managed IPv6 list with `MaxEntries` 60, when it is authorized on a group with 60 inbound IPv4 rules, then it succeeds (counts in IPv6).
- Given a group with 60 inbound IPv6 rules and 0 IPv4 rules, when a security group reference is authorized, then it is refused (a reference costs 1 in each family).
- Given a new group (default egress `0.0.0.0/0`) plus 59 egress IPv4 CIDRs, when one more egress IPv4 CIDR or the S3 list is authorized, then it is refused.
- Given one request with two permissions, a valid CIDR and enough cost to exceed the quota, when it is authorized, then nothing from either permission is stored.
- Given a request that exceeds the quota with `DryRun=true`, then `DryRunOperation` is returned (not the quota error).
- Given a request naming an unknown prefix list on a full group, then `InvalidPrefixListID.NotFound` is returned (existence before quota).
- Given a group already holding 70 inbound IPv4 rules (stored while the flag was off), when an IPv4 CIDR is authorized on ingress, then it is refused. Revoking rules still works, and an IPv6 or egress authorize still succeeds.
- Given a stored rule referencing a customer list that was then deleted, then that rule costs 1 IPv4 in the count (59 such CIDRs plus the dangling reference fills the bucket).
- Given a catalog list with `weight` 20, when it is authorized on a group with 41 inbound IPv4 rules, then it is refused; with 40 rules, it succeeds.

**Rule quota, enforcement off:**
- Given the flag off, when 61 IPv4 CIDRs or a list over the quota are authorized, then the request succeeds (today's behaviour).

**Configurable quota:**
- Given `rules-per-security-group` 5 and the flag on, the 6th inbound IPv4 rule is refused.
- `ServiceQuotasStartupValidator.validateRulesPerSecurityGroup(0)` throws with the setting name in the message; `1` passes.

**Service Quotas:**
- `GetServiceQuota(vpc, L-0EA8095F)` returns `QuotaName` "Inbound or outbound rules per security group", `Value` equal to the configured value, `Adjustable` true, `QuotaAppliedAtLevel` `ACCOUNT`.
- `GetAWSDefaultServiceQuota(vpc, L-0EA8095F)` returns 60 regardless of config.
- `ListServiceQuotas(vpc)` includes `L-0EA8095F` alongside `L-FE5A380F` and `L-2AEEBF1A`.

**Managed prefix lists:**
- `DescribeManagedPrefixLists` with `owner-id=AWS` returns no `MaxEntries` and no `Version` for S3, DynamoDB, CloudFront and catalog lists.
- `DescribeManagedPrefixLists` on a customer-managed list still returns its `MaxEntries` and `Version`.
- `GetManagedPrefixListEntries` on an AWS-managed list still returns its entries (with and without `TargetVersion=1`).
- A catalog list without `weight` costs its number of CIDRs; a catalog with `weight: 0` or a negative weight prevents EC2 from starting with the catalog error.

**Integration (SDK EC2 client, `ServicesOffSettingsProfile` with flag on and a small quota):**
- `AuthorizeSecurityGroupIngress` past the quota throws an `Ec2Exception` with error code `RulesPerSecurityGroupLimitExceeded`; the same holds for `AuthorizeSecurityGroupEgress`.
- `DescribeManagedPrefixLists` for `pl-63a5400a` returns `maxEntries()` and `version()` as null in the SDK model.

## Suggested build order

1. Config: `EmulatorConfig` settings, both `application.yml` files, `ServiceQuotasStartupValidator`.
2. Service Quotas catalog entry and applied value (independent of EC2).
3. Prefix list models: `PrefixList.weight`, `ManagedPrefixList.weight`. Then the built-in weights, catalog weight loading, and `maxEntries` null for AWS-managed lists.
4. `Ec2QueryHandler.managedPrefixListXml` output change (depends on 3).
5. Rule quota check in both authorize methods (depends on 1 and 3).
6. Test profile and integration test (depends on 1 and 5).
7. Docs (`ec2.md`, `servicequotas.md`) and `make docs-check`.

## Risks and open questions

- **Accepted deviation:** a customer-managed list resized after being referenced can push a group over the quota without a refusal, and a referenced list can still be deleted. Both are documented.
- **Accepted race:** a concurrent `ModifyManagedPrefixList` can change `MaxEntries` between the count and the write, because the group lock and the prefix list lock are different monitors.
- **Risk:** adding the flag to the shared `ServicesOffSettingsProfile` could affect another class on that profile that authorizes many rules. The developer verifies this, or uses a dedicated profile.
- **Risk:** the AWS weight table may change; the built-in weights are a snapshot of the linked AWS documentation as of the issue date.
- Open questions: none.
