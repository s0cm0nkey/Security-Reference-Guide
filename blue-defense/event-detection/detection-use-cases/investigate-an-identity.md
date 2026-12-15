---
description: Distinguish human users, service accounts, and cloud workloads using Windows, Microsoft 365, and AWS audit evidence.
---

# Investigate an Identity

Start with the principal recorded on the action. Resolve it in the identity store that issued it, then identify the session or credential used. Keep the initiating principal, any delegated user, the target identity or resource, and the owner of an app or workload as separate fields in your notes.

| Identity | Evidence to look for |
| --- | --- |
| User | An account that the identity directory assigns to a person, resolved by its provider-scoped ID. A user account may be used interactively, through delegated app access, or by someone holding its credentials. |
| Service account | An account provisioned to run a service or automation. Examples include a Windows managed service account and an Entra app using its own credentials. Confirm its purpose in the account or application inventory. |
| Cloud workload | A runtime identity backed by cloud-issued workload credentials. Confirm how the credentials were issued and use the role, managed identity, or workload inventory to identify the associated service. |
| Unknown | The event describes an action, but available identifiers, credential provenance, or inventory are insufficient to classify the principal. |

A workload can authenticate through a service principal. When these categories overlap, record the principal type and credential origin separately. For example, an Entra application can use a federated credential issued to a Kubernetes workload. [Entra workload identity federation](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation)

## Pick the fields for the source

| Source | Fields and how to use them |
| --- | --- |
| Windows endpoint | For Event 4624, the **New Logon** `TargetUserSid` identifies the account that received the logon. `SubjectUserSid` identifies the reporting or invoking account. Use `Computer` and `TargetLogonId` to pivot to related activity on that host in the same boot. Logon type `2` describes an interactive logon and `5` describes a service logon. Resolve the SID in the directory or host account inventory to classify the account. [Windows Event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) |
| Microsoft 365 and Entra | Read the action and target in the Purview audit record. Resolve `OrganizationId`, `UserId`, and `UserType` using the record's workload schema. In the common schema, `0` is Regular, `5` is Application, and `6` is ServicePrincipal. `ClientAppId` can identify a client acting for a user. When present for delegated activity, compare `AppAccessContext.AADSessionId` to the Entra `SessionId` in the same tenant and resolve the Entra `UserId`. A non-interactive user sign-in can still be delegated user activity. Entra has separate service-principal and managed-identity sign-in streams. [Microsoft 365 audit schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema) · [Entra log categories](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-diagnostic-settings-logs-options) · [Entra sign-in fields](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) |
| AWS CloudTrail | Read `userIdentity.type`, its account, and the role issuer under `sessionContext.sessionIssuer`. `AssumedRole` identifies a role session. Follow the relevant STS or identity provider record to resolve who obtained it. For `IdentityCenterUser`, use `onBehalfOf.userId` with `identityStoreArn`. For an EC2 workload, `sessionContext.ec2RoleDelivery` identifies credentials delivered via EC2 instance metadata. Corroborate the role with inventory. The delivery field establishes credential origin. Attributing the API call to the instance requires independent evidence. [CloudTrail userIdentity fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) |

Across sources, use a trusted directory mapping for identities and an explicit session ID, token identifier, or request correlation for activity when the providers supply a shared identifier. Treat matching email addresses, display names, IPs, and timestamps as leads. Record when the logs only establish use of an account or credential, especially in suspected credential theft.

## Classify the sample events

Save this fabricated sample as `identity-fixture.json`. `source`, `case`, and `time` are fixture labels used to align records across sources. The inventory stands in for directory and deployment evidence collected independently at the time of the events. The Windows event fields are flattened for readability. The `actor` value is an inventory record identifier.

```json
{
  "inventory": {
    "windows": {
      "S-1-5-21-100-200-300-1101": {"kind":"user", "actor":"analyst-17"},
      "S-1-5-21-100-200-300-2401": {"kind":"service-account", "actor":"archive-service"}
    },
    "saas": {
      "11111111-1111-4111-8111-111111111111": {
        "alex@example.test": {"kind":"user", "actor":"analyst-17", "userId":"11111111-1111-4111-8111-111111111127"},
        "reports-audit@example.test": {"kind":"service-account", "actor":"reports-app"}
      }
    },
    "identityCenters": {
      "arn:aws:identitystore::111122223333:identitystore/d-0000000001": {
        "11111111-1111-4111-8111-111111111117": {"kind":"user", "actor":"analyst-17"}
      }
    },
    "ec2Roles": {
      "arn:aws:iam::111122223333:role/fixture-jobs": {"kind":"cloud-workload", "actor":"fixture-jobs"}
    }
  },
  "signIns": [
    {"AADTenantId":"11111111-1111-4111-8111-111111111111","SessionId":"44444444-4444-4444-8444-444444444444","UserId":"11111111-1111-4111-8111-111111111127"}
  ],
  "events": [
    {"case":"win-user","time":"2026-12-15T13:00:00Z","source":"windows-4624","Computer":"ws01.example.test","SubjectUserSid":"S-1-5-18","TargetUserSid":"S-1-5-21-100-200-300-1101","TargetLogonId":"0x217","LogonType":2},
    {"case":"win-service","time":"2026-12-15T13:00:00Z","source":"windows-4624","Computer":"srv01.example.test","SubjectUserSid":"S-1-5-18","TargetUserSid":"S-1-5-21-100-200-300-2401","TargetLogonId":"0x217","LogonType":5},
    {"case":"win-unmapped","time":"2026-12-15T13:01:00Z","source":"windows-4624","Computer":"srv01.example.test","TargetUserSid":"S-1-5-21-100-200-300-9999","TargetUserName":"svc-unknown","LogonType":5},
    {"case":"saas-user","time":"2026-12-15T13:02:00Z","source":"m365-audit","OrganizationId":"11111111-1111-4111-8111-111111111111","UserId":"alex@example.test","UserType":0,"Operation":"FileAccessed","AppAccessContext":{"ClientAppId":"22222222-2222-4222-8222-222222222222","AADSessionId":"44444444-4444-4444-8444-444444444444"}},
    {"case":"saas-service","time":"2026-12-15T13:02:10Z","source":"m365-audit","OrganizationId":"11111111-1111-4111-8111-111111111111","UserId":"reports-audit@example.test","UserType":6,"Operation":"FileAccessed"},
    {"case":"saas-app-only","time":"2026-12-15T13:02:30Z","source":"m365-audit","OrganizationId":"11111111-1111-4111-8111-111111111111","UserId":"app@sharepoint","UserType":5,"Operation":"FileAccessed","AppAccessContext":{"ClientAppId":"22222222-2222-4222-8222-222222222222"}},
    {"case":"saas-other-tenant","time":"2026-12-15T13:02:40Z","source":"m365-audit","OrganizationId":"33333333-3333-4333-8333-333333333333","UserId":"alex@example.test","UserType":0,"Operation":"FileAccessed","AppAccessContext":{"AADSessionId":"44444444-4444-4444-8444-444444444444"}},
    {"case":"aws-user","time":"2026-12-15T13:03:00Z","source":"cloudtrail","userIdentity":{"type":"IdentityCenterUser","onBehalfOf":{"identityStoreArn":"arn:aws:identitystore::111122223333:identitystore/d-0000000001","userId":"11111111-1111-4111-8111-111111111117"}}},
    {"case":"aws-workload","time":"2026-12-15T13:03:15Z","source":"cloudtrail","userIdentity":{"type":"AssumedRole","sessionContext":{"ec2RoleDelivery":"2.0","sessionIssuer":{"arn":"arn:aws:iam::111122223333:role/fixture-jobs"}}}},
    {"case":"aws-role-only","time":"2026-12-15T13:03:16Z","source":"cloudtrail","userIdentity":{"type":"AssumedRole","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::111122223333:role/fixture-jobs"}}}}
  ]
}
```

Run this with [jq](https://jqlang.org/download/). Each lookup is scoped to the fixture inventory. A lookup or evidence check that yields no classification returns `unknown`.

```bash
jq -r '
  def classify($inventory):
    (if .source == "windows-4624" then
       $inventory.windows[.TargetUserSid // ""]
     elif .source == "m365-audit" then
       $inventory.saas[.OrganizationId // ""][.UserId // ""] as $entry
       | select((.UserType == 0 and $entry.kind == "user")
             or (.UserType == 6 and $entry.kind == "service-account"))
       | $entry
     elif .source == "cloudtrail" then
       .userIdentity as $identity
       | if $identity.type == "IdentityCenterUser" then
           $inventory.identityCenters[$identity.onBehalfOf.identityStoreArn // ""][
             $identity.onBehalfOf.userId // ""]
         elif $identity.type == "AssumedRole"
              and ($identity.sessionContext.ec2RoleDelivery | . == "1.0" or . == "2.0") then
           $inventory.ec2Roles[$identity.sessionContext.sessionIssuer.arn // ""]
         else null end
     else null end) // {kind: "unknown", actor: "-"};

  .inventory as $inventory
  | .events[]
  | .case as $case
  | classify($inventory)
  | [$case, .kind, .actor]
  | @tsv
' identity-fixture.json
```

| Expected case | Classification | Inventory record |
| --- | --- | --- |
| `win-user`, `saas-user`, `aws-user` | `user` | `analyst-17` |
| `win-service` | `service-account` | `archive-service` |
| `saas-service` | `service-account` | `reports-app` |
| `aws-workload` | `cloud-workload` | `fixture-jobs` |
| `win-unmapped`, `saas-app-only`, `saas-other-tenant`, `aws-role-only` | `unknown` | `-` |

Check the SaaS-to-Entra session separately. Match the tenant, session ID, and directory user ID. The second tenant reuses the same session string in this fixture and must stay out of the results.

```bash
jq -r '
  .inventory.saas as $directory
  | .signIns as $signIns
  | .events[]
  | select(.source == "m365-audit" and .UserType == 0 and .AppAccessContext.AADSessionId != null) as $audit
  | $directory[$audit.OrganizationId][$audit.UserId].userId as $user
  | select($user != null)
  | $signIns[]
  | select(.AADTenantId == $audit.OrganizationId and .SessionId == $audit.AppAccessContext.AADSessionId and .UserId == $user)
  | [$audit.case, .UserId, .SessionId]
  | @tsv
' identity-fixture.json
```

Expect one row for `saas-user`. The inventory links three provider accounts to the same person, and the second query corroborates one SaaS session with an Entra sign-in. The Windows and AWS events supply no shared session identifier. The two Windows events have the same `TargetLogonId` on different hosts and belong to different principals. The SaaS app-only event needs a service-principal record or corroborated delegated session. The AWS role-only event still needs credential-issuance evidence. [Cloud Logging](../../../security-logging/logging-cloud.md)
