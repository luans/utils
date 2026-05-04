# keycloak-gap-report

Script that compares the current Keycloak state with resources declared in Terraform and reports everything that exists in Keycloak but is **not managed by Terraform**.

## Why is this needed?

Changes made directly in the Keycloak UI (realm settings, clients, roles, flows, etc.) do not show up in `terraform plan` because Terraform only knows what is in its state file. This script cross-references both sources of truth and lists the gaps.

## Prerequisites

- Node.js 18+
- `terraform.tfstate` from the environment you want to audit, copied into the `scripts/` folder
- A Keycloak client with **Service Account** enabled and the `admin` role in the `master` realm

## Installation

```bash
cd scripts
npm install
```

## Configuration

Copy the example file and fill in the variables:

```bash
cp .env.example .env
```

| Variable | Description | Example |
|---|---|---|
| `KEYCLOAK_URL` | Keycloak base URL (no trailing slash) | `https://sso.mykeycloak.com.br` |
| `KEYCLOAK_CLIENT_ID` | Client ID with admin service account | `my-client-id` |
| `KEYCLOAK_CLIENT_SECRET` | Client secret | `xxxx` |
| `REALMS` | Comma-separated list of realms to audit | `my-realm-1,my-realm-2` |

## How to obtain the terraform.tfstate

```bash
# For the development environment
terraform -chdir=workspace/hub/development show -json \
  | jq '{version: .format_version, resources: [.values.root_module | .. | .resources? // [] | .[]] }' \
  > scripts/terraform.tfstate

# Or copy it directly from the backend (S3/Spaces)
```

> `terraform.tfstate` is listed in `.gitignore` and is not versioned as it contains sensitive data.

## Running

```bash
cd scripts
npm run gap-report
```

## How to read the results

The report is split by realm and by category. Each line has one of three markers:

### ✓ In sync
```
    ✓  client: my-realm-1
```
The resource exists in Keycloak **and** is declared in Terraform. No action needed.

---

### ✗ GAP — action required
```
    ✗  GAP: client 'my-client' exists in Keycloak but is NOT in Terraform
```
The resource **exists in Keycloak but is not tracked by Terraform**. Two options:

**Option A — Import into Terraform** (recommended):
```bash
terraform import 'keycloak_openid_client.my_client' my-realm-1/uuid-of-client
```

**Option B — Declare it in code** and let Terraform manage it going forward.

---

### ⚠ WARN — manual verification
```
    ⚠  WARN: flow 'magic-link' exists in Keycloak but is not directly in the state
```
Resource is possibly managed via a **Terraform module** (it does not appear directly in the state under that type). Verify whether the resource is covered by a module before taking action.

---

### Final summary

```
══════════════════════════════════════════════
  Summary
══════════════════════════════════════════════
  Gaps found:     3
  Warnings found: 1
```

- **Exit code 0** → no gaps, Terraform and Keycloak are in sync.
- **Exit code 1** → gaps or warnings found, review required.

## Audited categories

| Category | What it checks |
|---|---|
| OpenID Connect Clients | Clients in Keycloak not declared in Terraform |
| Realm Attributes | Custom attributes that are missing or have diverging values |
| Password Policy | Password policy divergence |
| Client Scopes | Custom scopes not managed by Terraform |
| Roles | Realm roles not declared in Terraform |
| Groups | Groups without a Terraform declaration |
| Identity Providers | Manually configured IdPs |
| Authentication Flows | Custom flows not present in the state |
| Required Actions | Actions enabled beyond the Keycloak defaults |

Keycloak-internal resources (`admin-cli`, `account`, built-in scopes, default roles, etc.) are filtered out automatically to avoid false positives.
