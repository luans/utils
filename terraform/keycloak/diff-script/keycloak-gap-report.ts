#!/usr/bin/env npx tsx
/**
 * keycloak-gap-report.ts
 * Detecta recursos e atributos no Keycloak que não estão gerenciados pelo Terraform.
 *
 * Uso:
 *   KEYCLOAK_URL=https://sso.mykeycloak.com.br \
 *   KEYCLOAK_CLIENT_ID=api-core-service \
 *   KEYCLOAK_CLIENT_SECRET=xxxx \
 *   npx tsx scripts/keycloak-gap-report.ts
 */

import * as fs from "fs";
import * as path from "path";

// ── Configuration ─────────────────────────────────────────────────────────────
const KEYCLOAK_URL = (process.env.KEYCLOAK_URL ?? "").replace(/\/$/, "");
const KEYCLOAK_CLIENT_ID = process.env.KEYCLOAK_CLIENT_ID ?? "";
const KEYCLOAK_CLIENT_SECRET = process.env.KEYCLOAK_CLIENT_SECRET ?? "";
const STATE_FILE = path.resolve(process.cwd(), "terraform.tfstate");
const REALMS = (process.env.REALMS ?? "my-realm-1, my-realm-2")
  .split(",")
  .map((r) => r.trim());

// ── Colors ────────────────────────────────────────────────────────────────────
const R = "\x1b[31m",
  G = "\x1b[32m",
  Y = "\x1b[33m",
  B = "\x1b[34m",
  C = "\x1b[36m",
  BOLD = "\x1b[1m",
  NC = "\x1b[0m";

let gaps = 0;
let warnings = 0;

const header = (t: string) =>
  console.log(
    `\n${BOLD}${B}${"═".repeat(46)}${NC}\n${BOLD}${B}  ${t}${NC}\n${BOLD}${B}${"═".repeat(46)}${NC}`
  );
const section = (t: string) => console.log(`\n  ${C}▸ ${t}${NC}`);
const ok = (t: string) => console.log(`    ${G}✓${NC}  ${t}`);
const logGap = (t: string) => {
  console.log(`    ${R}✗  GAP:${NC} ${t}`);
  gaps++;
};
const logWarn = (t: string) => {
  console.log(`    ${Y}⚠  WARN:${NC} ${t}`);
  warnings++;
};

// ── Types ─────────────────────────────────────────────────────────────────────
interface TfResource {
  type: string;
  name: string;
  values: Record<string, any>;
}

interface KcClient {
  clientId: string;
}

interface KcScope {
  name: string;
  protocol: string;
}

interface KcRole {
  name: string;
  id: string;
}

interface KcGroup {
  name: string;
}

interface KcIdp {
  alias: string;
  providerId: string;
}

interface KcFlow {
  alias: string;
  builtIn: boolean;
}

interface KcRequiredAction {
  providerId: string;
  enabled: boolean;
  defaultAction: boolean;
}

interface KcRealm {
  attributes?: Record<string, string>;
  passwordPolicy?: string;
}

// ── Filters ───────────────────────────────────────────────────────────────────
const INTERNAL_CLIENTS =
  /^(security-admin-console|account-console|account|admin-cli|broker|realm-management|master-realm|.*-realm)$/;
const BUILTIN_SCOPES =
  /^(profile|email|address|phone|offline_access|microprofile-jwt|roles|web-origins|acr|basic)$/;
const BUILTIN_ROLES = /^(offline_access|uma_authorization|default-roles-)/;
const INTERNAL_ATTRS =
  /^(_browser_header\.|bruteForce|displayName|actionToken|webAuthn|par\.|client\.|cibaBackchannel|cibaExpiresIn|cibaInterval|cibaAuthRequestedUserHint|oauth2DeviceCode|oauth2DevicePolling)/;
const BUILTIN_ACTIONS =
  /^(CONFIGURE_TOTP|UPDATE_PASSWORD|UPDATE_PROFILE|VERIFY_EMAIL|delete_account|UPDATE_USER_LOCALE|webauthn-register|webauthn-register-passwordless)$/;

// ── Auth ──────────────────────────────────────────────────────────────────────
async function getAdminToken(): Promise<string> {
  const tokenUrl = `${KEYCLOAK_URL}/realms/master/protocol/openid-connect/token`;

  const params = new URLSearchParams();
  params.append("grant_type", "client_credentials");
  params.append("client_id", KEYCLOAK_CLIENT_ID);
  params.append("client_secret", KEYCLOAK_CLIENT_SECRET);

  const response = await fetch(tokenUrl, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: params,
  });

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(
      `Falha na autenticação (HTTP ${response.status}): ${errorText}`
    );
  }

  const data = (await response.json()) as { access_token: string };
  return data.access_token;
}

// ── API helper ────────────────────────────────────────────────────────────────
async function kcGet<T>(token: string, path: string): Promise<T> {
  const response = await fetch(`${KEYCLOAK_URL}/admin${path}`, {
    headers: { Authorization: `Bearer ${token}` },
  });

  if (!response.ok) {
    const err = await response.text();
    throw new Error(
      `Keycloak API error (HTTP ${response.status}) em ${path}: ${err}`
    );
  }

  return response.json() as Promise<T>;
}

// ── Terraform state ───────────────────────────────────────────────────────────
function loadTerraformState(): TfResource[] {
  console.log(`${BOLD}Carregando state: ${STATE_FILE}...${NC}`);

  if (!fs.existsSync(STATE_FILE)) {
    throw new Error(`Arquivo não encontrado: ${STATE_FILE}`);
  }

  const state = JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));

  // tfstate format: resources[].instances[].attributes
  const resources: TfResource[] = (state.resources ?? [])
    .filter((r: any) => r.mode === "managed")
    .flatMap((r: any) =>
      (r.instances ?? []).map((inst: any) => ({
        type: r.type,
        name: r.name,
        values: inst.attributes ?? {},
      }))
    );

  console.log(`${G}${resources.length} recursos encontrados no state.${NC}`);
  return resources;
}

function byType(
  resources: TfResource[],
  type: string,
  realm?: string,
  realmField = "realm_id"
): TfResource[] {
  return resources.filter(
    (r) =>
      r.type === type && (realm === undefined || r.values[realmField] === realm)
  );
}

// ── Checks ────────────────────────────────────────────────────────────────────
async function checkClients(
  token: string,
  realm: string,
  resources: TfResource[]
): Promise<void> {
  section("Clientes OpenID Connect");

  const kcClients = await kcGet<KcClient[]>(
    token,
    `/realms/${realm}/clients?max=300`
  );
  const tfClientIds = new Set(
    byType(resources, "keycloak_openid_client", realm).map(
      (r) => r.values.client_id
    )
  );

  const customClients = kcClients.filter(
    (c) => !INTERNAL_CLIENTS.test(c.clientId)
  );

  if (customClients.length === 0) {
    ok("Nenhum client customizado encontrado no Keycloak");
    return;
  }

  for (const client of customClients) {
    if (tfClientIds.has(client.clientId)) {
      ok(`client: ${client.clientId}`);
    } else {
      logGap(
        `client '${client.clientId}' existe no Keycloak mas NÃO está no Terraform`
      );
    }
  }
}

async function checkRealmAttributes(
  token: string,
  realm: string,
  resources: TfResource[]
): Promise<void> {
  section("Atributos customizados do Realm");

  const kcRealm = await kcGet<KcRealm>(token, `/realms/${realm}`);
  const kcAttrs = kcRealm.attributes ?? {};

  const tfRealm = byType(resources, "keycloak_realm", realm, "realm")[0];
  const tfAttrs: Record<string, string> = tfRealm?.values.attributes ?? {};

  let hasCustom = false;
  for (const [key, kcVal] of Object.entries(kcAttrs)) {
    if (INTERNAL_ATTRS.test(key)) continue;
    hasCustom = true;
    const tfVal = tfAttrs[key];
    if (tfVal === undefined) {
      logGap(
        `realm attribute '${key}=${kcVal}' existe no Keycloak mas NÃO está no Terraform`
      );
    } else if (tfVal !== kcVal) {
      logGap(
        `realm attribute '${key}' diverge → Keycloak: '${kcVal}' | Terraform: '${tfVal}'`
      );
    } else {
      ok(`attribute: ${key}=${kcVal}`);
    }
  }
  if (!hasCustom) ok("Nenhum atributo customizado encontrado no Keycloak");

  section("Password Policy");
  const kcPwd = kcRealm.passwordPolicy ?? "";
  const tfPwd: string = tfRealm?.values.password_policy ?? "";
  if (kcPwd === tfPwd) {
    ok(`password_policy: '${kcPwd || "vazia"}'`);
  } else {
    logGap(
      `password_policy diverge → Keycloak: '${kcPwd || "vazia"}' | Terraform: '${tfPwd || "vazia"}'`
    );
  }
}

async function checkClientScopes(
  token: string,
  realm: string,
  resources: TfResource[]
): Promise<void> {
  section("Client Scopes (customizados)");

  const kcScopes = await kcGet<KcScope[]>(token, `/realms/${realm}/client-scopes`);
  const tfScopeNames = new Set(
    byType(resources, "keycloak_openid_client_scope", realm).map(
      (r) => r.values.name
    )
  );

  const customScopes = kcScopes.filter(
    (s) => s.protocol === "openid-connect" && !BUILTIN_SCOPES.test(s.name)
  );

  if (customScopes.length === 0) {
    ok("Nenhum scope customizado encontrado no Keycloak");
    return;
  }

  for (const scope of customScopes) {
    if (tfScopeNames.has(scope.name)) {
      ok(`scope: ${scope.name}`);
    } else {
      logGap(
        `client scope '${scope.name}' existe no Keycloak mas NÃO está no Terraform`
      );
    }
  }
}

async function checkRoles(
  token: string,
  realm: string,
  resources: TfResource[]
): Promise<void> {
  section("Roles do Realm");

  const kcRoles = await kcGet<KcRole[]>(token, `/realms/${realm}/roles`);
  const tfRoleNames = new Set(
    byType(resources, "keycloak_role", realm).map((r) => r.values.name)
  );

  const customRoles = kcRoles.filter((r) => !BUILTIN_ROLES.test(r.name));

  if (customRoles.length === 0) {
    ok("Nenhuma role customizada encontrada no Keycloak");
    return;
  }

  for (const role of customRoles) {
    if (tfRoleNames.has(role.name)) {
      ok(`role: ${role.name}`);
    } else {
      logGap(
        `role '${role.name}' existe no Keycloak mas NÃO está no Terraform`
      );
    }
  }
}

async function checkGroups(
  token: string,
  realm: string,
  resources: TfResource[]
): Promise<void> {
  section("Grupos");

  const kcGroups = await kcGet<KcGroup[]>(
    token,
    `/realms/${realm}/groups?max=200`
  );
  const tfGroupNames = new Set(
    byType(resources, "keycloak_group", realm).map((r) => r.values.name)
  );

  if (kcGroups.length === 0) {
    ok("Nenhum grupo encontrado no Keycloak");
    return;
  }

  for (const group of kcGroups) {
    if (tfGroupNames.has(group.name)) {
      ok(`group: ${group.name}`);
    } else {
      logGap(
        `group '${group.name}' existe no Keycloak mas NÃO está no Terraform`
      );
    }
  }
}

async function checkIdentityProviders(
  token: string,
  realm: string,
  resources: TfResource[]
): Promise<void> {
  section("Identity Providers");

  const kcIdps = await kcGet<KcIdp[]>(
    token,
    `/realms/${realm}/identity-provider/instances`
  );

  if (kcIdps.length === 0) {
    ok("Nenhum Identity Provider encontrado no Keycloak");
    return;
  }

  const tfIdpAliases = new Set(
    resources
      .filter(
        (r) =>
          /keycloak_.*identity_provider/.test(r.type) &&
          (r.values.realm === realm || r.values.realm_id === realm)
      )
      .map((r) => r.values.alias)
      .filter(Boolean)
  );

  for (const idp of kcIdps) {
    if (tfIdpAliases.has(idp.alias)) {
      ok(`idp: ${idp.alias} (${idp.providerId})`);
    } else {
      logGap(
        `identity provider '${idp.alias}' existe no Keycloak mas NÃO está no Terraform`
      );
    }
  }
}

async function checkAuthFlows(
  token: string,
  realm: string,
  resources: TfResource[]
): Promise<void> {
  section("Authentication Flows (customizados)");

  const kcFlows = await kcGet<KcFlow[]>(
    token,
    `/realms/${realm}/authentication/flows`
  );
  const customFlows = kcFlows.filter((f) => !f.builtIn);

  if (customFlows.length === 0) {
    ok("Nenhum flow customizado encontrado no Keycloak");
    return;
  }

  const tfFlowAliases = new Set(
    byType(resources, "keycloak_authentication_flow", realm).map(
      (r) => r.values.alias
    )
  );

  for (const flow of customFlows) {
    if (tfFlowAliases.has(flow.alias)) {
      ok(`flow: ${flow.alias}`);
    } else {
      logWarn(
        `flow '${flow.alias}' existe no Keycloak mas não está diretamente no state (pode ser gerenciado via módulo)`
      );
    }
  }
}

async function checkRequiredActions(
  token: string,
  realm: string,
  resources: TfResource[]
): Promise<void> {
  section("Required Actions (não-padrão habilitadas)");

  const kcActions = await kcGet<KcRequiredAction[]>(
    token,
    `/realms/${realm}/authentication/required-actions`
  );

  const tfActionAliases = new Set(
    byType(resources, "keycloak_required_action", realm).map(
      (r) => r.values.alias
    )
  );

  const nonDefault = kcActions.filter(
    (a) => (a.enabled || a.defaultAction) && !BUILTIN_ACTIONS.test(a.providerId)
  );

  if (nonDefault.length === 0) {
    ok("Nenhuma required action customizada habilitada");
    return;
  }

  for (const action of nonDefault) {
    if (tfActionAliases.has(action.providerId)) {
      ok(`required_action: ${action.providerId}`);
    } else {
      logGap(
        `required action '${action.providerId}' está habilitada no Keycloak mas NÃO está no Terraform`
      );
    }
  }
}

// ── Main ──────────────────────────────────────────────────────────────────────
async function main() {
  if (!KEYCLOAK_URL) {
    console.error(`${R}Defina KEYCLOAK_URL${NC}`);
    process.exit(1);
  }
  if (!KEYCLOAK_CLIENT_ID || !KEYCLOAK_CLIENT_SECRET) {
    console.error(
      `${R}Defina KEYCLOAK_CLIENT_ID e KEYCLOAK_CLIENT_SECRET${NC}`
    );
    process.exit(1);
  }

  console.log(`${BOLD}Autenticando no Keycloak (${KEYCLOAK_URL})...${NC}`);
  const token = await getAdminToken();
  console.log(`${G}Token obtido com sucesso.${NC}`);

  const resources = loadTerraformState();

  for (const realm of REALMS) {
    header(`Realm: ${realm}`);
    await checkClients(token, realm, resources);
    await checkRealmAttributes(token, realm, resources);
    await checkClientScopes(token, realm, resources);
    await checkRoles(token, realm, resources);
    await checkGroups(token, realm, resources);
    await checkIdentityProviders(token, realm, resources);
    await checkAuthFlows(token, realm, resources);
    await checkRequiredActions(token, realm, resources);
  }

  header("Resumo");
  console.log(`  Gaps encontrados:   ${R}${BOLD}${gaps}${NC}`);
  console.log(`  Avisos encontrados: ${Y}${BOLD}${warnings}${NC}`);

  if (gaps === 0 && warnings === 0) {
    console.log(
      `\n  ${G}${BOLD}Tudo certo! Terraform e Keycloak estão em sincronia.${NC}\n`
    );
    process.exit(0);
  } else {
    console.log(
      `\n  ${R}${BOLD}Revise os gaps acima e adicione os recursos faltantes ao Terraform.${NC}\n`
    );
    process.exit(1);
  }
}

main().catch((err: Error) => {
  console.error(`\n${R}${BOLD}Erro fatal:${NC}`, err.message);
  process.exit(1);
});
