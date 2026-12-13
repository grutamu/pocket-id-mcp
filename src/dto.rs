//! Data transfer objects for the Pocket ID REST API.
//!
//! Response types keep every field optional so newer Pocket ID releases that add
//! fields (or omit ones) never break deserialization. Request types mirror the
//! required/optional split of the vendored OpenAPI spec.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// MCP envelope
// ---------------------------------------------------------------------------

/// MCP requires `outputSchema` and `structuredContent` to be object-rooted;
/// tools whose natural result is an array or freeform value wrap it as
/// `{"result": ...}` — the same convention the official Python SDK uses.
#[derive(Debug, Serialize, JsonSchema)]
pub struct Enveloped<T> {
    pub result: T,
}

/// Wrap a value for tool return: `.map(enveloped)` mirrors `.map(Json)`.
pub fn enveloped<T>(result: T) -> rmcp::handler::server::wrapper::Json<Enveloped<T>> {
    rmcp::handler::server::wrapper::Json(Enveloped { result })
}

/// Freeform JSON whose declared schema is the unconstrained object `{}`.
/// schemars emits the boolean schema `true` for `serde_json::Value`, but the
/// MCP `Tool` type requires every schema property value to be an object.
#[derive(Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AnyJson(pub serde_json::Value);

impl JsonSchema for AnyJson {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "AnyJson".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({})
    }

    fn inline_schema() -> bool {
        true
    }
}

// ---------------------------------------------------------------------------
// Pagination
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Pagination {
    pub current_page: Option<i64>,
    pub items_per_page: Option<i64>,
    pub total_items: Option<i64>,
    pub total_pages: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Paginated<T> {
    pub data: Option<Vec<T>>,
    pub pagination: Option<Pagination>,
}

/// Sort direction for list endpoints. Inlined so the advertised schema is a
/// plain string enum rather than a `$ref`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum SortDirection {
    Asc,
    Desc,
}

impl SortDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            SortDirection::Asc => "asc",
            SortDirection::Desc => "desc",
        }
    }
}

/// Common list-endpoint inputs, flattened into tool parameters.
#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    /// Page number, starting at 1.
    pub page: Option<i64>,
    /// Items per page.
    pub limit: Option<i64>,
    /// Column to sort by.
    pub sort_column: Option<String>,
    /// Sort direction.
    pub sort_direction: Option<SortDirection>,
}

impl ListParams {
    pub fn to_query(&self) -> Vec<(String, String)> {
        let mut q = Vec::new();
        if let Some(page) = self.page {
            q.push(("pagination[page]".to_string(), page.to_string()));
        }
        if let Some(limit) = self.limit {
            q.push(("pagination[limit]".to_string(), limit.to_string()));
        }
        if let Some(col) = &self.sort_column {
            q.push(("sort[column]".to_string(), col.clone()));
        }
        if let Some(dir) = self.sort_direction {
            q.push(("sort[direction]".to_string(), dir.as_str().to_string()));
        }
        q
    }
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CustomClaim {
    pub key: Option<String>,
    pub value: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CustomClaimInput {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserGroupMinimal {
    pub id: Option<String>,
    pub name: Option<String>,
    pub friendly_name: Option<String>,
    pub created_at: Option<String>,
    pub ldap_id: Option<String>,
    pub user_count: Option<i64>,
    pub custom_claims: Option<Vec<CustomClaim>>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub id: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub email_verification_deadline: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub display_name: Option<String>,
    pub is_admin: Option<bool>,
    pub disabled: Option<bool>,
    pub locale: Option<String>,
    pub ldap_id: Option<String>,
    pub custom_claims: Option<Vec<CustomClaim>>,
    pub user_groups: Option<Vec<UserGroupMinimal>>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub struct UserInput {
    /// Username (required, max 50 chars).
    pub username: String,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub display_name: Option<String>,
    pub is_admin: Option<bool>,
    pub disabled: Option<bool>,
    pub locale: Option<String>,
    /// Optional explicit user ID.
    pub id: Option<String>,
    pub user_group_ids: Option<Vec<String>>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebauthnCredential {
    pub id: Option<String>,
    pub name: Option<String>,
    #[serde(rename = "credentialID")]
    pub credential_id: Option<String>,
    pub aaguid: Option<String>,
    pub attestation_type: Option<String>,
    pub attestation_verified: Option<bool>,
    pub has_icon: Option<bool>,
    pub verified_authenticator_name: Option<String>,
    pub transport: Option<Vec<String>>,
    pub backup_eligible: Option<bool>,
    pub backup_state: Option<bool>,
    pub created_at: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserSession {
    pub id: Option<String>,
    pub authentication_method: Option<String>,
    pub browser: Option<String>,
    pub os: Option<String>,
    pub device_type: Option<String>,
    pub device_bound: Option<bool>,
    pub current: Option<bool>,
    pub ip_address: Option<String>,
    pub city: Option<String>,
    pub country: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: Option<String>,
    pub last_active_at: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(inline)]
pub enum SignInNotifications {
    #[serde(rename = "disabled")]
    Disabled,
    #[serde(rename = "always")]
    Always,
    #[serde(rename = "unrecognizedBrowser")]
    UnrecognizedBrowser,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserPreferences {
    pub sign_in_notifications: Option<String>,
    pub pinned_apps: Option<Vec<String>>,
    pub api_key_expiry_emails: Option<bool>,
    pub email_login_codes: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub struct UserPreferencesInput {
    /// When to send sign-in notification emails.
    pub sign_in_notifications: SignInNotifications,
    /// Client IDs pinned to the user's app launcher (max 100).
    pub pinned_apps: Vec<String>,
    /// Whether to send API key expiry warning emails.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_expiry_emails: Option<bool>,
    /// Whether one-time email login codes are enabled for this account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_login_codes: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct EmailChangeStatus {
    pub email: Option<String>,
    pub expires_at: Option<String>,
}

// ---------------------------------------------------------------------------
// User groups
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserGroup {
    pub id: Option<String>,
    pub name: Option<String>,
    pub friendly_name: Option<String>,
    pub notes: Option<String>,
    pub created_at: Option<String>,
    pub ldap_id: Option<String>,
    pub custom_claims: Option<Vec<CustomClaim>>,
    pub users: Option<Vec<User>>,
    pub allowed_clients: Option<Vec<OidcClientMetaData>>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub struct UserGroupInput {
    /// Technical name (2–255 chars), used as the claim value.
    pub name: String,
    /// Human-readable name (2–50 chars).
    pub friendly_name: String,
    /// Optional admin notes for this group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

// ---------------------------------------------------------------------------
// OIDC clients
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OidcClientFederatedIdentity {
    pub issuer: Option<String>,
    pub subject: Option<String>,
    pub audience: Option<String>,
    pub jwks: Option<String>,
    pub replay_protection: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OidcClientCredentials {
    pub federated_identities: Option<Vec<OidcClientFederatedIdentity>>,
}

/// Signing algorithm for client or API tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(inline)]
pub enum TokenSigningAlg {
    #[serde(rename = "RS256")]
    Rs256,
    #[serde(rename = "PS256")]
    Ps256,
    #[serde(rename = "ES256")]
    Es256,
    #[serde(rename = "ES384")]
    Es384,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OidcClient {
    pub id: Option<String>,
    pub name: Option<String>,
    pub notes: Option<String>,
    pub client_type: Option<String>,
    pub is_public: Option<bool>,
    pub is_group_restricted: Option<bool>,
    pub disabled: Option<bool>,
    pub device_code_enabled: Option<bool>,
    pub pkce_enabled: Option<bool>,
    pub pkce_supported: Option<bool>,
    pub requires_pushed_authorization_requests: Option<bool>,
    pub requires_reauthentication: Option<bool>,
    pub skip_consent: Option<bool>,
    #[serde(rename = "callbackURLs")]
    pub callback_urls: Option<Vec<String>>,
    #[serde(rename = "logoutCallbackURLs")]
    pub logout_callback_urls: Option<Vec<String>>,
    #[serde(rename = "backchannelLogoutURL")]
    pub backchannel_logout_url: Option<String>,
    #[serde(rename = "launchURL")]
    pub launch_url: Option<String>,
    pub has_logo: Option<bool>,
    pub has_dark_logo: Option<bool>,
    pub access_token_duration_minutes: Option<i64>,
    pub refresh_token_duration_minutes: Option<i64>,
    pub claim_mapping_policy_id: Option<String>,
    pub token_signing_alg: Option<String>,
    pub credentials: Option<OidcClientCredentials>,
    pub allowed_user_groups_count: Option<i64>,
    pub allowed_user_groups: Option<Vec<UserGroupMinimal>>,
    /// Present only on client creation when `autoCreateClientSecret` is enabled.
    pub created_secret: Option<OidcClientSecret>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub struct OidcClientInput {
    /// Client display name (required, max 50 chars).
    pub name: String,
    /// Optional admin notes (max 5000 chars).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Optional explicit client ID (2–128 chars); generated when omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Public client (no secret, PKCE required).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_public: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_group_restricted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_code_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkce_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires_pushed_authorization_requests: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires_reauthentication: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_consent: Option<bool>,
    #[serde(rename = "callbackURLs", skip_serializing_if = "Option::is_none")]
    pub callback_urls: Option<Vec<String>>,
    #[serde(rename = "logoutCallbackURLs", skip_serializing_if = "Option::is_none")]
    pub logout_callback_urls: Option<Vec<String>>,
    #[serde(
        rename = "backchannelLogoutURL",
        skip_serializing_if = "Option::is_none"
    )]
    pub backchannel_logout_url: Option<String>,
    #[serde(rename = "launchURL", skip_serializing_if = "Option::is_none")]
    pub launch_url: Option<String>,
    /// URL to fetch the light-mode logo from (server-side).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dark_logo_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_logo: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_dark_logo: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token_duration_minutes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token_duration_minutes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_mapping_policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_signing_alg: Option<TokenSigningAlg>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credentials: Option<OidcClientCredentials>,
}

/// Body for updating an OIDC client. Mirrors `OidcClientInput` minus `id`:
/// the upstream update DTO has no `id` field, and a value sent there is
/// silently ignored (clients cannot be renamed).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OidcClientUpdateInput {
    /// Client display name (required, max 50 chars).
    pub name: String,
    /// Optional admin notes (max 5000 chars).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Public client (no secret, PKCE required).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_public: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_group_restricted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_code_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkce_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires_pushed_authorization_requests: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires_reauthentication: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_consent: Option<bool>,
    #[serde(rename = "callbackURLs", skip_serializing_if = "Option::is_none")]
    pub callback_urls: Option<Vec<String>>,
    #[serde(rename = "logoutCallbackURLs", skip_serializing_if = "Option::is_none")]
    pub logout_callback_urls: Option<Vec<String>>,
    #[serde(
        rename = "backchannelLogoutURL",
        skip_serializing_if = "Option::is_none"
    )]
    pub backchannel_logout_url: Option<String>,
    #[serde(rename = "launchURL", skip_serializing_if = "Option::is_none")]
    pub launch_url: Option<String>,
    /// URL to fetch the light-mode logo from (server-side).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dark_logo_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_logo: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_dark_logo: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token_duration_minutes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token_duration_minutes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_mapping_policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_signing_alg: Option<TokenSigningAlg>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credentials: Option<OidcClientCredentials>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OidcClientMetaData {
    pub id: Option<String>,
    pub name: Option<String>,
    pub client_type: Option<String>,
    pub has_logo: Option<bool>,
    pub has_dark_logo: Option<bool>,
    #[serde(rename = "launchURL")]
    pub launch_url: Option<String>,
    pub requires_reauthentication: Option<bool>,
}

/// One secret of an OIDC client. Listing endpoints never disclose `secret`;
/// the create endpoint returns it exactly once.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OidcClientSecret {
    pub id: Option<String>,
    /// First few characters of the secret in clear text; empty for secrets
    /// migrated from the single-secret era.
    pub prefix: Option<String>,
    pub is_active: Option<bool>,
    pub created_at: Option<String>,
    pub expires_at: Option<String>,
    /// The secret value — present only in the create response, never
    /// retrievable again.
    pub secret: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OidcClientPreview {
    pub access_token: Option<AnyJson>,
    pub id_token: Option<AnyJson>,
    pub user_info: Option<AnyJson>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizedOidcClient {
    pub client: Option<OidcClientMetaData>,
    pub scope: Option<String>,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessibleOidcClient {
    pub id: Option<String>,
    pub name: Option<String>,
    pub client_type: Option<String>,
    pub has_logo: Option<bool>,
    pub has_dark_logo: Option<bool>,
    #[serde(rename = "launchURL")]
    pub launch_url: Option<String>,
    pub last_used_at: Option<String>,
    pub requires_reauthentication: Option<bool>,
}

// ---------------------------------------------------------------------------
// API definitions / permissions / client API access
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiPermission {
    pub id: Option<String>,
    pub key: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiPermissionInput {
    /// Permission key (required, max 128 chars).
    pub key: String,
    /// Display name (required, max 50 chars).
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiDefinition {
    pub id: Option<String>,
    pub name: Option<String>,
    pub resource: Option<String>,
    pub access_token_signing_alg: Option<String>,
    pub allow_cimd_clients: Option<bool>,
    pub created_at: Option<String>,
    pub permissions: Option<Vec<ApiPermission>>,
}

/// One OIDC client's grant on one API, split by subject type: what the
/// client itself may request (machine-to-machine) and what users may
/// delegate to it.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiClientGrant {
    pub client_access: Option<bool>,
    pub client_permission_ids: Option<Vec<String>>,
    pub user_delegated_access: Option<bool>,
    pub user_delegated_permission_ids: Option<Vec<String>>,
}

/// An API together with one client's grant on it (client-centric view).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClientApiGrant {
    pub api: Option<ApiDefinition>,
    pub cimd_granted_access: Option<bool>,
    pub cimd_granted_permission_ids: Option<Vec<String>>,
    pub client_access: Option<bool>,
    pub client_permission_ids: Option<Vec<String>>,
    pub user_delegated_access: Option<bool>,
    pub user_delegated_permission_ids: Option<Vec<String>>,
}

/// Minimal OIDC client identity in API-access listings.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiClientSummary {
    pub id: Option<String>,
    pub name: Option<String>,
    pub client_type: Option<String>,
    pub is_public: Option<bool>,
    pub has_logo: Option<bool>,
    pub has_dark_logo: Option<bool>,
}

/// A client together with its grant on one API (API-centric view).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiClientAccess {
    pub client: Option<ApiClientSummary>,
    pub cimd_granted_access: Option<bool>,
    pub cimd_granted_permission_ids: Option<Vec<String>>,
    pub client_access: Option<bool>,
    pub client_permission_ids: Option<Vec<String>>,
    pub user_delegated_access: Option<bool>,
    pub user_delegated_permission_ids: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiKey {
    pub id: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub created_at: Option<String>,
    pub expires_at: Option<String>,
    pub previous_key_expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub expiration_email_sent: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyResponse {
    pub api_key: Option<ApiKey>,
    /// The key value — shown only once, never retrievable again.
    pub token: Option<String>,
}

// ---------------------------------------------------------------------------
// Application configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AppConfigVariable {
    pub key: Option<String>,
    #[serde(rename = "type")]
    pub value_type: Option<String>,
    pub value: Option<String>,
    pub is_public: Option<bool>,
    pub env_override: Option<bool>,
}

// ---------------------------------------------------------------------------
// Audit logs
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditLog {
    pub id: Option<String>,
    pub event: Option<String>,
    #[serde(rename = "userID")]
    pub user_id: Option<String>,
    pub username: Option<String>,
    pub actor_username: Option<String>,
    pub ip_address: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub device: Option<String>,
    pub data: Option<serde_json::Value>,
    pub created_at: Option<String>,
}

// ---------------------------------------------------------------------------
// SCIM
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScimServiceProvider {
    pub id: Option<String>,
    pub endpoint: Option<String>,
    pub has_token: Option<bool>,
    pub disabled: Option<bool>,
    pub skip_cert_verify: Option<bool>,
    pub created_at: Option<String>,
    pub last_synced_at: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub struct ScimServiceProviderInput {
    /// SCIM base endpoint of the downstream provider (required).
    pub endpoint: String,
    /// Client ID this provider is attached to (required).
    pub client_id: String,
    /// Bearer token used to authenticate against the SCIM endpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Disable automatic SCIM syncing without deleting the provider.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    /// Skip TLS certificate verification for the SCIM endpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_cert_verify: Option<bool>,
}

/// Body for updating a SCIM service provider. Omitting `token` preserves the
/// stored encrypted token unless `endpoint` changes (in which case Pocket ID
/// requires re-entering the token to prevent exfiltration).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScimServiceProviderUpdateInput {
    /// SCIM base endpoint of the downstream provider (required).
    pub endpoint: String,
    /// Client ID this provider is attached to (required).
    pub client_id: String,
    /// Bearer token used to authenticate against the SCIM endpoint.
    /// Omit to keep the stored token (required when changing `endpoint`; pass empty string to clear).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Disable automatic SCIM syncing without deleting the provider.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    /// Skip TLS certificate verification for the SCIM endpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_cert_verify: Option<bool>,
}

// ---------------------------------------------------------------------------
// Signup tokens
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignupToken {
    pub id: Option<String>,
    pub prefix: Option<String>,
    pub token: Option<String>,
    pub sent_to: Option<String>,
    pub created_at: Option<String>,
    pub expires_at: Option<String>,
    pub usage_count: Option<i64>,
    pub usage_limit: Option<i64>,
    pub user_groups: Option<Vec<UserGroupMinimal>>,
}

// ---------------------------------------------------------------------------
// Claim mapping policies & custom scopes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ClaimMappingSourceType {
    UserField,
    CustomClaim,
    Static,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClaimMapping {
    pub claim_name: Option<String>,
    pub source_type: Option<String>,
    pub source_value: Option<String>,
    pub scope: Option<Vec<String>>,
    pub access_token: Option<bool>,
    pub id_token: Option<bool>,
    pub user_info: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub struct ClaimMappingInput {
    /// Output claim name in the token/userinfo (required, max 255 chars).
    pub claim_name: String,
    /// Source category for the claim value.
    pub source_type: ClaimMappingSourceType,
    /// Field name, custom claim key, or static literal (required, max 255 chars).
    pub source_value: String,
    /// Scopes that trigger this claim mapping.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_info: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClaimMappingPolicyMetadata {
    pub id: Option<String>,
    pub name: Option<String>,
    pub is_default: Option<bool>,
    pub claim_count: Option<i64>,
    pub client_count: Option<i64>,
    pub created_at: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClaimMappingPolicy {
    pub id: Option<String>,
    pub name: Option<String>,
    pub is_default: Option<bool>,
    pub claim_count: Option<i64>,
    pub client_count: Option<i64>,
    pub created_at: Option<String>,
    pub claim_mappings: Option<Vec<ClaimMapping>>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CustomScope {
    pub id: Option<String>,
    pub key: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub icon: Option<String>,
    pub policies: Option<Vec<String>>,
    pub created_at: Option<String>,
}

// ---------------------------------------------------------------------------
// Admin status & presets
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdminWarnings {
    pub warnings: Option<Vec<String>>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LogoPreset {
    pub name: Option<String>,
    pub reference: Option<String>,
    pub logo_url: Option<String>,
    pub dark_logo_url: Option<String>,
}
