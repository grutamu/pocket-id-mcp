//! Identity tools: users, groups, custom claims, passkeys, signup tokens,
//! one-time access.

use reqwest::Method;
use rmcp::handler::server::wrapper::{Json, Parameters};
use rmcp::model::CallToolResult;
use rmcp::{ErrorData as McpError, schemars, tool, tool_router};
use serde::{Deserialize, Serialize};

use crate::client::{FileSource, NO_BODY};
use crate::dto::*;
use crate::server::{PocketIdServer, err_str};
use crate::tools::{ApiResultExt, seg};

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchListParams {
    /// Free-text search filter.
    pub search: Option<String>,
    #[serde(flatten)]
    pub list: ListParams,
}

impl SearchListParams {
    pub(crate) fn to_query(&self) -> Vec<(String, String)> {
        let mut q = self.list.to_query();
        if let Some(search) = &self.search {
            q.push(("search".to_string(), search.clone()));
        }
        q
    }
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UserIdParam {
    /// User ID.
    pub user_id: String,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupIdParam {
    /// User group ID.
    pub group_id: String,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserParams {
    /// ID of the user to update.
    pub user_id: String,
    #[serde(flatten)]
    pub user: UserInput,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UserProfilePictureParams {
    /// ID of the user whose profile picture to replace.
    pub user_id: String,
    #[serde(flatten)]
    pub source: FileSource,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetUserGroupsParams {
    /// ID of the user whose group memberships to replace.
    pub user_id: String,
    /// Complete new set of group IDs for this user.
    pub user_group_ids: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateGroupParams {
    /// ID of the group to update.
    pub group_id: String,
    #[serde(flatten)]
    pub group: UserGroupInput,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetGroupUsersParams {
    /// ID of the group whose member list to replace.
    pub group_id: String,
    /// Complete new set of member user IDs.
    pub user_ids: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UserClaimsParams {
    /// ID of the user whose custom claims to replace.
    pub user_id: String,
    /// Complete new set of claims (replaces existing ones).
    pub claims: Vec<CustomClaimInput>,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupClaimsParams {
    /// ID of the group whose custom claims to replace.
    pub group_id: String,
    /// Complete new set of claims (replaces existing ones).
    pub claims: Vec<CustomClaimInput>,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeletePasskeyParams {
    /// ID of the user owning the credential.
    pub user_id: String,
    /// ID of the WebAuthn credential to delete.
    pub credential_id: String,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokeUserSessionParams {
    /// ID of the user owning the session.
    pub user_id: String,
    /// ID of the session to revoke.
    pub session_id: String,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSignupTokenParams {
    /// Token lifetime as a Go duration string, e.g. "1h", "24h", "168h"
    /// (= 7 days). Only ns/us/ms/s/m/h units are accepted — "7d" is rejected.
    pub ttl: String,
    /// How many signups this token allows (1–100).
    pub usage_limit: i64,
    /// Groups new users are added to on signup.
    pub user_group_ids: Option<Vec<String>>,
    /// Optional email address to send the signup link to directly.
    pub email: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignupTokenIdParam {
    /// Signup token ID.
    pub token_id: String,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OneTimeAccessTokenParams {
    /// ID of the user to mint a login token for.
    pub user_id: String,
    /// Optional token lifetime as a Go duration string, e.g. "15m", "1h", "24h".
    pub ttl: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OneTimeAccessEmailAdminParams {
    /// ID of the user to send the login email to.
    pub user_id: String,
    /// Optional token lifetime as a Go duration string, e.g. "1h", "30m".
    /// Only ns/us/ms/s/m/h units are accepted — day units like "7d" are rejected.
    pub ttl: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OneTimeAccessEmailParams {
    /// Email address of the account requesting a login link.
    pub email: String,
    /// Path to redirect to after login.
    pub redirect_path: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifyEmailParams {
    /// Verification token from the email.
    pub token: String,
}

// ---------------------------------------------------------------------------
// Read tier
// ---------------------------------------------------------------------------

#[tool_router(router = identity_read_tools, vis = "pub(crate)")]
impl PocketIdServer {
    #[tool(description = "List users, with optional search, pagination, and sorting.")]
    pub async fn list_users(
        &self,
        Parameters(p): Parameters<SearchListParams>,
    ) -> Result<Json<Paginated<User>>, String> {
        self.client
            .json(Method::GET, "/api/admin/users", &p.to_query(), NO_BODY)
            .await
            .tool_json()
    }

    #[tool(description = "Get a user by ID.")]
    pub async fn get_user(
        &self,
        Parameters(p): Parameters<UserIdParam>,
    ) -> Result<Json<User>, String> {
        self.client
            .json(
                Method::GET,
                &format!("/api/admin/users/{}", seg(&p.user_id)),
                &[],
                NO_BODY,
            )
            .await
            .tool_json()
    }

    #[tool(description = "Get the user account associated with the configured API key.")]
    pub async fn get_current_user(&self) -> Result<Json<User>, String> {
        self.client
            .json(Method::GET, "/api/users/me", &[], NO_BODY)
            .await
            .tool_json()
    }

    #[tool(
        description = "Get the preferences of the current user (the account behind the API key)."
    )]
    pub async fn get_current_user_preferences(&self) -> Result<Json<UserPreferences>, String> {
        self.client
            .json(Method::GET, "/api/users/me/preferences", &[], NO_BODY)
            .await
            .tool_json()
    }

    #[tool(description = "Get any pending email-change request for the current user.")]
    pub async fn get_current_user_email_change(&self) -> Result<Json<EmailChangeStatus>, String> {
        self.client
            .json(Method::GET, "/api/users/me/email-change", &[], NO_BODY)
            .await
            .tool_json()
    }

    #[tool(description = "List the groups a user is a member of.")]
    pub async fn list_user_groups_of_user(
        &self,
        Parameters(p): Parameters<UserIdParam>,
    ) -> Result<Json<Enveloped<Vec<UserGroup>>>, String> {
        self.client
            .json(
                Method::GET,
                &format!("/api/admin/users/{}/groups", seg(&p.user_id)),
                &[],
                NO_BODY,
            )
            .await
            .tool_enveloped()
    }

    #[tool(
        description = "Get a user's profile picture as an image (PNG), so it can be visually inspected."
    )]
    pub async fn get_user_profile_picture(
        &self,
        Parameters(p): Parameters<UserIdParam>,
    ) -> Result<CallToolResult, McpError> {
        match self
            .client
            .binary(
                &format!("/api/users/{}/profile-picture.png", seg(&p.user_id)),
                &[],
            )
            .await
        {
            Ok(bin) => self.binary_result(bin),
            Err(e) => Ok(Self::api_error_result(e)),
        }
    }

    #[tool(description = "List active sign-in sessions and devices for a user.")]
    pub async fn list_user_sessions(
        &self,
        Parameters(p): Parameters<UserIdParam>,
    ) -> Result<Json<Enveloped<Vec<UserSession>>>, String> {
        self.client
            .json(
                Method::GET,
                &format!("/api/admin/users/{}/sessions", seg(&p.user_id)),
                &[],
                NO_BODY,
            )
            .await
            .tool_enveloped()
    }

    #[tool(description = "List user groups, with optional search, pagination, and sorting.")]
    pub async fn list_groups(
        &self,
        Parameters(p): Parameters<SearchListParams>,
    ) -> Result<Json<Paginated<UserGroupMinimal>>, String> {
        self.client
            .json(
                Method::GET,
                "/api/admin/user-groups",
                &p.to_query(),
                NO_BODY,
            )
            .await
            .tool_json()
    }

    #[tool(description = "Get a user group by ID, including members and custom claims.")]
    pub async fn get_group(
        &self,
        Parameters(p): Parameters<GroupIdParam>,
    ) -> Result<Json<UserGroup>, String> {
        self.client
            .json(
                Method::GET,
                &format!("/api/admin/user-groups/{}", seg(&p.group_id)),
                &[],
                NO_BODY,
            )
            .await
            .tool_json()
    }

    #[tool(description = "Get suggested custom-claim keys already in use on this instance.")]
    pub async fn get_custom_claim_suggestions(&self) -> Result<Json<Enveloped<AnyJson>>, String> {
        self.client
            .json(
                Method::GET,
                "/api/admin/custom-claims/suggestions",
                &[],
                NO_BODY,
            )
            .await
            .map(|v| enveloped(AnyJson(v)))
            .map_err(err_str)
    }

    #[tool(
        description = "List a user's passkeys (WebAuthn credentials): names, creation dates, IDs."
    )]
    pub async fn list_user_passkeys(
        &self,
        Parameters(p): Parameters<UserIdParam>,
    ) -> Result<Json<Enveloped<Vec<WebauthnCredential>>>, String> {
        self.client
            .json(
                Method::GET,
                &format!("/api/admin/users/{}/webauthn-credentials", seg(&p.user_id)),
                &[],
                NO_BODY,
            )
            .await
            .tool_enveloped()
    }

    #[tool(description = "List signup tokens with usage counts and expiry.")]
    pub async fn list_signup_tokens(
        &self,
        Parameters(p): Parameters<ListParams>,
    ) -> Result<Json<Paginated<SignupToken>>, String> {
        self.client
            .json(
                Method::GET,
                "/api/admin/signup-tokens",
                &p.to_query(),
                NO_BODY,
            )
            .await
            .tool_json()
    }
}

// ---------------------------------------------------------------------------
// Write tier
// ---------------------------------------------------------------------------

#[tool_router(router = identity_write_tools, vis = "pub(crate)")]
impl PocketIdServer {
    #[tool(description = "Create a user.")]
    pub async fn create_user(
        &self,
        Parameters(p): Parameters<UserInput>,
    ) -> Result<Json<User>, String> {
        self.client
            .json(Method::POST, "/api/admin/users", &[], Some(&p))
            .await
            .tool_json()
    }

    #[tool(
        description = "Update a user by ID. Supply the full desired state; omitted optional fields are cleared or defaulted by the API."
    )]
    pub async fn update_user(
        &self,
        Parameters(p): Parameters<UpdateUserParams>,
    ) -> Result<Json<User>, String> {
        self.client
            .json(
                Method::PUT,
                &format!("/api/admin/users/{}", seg(&p.user_id)),
                &[],
                Some(&p.user),
            )
            .await
            .tool_json()
    }

    #[tool(description = "Update the current user (the account behind the API key).")]
    pub async fn update_current_user(
        &self,
        Parameters(p): Parameters<UserInput>,
    ) -> Result<Json<User>, String> {
        self.client
            .json(Method::PUT, "/api/users/me", &[], Some(&p))
            .await
            .tool_json()
    }

    #[tool(
        description = "Update the current user's preferences (sign-in notifications, pinned apps, email settings)."
    )]
    pub async fn update_current_user_preferences(
        &self,
        Parameters(p): Parameters<UserPreferencesInput>,
    ) -> Result<Json<UserPreferences>, String> {
        self.client
            .json(Method::PUT, "/api/users/me/preferences", &[], Some(&p))
            .await
            .tool_json()
    }

    #[tool(description = "Cancel a pending email-change request for the current user.")]
    pub async fn cancel_current_user_email_change(&self) -> Result<String, String> {
        self.client
            .empty(Method::DELETE, "/api/users/me/email-change", &[], NO_BODY)
            .await
            .map(|_| "pending email change cancelled".to_string())
            .map_err(err_str)
    }

    #[tool(
        description = "Replace a user's profile picture from a local file_path or an https url (exactly one)."
    )]
    pub async fn update_user_profile_picture(
        &self,
        Parameters(p): Parameters<UserProfilePictureParams>,
    ) -> Result<String, String> {
        let file = self
            .client
            .load_file_source(&p.source)
            .await
            .map_err(err_str)?;
        self.client
            .upload(
                Method::PUT,
                &format!("/api/admin/users/{}/profile-picture", seg(&p.user_id)),
                &[],
                file,
            )
            .await
            .map(|_| format!("profile picture updated for user {}", p.user_id))
            .map_err(err_str)
    }

    #[tool(description = "Reset a user's profile picture to the default.")]
    pub async fn reset_user_profile_picture(
        &self,
        Parameters(p): Parameters<UserIdParam>,
    ) -> Result<String, String> {
        self.client
            .empty(
                Method::DELETE,
                &format!("/api/admin/users/{}/profile-picture", seg(&p.user_id)),
                &[],
                NO_BODY,
            )
            .await
            .map(|_| format!("profile picture reset for user {}", p.user_id))
            .map_err(err_str)
    }

    #[tool(
        description = "Replace the current user's profile picture from a local file_path or an https url (exactly one)."
    )]
    pub async fn update_current_user_profile_picture(
        &self,
        Parameters(p): Parameters<FileSource>,
    ) -> Result<String, String> {
        let file = self.client.load_file_source(&p).await.map_err(err_str)?;
        self.client
            .upload(Method::PUT, "/api/users/me/profile-picture", &[], file)
            .await
            .map(|_| "profile picture updated".to_string())
            .map_err(err_str)
    }

    #[tool(description = "Reset the current user's profile picture to the default.")]
    pub async fn reset_current_user_profile_picture(&self) -> Result<String, String> {
        self.client
            .empty(
                Method::DELETE,
                "/api/users/me/profile-picture",
                &[],
                NO_BODY,
            )
            .await
            .map(|_| "profile picture reset".to_string())
            .map_err(err_str)
    }

    #[tool(description = "Send a verification email for the current user's email address.")]
    pub async fn send_current_user_email_verification(&self) -> Result<String, String> {
        self.client
            .empty(
                Method::POST,
                "/api/users/me/send-email-verification",
                &[],
                NO_BODY,
            )
            .await
            .map(|_| "verification email sent".to_string())
            .map_err(err_str)
    }

    #[tool(
        description = "Verify the current user's email address with a token from the verification email."
    )]
    pub async fn verify_current_user_email(
        &self,
        Parameters(p): Parameters<VerifyEmailParams>,
    ) -> Result<String, String> {
        self.client
            .empty(
                Method::POST,
                "/api/users/me/verify-email",
                &[],
                Some(&serde_json::json!({ "token": p.token })),
            )
            .await
            .map(|_| "email verified".to_string())
            .map_err(err_str)
    }

    #[tool(
        description = "Replace a user's group memberships with the given set of group IDs (full replacement, not additive)."
    )]
    pub async fn set_user_groups(
        &self,
        Parameters(p): Parameters<SetUserGroupsParams>,
    ) -> Result<Json<User>, String> {
        self.client
            .json(
                Method::PUT,
                &format!("/api/admin/users/{}/user-groups", seg(&p.user_id)),
                &[],
                Some(&serde_json::json!({ "userGroupIds": p.user_group_ids })),
            )
            .await
            .tool_json()
    }

    #[tool(description = "Revoke a single active session for a user (signs out that device).")]
    pub async fn revoke_user_session(
        &self,
        Parameters(p): Parameters<RevokeUserSessionParams>,
    ) -> Result<String, String> {
        self.client
            .empty(
                Method::DELETE,
                &format!(
                    "/api/admin/users/{}/sessions/{}",
                    seg(&p.user_id),
                    seg(&p.session_id)
                ),
                &[],
                NO_BODY,
            )
            .await
            .map(|_| format!("session {} revoked for user {}", p.session_id, p.user_id))
            .map_err(err_str)
    }

    #[tool(description = "Revoke all active sessions for a user (sign out everywhere).")]
    pub async fn revoke_all_user_sessions(
        &self,
        Parameters(p): Parameters<UserIdParam>,
    ) -> Result<String, String> {
        self.client
            .empty(
                Method::DELETE,
                &format!("/api/admin/users/{}/sessions", seg(&p.user_id)),
                &[],
                NO_BODY,
            )
            .await
            .map(|_| format!("all sessions revoked for user {}", p.user_id))
            .map_err(err_str)
    }

    #[tool(description = "Create a user group.")]
    pub async fn create_group(
        &self,
        Parameters(p): Parameters<UserGroupInput>,
    ) -> Result<Json<UserGroup>, String> {
        self.client
            .json(Method::POST, "/api/admin/user-groups", &[], Some(&p))
            .await
            .tool_json()
    }

    #[tool(description = "Update a user group's name, friendly name, and optional notes.")]
    pub async fn update_group(
        &self,
        Parameters(p): Parameters<UpdateGroupParams>,
    ) -> Result<Json<UserGroup>, String> {
        self.client
            .json(
                Method::PUT,
                &format!("/api/admin/user-groups/{}", seg(&p.group_id)),
                &[],
                Some(&p.group),
            )
            .await
            .tool_json()
    }

    #[tool(description = "Delete a user group. Members are not deleted.")]
    pub async fn delete_group(
        &self,
        Parameters(p): Parameters<GroupIdParam>,
    ) -> Result<String, String> {
        self.client
            .empty(
                Method::DELETE,
                &format!("/api/admin/user-groups/{}", seg(&p.group_id)),
                &[],
                NO_BODY,
            )
            .await
            .map(|_| format!("group {} deleted", p.group_id))
            .map_err(err_str)
    }

    #[tool(
        description = "Replace a group's member list with the given set of user IDs (full replacement, not additive)."
    )]
    pub async fn set_group_users(
        &self,
        Parameters(p): Parameters<SetGroupUsersParams>,
    ) -> Result<Json<UserGroup>, String> {
        self.client
            .json(
                Method::PUT,
                &format!("/api/admin/user-groups/{}/users", seg(&p.group_id)),
                &[],
                Some(&serde_json::json!({ "userIds": p.user_ids })),
            )
            .await
            .tool_json()
    }

    #[tool(
        description = "Replace a user's custom claims (key/value pairs included in tokens) with the given set."
    )]
    pub async fn update_user_custom_claims(
        &self,
        Parameters(p): Parameters<UserClaimsParams>,
    ) -> Result<Json<Enveloped<Vec<CustomClaim>>>, String> {
        self.client
            .json(
                Method::PUT,
                &format!("/api/admin/custom-claims/user/{}", seg(&p.user_id)),
                &[],
                Some(&p.claims),
            )
            .await
            .tool_enveloped()
    }

    #[tool(
        description = "Replace a user group's custom claims (key/value pairs included in tokens for members) with the given set."
    )]
    pub async fn update_group_custom_claims(
        &self,
        Parameters(p): Parameters<GroupClaimsParams>,
    ) -> Result<Json<Enveloped<Vec<CustomClaim>>>, String> {
        self.client
            .json(
                Method::PUT,
                &format!("/api/admin/custom-claims/user-group/{}", seg(&p.group_id)),
                &[],
                Some(&p.claims),
            )
            .await
            .tool_enveloped()
    }
}

// ---------------------------------------------------------------------------
// Dangerous tier
// ---------------------------------------------------------------------------

#[tool_router(router = identity_dangerous_tools, vis = "pub(crate)")]
impl PocketIdServer {
    #[tool(description = "Permanently delete a user and all their credentials. Irreversible.")]
    pub async fn delete_user(
        &self,
        Parameters(p): Parameters<UserIdParam>,
    ) -> Result<String, String> {
        self.client
            .empty(
                Method::DELETE,
                &format!("/api/admin/users/{}", seg(&p.user_id)),
                &[],
                NO_BODY,
            )
            .await
            .map(|_| format!("user {} deleted", p.user_id))
            .map_err(err_str)
    }

    #[tool(
        description = "Delete one of a user's passkeys (WebAuthn credentials). If it is their only credential, the user may lose access to their account."
    )]
    pub async fn delete_user_passkey(
        &self,
        Parameters(p): Parameters<DeletePasskeyParams>,
    ) -> Result<String, String> {
        self.client
            .empty(
                Method::DELETE,
                &format!(
                    "/api/admin/users/{}/webauthn-credentials/{}",
                    seg(&p.user_id),
                    seg(&p.credential_id)
                ),
                &[],
                NO_BODY,
            )
            .await
            .map(|_| format!("passkey {} deleted for user {}", p.credential_id, p.user_id))
            .map_err(err_str)
    }

    #[tool(
        description = "Create a signup token that lets holders self-register accounts on this instance."
    )]
    pub async fn create_signup_token(
        &self,
        Parameters(p): Parameters<CreateSignupTokenParams>,
    ) -> Result<Json<SignupToken>, String> {
        let mut body = serde_json::json!({
            "ttl": p.ttl,
            "usageLimit": p.usage_limit,
        });
        if let Some(groups) = &p.user_group_ids {
            body["userGroupIds"] = serde_json::json!(groups);
        }
        if let Some(email) = &p.email {
            body["email"] = serde_json::json!(email);
        }
        self.client
            .json(Method::POST, "/api/admin/signup-tokens", &[], Some(&body))
            .await
            .tool_json()
    }

    #[tool(description = "Delete (invalidate) a signup token.")]
    pub async fn delete_signup_token(
        &self,
        Parameters(p): Parameters<SignupTokenIdParam>,
    ) -> Result<String, String> {
        self.client
            .empty(
                Method::DELETE,
                &format!("/api/admin/signup-tokens/{}", seg(&p.token_id)),
                &[],
                NO_BODY,
            )
            .await
            .map(|_| format!("signup token {} deleted", p.token_id))
            .map_err(err_str)
    }

    #[tool(
        description = "Mint a one-time login token for a user. WARNING: whoever holds this token can log in as that user (impersonation)."
    )]
    pub async fn create_one_time_access_token(
        &self,
        Parameters(p): Parameters<OneTimeAccessTokenParams>,
    ) -> Result<Json<Enveloped<AnyJson>>, String> {
        let body = match &p.ttl {
            Some(ttl) => serde_json::json!({ "ttl": ttl }),
            None => serde_json::json!({}),
        };
        self.client
            .json(
                Method::POST,
                &format!("/api/admin/users/{}/one-time-access-token", seg(&p.user_id)),
                &[],
                Some(&body),
            )
            .await
            .map(|v| enveloped(AnyJson(v)))
            .map_err(err_str)
    }

    #[tool(
        description = "Email a one-time login link to a user, as an admin action. The link grants access to that user's account."
    )]
    pub async fn send_one_time_access_email(
        &self,
        Parameters(p): Parameters<OneTimeAccessEmailAdminParams>,
    ) -> Result<String, String> {
        let body = match &p.ttl {
            Some(ttl) => serde_json::json!({ "ttl": ttl }),
            None => serde_json::json!({}),
        };
        self.client
            .empty(
                Method::POST,
                &format!("/api/admin/users/{}/one-time-access-email", seg(&p.user_id)),
                &[],
                Some(&body),
            )
            .await
            .map(|_| format!("one-time access email sent to user {}", p.user_id))
            .map_err(err_str)
    }

    #[tool(
        description = "Request a one-time login email for an account by email address (the instance's \"email me a login link\" flow)."
    )]
    pub async fn request_one_time_access_email(
        &self,
        Parameters(p): Parameters<OneTimeAccessEmailParams>,
    ) -> Result<String, String> {
        let mut body = serde_json::json!({ "email": p.email });
        if let Some(path) = &p.redirect_path {
            body["redirectPath"] = serde_json::json!(path);
        }
        self.client
            .empty(Method::POST, "/api/one-time-access-email", &[], Some(&body))
            .await
            .map(|_| format!("one-time access email requested for {}", p.email))
            .map_err(err_str)
    }
}
