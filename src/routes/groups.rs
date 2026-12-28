//! Grupos: criar, listar membros e mudar assunto.

use axum::extract::{Path, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use utoipa::ToSchema;

use crate::auth::Auth;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Deserialize, ToSchema)]
pub struct CreateGroup {
    /// Group title shown to all members.
    #[schema(example = "Sunday football")]
    pub subject: String,
    /// Participant JIDs or bare numbers. Numbers are canonicalized server-side.
    #[schema(example = json!(["5511999999999", "5511888888888"]))]
    pub participants: Vec<String>,
}

#[utoipa::path(
    post, path = "/instances/{id}/groups", request_body = CreateGroup,
    summary = "Create group",
    description = "Creates a WhatsApp group with the instance as admin and returns its JID (`...@g.us`). Participants must be WhatsApp users; unknown numbers are silently dropped by the server. **Scope:** `groups:write`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Group created; returns the JID"), (status = 409, description = "Instance not connected/paired")),
    tag = "groups", security(("bearer" = ["groups:write"]), ("api_key" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<CreateGroup>,
) -> ApiResult<Json<Value>> {
    auth.require("groups:write")?;
    let handle = state.instance(&auth, &id)?;
    let participants = body
        .participants
        .iter()
        .map(|p| {
            p.trim()
                .parse()
                .map_err(|_| ApiError::bad_request(format!("jid inválido: {p}")))
        })
        .collect::<ApiResult<Vec<rz_client::Jid>>>()?;
    let gid = rz_client::create_group(&handle.client, &body.subject, &participants)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({"group": gid})))
}

#[utoipa::path(
    get, path = "/instances/{id}/groups/{jid}/members",
    summary = "List group members",
    description = "Queries WhatsApp for the current participant list of a group (live server data, not the local cache). **Scope:** `messages:read`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Group JID (`...@g.us`)")),
    responses((status = 200, description = "Group participants")),
    tag = "groups", security(("bearer" = ["groups:write", "messages:read"]), ("api_key" = []))
)]
pub async fn members(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:read")?;
    let handle = state.instance(&auth, &id)?;
    let group: rz_client::Jid = jid
        .parse()
        .map_err(|_| ApiError::bad_request(format!("jid inválido: {jid}")))?;
    let members = rz_client::group_members(&handle.client, &group)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({
        "members": members.iter().map(ToString::to_string).collect::<Vec<_>>()
    })))
}

#[derive(Deserialize, ToSchema)]
pub struct SetSubject {
    /// New group title.
    #[schema(example = "Sunday football (late kickoff)")]
    pub subject: String,
}

#[utoipa::path(
    patch, path = "/instances/{id}/groups/{jid}/subject", request_body = SetSubject,
    summary = "Change group subject",
    description = "Renames a group. The instance must be a member with permission to edit the subject (admin in restricted groups). **Scope:** `groups:write`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Group JID (`...@g.us`)")),
    responses((status = 200, description = "Subject changed"), (status = 409, description = "Instance not connected/paired")),
    tag = "groups", security(("bearer" = ["groups:write"]), ("api_key" = []))
)]
pub async fn subject(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
    Json(body): Json<SetSubject>,
) -> ApiResult<Json<Value>> {
    auth.require("groups:write")?;
    let handle = state.instance(&auth, &id)?;
    let group: rz_client::Jid = jid
        .parse()
        .map_err(|_| ApiError::bad_request(format!("jid inválido: {jid}")))?;
    rz_client::set_group_subject(&handle.client, &group, &body.subject)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({"ok": true})))
}
