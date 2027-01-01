//! Grupos: criar, listar membros e mudar assunto.

use axum::extract::{Path, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use utoipa::ToSchema;

use crate::auth::Auth;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Grupos granulares (membros/convite/descrição) ainda são whatsapp-only —
/// o telegram cobre criar/título/sair pelo backend unificado.
fn wa_only(handle: &crate::instance::InstanceHandle, op: &str) -> ApiResult<rz_client::Client> {
    handle.backend.as_whatsapp().cloned().ok_or_else(|| {
        ApiError::unprocessable(format!(
            "{op} em grupos telegram usa a API de canais — ainda não exposta"
        ))
    })
}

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
    if body.participants.is_empty() {
        return Err(ApiError::bad_request("informe ao menos um participante"));
    }
    let gid = handle
        .backend
        .create_group(&body.subject, &body.participants)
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
    tag = "groups", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn members(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:read")?;
    let handle = state.instance(&auth, &id)?;
    let client = wa_only(&handle, "listar membros")?;
    let group: rz_client::Jid = jid
        .parse()
        .map_err(|_| ApiError::bad_request(format!("jid inválido: {jid}")))?;
    let members = rz_client::group_members(&client, &group)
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
    handle
        .backend
        .group_set_title(&jid, &body.subject)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateParticipants {
    /// Action: `add`, `remove`, `promote` or `demote`.
    #[schema(example = "add")]
    pub action: String,
    /// Participant JIDs or bare numbers.
    #[schema(example = json!(["5511999999999"]))]
    pub participants: Vec<String>,
}

#[utoipa::path(
    post, path = "/instances/{id}/groups/{jid}/participants", request_body = UpdateParticipants,
    summary = "Manage group participants",
    description = "Adds, removes, promotes or demotes participants in a group. **Scope:** `groups:write`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Group JID")),
    responses((status = 200, description = "Per-participant action outcome")),
    tag = "groups", security(("bearer" = ["groups:write"]), ("api_key" = []))
)]
pub async fn participants(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
    Json(body): Json<UpdateParticipants>,
) -> ApiResult<Json<Value>> {
    auth.require("groups:write")?;
    if !matches!(
        body.action.as_str(),
        "add" | "remove" | "promote" | "demote"
    ) {
        return Err(ApiError::bad_request(
            "action deve ser add, remove, promote ou demote",
        ));
    }
    if body.participants.is_empty() {
        return Err(ApiError::bad_request("informe ao menos um participante"));
    }
    let handle = state.instance(&auth, &id)?;
    let group: rz_client::Jid = jid
        .parse()
        .map_err(|_| ApiError::bad_request(format!("jid inválido: {jid}")))?;
    let client = wa_only(&handle, "gerenciar participantes")?;
    let list = body
        .participants
        .iter()
        .map(|p| {
            p.trim()
                .parse()
                .map_err(|_| ApiError::bad_request(format!("jid inválido: {p}")))
        })
        .collect::<ApiResult<Vec<rz_client::Jid>>>()?;
    let results = rz_client::group_update_participants(&client, &group, &list, &body.action)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    let out: Vec<Value> = results
        .into_iter()
        .map(|(p, status)| json!({"jid": p, "status": status}))
        .collect();
    Ok(Json(json!({"results": out})))
}

#[utoipa::path(
    get, path = "/instances/{id}/groups/{jid}/invite",
    summary = "Get group invite link",
    description = "Returns the current invite code and URL (`https://chat.whatsapp.com/<code>`) for the group. **Scope:** `groups:write`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Group JID")),
    responses((status = 200, description = "Invite code and URL")),
    tag = "groups", security(("bearer" = ["groups:write"]), ("api_key" = []))
)]
pub async fn invite_code(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    auth.require("groups:write")?;
    let handle = state.instance(&auth, &id)?;
    let group: rz_client::Jid = jid
        .parse()
        .map_err(|_| ApiError::bad_request(format!("jid inválido: {jid}")))?;
    let client = wa_only(&handle, "link de convite")?;
    let code = rz_client::group_invite_code(&client, &group)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({
        "code": code,
        "url": format!("https://chat.whatsapp.com/{code}"),
    })))
}

#[utoipa::path(
    post, path = "/instances/{id}/groups/{jid}/invite/revoke",
    summary = "Revoke group invite link",
    description = "Revokes the current invite link and returns the newly generated code and URL. **Scope:** `groups:write`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Group JID")),
    responses((status = 200, description = "New invite code and URL")),
    tag = "groups", security(("bearer" = ["groups:write"]), ("api_key" = []))
)]
pub async fn revoke_invite(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    auth.require("groups:write")?;
    let handle = state.instance(&auth, &id)?;
    let group: rz_client::Jid = jid
        .parse()
        .map_err(|_| ApiError::bad_request(format!("jid inválido: {jid}")))?;
    let client = wa_only(&handle, "link de convite")?;
    let code = rz_client::group_revoke_invite(&client, &group)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({
        "code": code,
        "url": format!("https://chat.whatsapp.com/{code}"),
    })))
}

#[utoipa::path(
    post, path = "/instances/{id}/groups/{jid}/leave",
    summary = "Leave group",
    description = "Leaves a WhatsApp group. **Scope:** `groups:write`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Group JID")),
    responses((status = 200, description = "Left group")),
    tag = "groups", security(("bearer" = ["groups:write"]), ("api_key" = []))
)]
pub async fn leave(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    auth.require("groups:write")?;
    let handle = state.instance(&auth, &id)?;
    let group: rz_client::Jid = jid
        .parse()
        .map_err(|_| ApiError::bad_request(format!("jid inválido: {jid}")))?;
    let _ = group;
    handle
        .backend
        .group_leave(&jid)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({"left": true})))
}

#[derive(Deserialize, ToSchema)]
pub struct SetDescription {
    /// New group description (empty clears it).
    #[schema(example = "Weekly match info")]
    pub description: String,
}

#[utoipa::path(
    patch, path = "/instances/{id}/groups/{jid}/description", request_body = SetDescription,
    summary = "Set group description",
    description = "Updates or clears the group description. **Scope:** `groups:write`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Group JID")),
    responses((status = 200, description = "Description updated")),
    tag = "groups", security(("bearer" = ["groups:write"]), ("api_key" = []))
)]
pub async fn description(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
    Json(body): Json<SetDescription>,
) -> ApiResult<Json<Value>> {
    auth.require("groups:write")?;
    let handle = state.instance(&auth, &id)?;
    let group: rz_client::Jid = jid
        .parse()
        .map_err(|_| ApiError::bad_request(format!("jid inválido: {jid}")))?;
    rz_client::group_set_description(&wa_only(&handle, "descrição")?, &group, &body.description)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({"ok": true})))
}
