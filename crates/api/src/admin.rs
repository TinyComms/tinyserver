//! Server settings and icon, capabilities, roles, bans, categories, and the channel layout.

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, put};
use axum::{Extension, Json, Router};
use db::{LayoutBucket, LayoutItem, LayoutKind, NewRole, PgPool, RolePatch, ServerPatch};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::community::{bits, caller, icon_failure, lift, nullable, ApiError};

/// What `GET /v1/capabilities` lists. A client that gets 404 there talks to an older server.
pub const FEATURES: &[&str] = &[
    "server",
    "roles",
    "categories",
    "bans",
    "timeouts",
    "invite_options",
    "audit_query",
    "voice_moderation",
    "e2ee_calls",
    "direct_calls",
    "multi_video",
    "e2ee_text",
    "upload_limits",
    "file_scan",
    "abuse_reports",
    "first_run_setup",
    "e2ee_device_link",
    "e2ee_self",
    "e2ee_group_generations",
    "presence_status",
    "pins",
    "channel_layout",
    "blocks",
    "mentions",
    "message_search",
    "link_previews",
    "custom_emoji",
    "stickers",
    "threads",
    "groups",
    "group_calls",
    "device_handoff",
    "transfer_relay",
];

#[derive(Clone, Copy)]
struct MaxVideoSlots(usize);

pub fn routes(max_video_slots: usize) -> Router<PgPool> {
    Router::new()
        .route("/v1/capabilities", get(capabilities))
        .route("/v1/server", get(server).patch(edit_server))
        .route(
            "/v1/server/icon",
            get(icon)
                .put(put_icon)
                .delete(delete_icon)
                // The only route with a body bigger than the 8 KiB everything else gets.
                .layer(DefaultBodyLimit::max(db::ICON_MAX)),
        )
        .route("/v1/roles", get(roles).post(add_role))
        .route("/v1/roles/order", put(order_roles))
        .route("/v1/roles/{id}", patch(edit_role).delete(remove_role))
        .route("/v1/bans", get(bans).post(add_ban))
        .route("/v1/bans/{user_id}", delete(remove_ban))
        .route("/v1/categories", get(categories).post(add_category))
        .route(
            "/v1/categories/{id}",
            patch(rename_category).delete(remove_category),
        )
        .route("/v1/layout", put(layout))
        .layer(Extension(MaxVideoSlots(max_video_slots)))
}

#[derive(Serialize)]
struct MultiVideo {
    max_slots: usize,
}

#[derive(Serialize)]
struct Capabilities {
    version: &'static str,
    features: &'static [&'static str],
    /// Whether a new conversation may or must be end-to-end encrypted: `off`, `optional` or
    /// `new_required`. The `e2ee_text` feature says the server speaks the protocol at all.
    e2ee_text: String,
    /// The server relays device links (`/v1/e2ee/links`). Also in `features`; older servers
    /// have neither, and a client falls back to pasting the device code.
    e2ee_device_link: bool,
    /// The largest history archive one link may carry, in bytes.
    e2ee_link_archive_max: i64,
    /// Each person may have a self conversation for their own devices (`POST /v1/e2ee/self`).
    /// Also in `features`; older servers have neither.
    e2ee_self: bool,
    /// How long a message in a self conversation is kept, in seconds.
    e2ee_self_ttl_secs: i64,
    /// Custom community emoji and sticker limits.
    emoji_max_count: usize,
    emoji_max_bytes: usize,
    sticker_max_count: usize,
    sticker_max_bytes: usize,
    sticker_max_px: i32,
    /// Multi-stream video receive capability: how many recvonly video lines a client may offer.
    multi_video: MultiVideo,
    /// Whether a signed-in device may hand a new device a session right now: the owner's switch.
    /// `device_handoff` in `features` says the server has the routes at all.
    device_handoff: bool,
    /// The server relays device transfers (`/v1/transfer`). Also in `features`.
    transfer_relay: bool,
    /// The largest blob one transfer rendezvous may carry, in bytes.
    transfer_relay_max: i64,
}

async fn capabilities(
    State(pool): State<PgPool>,
    Extension(MaxVideoSlots(max_slots)): Extension<MaxVideoSlots>,
    headers: HeaderMap,
) -> Result<Json<Capabilities>, ApiError> {
    caller(&pool, &headers).await?;
    let unavailable = |error: db::DbError| {
        tracing::warn!(%error, "capabilities query failed");
        ApiError::Unavailable
    };
    let mode = db::e2ee_text_mode(&pool).await.map_err(unavailable)?;
    let archive_max = db::link_archive_max(&pool).await.map_err(unavailable)?;
    let self_ttl = db::self_ttl_secs(&pool).await.map_err(unavailable)?;
    let handoff = db::device_handoff_enabled(&pool)
        .await
        .map_err(unavailable)?;
    Ok(Json(Capabilities {
        version: env!("CARGO_PKG_VERSION"),
        features: FEATURES,
        e2ee_text: mode,
        e2ee_device_link: true,
        e2ee_link_archive_max: archive_max,
        e2ee_self: true,
        e2ee_self_ttl_secs: self_ttl,
        emoji_max_count: db::EMOJI_MAX_COUNT,
        emoji_max_bytes: db::EMOJI_MAX_BYTES,
        sticker_max_count: db::STICKER_MAX_COUNT,
        sticker_max_bytes: db::STICKER_MAX_BYTES,
        sticker_max_px: db::STICKER_MAX_PX,
        multi_video: MultiVideo { max_slots },
        device_handoff: handoff,
        transfer_relay: true,
        transfer_relay_max: archive_max,
    }))
}

#[derive(Deserialize)]
struct ServerBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    welcome: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    default_room_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable")]
    afk_room_id: Option<Option<String>>,
    #[serde(default)]
    afk_timeout_secs: Option<i32>,
    #[serde(default)]
    image_max_bytes: Option<i64>,
    #[serde(default)]
    file_max_bytes: Option<i64>,
    #[serde(default)]
    allow_archives: Option<bool>,
    #[serde(default)]
    e2ee_text: Option<String>,
    #[serde(default)]
    e2ee_group_devices_max: Option<i32>,
    #[serde(default)]
    e2ee_commit_batch_secs: Option<i32>,
    #[serde(default)]
    e2ee_audience_groups: Option<bool>,
}

async fn server(
    State(pool): State<PgPool>,
    headers: HeaderMap,
) -> Result<Json<db::ServerSettings>, ApiError> {
    let caller = caller(&pool, &headers).await?;
    db::get_server(&pool, &caller).await.map(Json).map_err(lift)
}

async fn edit_server(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(body): Json<ServerBody>,
) -> Result<Json<db::ServerSettings>, ApiError> {
    let caller = caller(&pool, &headers).await?;
    let patch = ServerPatch {
        name: body.name,
        description: body.description,
        welcome: body.welcome,
        default_room_id: body.default_room_id,
        afk_room_id: body.afk_room_id,
        afk_timeout_secs: body.afk_timeout_secs,
        image_max_bytes: body.image_max_bytes,
        file_max_bytes: body.file_max_bytes,
        allow_archives: body.allow_archives,
        e2ee_text: body.e2ee_text,
        e2ee_group_devices_max: body.e2ee_group_devices_max,
        e2ee_commit_batch_secs: body.e2ee_commit_batch_secs,
        e2ee_audience_groups: body.e2ee_audience_groups,
    };
    let settings = db::update_server(&pool, &caller, &patch)
        .await
        .map_err(lift)?;
    tracing::info!(user_id = %caller.user_id, "server settings changed");
    Ok(Json(settings))
}

async fn icon(State(pool): State<PgPool>, headers: HeaderMap) -> Result<Response, ApiError> {
    let caller = caller(&pool, &headers).await?;
    let Some(icon) = db::get_icon(&pool, &caller).await.map_err(lift)? else {
        return Err(ApiError::NotFound);
    };
    let etag = format!("\"{}\"", icon.sha);
    let etag = HeaderValue::from_str(&etag).map_err(|_| ApiError::Unavailable)?;
    let fresh = headers
        .get(header::IF_NONE_MATCH)
        .is_some_and(|seen| seen == etag);
    if fresh {
        return Ok((StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response());
    }
    let content_type =
        HeaderValue::from_str(&icon.content_type).map_err(|_| ApiError::Unavailable)?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, content_type), (header::ETAG, etag)],
        icon.bytes,
    )
        .into_response())
}

#[derive(Serialize)]
struct IconBody {
    icon: Option<String>,
}

/// The body is the image itself: PNG, JPEG, or WebP, at most 256 KiB.
async fn put_icon(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<IconBody>, ApiError> {
    let caller = caller(&pool, &headers).await?;
    let bytes = body.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::TooLarge
        } else {
            ApiError::Invalid
        }
    })?;
    if bytes.len() > db::ICON_MAX {
        return Err(ApiError::TooLarge);
    }
    db::ensure_manage_server(&pool, &caller)
        .await
        .map_err(lift)?;
    let stored = db::prepare_icon(&bytes).await.map_err(icon_failure)?;
    let sha = db::set_icon(&pool, &caller, &stored.bytes, &stored.mime)
        .await
        .map_err(lift)?;
    tracing::info!(user_id = %caller.user_id, bytes = stored.bytes.len(), "server icon set");
    Ok(Json(IconBody { icon: Some(sha) }))
}

async fn delete_icon(
    State(pool): State<PgPool>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let caller = caller(&pool, &headers).await?;
    db::delete_icon(&pool, &caller).await.map_err(lift)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct RoleBody {
    name: String,
    #[serde(default)]
    color: Option<String>,
    #[serde(default)]
    permissions: Option<u64>,
    #[serde(default)]
    hoist: Option<bool>,
    #[serde(default)]
    mentionable: Option<bool>,
}

#[derive(Deserialize)]
struct RolePatchBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    color: Option<Option<String>>,
    #[serde(default)]
    permissions: Option<u64>,
    #[serde(default)]
    hoist: Option<bool>,
    #[serde(default)]
    mentionable: Option<bool>,
}

#[derive(Deserialize)]
struct OrderBody {
    ids: Vec<String>,
}

async fn roles(
    State(pool): State<PgPool>,
    headers: HeaderMap,
) -> Result<Json<Vec<db::Role>>, ApiError> {
    let caller = caller(&pool, &headers).await?;
    db::list_roles(&pool, &caller).await.map(Json).map_err(lift)
}

async fn add_role(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(body): Json<RoleBody>,
) -> Result<(StatusCode, Json<db::Role>), ApiError> {
    let caller = caller(&pool, &headers).await?;
    let input = NewRole {
        name: body.name,
        color: body.color,
        permissions: body.permissions.map(bits),
        hoist: body.hoist,
        mentionable: body.mentionable,
    };
    let role = db::create_role(&pool, &caller, &input)
        .await
        .map_err(lift)?;
    tracing::info!(user_id = %caller.user_id, role = %role.id, "role created");
    Ok((StatusCode::CREATED, Json(role)))
}

async fn edit_role(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<RolePatchBody>,
) -> Result<Json<db::Role>, ApiError> {
    let caller = caller(&pool, &headers).await?;
    let patch = RolePatch {
        name: body.name,
        color: body.color,
        permissions: body.permissions.map(bits),
        hoist: body.hoist,
        mentionable: body.mentionable,
    };
    let role = db::update_role(&pool, &caller, &id, &patch)
        .await
        .map_err(lift)?;
    tracing::info!(user_id = %caller.user_id, role = %id, "role changed");
    Ok(Json(role))
}

async fn remove_role(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let caller = caller(&pool, &headers).await?;
    db::delete_role(&pool, &caller, &id).await.map_err(lift)?;
    tracing::info!(user_id = %caller.user_id, role = %id, "role deleted");
    Ok(StatusCode::NO_CONTENT)
}

async fn order_roles(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(body): Json<OrderBody>,
) -> Result<Json<Vec<db::Role>>, ApiError> {
    let caller = caller(&pool, &headers).await?;
    let roles = db::order_roles(&pool, &caller, &body.ids)
        .await
        .map_err(lift)?;
    tracing::info!(user_id = %caller.user_id, "roles reordered");
    Ok(Json(roles))
}

#[derive(Deserialize)]
struct BanBody {
    user_id: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
}

async fn bans(
    State(pool): State<PgPool>,
    headers: HeaderMap,
) -> Result<Json<Vec<db::Ban>>, ApiError> {
    let caller = caller(&pool, &headers).await?;
    db::list_bans(&pool, &caller).await.map(Json).map_err(lift)
}

async fn add_ban(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(body): Json<BanBody>,
) -> Result<(StatusCode, Json<db::Ban>), ApiError> {
    let caller = caller(&pool, &headers).await?;
    let ban = db::ban(
        &pool,
        &caller,
        &body.user_id,
        body.reason.as_deref(),
        body.expires_at.as_deref(),
    )
    .await
    .map_err(lift)?;
    tracing::info!(user_id = %caller.user_id, banned = %ban.user_id, "member banned");
    Ok((StatusCode::CREATED, Json(ban)))
}

async fn remove_ban(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let caller = caller(&pool, &headers).await?;
    db::unban(&pool, &caller, &user_id).await.map_err(lift)?;
    tracing::info!(user_id = %caller.user_id, unbanned = %user_id, "ban lifted");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

async fn categories(
    State(pool): State<PgPool>,
    headers: HeaderMap,
) -> Result<Json<Vec<db::Category>>, ApiError> {
    let caller = caller(&pool, &headers).await?;
    db::list_categories(&pool, &caller)
        .await
        .map(Json)
        .map_err(lift)
}

async fn add_category(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(body): Json<NameBody>,
) -> Result<(StatusCode, Json<db::Category>), ApiError> {
    let caller = caller(&pool, &headers).await?;
    let category = db::create_category(&pool, &caller, &body.name)
        .await
        .map_err(lift)?;
    Ok((StatusCode::CREATED, Json(category)))
}

async fn rename_category(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<NameBody>,
) -> Result<Json<db::Category>, ApiError> {
    let caller = caller(&pool, &headers).await?;
    db::rename_category(&pool, &caller, &id, &body.name)
        .await
        .map(Json)
        .map_err(lift)
}

async fn remove_category(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let caller = caller(&pool, &headers).await?;
    db::delete_category(&pool, &caller, &id)
        .await
        .map_err(lift)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct LayoutBody {
    categories: Vec<BucketBody>,
}

#[derive(Deserialize)]
struct LayoutItemBody {
    kind: String,
    id: String,
}

#[derive(Deserialize)]
struct BucketBody {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    room_ids: Option<Vec<String>>,
    #[serde(default)]
    items: Option<Vec<LayoutItemBody>>,
}

fn parse_buckets(body: LayoutBody) -> Result<Vec<LayoutBucket>, ApiError> {
    body.categories
        .into_iter()
        .map(|bucket| {
            let items = match (bucket.room_ids, bucket.items) {
                (Some(_), Some(_)) => return Err(ApiError::Invalid),
                (Some(room_ids), None) => room_ids
                    .into_iter()
                    .map(|id| LayoutItem {
                        kind: LayoutKind::Room,
                        id,
                    })
                    .collect(),
                (None, Some(items)) => items
                    .into_iter()
                    .map(|item| {
                        let kind = match item.kind.as_str() {
                            "channel" => LayoutKind::Channel,
                            "room" => LayoutKind::Room,
                            _ => return Err(ApiError::Invalid),
                        };
                        Ok(LayoutItem { kind, id: item.id })
                    })
                    .collect::<Result<Vec<_>, ApiError>>()?,
                (None, None) => Vec::new(),
            };
            Ok(LayoutBucket {
                category_id: bucket.id,
                items,
            })
        })
        .collect()
}

async fn layout(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(body): Json<LayoutBody>,
) -> Result<Json<Value>, ApiError> {
    let caller = caller(&pool, &headers).await?;
    let buckets = parse_buckets(body)?;
    let layout = db::set_layout(&pool, &caller, &buckets)
        .await
        .map_err(lift)?;
    tracing::info!(user_id = %caller.user_id, "layout changed");
    serde_json::to_value(layout)
        .map(Json)
        .map_err(|_| ApiError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::{parse_buckets, LayoutBody};
    use db::{LayoutItem, LayoutKind};

    #[test]
    fn layout_body_accepts_room_ids_or_mixed_items_and_rejects_both() {
        let legacy: LayoutBody =
            serde_json::from_str(r#"{"categories":[{"id":null,"room_ids":["r1","r2"]}]}"#)
                .expect("legacy");
        let buckets = parse_buckets(legacy).ok().expect("parse legacy");
        assert_eq!(buckets.len(), 1);
        assert_eq!(
            buckets[0].items,
            vec![
                LayoutItem {
                    kind: LayoutKind::Room,
                    id: "r1".into()
                },
                LayoutItem {
                    kind: LayoutKind::Room,
                    id: "r2".into()
                },
            ]
        );

        let mixed: LayoutBody = serde_json::from_str(
            r#"{"categories":[{"id":"c1","items":[{"kind":"channel","id":"ch1"},{"kind":"room","id":"r1"}]}]}"#,
        )
        .expect("mixed");
        let buckets = parse_buckets(mixed).ok().expect("parse mixed");
        assert_eq!(
            buckets[0].items,
            vec![
                LayoutItem {
                    kind: LayoutKind::Channel,
                    id: "ch1".into()
                },
                LayoutItem {
                    kind: LayoutKind::Room,
                    id: "r1".into()
                },
            ]
        );

        let both: LayoutBody = serde_json::from_str(
            r#"{"categories":[{"id":null,"room_ids":["r1"],"items":[{"kind":"room","id":"r1"}]}]}"#,
        )
        .expect("both");
        assert!(parse_buckets(both).is_err());

        let bad_kind: LayoutBody = serde_json::from_str(
            r#"{"categories":[{"id":null,"items":[{"kind":"voice","id":"r1"}]}]}"#,
        )
        .expect("bad kind");
        assert!(parse_buckets(bad_kind).is_err());
    }
}
