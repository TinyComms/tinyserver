//! Text channels, direct messages, and the files attached to them.
//!
//! Upload bytes stay on this request. Live frames carry ids, never the file.

use std::sync::Arc;

use axum::body::to_bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use db::{
    block_user, clear_custom_reaction, clear_reaction, create_channel, delete_channel,
    delete_message, edit_message, follow_thread, list_blocks, list_channels, list_directs,
    list_followed_threads, list_messages_filtered, list_pins, list_thread_messages, mark_read,
    mark_thread_read, open_attachment, open_direct, pin_message, post_message, save_attachment,
    save_sealed_attachment, search_messages, set_channel_override, toggle_custom_reaction,
    toggle_reaction, unblock_user, unfollow_thread, unpin_message, update_channel,
    upgrade_conversation, Caller, EmojiSpan, MentionInput, MessageEdit, MessageError,
    NewAttachment, NewMessage, PgPool, PreviewInput, ScanEngine, SearchQuery,
};
use serde::Deserialize;
use serde_json::Value;

use crate::community::{caller, ApiError};
use crate::media_sign;

/// Room for the multipart headers and fields around a file.
const UPLOAD_SLACK: usize = 1024 * 1024;

/// A file plus its multipart headers. A little over the largest cap an admin may set.
const UPLOAD_BODY: usize = db::UPLOAD_MAX as usize + UPLOAD_SLACK;

/// A message post: the largest ciphertext as base64, and the fields around it.
const MESSAGE_BODY: usize = 48 * 1024;

pub fn routes() -> Router<PgPool> {
    let media = Router::new()
        .route("/v1/media", axum::routing::post(upload))
        .layer(DefaultBodyLimit::max(UPLOAD_BODY));
    Router::new()
        .route("/v1/channels", get(channels).post(add_channel))
        .route(
            "/v1/channels/{id}",
            axum::routing::patch(rename_channel).delete(remove_channel),
        )
        .route(
            "/v1/channels/{id}/overrides/{role_id}",
            axum::routing::put(put_override).delete(remove_override),
        )
        .route("/v1/directs", get(directs).post(add_direct))
        .route("/v1/blocks", get(blocks))
        .route(
            "/v1/blocks/{user_id}",
            axum::routing::put(put_block).delete(delete_block),
        )
        .route(
            "/v1/conversations/{id}/messages",
            // A ciphertext post is up to 20 KiB, 27 KiB as base64.
            get(messages)
                .post(add_message)
                .layer(DefaultBodyLimit::max(MESSAGE_BODY)),
        )
        .route(
            "/v1/messages/{id}",
            axum::routing::patch(edit).delete(remove_message),
        )
        .route(
            "/v1/messages/{id}/reactions",
            axum::routing::put(react).delete(unreact),
        )
        .route(
            "/v1/messages/{id}/pin",
            axum::routing::put(pin).delete(unpin),
        )
        .route("/v1/messages/{id}/thread", get(thread_messages))
        .route(
            "/v1/messages/{id}/thread/read",
            axum::routing::post(read_thread),
        )
        .route(
            "/v1/messages/{id}/thread/follow",
            axum::routing::put(follow_thread_route).delete(unfollow_thread_route),
        )
        .route("/v1/threads", get(followed_threads))
        .route("/v1/conversations/{id}/pins", get(pins))
        .route("/v1/conversations/{id}/read", axum::routing::post(read))
        .route("/v1/search", get(search))
        .route(
            "/v1/conversations/{id}/e2ee",
            axum::routing::post(upgrade_e2ee),
        )
        .route("/v1/media/{id}", get(download))
        .merge(media)
}

#[derive(Deserialize)]
struct ChannelBody {
    name: String,
    category_id: Option<String>,
    topic: Option<String>,
    position: Option<i32>,
    /// End-to-end encrypted, fixed for the life of the channel. Absent is plaintext.
    e2ee: Option<bool>,
}

#[derive(Deserialize)]
struct DirectBody {
    user_id: String,
    /// The encrypted direct with this person rather than the plaintext one.
    e2ee: Option<bool>,
}

#[derive(Deserialize)]
struct PageQuery {
    before: Option<String>,
    limit: Option<i32>,
    threads: Option<String>,
}

#[derive(Deserialize)]
struct SearchParams {
    q: Option<String>,
    conversation_id: Option<String>,
    author_id: Option<String>,
    before: Option<String>,
    limit: Option<i32>,
}

#[derive(Deserialize)]
struct MentionBody {
    kind: String,
    id: Option<String>,
    start: i32,
    end: i32,
}

impl From<MentionBody> for MentionInput {
    fn from(m: MentionBody) -> Self {
        Self {
            kind: m.kind,
            id: m.id,
            start: m.start,
            end: m.end,
        }
    }
}

#[derive(Deserialize)]
struct PreviewBody {
    url: String,
    site: Option<String>,
    title: Option<String>,
    description: Option<String>,
    image_attachment_id: Option<String>,
}

impl From<PreviewBody> for PreviewInput {
    fn from(p: PreviewBody) -> Self {
        Self {
            url: p.url,
            site: p.site,
            title: p.title,
            description: p.description,
            image_attachment_id: p.image_attachment_id,
        }
    }
}

#[derive(Deserialize)]
struct PostBody {
    generation: Option<u64>,
    body: Option<String>,
    reply_to: Option<String>,
    thread_id: Option<String>,
    client_id: Option<String>,
    attachment_ids: Option<Vec<String>>,
    mentions: Option<Vec<MentionBody>>,
    previews: Option<Vec<PreviewBody>>,
    emoji: Option<Vec<EmojiSpan>>,
    sticker_id: Option<String>,
    // An encrypted conversation takes these and no body. See docs/e2ee-text.md.
    ciphertext: Option<String>,
    epoch: Option<u64>,
    device_id: Option<String>,
    kind: Option<String>,
    target_id: Option<String>,
}

#[derive(Deserialize)]
struct EditBody {
    body: Option<String>,
    mentions: Option<Vec<MentionBody>>,
    previews: Option<Vec<PreviewBody>>,
}

#[derive(Deserialize)]
struct EmojiBody {
    emoji: Option<String>,
    emoji_id: Option<String>,
}

#[derive(Deserialize)]
struct ReadBody {
    message_id: String,
}

#[derive(Deserialize)]
struct OverrideBody {
    allow: Option<i64>,
    deny: Option<i64>,
}

#[derive(Deserialize, Default)]
struct MediaQuery {
    ex: Option<String>,
    #[serde(rename = "is")]
    issued: Option<String>,
    hm: Option<String>,
}

#[derive(serde::Serialize)]
struct ErrorBody {
    error: &'static str,
}

pub(crate) enum Error {
    Unauthorized,
    Forbidden,
    Banned,
    Hierarchy,
    NotFound,
    Invalid,
    TooLarge,
    UnsupportedMedia,
    Scanning,
    Blocked,
    Unavailable,
    ServiceUnavailable,
    E2eeRequired,
    NotE2ee,
    StaleEpoch,
    ProposalsChanged,
    NoGroup,
    GroupExists,
    NotInGroup,
    DeviceExists,
    CrossSignatureRequired,
    TooManyKeys,
    SlowDown,
    E2eeOff,
    BadDevice,
    TooManyDevices,
    BadE2ee,
    GroupTooLarge,
    IdTaken,
    RootExists,
    E2eeTwin,
    ArchiveExists,
    GenerationChanged,
    RepairUnavailable,
    PinLimit,
    BlockLimit,
    EmojiLimit,
    NameTaken,
    HandoffDisabled,
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            Self::Banned => (StatusCode::FORBIDDEN, "banned"),
            Self::Hierarchy => (StatusCode::FORBIDDEN, "hierarchy"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Self::Invalid => (StatusCode::BAD_REQUEST, "invalid"),
            Self::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
            Self::UnsupportedMedia => (StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media"),
            Self::Scanning => (StatusCode::LOCKED, "scanning"),
            Self::Blocked => (StatusCode::FORBIDDEN, "blocked"),
            Self::Unavailable => (StatusCode::INTERNAL_SERVER_ERROR, "unavailable"),
            Self::ServiceUnavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            Self::E2eeRequired => (StatusCode::BAD_REQUEST, "e2ee_required"),
            Self::NotE2ee => (StatusCode::BAD_REQUEST, "not_e2ee"),
            Self::StaleEpoch => (StatusCode::CONFLICT, "stale_epoch"),
            Self::ProposalsChanged => (StatusCode::CONFLICT, "proposals_changed"),
            Self::NoGroup => (StatusCode::CONFLICT, "no_group"),
            Self::GroupExists => (StatusCode::CONFLICT, "group_exists"),
            Self::NotInGroup => (StatusCode::FORBIDDEN, "not_in_group"),
            Self::DeviceExists => (StatusCode::CONFLICT, "device_exists"),
            Self::CrossSignatureRequired => (StatusCode::BAD_REQUEST, "cross_signature_required"),
            Self::TooManyKeys => (StatusCode::BAD_REQUEST, "too_many_keys"),
            Self::SlowDown => (StatusCode::TOO_MANY_REQUESTS, "slow_down"),
            Self::E2eeOff => (StatusCode::BAD_REQUEST, "e2ee_off"),
            Self::BadDevice => (StatusCode::BAD_REQUEST, "bad_device"),
            Self::TooManyDevices => (StatusCode::BAD_REQUEST, "too_many_devices"),
            Self::BadE2ee => (StatusCode::BAD_REQUEST, "bad_e2ee"),
            Self::GroupTooLarge => (StatusCode::BAD_REQUEST, "e2ee_group_too_large"),
            Self::IdTaken => (StatusCode::CONFLICT, "id_taken"),
            Self::RootExists => (StatusCode::CONFLICT, "root_exists"),
            Self::E2eeTwin => (StatusCode::CONFLICT, "e2ee_twin"),
            Self::ArchiveExists => (StatusCode::CONFLICT, "archive_exists"),
            Self::GenerationChanged => (StatusCode::CONFLICT, "generation_changed"),
            Self::RepairUnavailable => (StatusCode::CONFLICT, "repair_unavailable"),
            Self::PinLimit => (StatusCode::CONFLICT, "pin_limit"),
            Self::BlockLimit => (StatusCode::CONFLICT, "block_limit"),
            Self::EmojiLimit => (StatusCode::CONFLICT, "emoji_limit"),
            Self::HandoffDisabled => (StatusCode::FORBIDDEN, "handoff_disabled"),
            Self::NameTaken => (StatusCode::CONFLICT, "name_taken"),
        };
        (status, Json(ErrorBody { error })).into_response()
    }
}

pub(crate) fn message_reason(error: &Error) -> &'static str {
    match error {
        Error::Unauthorized => "unauthorized",
        Error::Forbidden => "forbidden",
        Error::Banned => "banned",
        Error::Hierarchy => "hierarchy",
        Error::NotFound => "not_found",
        Error::Invalid => "invalid",
        Error::TooLarge => "too_large",
        Error::UnsupportedMedia => "unsupported_media",
        Error::Scanning => "scanning",
        Error::Blocked => "blocked",
        Error::Unavailable | Error::ServiceUnavailable => "unavailable",
        Error::E2eeRequired => "e2ee_required",
        Error::NotE2ee => "not_e2ee",
        Error::StaleEpoch => "stale_epoch",
        Error::ProposalsChanged => "proposals_changed",
        Error::NoGroup => "no_group",
        Error::GroupExists => "group_exists",
        Error::NotInGroup => "not_in_group",
        Error::DeviceExists => "device_exists",
        Error::CrossSignatureRequired => "cross_signature_required",
        Error::TooManyKeys => "too_many_keys",
        Error::SlowDown => "slow_down",
        Error::E2eeOff => "e2ee_off",
        Error::BadDevice => "bad_device",
        Error::TooManyDevices => "too_many_devices",
        Error::BadE2ee => "bad_e2ee",
        Error::GroupTooLarge => "e2ee_group_too_large",
        Error::IdTaken => "id_taken",
        Error::RootExists => "root_exists",
        Error::E2eeTwin => "e2ee_twin",
        Error::ArchiveExists => "archive_exists",
        Error::GenerationChanged => "generation_changed",
        Error::RepairUnavailable => "repair_unavailable",
        Error::PinLimit => "pin_limit",
        Error::BlockLimit => "block_limit",
        Error::EmojiLimit => "emoji_limit",
        Error::NameTaken => "name_taken",
        Error::HandoffDisabled => "handoff_disabled",
    }
}

fn message_failed(user_id: &str, room_id: &str, error: &Error) {
    let reason = message_reason(error);
    tracing::warn!(user_id, room_id, reason, "message failed");
}

fn upload_failed(user_id: &str, error: &Error, bytes: usize) {
    let reason = message_reason(error);
    tracing::warn!(user_id, reason, bytes, "upload failed");
}

pub(crate) fn lift(error: MessageError) -> Error {
    match error {
        MessageError::Forbidden => Error::Forbidden,
        MessageError::Banned => Error::Banned,
        MessageError::Hierarchy => Error::Hierarchy,
        MessageError::NotFound => Error::NotFound,
        MessageError::Invalid => Error::Invalid,
        MessageError::TooLarge => Error::TooLarge,
        MessageError::UnsupportedMedia => Error::UnsupportedMedia,
        MessageError::Scanning => Error::Scanning,
        MessageError::Blocked => Error::Blocked,
        MessageError::Unavailable => Error::ServiceUnavailable,
        MessageError::E2eeRequired => Error::E2eeRequired,
        MessageError::NotE2ee => Error::NotE2ee,
        MessageError::StaleEpoch => Error::StaleEpoch,
        MessageError::ProposalsChanged => Error::ProposalsChanged,
        MessageError::NoGroup => Error::NoGroup,
        MessageError::GroupExists => Error::GroupExists,
        MessageError::NotInGroup => Error::NotInGroup,
        MessageError::DeviceExists => Error::DeviceExists,
        MessageError::CrossSignatureRequired => Error::CrossSignatureRequired,
        MessageError::TooManyKeys => Error::TooManyKeys,
        MessageError::SlowDown => Error::SlowDown,
        MessageError::E2eeOff => Error::E2eeOff,
        MessageError::BadDevice => Error::BadDevice,
        MessageError::TooManyDevices => Error::TooManyDevices,
        MessageError::BadE2ee => Error::BadE2ee,
        MessageError::GroupTooLarge => Error::GroupTooLarge,
        MessageError::IdTaken => Error::IdTaken,
        MessageError::RootExists => Error::RootExists,
        MessageError::E2eeTwin => Error::E2eeTwin,
        MessageError::ArchiveExists => Error::ArchiveExists,
        MessageError::GenerationChanged => Error::GenerationChanged,
        MessageError::RepairUnavailable => Error::RepairUnavailable,
        MessageError::PinLimit => Error::PinLimit,
        MessageError::BlockLimit => Error::BlockLimit,
        MessageError::EmojiLimit => Error::EmojiLimit,
        MessageError::NameTaken => Error::NameTaken,
        MessageError::HandoffDisabled => Error::HandoffDisabled,
        MessageError::Store(error) => {
            tracing::warn!(%error, "attachment store failed");
            Error::Unavailable
        }
        MessageError::Database(error) => {
            tracing::warn!(%error, "message query failed");
            Error::Unavailable
        }
    }
}

fn from_api(error: ApiError) -> Error {
    match error {
        ApiError::Unauthorized => Error::Unauthorized,
        ApiError::Forbidden => Error::Forbidden,
        ApiError::Hierarchy => Error::Hierarchy,
        ApiError::Banned => Error::Banned,
        ApiError::NotFound => Error::NotFound,
        ApiError::Invalid | ApiError::DefaultRole => Error::Invalid,
        ApiError::TooLarge => Error::TooLarge,
        ApiError::UnsupportedMedia => Error::UnsupportedMedia,
        ApiError::Unavailable => Error::Unavailable,
        ApiError::LastOwner | ApiError::AlreadyMember | ApiError::IdempotencyConflict => {
            Error::Unavailable
        }
    }
}

pub(crate) async fn member(pool: &PgPool, headers: &HeaderMap) -> Result<Caller, Error> {
    caller(pool, headers).await.map_err(from_api)
}

pub(crate) fn signed(mut value: Value) -> Json<Value> {
    media_sign::overlay(&mut value);
    Json(value)
}

async fn channels(State(pool): State<PgPool>, headers: HeaderMap) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    list_channels(&pool, &caller)
        .await
        .map(signed)
        .map_err(lift)
}

async fn add_channel(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(body): Json<ChannelBody>,
) -> Result<(StatusCode, Json<Value>), Error> {
    let caller = member(&pool, &headers).await?;
    let channel = create_channel(
        &pool,
        &caller,
        &body.name,
        body.category_id.as_deref(),
        body.topic.as_deref(),
        body.position,
        body.e2ee.unwrap_or(false),
    )
    .await
    .map_err(lift)?;
    Ok((StatusCode::CREATED, signed(channel)))
}

async fn rename_channel(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(patch): Json<Value>,
) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    update_channel(&pool, &caller, &id, &patch)
        .await
        .map(signed)
        .map_err(lift)
}

async fn remove_channel(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, Error> {
    let caller = member(&pool, &headers).await?;
    delete_channel(&pool, &caller, &id).await.map_err(lift)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_override(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path((channel_id, role_id)): Path<(String, String)>,
    Json(body): Json<OverrideBody>,
) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    set_channel_override(&pool, &caller, &channel_id, &role_id, body.allow, body.deny)
        .await
        .map(Json)
        .map_err(lift)
}

async fn remove_override(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path((channel_id, role_id)): Path<(String, String)>,
) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    set_channel_override(&pool, &caller, &channel_id, &role_id, None, None)
        .await
        .map(Json)
        .map_err(lift)
}

async fn directs(State(pool): State<PgPool>, headers: HeaderMap) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    list_directs(&pool, &caller).await.map(signed).map_err(lift)
}

async fn blocks(State(pool): State<PgPool>, headers: HeaderMap) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    list_blocks(&pool, &caller).await.map(Json).map_err(lift)
}

async fn put_block(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<StatusCode, Error> {
    let caller = member(&pool, &headers).await?;
    block_user(&pool, &caller, &user_id).await.map_err(lift)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_block(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<StatusCode, Error> {
    let caller = member(&pool, &headers).await?;
    unblock_user(&pool, &caller, &user_id).await.map_err(lift)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn add_direct(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(body): Json<DirectBody>,
) -> Result<(StatusCode, Json<Value>), Error> {
    let caller = member(&pool, &headers).await?;
    let (direct, created) = open_direct(&pool, &caller, &body.user_id, body.e2ee.unwrap_or(false))
        .await
        .map_err(lift)?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, signed(direct)))
}

async fn messages(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(page): Query<PageQuery>,
) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    let threads_only = matches!(page.threads.as_deref(), Some("1" | "true"));
    list_messages_filtered(
        &pool,
        &caller,
        &id,
        page.before.as_deref(),
        page.limit.unwrap_or(50),
        threads_only,
    )
    .await
    .map(signed)
    .map_err(|error| {
        let error = lift(error);
        message_failed(&caller.user_id, &id, &error);
        error
    })
}

async fn add_message(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<PostBody>,
) -> Result<(StatusCode, Json<Value>), Error> {
    let caller = member(&pool, &headers).await?;
    let attachments = body.attachment_ids.unwrap_or_default();
    // Any of these says the request is ciphertext. There is no mixing it with a body.
    if body.ciphertext.is_some()
        || body.epoch.is_some()
        || body.device_id.is_some()
        || body.kind.is_some()
        || body.target_id.is_some()
    {
        if body
            .thread_id
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty())
        {
            // Encrypted conversations keep thread relations inside the sealed payload.
            return Err(Error::Invalid);
        }
        return crate::e2ee_text::post_ciphertext(
            &pool,
            &caller,
            &id,
            crate::e2ee_text::PostFields {
                generation: body.generation,
                ciphertext: body.ciphertext.as_deref(),
                epoch: body.epoch,
                device_id: body.device_id.as_deref(),
                kind: body.kind.as_deref(),
                target_id: body.target_id.as_deref(),
                client_id: body.client_id.as_deref(),
                reply_to: body.reply_to.as_deref(),
                attachments: &attachments,
                has_body: body.body.is_some()
                    || body.mentions.is_some()
                    || body.previews.is_some()
                    || body.emoji.is_some()
                    || body.sticker_id.is_some(),
            },
        )
        .await
        .inspect_err(|error| {
            message_failed(&caller.user_id, &id, error);
        });
    }
    let mentions: Option<Vec<MentionInput>> = body
        .mentions
        .map(|list| list.into_iter().map(MentionInput::from).collect());
    let previews: Option<Vec<PreviewInput>> = body
        .previews
        .map(|list| list.into_iter().map(PreviewInput::from).collect());
    let emoji = body.emoji.unwrap_or_default();
    let message = post_message(
        &pool,
        &caller,
        &id,
        &NewMessage {
            body: body.body.as_deref().unwrap_or(""),
            reply_to: body.reply_to.as_deref(),
            thread_id: body.thread_id.as_deref(),
            client_id: body.client_id.as_deref(),
            attachments: &attachments,
            mentions: mentions.as_deref(),
            previews: previews.as_deref(),
            emoji: &emoji,
            sticker_id: body.sticker_id.as_deref(),
        },
    )
    .await
    .map_err(|error| {
        let error = lift(error);
        message_failed(&caller.user_id, &id, &error);
        error
    })?;
    Ok((StatusCode::CREATED, signed(message)))
}

async fn edit(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<EditBody>,
) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    let mentions: Option<Vec<MentionInput>> = body
        .mentions
        .map(|list| list.into_iter().map(MentionInput::from).collect());
    let previews: Option<Vec<PreviewInput>> = body
        .previews
        .map(|list| list.into_iter().map(PreviewInput::from).collect());
    edit_message(
        &pool,
        &caller,
        &id,
        &MessageEdit {
            body: body.body.as_deref(),
            mentions: mentions.as_deref(),
            previews: previews.as_deref(),
        },
    )
    .await
    .map(signed)
    .map_err(|error| {
        let error = lift(error);
        message_failed(&caller.user_id, "", &error);
        error
    })
}

async fn remove_message(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, Error> {
    let caller = member(&pool, &headers).await?;
    delete_message(&pool, &caller, &id).await.map_err(lift)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn react(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<EmojiBody>,
) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    let result = match (body.emoji.as_deref(), body.emoji_id.as_deref()) {
        (Some(emoji), None) => toggle_reaction(&pool, &caller, &id, emoji).await,
        (None, Some(emoji_id)) => toggle_custom_reaction(&pool, &caller, &id, emoji_id).await,
        _ => return Err(Error::Invalid),
    };
    result.map(Json).map_err(|error| {
        let error = lift(error);
        message_failed(&caller.user_id, "", &error);
        error
    })
}

async fn unreact(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<EmojiBody>,
) -> Result<StatusCode, Error> {
    let caller = member(&pool, &headers).await?;
    let result = match (body.emoji.as_deref(), body.emoji_id.as_deref()) {
        (Some(emoji), None) => clear_reaction(&pool, &caller, &id, emoji).await,
        (None, Some(emoji_id)) => clear_custom_reaction(&pool, &caller, &id, emoji_id).await,
        _ => return Err(Error::Invalid),
    };
    result.map_err(|error| {
        let error = lift(error);
        message_failed(&caller.user_id, "", &error);
        error
    })?;
    Ok(StatusCode::NO_CONTENT)
}

/// Pins are ids only, so the same routes serve plaintext and encrypted conversations.
async fn pin(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, Error> {
    let caller = member(&pool, &headers).await?;
    pin_message(&pool, &caller, &id).await.map_err(|error| {
        let error = lift(error);
        message_failed(&caller.user_id, "", &error);
        error
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn unpin(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, Error> {
    let caller = member(&pool, &headers).await?;
    unpin_message(&pool, &caller, &id).await.map_err(|error| {
        let error = lift(error);
        message_failed(&caller.user_id, "", &error);
        error
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn pins(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    list_pins(&pool, &caller, &id)
        .await
        .map(signed)
        .map_err(|error| {
            let error = lift(error);
            message_failed(&caller.user_id, &id, &error);
            error
        })
}

async fn thread_messages(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(page): Query<PageQuery>,
) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    list_thread_messages(
        &pool,
        &caller,
        &id,
        page.before.as_deref(),
        page.limit.unwrap_or(50),
    )
    .await
    .map(signed)
    .map_err(|error| {
        let error = lift(error);
        message_failed(&caller.user_id, &id, &error);
        error
    })
}

async fn read_thread(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<ReadBody>,
) -> Result<StatusCode, Error> {
    let caller = member(&pool, &headers).await?;
    mark_thread_read(&pool, &caller, &id, &body.message_id)
        .await
        .map_err(|error| {
            let error = lift(error);
            message_failed(&caller.user_id, &id, &error);
            error
        })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn follow_thread_route(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, Error> {
    let caller = member(&pool, &headers).await?;
    follow_thread(&pool, &caller, &id).await.map_err(|error| {
        let error = lift(error);
        message_failed(&caller.user_id, &id, &error);
        error
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn unfollow_thread_route(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, Error> {
    let caller = member(&pool, &headers).await?;
    unfollow_thread(&pool, &caller, &id)
        .await
        .map_err(|error| {
            let error = lift(error);
            message_failed(&caller.user_id, &id, &error);
            error
        })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn followed_threads(
    State(pool): State<PgPool>,
    headers: HeaderMap,
) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    list_followed_threads(&pool, &caller)
        .await
        .map(signed)
        .map_err(|error| {
            let error = lift(error);
            message_failed(&caller.user_id, "", &error);
            error
        })
}

async fn read(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<ReadBody>,
) -> Result<StatusCode, Error> {
    let caller = member(&pool, &headers).await?;
    mark_read(&pool, &caller, &id, &body.message_id)
        .await
        .map_err(|error| {
            let error = lift(error);
            message_failed(&caller.user_id, "", &error);
            error
        })?;
    Ok(StatusCode::NO_CONTENT)
}

/// Searches plaintext messages the caller may read. Never logs `params.q`.
async fn search(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Query(params): Query<SearchParams>,
) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    let q = params.q.as_deref().unwrap_or("");
    let result = search_messages(
        &pool,
        &caller,
        &SearchQuery {
            q,
            conversation_id: params.conversation_id.as_deref(),
            author_id: params.author_id.as_deref(),
            before: params.before.as_deref(),
            limit: params.limit,
        },
    )
    .await
    .map_err(|error| {
        let error = lift(error);
        let reason = message_reason(&error);
        tracing::warn!(user_id = %caller.user_id, reason, "search failed");
        error
    })?;
    Ok(signed(result))
}

/// One-way: a plaintext conversation becomes end-to-end encrypted. What was already stored stays
/// readable by the server. Already encrypted is the same conversation again.
async fn upgrade_e2ee(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, Error> {
    let caller = member(&pool, &headers).await?;
    upgrade_conversation(&pool, &caller, &id)
        .await
        .map(Json)
        .map_err(|error| {
            let error = lift(error);
            message_failed(&caller.user_id, &id, &error);
            error
        })
}

async fn upload(
    State(pool): State<PgPool>,
    Extension(engine): Extension<Arc<dyn ScanEngine>>,
    headers: HeaderMap,
    request: Request,
) -> Result<(StatusCode, Json<Value>), Error> {
    let caller = member(&pool, &headers).await?;
    let content_type = match headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    {
        Some(content_type) => content_type,
        None => {
            let error = Error::Invalid;
            upload_failed(&caller.user_id, &error, 0);
            return Err(error);
        }
    };
    // The caps this server has set, read before the body is. A body that says it is bigger is
    // refused unread, and one that does not say is read no further than this.
    let limit = upload_body_limit(&pool, &caller).await;
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared.is_some_and(|declared| declared > limit as u64) {
        let error = Error::TooLarge;
        upload_failed(&caller.user_id, &error, limit);
        return Err(error);
    }
    let body = match to_bytes(request.into_body(), limit).await {
        Ok(body) => body,
        Err(_) => {
            let error = Error::TooLarge;
            upload_failed(&caller.user_id, &error, limit);
            return Err(error);
        }
    };
    let bytes = body.len();
    let parsed = parse_upload(content_type, &body).map_err(|error| {
        let error = lift(error);
        upload_failed(&caller.user_id, &error, bytes);
        error
    })?;
    let saved = match parsed {
        Parsed::Plain(upload) => match db::e2ee_text_mode(&pool).await {
            // Under `required` the server takes no plaintext, and a file is plaintext.
            Ok(mode) if mode == "required" => Err(MessageError::E2eeRequired),
            Ok(_) => save_attachment(&pool, &caller, &upload, &engine).await,
            Err(error) => Err(MessageError::Database(error)),
        },
        // Opaque bytes: no type check, no decode, no scan, and so no engine. Only the framing of
        // a sealed blob is checked, so that this is not a free host for any file.
        Parsed::Sealed { bytes, id } => {
            if crate::e2ee_text::sealed_framing_ok(&bytes) {
                save_sealed_attachment(&pool, &caller, &bytes, id.as_deref()).await
            } else {
                Err(MessageError::Invalid)
            }
        }
    }
    .map_err(|error| {
        let error = lift(error);
        upload_failed(&caller.user_id, &error, bytes);
        error
    })?;
    Ok((StatusCode::CREATED, signed(saved)))
}

/// The most `POST /v1/media` reads: the larger of the image and file caps, plus the multipart
/// around it. When the settings cannot be read it is `UPLOAD_BODY`, and the save answers.
async fn upload_body_limit(pool: &PgPool, caller: &Caller) -> usize {
    match db::get_server(pool, caller).await {
        Ok(settings) => {
            let cap = settings
                .image_max_bytes
                .max(settings.file_max_bytes)
                .clamp(0, db::UPLOAD_MAX);
            cap as usize + UPLOAD_SLACK
        }
        Err(_) => UPLOAD_BODY,
    }
}

async fn download(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<MediaQuery>,
) -> Result<Response, Error> {
    let caller = member(&pool, &headers).await?;
    if query.ex.is_some() || query.issued.is_some() || query.hm.is_some() {
        let (Some(ex), Some(issued), Some(hm)) = (
            query.ex.as_deref(),
            query.issued.as_deref(),
            query.hm.as_deref(),
        ) else {
            return Err(Error::Unauthorized);
        };
        let Some(secret) = media_sign::load_secret() else {
            return Err(Error::Unauthorized);
        };
        let Ok(ex) = ex.parse::<i64>() else {
            return Err(Error::Unauthorized);
        };
        let Ok(issued) = issued.parse::<i64>() else {
            return Err(Error::Unauthorized);
        };
        if !media_sign::verify(&secret, &id, ex, issued, hm, media_sign::unix_now()) {
            return Err(Error::Unauthorized);
        }
    }
    let file = open_attachment(&pool, &caller, &id).await.map_err(lift)?;
    Ok(file_response(file.name, file.mime, file.file, file.len))
}

/// A `200` whose body is the file, read from disk in pieces as it is sent: no buffer holds the
/// whole attachment. `Content-Length` is said here, because the pieces do not know it; without
/// it the client would be told to read until the server closes, which is not what it gets today.
fn file_response(name: String, mime: String, file: tokio::fs::File, len: u64) -> Response {
    let inline = matches!(
        mime.as_str(),
        "image/png" | "image/jpeg" | "image/webp" | "image/gif"
    );
    let mime = HeaderValue::from_str(&mime)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    let fallback = if inline { "inline" } else { "attachment" };
    let disposition = HeaderValue::from_str(&content_disposition(&name, inline))
        .unwrap_or_else(|_| HeaderValue::from_static(fallback));
    let mut response = (StatusCode::OK, crate::e2ee_link::pieces(file, len)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, mime);
    headers.insert(header::CONTENT_DISPOSITION, disposition);
    if let Ok(value) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    response
}

fn content_disposition(name: &str, inline: bool) -> String {
    let ascii: String = name
        .chars()
        .map(|c| {
            if c.is_ascii() && c != '"' && c != '\\' && !c.is_control() {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut encoded = String::new();
    for byte in name.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-') {
            encoded.push(char::from(*byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    let kind = if inline { "inline" } else { "attachment" };
    format!("{kind}; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
}

/// What a multipart upload is: a file to check and scan, or sealed bytes to store as they are,
/// with the id the client chose for them if it chose one.
enum Parsed {
    Plain(NewAttachment),
    Sealed { bytes: Vec<u8>, id: Option<String> },
}

/// The most parts a multipart form of this server has.
const MAX_PARTS: usize = 8;

fn parse_upload(content_type: &str, body: &[u8]) -> Result<Parsed, MessageError> {
    let boundary = boundary(content_type).ok_or(MessageError::Invalid)?;
    let parts = split_parts(body, &boundary).ok_or(MessageError::Invalid)?;
    if parts.is_empty() || parts.len() > MAX_PARTS {
        return Err(MessageError::Invalid);
    }
    let mut file: Option<NewAttachment> = None;
    let mut sealed = false;
    let mut chosen_id = None;
    let mut width = None;
    let mut height = None;
    let mut duration = None;
    for part in parts {
        let parsed = parse_part(part).ok_or(MessageError::Invalid)?;
        match parsed.name.as_str() {
            "file" => {
                // The name is read after the loop: a sealed upload has none worth reading.
                if file.is_some() {
                    return Err(MessageError::Invalid);
                }
                file = Some(NewAttachment {
                    name: parsed.filename.unwrap_or_default(),
                    mime: parsed
                        .mime
                        .unwrap_or_else(|| "application/octet-stream".to_string()),
                    bytes: parsed.body,
                    width: None,
                    height: None,
                    duration: None,
                });
            }
            "sealed" => sealed = field_sealed(&parsed.body)?,
            "id" => {
                let text = std::str::from_utf8(&parsed.body).map_err(|_| MessageError::Invalid)?;
                chosen_id = Some(text.trim().to_ascii_lowercase());
            }
            "width" => width = Some(field_i32(&parsed.body)?),
            "height" => height = Some(field_i32(&parsed.body)?),
            "duration" => duration = Some(field_i32(&parsed.body)?),
            _ => {}
        }
    }
    let mut file = file.ok_or(MessageError::Invalid)?;
    if sealed {
        return Ok(Parsed::Sealed {
            bytes: file.bytes,
            id: chosen_id,
        });
    }
    // Only a sealed upload names its own id.
    if chosen_id.is_some() {
        return Err(MessageError::Invalid);
    }
    if file.name.is_empty() {
        return Err(MessageError::Invalid);
    }
    file.width = width;
    file.height = height;
    file.duration = duration;
    Ok(Parsed::Plain(file))
}

/// `sealed=1` is sealed; `0` is not; anything else is not a form this server knows.
fn field_sealed(body: &[u8]) -> Result<bool, MessageError> {
    match std::str::from_utf8(body).map(str::trim) {
        Ok("1") => Ok(true),
        Ok("0") => Ok(false),
        _ => Err(MessageError::Invalid),
    }
}

fn field_i32(body: &[u8]) -> Result<i32, MessageError> {
    let text = std::str::from_utf8(body).map_err(|_| MessageError::Invalid)?;
    let text = text.trim();
    if text.is_empty() {
        return Err(MessageError::Invalid);
    }
    text.parse::<i32>().map_err(|_| MessageError::Invalid)
}

pub(crate) struct Part {
    pub(crate) name: String,
    pub(crate) filename: Option<String>,
    pub(crate) mime: Option<String>,
    pub(crate) body: Vec<u8>,
}

pub(crate) fn parse_multipart_parts(
    content_type: &str,
    body: &[u8],
) -> Result<Vec<Part>, MessageError> {
    let boundary = boundary(content_type).ok_or(MessageError::Invalid)?;
    let parts = split_parts(body, &boundary).ok_or(MessageError::Invalid)?;
    if parts.is_empty() || parts.len() > MAX_PARTS {
        return Err(MessageError::Invalid);
    }
    parts
        .into_iter()
        .map(|part| parse_part(part).ok_or(MessageError::Invalid))
        .collect()
}

fn boundary(content_type: &str) -> Option<String> {
    let (kind, params) = content_type.split_once(';').unwrap_or((content_type, ""));
    if !kind.trim().eq_ignore_ascii_case("multipart/form-data") {
        return None;
    }
    let raw = param(params, "boundary")?;
    if raw.is_empty() || raw.len() > 70 || raw.bytes().any(|byte| byte < 0x20) {
        return None;
    }
    Some(raw)
}

/// The parts between the boundary lines, each with its own headers. `None` when the body is not
/// such a form, or has more than `MAX_PARTS`: the splitting stops at the ninth part, so that a
/// body made of nothing but boundaries is not turned into millions of slices first. Both callers
/// refuse that many anyway.
fn split_parts<'a>(body: &'a [u8], boundary: &str) -> Option<Vec<&'a [u8]>> {
    let open = format!("--{boundary}");
    let next = format!("\r\n--{boundary}");
    let open = open.as_bytes();
    let next = next.as_bytes();
    let start = find_slice(body, open)?;
    if body[..start].iter().any(|byte| !byte.is_ascii_whitespace()) {
        return None;
    }
    let mut cursor = start + open.len();
    if body.get(cursor..cursor + 2) == Some(b"--") {
        return None;
    }
    cursor = skip_line(body, cursor)?;
    let mut parts = Vec::new();
    loop {
        let relative = find_slice(&body[cursor..], next)?;
        if parts.len() == MAX_PARTS {
            return None;
        }
        parts.push(&body[cursor..cursor + relative]);
        cursor += relative + next.len();
        if body.get(cursor..cursor + 2) == Some(b"--") {
            return Some(parts);
        }
        cursor = skip_line(body, cursor)?;
    }
}

fn skip_line(body: &[u8], cursor: usize) -> Option<usize> {
    if body.get(cursor..cursor + 2) == Some(b"\r\n") {
        Some(cursor + 2)
    } else if body.get(cursor) == Some(&b'\n') {
        Some(cursor + 1)
    } else {
        None
    }
}

fn parse_part(part: &[u8]) -> Option<Part> {
    let split = find_slice(part, b"\r\n\r\n")?;
    if split > 8 * 1024 {
        return None;
    }
    let headers = std::str::from_utf8(&part[..split]).ok()?;
    let body = part[split + 4..].to_vec();
    let disposition = header_value(headers, "content-disposition")?;
    let name = param(disposition, "name")?;
    if name.is_empty() {
        return None;
    }
    Some(Part {
        name,
        filename: param(disposition, "filename"),
        mime: header_value(headers, "content-type").map(str::to_string),
        body,
    })
}

fn header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case(name) {
            Some(value.trim())
        } else {
            None
        }
    })
}

fn param(header: &str, name: &str) -> Option<String> {
    for piece in split_semi(header) {
        let piece = piece.trim();
        let Some((key, value)) = piece.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case(name) {
            continue;
        }
        let value = value.trim();
        if let Some(stripped) = value.strip_prefix('"') {
            let end = stripped.find('"').unwrap_or(stripped.len());
            return Some(stripped[..end].to_string());
        }
        return Some(value.to_string());
    }
    None
}

fn split_semi(header: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for c in header.chars() {
        if c == '"' {
            quoted = !quoted;
            current.push(c);
            continue;
        }
        if c == ';' && !quoted {
            parts.push(std::mem::take(&mut current));
            continue;
        }
        current.push(c);
    }
    parts.push(current);
    parts
}

fn find_slice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::{parse_upload, split_parts, Parsed};

    /// `--abc`, then `more` boundary lines that each end an empty part, then the closing one: so
    /// `more` + 1 parts, from five bytes of body each.
    fn boundaries(more: usize) -> Vec<u8> {
        let mut body = b"--abc\r\n".to_vec();
        for _ in 0..more {
            body.extend_from_slice(b"\r\n--abc\r\n");
        }
        body.extend_from_slice(b"\r\n--abc--\r\n");
        body
    }

    /// A form here has at most eight parts. One with a ninth is not split at all: a body made of
    /// nothing but boundaries must not become millions of slices before it is refused.
    #[test]
    fn a_ninth_part_ends_the_splitting() {
        assert!(split_parts(&boundaries(8), "abc").is_none());
    }

    #[test]
    fn eight_parts_are_still_split() {
        assert_eq!(
            split_parts(&boundaries(7), "abc").map(|parts| parts.len()),
            Some(8)
        );
    }

    #[test]
    fn a_multipart_body_keeps_the_file_and_its_size() {
        let body = b"\
--abc\r\n\
Content-Disposition: form-data; name=\"file\"; filename=\"wave.gif\"\r\n\
Content-Type: image/gif\r\n\
\r\n\
GIF89a\r\n\
--abc\r\n\
Content-Disposition: form-data; name=\"width\"\r\n\
\r\n\
12\r\n\
--abc--\r\n";
        let Parsed::Plain(upload) =
            parse_upload("multipart/form-data; boundary=abc", body).expect("parse")
        else {
            panic!("a plain upload");
        };
        assert_eq!(upload.name, "wave.gif");
        assert_eq!(upload.mime, "image/gif");
        assert_eq!(upload.bytes, b"GIF89a");
        assert_eq!(upload.width, Some(12));
        assert_eq!(upload.height, None);
    }
}
