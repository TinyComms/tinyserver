//! Postgres access for tinyserver.
//!
//! Migrations and the owner invite use `DATABASE_URL_MIGRATE` (`app_owner`).
//! The serving process uses `DATABASE_URL` (`app_runtime`) and row level security.

mod account;
mod auth;
mod bootstrap;
mod bot;
mod community;
mod direct_call;
mod e2ee;
mod emoji;
mod error;
mod group_call;
mod groups;
mod link;
mod media;
mod messages;
mod migrate;
mod moderation;
mod operator;
mod outbox;
mod passkey;
mod password;
pub mod perm;
mod reports;
mod roles;
mod scan;
mod server;
mod session;
mod setup;
mod sweep;
mod transfer;

pub use account::{
    close_all_sessions, delete_account, delete_avatar, get_avatar, rename_me, set_avatar,
};
pub use auth::{
    claim_signup, end_provider_sessions, end_provider_sessions_once, invited_pending, issue_code,
    list_identities, pkce_challenge_shaped, pkce_verifier_shaped, redeem_code, release_signup,
    relink_identity, s256, save_pending, sign_in, take_pending, AuthError, GrantReason, Groups,
    Pending, PendingLogin, Profile, ProviderLeg, Relinked, SignedIn, SignupClaim,
};
pub use bootstrap::{bootstrap, owner_exists, owner_invite, Bootstrap};
pub use bot::{authenticate_bot, create_bot, list_bots, revoke_bot, Bot, BotIssued, BotSession};
pub use community::{
    admin_role, create_invite, create_invite_with, create_room, delete_room, list_audit,
    list_invites, list_members, list_rooms, remove_member, rename_room, revoke_invite, room_exists,
    set_member_role, set_member_roles, set_override, set_owner, set_timeout, update_room,
    AuditQuery, AuditRow, Caller, CommunityError, Invite, InviteIssued, InviteOptions, Member,
    NewRoom, Override, Room, RoomPatch, Wrote, DEFAULT_INVITE_SECS,
};
pub use direct_call::{direct_parties, record_direct_call, DirectCallRecord, DirectParties};
pub use e2ee::{
    active_keys, apply_commit, apply_commit_at, clear_server_private, commit_snapshot,
    commit_snapshot_at, community_root, create_group, create_group_at, device_key, e2ee_text_mode,
    generation_chain, group_info, group_info_at, handshake_after, handshake_after_at,
    invite_capability, issue_proposals, issue_proposals_at, key_package_count, list_e2ee_reactions,
    mls_target, mls_target_at, open_self, post_e2ee_message, post_e2ee_message_at,
    post_e2ee_message_checked, post_e2ee_reaction, post_e2ee_reaction_at, put_device,
    put_key_packages, ratchet_tree, ratchet_tree_at, remember_server_public, repair_group,
    revoke_device, self_ttl_secs, server_key_state, set_community_root, set_invite_capability,
    user_devices, CommitSnapshot, HandshakeRow, Issued, IssuedProposal, MlsTarget, NewE2eeMessage,
    ServerKeyRow, Unissued, WelcomeFor,
};
pub use emoji::{
    create_emoji, delete_emoji, get_emoji, list_emoji, rename_emoji, validate_emoji_kind,
    validate_emoji_name, EmojiImage, EmojiSpan, EMOJI_MAX_BYTES, EMOJI_MAX_COUNT,
    STICKER_MAX_BYTES, STICKER_MAX_COUNT, STICKER_MAX_PX,
};
pub use error::DbError;
pub use group_call::{group_call_access, record_group_call, GroupCallMembers, GroupCallRecord};
pub use groups::{
    add_group_member, get_group, leave_group, list_groups, open_group, rename_group,
    validate_group_create_users, validate_group_name, GROUP_CREATE_USERS_MAX,
    GROUP_CREATE_USERS_MIN, GROUP_NAME_MAX,
};
pub use link::{
    abort_link_archive, begin_link_archive, create_link, delete_link, finish_link_archive,
    link_archive, link_archive_max, link_archive_part, link_archive_path, link_messages,
    post_link_message, remove_link_archive, LinkArchive, LinkMessage, LINK_ID_LEN,
    LINK_MESSAGE_MAX,
};
pub use media::{prepare_emoji, prepare_icon};
pub use messages::{
    block_user, clear_custom_reaction, clear_reaction, create_channel, delete_channel,
    delete_message, edit_message, follow_thread, list_blocks, list_channels, list_directs,
    list_followed_threads, list_messages, list_messages_filtered, list_pins, list_thread_messages,
    mark_read, mark_thread_read, open_attachment, open_direct, pin_message, post_message,
    save_attachment, save_sealed_attachment, scan_timeout, search_messages, set_channel_override,
    toggle_custom_reaction, toggle_reaction, typing_recipients, unblock_user, unfollow_thread,
    unpin_message, update_channel, upgrade_conversation, AttachmentFile, MentionInput, MessageEdit,
    MessageError, NewAttachment, NewMessage, PreviewInput, SearchQuery,
};
pub use migrate::migrate;
pub use moderation::{
    ban, call_access, end_share, kick_from_call, list_bans, moderate_call, move_in_call,
    room_permissions, room_present, touch_seen, unban, Ban, CallAccess,
};
pub use operator::{
    clean_notice, held_reports, operator_state, set_legal_hold, set_operator_mode, Mode,
    OperatorError, OperatorState, NOTICE_MAX,
};
pub use outbox::{outbox_after, outbox_bounds, OutboxBounds, OutboxRow, WAKE_CHANNEL};
pub use passkey::{
    attach_passkey, begin_ceremony, begin_continue, claim, claim_hash, claim_link_for_me,
    codes_left, credential_ids_of, display_name_of, find_credential, flag_credential,
    invite_usable, list_mine, mint_claim, new_recovery_codes, peek_claim, peek_pending,
    peek_upgrade, random_id, record_use, recover, recovery_hash, recovery_owner, regenerate_codes,
    remove_mine, rename_mine, retire_identities, roster, server_face, session_is_recent, signup,
    subject_of, take_ceremony, Ceremony, Claim, Face, Found, NewCeremony, NewCredential,
    PasskeyAttach, PasskeyError, PasskeyRow, PendingPeek, Recovery, Retired, RosterRow, Signup,
    UpgradePeek, CEREMONY_SECS, CONTINUE_SECS, PASSKEY_ISSUER, RECOVERY_CODES,
};
pub use password::{
    claim_with_password, find_password, password_rules, recover_with_password,
    signup_with_password, username_of, username_taken, FoundPassword, NewPassword, PasswordClaim,
    PasswordRecovery, PasswordRules, PasswordSignup,
};
pub use reports::{
    file_report, get_report, list_reports, retention_days, retention_days_from, update_report,
    Filed, NewReport, Person, ReportDetail, ReportError, ReportNote, ReportPatch, ReportQuery,
    ReportSummary, CATEGORIES as REPORT_CATEGORIES, EVIDENCE_MAX as REPORT_EVIDENCE_MAX,
    KINDS as REPORT_KINDS, NOTE_MAX as REPORT_NOTE_MAX, RETENTION_DEFAULT_DAYS, RETENTION_MAX_DAYS,
    RETENTION_MIN_DAYS, STATUSES as REPORT_STATUSES,
};
pub use roles::{
    create_role, delete_role, list_roles, order_roles, update_role, NewRole, Role, RolePatch,
};
pub use scan::{FakeEngine, ScanEngine, ScanVerdict};
pub use server::{
    create_category, delete_category, delete_icon, ensure_manage_server, get_icon, get_server,
    list_categories, rename_category, set_icon, set_layout, sniff_image, update_server, Category,
    Icon, Layout, LayoutBucket, LayoutChannel, LayoutItem, LayoutKind, ServerPatch, ServerSettings,
    FILE_MAX_DEFAULT, ICON_MAX, IMAGE_MAX_DEFAULT, UPLOAD_MAX,
};
pub use session::{
    close_session, current_session, identity, open_session, Identity, OpenedSession, SessionError,
};
pub use setup::{
    apply_setup, claim_links_for, posture, setup_members, setup_state, sign_in_standing,
    ActivityVisibility, Applied, Posture, Preset, ProviderProfile, SetupChange, SetupError,
    SetupMember, SetupState, SignInMethods, SignInStanding,
};
pub use sqlx::PgPool;
pub use sweep::{sweep, Swept};
pub use transfer::{
    abort_transfer_blob, begin_transfer_blob, create_device_handoff, create_rendezvous,
    delete_transfer_by_id, delete_transfer_by_token, device_handoff_enabled, finish_transfer_blob,
    handoff_label, handoff_verifier_shaped, post_transfer_message, redeem_device_handoff,
    remove_transfer_blob, sweep_transfers, transfer_blob, transfer_blob_part, transfer_blob_path,
    transfer_messages, transfer_token_hash, HandoffError, HandoffIssued, HandoffReason,
    HandoffRedeemed, Rendezvous, TransferBlob, TransferMessage, HANDOFF_LABEL_MAX,
    HANDOFF_TTL_SECS, TRANSFER_ID_LEN, TRANSFER_MESSAGES_MAX, TRANSFER_MESSAGE_MAX,
    TRANSFER_TTL_SECS,
};

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;

/// Connections in the serving pool unless `TINYSERVER_DB_POOL` says otherwise. One is held by the
/// live dispatcher's `LISTEN`; the rest serve requests.
pub const POOL_DEFAULT: u32 = 16;

pub async fn runtime_pool(url: &str) -> Result<PgPool, DbError> {
    runtime_pool_sized(url, POOL_DEFAULT).await
}

/// A pool of `max` connections, at least two (the dispatcher's `LISTEN` keeps one for good).
pub async fn runtime_pool_sized(url: &str, max: u32) -> Result<PgPool, DbError> {
    PgPoolOptions::new()
        .max_connections(max.max(2))
        .acquire_timeout(Duration::from_secs(3))
        .connect(url)
        .await
        .map_err(DbError::from)
}

pub async fn owner_pool(url: &str) -> Result<PgPool, DbError> {
    runtime_pool(url).await
}
