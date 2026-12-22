//! Text channels, direct messages, reactions, reads, and uploads.
//!
//! `0008_messages.sql` applies after `0007_e2ee.sql`. On a database whose newest migration is
//! `0004`, migrate fails in `run` before these assertions.

mod common;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use common::live::{connect, durable, ping, serve, Ws};
use common::{first_owner, join, run, session, Call};
use db::perm;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

#[tokio::test]
async fn a_member_can_post_edit_react_and_read_but_not_create_a_channel() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let app = api::router(db.runtime.clone(), None);

        let (status, denied) = Call::new(Method::POST, "/v1/channels")
            .token(&member_token)
            .json(json!({"name": "secret"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
        assert_eq!(denied["error"], "forbidden");

        // The community's own #general already exists, so this test makes its channel by
        // another name: the list orders by position, name, id, and "chat" sorts first.
        let (status, channel) = Call::new(Method::POST, "/v1/channels")
            .token(&owner_token)
            .json(json!({"name": "chat", "topic": "hello"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{channel}");
        let channel_id = channel["id"].as_str().expect("channel id").to_string();
        assert_eq!(channel["name"], "chat");
        assert_eq!(channel["unread"], 0);

        let (status, first) =
            send_message(&app, &member_token, &channel_id, json!({"body": "one"})).await;
        assert_eq!(status, StatusCode::CREATED, "{first}");
        assert_eq!(first["author_id"], member.user_id);
        assert_eq!(first["body"], "one");
        let first_id = first["id"].as_str().expect("message id").to_string();

        let (status, second) =
            send_message(&app, &member_token, &channel_id, json!({"body": "two"})).await;
        assert_eq!(status, StatusCode::CREATED, "{second}");
        let second_id = second["id"].as_str().expect("message id").to_string();

        let listed = get_json(&app, &owner_token, "/v1/channels").await;
        let chat = |listed: &Value| -> Value {
            listed
                .as_array()
                .expect("channels")
                .iter()
                .find(|c| c["id"] == channel_id)
                .cloned()
                .expect("chat channel")
        };
        assert_eq!(chat(&listed)["unread"].as_i64(), Some(2));
        assert_eq!(chat(&listed)["last_message"]["body"], "two");

        let page = get_json(
            &app,
            &owner_token,
            &format!("/v1/conversations/{channel_id}/messages?limit=1"),
        )
        .await;
        assert_eq!(page.as_array().map(Vec::len), Some(1));
        assert_eq!(page[0]["id"], second_id);

        let older = get_json(
            &app,
            &owner_token,
            &format!("/v1/conversations/{channel_id}/messages?limit=1&before={second_id}"),
        )
        .await;
        assert_eq!(older[0]["id"], first_id);

        mark_read(&app, &owner_token, &channel_id, &first_id).await;
        let listed = get_json(&app, &owner_token, "/v1/channels").await;
        assert_eq!(chat(&listed)["unread"].as_i64(), Some(1));
        mark_read(&app, &owner_token, &channel_id, &first_id).await;
        let listed = get_json(&app, &owner_token, "/v1/channels").await;
        assert_eq!(chat(&listed)["unread"].as_i64(), Some(1));
        mark_read(&app, &owner_token, &channel_id, &second_id).await;
        let listed = get_json(&app, &owner_token, "/v1/channels").await;
        assert_eq!(chat(&listed)["unread"].as_i64(), Some(0));

        let (status, edited) = Call::new(Method::PATCH, &format!("/v1/messages/{first_id}"))
            .token(&member_token)
            .json(json!({"body": "one more"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{edited}");
        assert_eq!(edited["body"], "one more");
        assert!(edited["edited_at"].is_string());

        let (status, reaction) =
            Call::new(Method::PUT, &format!("/v1/messages/{first_id}/reactions"))
                .token(&member_token)
                .json(json!({"emoji": "👍"}))
                .send(&app)
                .await;
        assert_eq!(status, StatusCode::OK, "{reaction}");
        assert_eq!(reaction["count"].as_i64(), Some(1));
        assert_eq!(reaction["me"], true);

        let (status, reaction) =
            Call::new(Method::PUT, &format!("/v1/messages/{first_id}/reactions"))
                .token(&member_token)
                .json(json!({"emoji": "👍"}))
                .send(&app)
                .await;
        assert_eq!(status, StatusCode::OK, "{reaction}");
        assert_eq!(reaction["count"].as_i64(), Some(0));
        assert_eq!(reaction["me"], false);

        let (status, rejected) =
            Call::new(Method::PUT, &format!("/v1/messages/{first_id}/reactions"))
                .token(&member_token)
                .json(json!({"emoji": "👍👍"}))
                .send(&app)
                .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");

        let (status, again) = Call::new(Method::PUT, &format!("/v1/messages/{first_id}/reactions"))
            .token(&member_token)
            .json(json!({"emoji": "👍"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let (status, cleared) = Call::new(
            Method::DELETE,
            &format!("/v1/messages/{first_id}/reactions"),
        )
        .token(&member_token)
        .json(json!({"emoji": "👍"}))
        .send(&app)
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{cleared}");

        let (status, gone) = Call::new(Method::DELETE, &format!("/v1/messages/{second_id}"))
            .token(&member_token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{gone}");
        let page = get_json(
            &app,
            &owner_token,
            &format!("/v1/conversations/{channel_id}/messages"),
        )
        .await;
        let deleted = page
            .as_array()
            .expect("page")
            .iter()
            .find(|message| message["id"] == second_id)
            .expect("deleted message");
        assert_eq!(deleted["body"], "");
        assert!(deleted["deleted_at"].is_string());

        let (status, rejected) = Call::new(Method::PATCH, &format!("/v1/messages/{second_id}"))
            .token(&member_token)
            .json(json!({"body": "nope"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
        let (status, missing) =
            Call::new(Method::PUT, &format!("/v1/messages/{second_id}/reactions"))
                .token(&member_token)
                .json(json!({"emoji": "👍"}))
                .send(&app)
                .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");

        let (status, retry) = send_message(
            &app,
            &member_token,
            &channel_id,
            json!({"body": "hello", "client_id": "c-1"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{retry}");
        let (status, same) = send_message(
            &app,
            &member_token,
            &channel_id,
            json!({"body": "different", "client_id": "c-1"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{same}");
        assert_eq!(same["id"], retry["id"]);
        assert_eq!(same["body"], "hello");
    })
    .await;
}

#[tokio::test]
async fn a_timeout_or_a_ban_cannot_post() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (timed, timed_token) = join(&db, &owner, "timed@tinyserver.test", "member").await;
        let (banned, banned_token) = join(&db, &owner, "banned@tinyserver.test", "member").await;
        let app = api::router(db.runtime.clone(), None);
        let (status, channel) = Call::new(Method::POST, "/v1/channels")
            .token(&owner_token)
            .json(json!({"name": "general"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{channel}");
        let channel_id = channel["id"].as_str().expect("channel id").to_string();

        sqlx::query(
            "UPDATE memberships SET timeout_until = now() + interval '1 day' WHERE user_id = $1::uuid",
        )
        .bind(&timed.user_id)
        .execute(&db.owner)
        .await
        .expect("timeout");
        let (status, denied) = send_message(&app, &timed_token, &channel_id, json!({"body": "no"})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
        assert_eq!(denied["error"], "forbidden");

        sqlx::query("INSERT INTO bans (user_id) VALUES ($1::uuid)")
            .bind(&banned.user_id)
            .execute(&db.owner)
            .await
            .expect("ban");
        let (status, denied) = send_message(&app, &banned_token, &channel_id, json!({"body": "no"})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
        assert_eq!(denied["error"], "banned");
    })
    .await;
}

#[tokio::test]
async fn a_gif_and_a_video_can_be_uploaded_and_downloaded() {
    run(|db| async move {
        let dir = std::env::temp_dir().join(format!("tinyserver-uploads-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (_member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let app = api::router(db.runtime.clone(), None);
        let (status, channel) = Call::new(Method::POST, "/v1/channels")
            .token(&owner_token)
            .json(json!({"name": "media"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{channel}");
        let channel_id = channel["id"].as_str().expect("channel id").to_string();

        let gif = include_bytes!("fixtures/tiny.gif").as_slice();
        let (status, saved) = upload(&app, &owner_token, "wave.gif", "image/gif", gif, &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        assert_eq!(saved["kind"], "gif");
        assert_eq!(saved["width"], 1);
        assert_eq!(saved["height"], 1);
        let gif_id = saved["id"].as_str().expect("gif id").to_string();
        let (status, bytes) = download(&app, &owner_token, &gif_id).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
            "downloaded gif must still be a GIF after rewrite"
        );
        let (status, _) = download(&app, &member_token, &gif_id).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, message) = send_message(
            &app,
            &owner_token,
            &channel_id,
            json!({"body": "", "attachment_ids": [gif_id]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{message}");
        assert_eq!(message["attachments"][0]["kind"], "gif");
        assert_eq!(message["attachments"][0]["name"], "wave.gif");
        let (status, bytes) = download(&app, &member_token, &gif_id).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
            "linked gif must still be a GIF after rewrite"
        );

        let mut video = vec![0_u8; 16];
        video[4..8].copy_from_slice(b"ftyp");
        let (status, saved) = upload(
            &app,
            &owner_token,
            "clip.mp4",
            "video/mp4",
            &video,
            &[("duration", "3")],
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        assert_eq!(saved["kind"], "video");
        assert_eq!(saved["duration"].as_i64(), Some(3));
        let video_id = saved["id"].as_str().expect("video id").to_string();
        let (status, bytes) = download(&app, &owner_token, &video_id).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, video);

        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[tokio::test]
async fn an_html_upload_is_unsupported_media() {
    run(|db| async move {
        let dir =
            std::env::temp_dir().join(format!("tinyserver-uploads-html-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);
        let (status, denied) = upload(
            &app,
            &token,
            "page.html",
            "text/html",
            b"<html>hi</html>",
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{denied}");
        assert_eq!(denied["error"], "unsupported_media");
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[tokio::test]
async fn a_pe_named_as_png_is_unsupported_media() {
    run(|db| async move {
        let dir =
            std::env::temp_dir().join(format!("tinyserver-uploads-pe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);
        let mut bytes = b"MZ".to_vec();
        bytes.extend_from_slice(&[0; 64]);
        let (status, denied) = upload(&app, &token, "photo.png", "image/png", &bytes, &[]).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{denied}");
        assert_eq!(denied["error"], "unsupported_media");
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[tokio::test]
async fn a_direct_message_is_not_delivered_to_a_third_member() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (peer, peer_token) = join(&db, &owner, "peer@tinyserver.test", "member").await;
        let (_other, other_token) = join(&db, &owner, "other@tinyserver.test", "member").await;
        let server = serve(&db, api::Limits::default()).await;
        let (_owner_ws, _) = connect(&server, &owner_token, None).await;
        let (mut peer_ws, _) = connect(&server, &peer_token, None).await;
        let (mut other_ws, _) = connect(&server, &other_token, None).await;
        let app = api::router(db.runtime.clone(), None);

        let (status, rejected) = Call::new(Method::POST, "/v1/directs")
            .token(&owner_token)
            .json(json!({"user_id": owner.user_id}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");

        let (status, missing) = Call::new(Method::POST, "/v1/directs")
            .token(&owner_token)
            .json(json!({"user_id": "00000000-0000-0000-0000-000000000000"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");

        let (status, direct) = Call::new(Method::POST, "/v1/directs")
            .token(&owner_token)
            .json(json!({"user_id": peer.user_id}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{direct}");
        let direct_id = direct["id"].as_str().expect("direct id").to_string();
        assert_eq!(direct["peer"]["user_id"], peer.user_id);

        let (status, again) = Call::new(Method::POST, "/v1/directs")
            .token(&owner_token)
            .json(json!({"user_id": peer.user_id}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(again["id"], direct_id);

        let (status, message) =
            send_message(&app, &owner_token, &direct_id, json!({"body": "psst"})).await;
        assert_eq!(status, StatusCode::CREATED, "{message}");

        let created = next_type(&mut peer_ws, "direct.created").await;
        assert_eq!(created["direct"]["id"], direct_id);
        let posted = next_type(&mut peer_ws, "message.created").await;
        assert_eq!(posted["message"]["body"], "psst");
        assert_eq!(posted["conversation_id"], direct_id);

        let (status, hidden) = get_messages(&app, &other_token, &direct_id).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{hidden}");
        ping(&mut other_ws).await;
    })
    .await;
}

#[tokio::test]
async fn a_private_channels_events_reach_only_members_who_can_view_it() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (viewer, viewer_token) = join(&db, &owner, "viewer@tinyserver.test", "member").await;
        let (barred, barred_token) = join(&db, &owner, "barred@tinyserver.test", "member").await;
        let server = serve(&db, api::Limits::default()).await;
        let app = api::router(db.runtime.clone(), None);

        let (_, roles) = Call::new(Method::GET, "/v1/roles")
            .token(&owner_token)
            .send(&app)
            .await;
        let everyone = roles
            .as_array()
            .expect("roles")
            .iter()
            .find(|role| role["name"] == "@everyone")
            .and_then(|role| role["id"].as_str())
            .expect("everyone")
            .to_string();
        let (status, crew) = Call::new(Method::POST, "/v1/roles")
            .token(&owner_token)
            .json(json!({"name": "Crew", "permissions": 0, "color": "#22c55e"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{crew}");
        let crew = crew["id"].as_str().expect("crew id").to_string();
        let (status, given) = Call::new(
            Method::PUT,
            &format!("/v1/members/{}/roles", viewer.user_id),
        )
        .token(&owner_token)
        .json(json!({ "role_ids": [crew] }))
        .send(&app)
        .await;
        assert_eq!(status, StatusCode::OK, "{given}");

        let mut channels = Vec::new();
        for name in ["open", "staff"] {
            let (status, channel) = Call::new(Method::POST, "/v1/channels")
                .token(&owner_token)
                .json(json!({ "name": name }))
                .send(&app)
                .await;
            assert_eq!(status, StatusCode::CREATED, "{channel}");
            channels.push(channel["id"].as_str().expect("channel id").to_string());
        }
        let (open, staff) = (channels[0].clone(), channels[1].clone());
        // @everyone cannot view staff; Crew can.
        for (role, allow, deny) in [(&everyone, 0, 1), (&crew, 1, 0)] {
            let (status, put) = Call::new(
                Method::PUT,
                &format!("/v1/channels/{staff}/overrides/{role}"),
            )
            .token(&owner_token)
            .json(json!({"allow": allow, "deny": deny}))
            .send(&app)
            .await;
            assert_eq!(status, StatusCode::OK, "{put}");
        }

        let (mut owner_ws, _) = connect(&server, &owner_token, None).await;
        let (mut viewer_ws, _) = connect(&server, &viewer_token, None).await;
        let (mut barred_ws, ready) = connect(&server, &barred_token, None).await;
        let since = ready["seq"].as_i64().expect("seq");

        // The control: a channel everyone can view still reaches everyone.
        let (status, hello) =
            send_message(&app, &owner_token, &open, json!({"body": "public hello"})).await;
        assert_eq!(status, StatusCode::CREATED, "{hello}");
        assert_eq!(
            next_type(&mut barred_ws, "message.created").await["message"]["body"],
            "public hello"
        );
        next_type(&mut viewer_ws, "message.created").await;
        next_type(&mut owner_ws, "message.created").await;

        // The private channel: its body, its edit and its reaction reach the member who can
        // view it and no one else.
        let (status, secret) = send_message(
            &app,
            &owner_token,
            &staff,
            json!({"body": "layoffs friday"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{secret}");
        let secret_id = secret["id"].as_str().expect("message id").to_string();
        let (status, edited) = Call::new(Method::PATCH, &format!("/v1/messages/{secret_id}"))
            .token(&owner_token)
            .json(json!({"body": "layoffs monday"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{edited}");
        let created = next_type(&mut viewer_ws, "message.created").await;
        assert_eq!(created["message"]["body"], "layoffs friday");
        let edit = next_type(&mut viewer_ws, "message.edited").await;
        assert_eq!(edit["message"]["body"], "layoffs monday");

        // Nothing about the staff channel reached the barred socket: its next durable frame
        // is the pong.
        ping(&mut barred_ws).await;

        // A socket that reconnects and replays does not see it either.
        let (mut replay_ws, _) = connect(&server, &barred_token, Some(since)).await;
        let replayed = next_type(&mut replay_ws, "message.created").await;
        assert_eq!(replayed["message"]["body"], "public hello");
        ping(&mut replay_ws).await;

        // The stored rows say the same: every event that carries the private text is
        // addressed to named viewers. None is addressed to NULL, which is every socket.
        let rows: Vec<(String, Option<Vec<String>>)> = sqlx::query_as(
            "SELECT topic, audience::text[] FROM outbox WHERE payload::text LIKE '%layoffs%' ORDER BY id",
        )
        .fetch_all(&db.owner)
        .await
        .expect("outbox");
        assert!(rows.len() >= 2, "{rows:?}");
        for (topic, audience) in rows {
            let audience = audience.unwrap_or_else(|| panic!("{topic} has no audience"));
            assert!(!audience.is_empty(), "{topic} has an empty audience");
            assert!(
                audience.iter().all(|id| id != &barred.user_id),
                "{topic} names the barred member"
            );
        }
    })
    .await;
}

/// Counts calls of `app_channel_perms_of`. Postgres's own function statistics tell how often a
/// function ran only to a superuser (`track_functions`), and the tests run as the owner and the
/// runtime role. So the function is counted where the other functions name it: the owner
/// renames it and puts a wrapper with its name and attributes in its place, which counts a
/// call on a sequence and hands over to the renamed function. Only this test's database sees
/// that. A session that parsed the name before keeps calling the renamed function, so a session
/// that is to be measured connects after this.
async fn count_the_permission_function(owner: &sqlx::PgPool) {
    for statement in [
        "ALTER FUNCTION public.app_channel_perms_of(uuid, uuid) RENAME TO app_channel_perms_of_uncounted",
        "CREATE SEQUENCE app_channel_perms_of_calls",
        "CREATE FUNCTION app_channel_perms_of(p_channel uuid, p_user uuid)
         RETURNS bigint
         LANGUAGE plpgsql
         STABLE
         SECURITY DEFINER
         SET search_path = public
         AS $$
         BEGIN
             PERFORM nextval('app_channel_perms_of_calls');
             RETURN app_channel_perms_of_uncounted(p_channel, p_user);
         END;
         $$",
    ] {
        sqlx::query(statement).execute(owner).await.expect("count the permission function");
    }
}

/// How often the wrapper has been called so far.
async fn permission_lookups(owner: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar("SELECT last_value FROM app_channel_perms_of_calls")
        .fetch_one(owner)
        .await
        .expect("how often the permission function ran")
}
/// Who sees a typing frame is decided as before: every other member in a channel everyone can
/// view, the members who can view a restricted channel, the other person in a direct. What
/// must change is the cost (issue #99, SF-6): a frame in a channel everyone can view evaluated
/// the channel permission function once per member of the community. The calls are counted as
/// `count_the_permission_function` says. A frame is measured with seven members and again with
/// forty: the 34 more must not cost a lookup each.
#[tokio::test]
async fn a_typing_frame_in_a_channel_everyone_can_view_costs_no_permission_lookup_per_member() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let mut members = Vec::new();
        for n in 0..6 {
            members.push(join(&db, &owner, &format!("member{n}@tinyserver.test"), "member").await);
        }
        let (typer, _) = &members[0];
        let app = api::router(db.runtime.clone(), None);

        // A channel everyone can view, and one only the owner and the role Crew can.
        let (_, roles) = Call::new(Method::GET, "/v1/roles")
            .token(&owner_token)
            .send(&app)
            .await;
        let everyone = roles
            .as_array()
            .expect("roles")
            .iter()
            .find(|role| role["name"] == "@everyone")
            .and_then(|role| role["id"].as_str())
            .expect("@everyone")
            .to_string();
        let (status, crew) = Call::new(Method::POST, "/v1/roles")
            .token(&owner_token)
            .json(json!({"name": "Crew", "permissions": 0, "color": "#22c55e"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{crew}");
        let crew = crew["id"].as_str().expect("crew id").to_string();
        let (status, given) =
            Call::new(Method::PUT, &format!("/v1/members/{}/roles", typer.user_id))
                .token(&owner_token)
                .json(json!({ "role_ids": [crew] }))
                .send(&app)
                .await;
        assert_eq!(status, StatusCode::OK, "{given}");
        let mut channels = Vec::new();
        for name in ["square", "staff"] {
            let (status, channel) = Call::new(Method::POST, "/v1/channels")
                .token(&owner_token)
                .json(json!({ "name": name }))
                .send(&app)
                .await;
            assert_eq!(status, StatusCode::CREATED, "{channel}");
            channels.push(channel["id"].as_str().expect("channel id").to_string());
        }
        let (square, staff) = (channels[0].clone(), channels[1].clone());
        for (role, allow, deny) in [(&everyone, 0, 1), (&crew, 1, 0)] {
            let (status, put) = Call::new(
                Method::PUT,
                &format!("/v1/channels/{staff}/overrides/{role}"),
            )
            .token(&owner_token)
            .json(json!({"allow": allow, "deny": deny}))
            .send(&app)
            .await;
            assert_eq!(status, StatusCode::OK, "{put}");
        }

        // The permission function is counted from here on, and the frame is made on one
        // connection of the runtime role, as the socket's would be.
        count_the_permission_function(&db.owner).await;
        let tracked = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(db.runtime.connect_options().as_ref().clone())
            .await
            .expect("one runtime connection");
        let before = permission_lookups(&db.owner).await;
        let mut public = db::typing_recipients(&tracked, typer, &square)
            .await
            .expect("typing recipients");
        let few = permission_lookups(&db.owner).await - before;

        // The audience is the same set as before in each kind of conversation.
        let mut others: Vec<String> = std::iter::once(owner.user_id.clone())
            .chain(
                members[1..]
                    .iter()
                    .map(|(caller, _)| caller.user_id.clone()),
            )
            .collect();
        others.sort();
        public.sort();
        assert_eq!(public, others);

        let mut viewers = db::typing_recipients(&tracked, &owner, &staff)
            .await
            .expect("typing recipients in the restricted channel");
        viewers.sort();
        assert_eq!(viewers, vec![members[0].0.user_id.clone()]);
        let barred = db::typing_recipients(&tracked, &members[1].0, &staff).await;
        assert!(
            matches!(barred, Err(db::MessageError::NotFound)),
            "{barred:?}"
        );

        let (direct, _) = db::open_direct(&db.runtime, typer, &members[1].0.user_id, false)
            .await
            .expect("direct");
        let peer =
            db::typing_recipients(&tracked, typer, direct["id"].as_str().expect("direct id"))
                .await
                .expect("typing recipients in the direct");
        assert_eq!(peer, vec![members[1].0.user_id.clone()]);

        // The same frame with forty members: what it costs must not grow with the community.
        for n in 6..40 {
            join(&db, &owner, &format!("member{n}@tinyserver.test"), "member").await;
        }
        let before = permission_lookups(&db.owner).await;
        db::typing_recipients(&tracked, typer, &square)
            .await
            .expect("typing recipients with forty members");
        let many = permission_lookups(&db.owner).await - before;

        // The counter counts: one call made by hand is one more.
        let before = permission_lookups(&db.owner).await;
        sqlx::query("SELECT public.app_channel_perms_of($1::uuid, $2::uuid)")
            .bind(&square)
            .bind(&typer.user_id)
            .execute(&db.owner)
            .await
            .expect("one call by hand");
        assert_eq!(permission_lookups(&db.owner).await - before, 1, "the counter does not count");
        // What the 34 more members cost. The sender's own checks cost one to three calls, and
        // not the same number each time (on the base server seven and forty-two were measured,
        // where the members' own are six and thirty-nine), so a handful is that. On the base
        // server the 34 members cost 35.
        let grown = many - few;
        assert!(
            grown <= 5,
            "with seven members a frame evaluated the channel permission function {few} times, with forty {many}: one per member"
        );

        // The counter sits on the measured path: in the restricted channel a frame still costs
        // a lookup per member, with the same forty.
        let before = permission_lookups(&db.owner).await;
        db::typing_recipients(&tracked, typer, &staff)
            .await
            .expect("typing recipients with forty members in the restricted channel");
        let restricted = permission_lookups(&db.owner).await - before;
        eprintln!(
            "a typing frame costs {few} permission lookups with seven members, {many} with forty, \
             and {restricted} with forty in a restricted channel"
        );
        assert!(
            restricted >= 30,
            "a frame in a restricted channel costs a lookup per member; with forty it cost {restricted}, so the counter is not counting"
        );
    })
    .await;
}

/// A channel read tells the reader's own sockets, so their other devices clear the count,
/// and nobody else hears it. A second read of the same message emits nothing.
#[tokio::test]
async fn a_channel_read_reaches_only_the_readers_other_sockets() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (_, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let server = serve(&db, api::Limits::default()).await;
        let app = api::router(db.runtime.clone(), None);

        let (status, channel) = Call::new(Method::POST, "/v1/channels")
            .token(&owner_token)
            .json(json!({"name": "general"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{channel}");
        let channel_id = channel["id"].as_str().expect("channel id").to_string();

        // Two sockets for the reader and one for the other member, all viewing the channel.
        let (mut laptop_ws, _) = connect(&server, &owner_token, None).await;
        let (mut phone_ws, _) = connect(&server, &owner_token, None).await;
        let (mut member_ws, _) = connect(&server, &member_token, None).await;

        let (status, message) =
            send_message(&app, &member_token, &channel_id, json!({"body": "one"})).await;
        assert_eq!(status, StatusCode::CREATED, "{message}");
        let message_id = message["id"].as_str().expect("message id").to_string();
        next_type(&mut laptop_ws, "message.created").await;
        next_type(&mut phone_ws, "message.created").await;
        next_type(&mut member_ws, "message.created").await;

        mark_read(&app, &owner_token, &channel_id, &message_id).await;

        // Both of the reader's sockets learn the count is clear.
        let event = next_type(&mut laptop_ws, "read.updated").await;
        assert_eq!(event["conversation_id"], channel_id);
        assert_eq!(event["kind"], "channel");
        assert_eq!(event["user_id"], owner.user_id);
        assert_eq!(event["message_id"], message_id);
        let event = next_type(&mut phone_ws, "read.updated").await;
        assert_eq!(event["kind"], "channel");
        assert_eq!(event["message_id"], message_id);

        // The other member hears nothing about it: its next durable frame is the pong.
        ping(&mut member_ws).await;

        // The cursor did not move, so the same message read again emits nothing.
        mark_read(&app, &owner_token, &channel_id, &message_id).await;
        ping(&mut laptop_ws).await;
        ping(&mut phone_ws).await;

        // The stored row says the same: the event names the reader and nobody else.
        let (topic, audience): (String, Option<Vec<String>>) = sqlx::query_as(
            "SELECT topic, audience::text[] FROM outbox WHERE topic = 'read.updated'",
        )
        .fetch_one(&db.owner)
        .await
        .expect("outbox row");
        assert_eq!(topic, "read.updated");
        let audience = audience.unwrap_or_else(|| panic!("{topic} has no audience"));
        assert_eq!(audience, vec![owner.user_id.clone()]);
    })
    .await;
}

#[tokio::test]
async fn a_channel_body_says_what_the_caller_may_do_there() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (moderator, moderator_token) = join(&db, &owner, "mod@tinyserver.test", "member").await;
        let (_member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let app = api::router(db.runtime.clone(), None);

        let (_, roles) = Call::new(Method::GET, "/v1/roles")
            .token(&owner_token)
            .send(&app)
            .await;
        let everyone = roles
            .as_array()
            .expect("roles")
            .iter()
            .find(|role| role["name"] == "@everyone")
            .and_then(|role| role["id"].as_str())
            .expect("everyone")
            .to_string();
        let (status, crew) = Call::new(Method::POST, "/v1/roles")
            .token(&owner_token)
            .json(json!({"name": "Mod", "permissions": 0, "color": "#22c55e"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{crew}");
        let crew = crew["id"].as_str().expect("mod id").to_string();
        let (status, given) = Call::new(
            Method::PUT,
            &format!("/v1/members/{}/roles", moderator.user_id),
        )
        .token(&owner_token)
        .json(json!({ "role_ids": [crew] }))
        .send(&app)
        .await;
        assert_eq!(status, StatusCode::OK, "{given}");

        let mut channels = Vec::new();
        for name in ["open", "staff", "vault"] {
            let (status, channel) = Call::new(Method::POST, "/v1/channels")
                .token(&owner_token)
                .json(json!({ "name": name }))
                .send(&app)
                .await;
            assert_eq!(status, StatusCode::CREATED, "{channel}");
            channels.push(channel["id"].as_str().expect("channel id").to_string());
        }
        let (open, staff, vault) = (
            channels[0].clone(),
            channels[1].clone(),
            channels[2].clone(),
        );
        // staff: @everyone may look but not speak; vault: @everyone may not look. Mod manages
        // staff and vault, in those channels only, and holds nothing server-wide.
        let overrides = [
            (staff.clone(), &everyone, 1, 5),
            (staff.clone(), &crew, 513, 0),
            (vault.clone(), &everyone, 0, 1),
            (vault.clone(), &crew, 513, 0),
        ];
        for (channel, role, allow, deny) in overrides {
            let (status, put) = Call::new(
                Method::PUT,
                &format!("/v1/channels/{channel}/overrides/{role}"),
            )
            .token(&owner_token)
            .json(json!({"allow": allow, "deny": deny}))
            .send(&app)
            .await;
            assert_eq!(status, StatusCode::OK, "{put}");
        }

        // The mask a row reports is the one the checks enforce. An owner keeps every bit
        // everywhere. The Mod gains manage_channels in staff and vault only. The plain member
        // loses speak in staff and is not listed vault at all. A role the member does not hold
        // adds nothing, so a role that vanishes cannot leave a stale bit behind.
        let mask_of = |listed: &Value, id: &str| {
            listed
                .as_array()
                .expect("channels")
                .iter()
                .find(|channel| channel["id"] == id)
                .and_then(|channel| channel["my_permissions"].as_i64())
                .expect("my_permissions on every listed channel")
        };
        let owner_list = get_json(&app, &owner_token, "/v1/channels").await;
        assert_eq!(owner_list.as_array().map(Vec::len), Some(4), "{owner_list}");
        assert_eq!(mask_of(&owner_list, &open), perm::ALL);
        assert_eq!(mask_of(&owner_list, &staff), perm::ALL);
        assert_eq!(mask_of(&owner_list, &vault), perm::ALL);
        let moderator_list = get_json(&app, &moderator_token, "/v1/channels").await;
        assert_eq!(moderator_list.as_array().map(Vec::len), Some(4));
        assert_eq!(mask_of(&moderator_list, &open), 63);
        assert_eq!(mask_of(&moderator_list, &staff), 571);
        assert_eq!(mask_of(&moderator_list, &vault), 575);
        let member_list = get_json(&app, &member_token, "/v1/channels").await;
        assert_eq!(
            member_list.as_array().map(Vec::len),
            Some(3),
            "{member_list}"
        );
        assert_eq!(mask_of(&member_list, &open), 63);
        assert_eq!(mask_of(&member_list, &staff), 59);
        assert_eq!(mask_of(&member_list, &staff) & 512, 0);

        // The same numbers decide. Speak is gone from staff for the plain member and for the
        // Mod, and the Mod's manage bit works there and nowhere else.
        let (status, denied) =
            send_message(&app, &member_token, &staff, json!({"body": "no"})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
        let (status, denied) =
            send_message(&app, &moderator_token, &staff, json!({"body": "no"})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
        let (status, posted) =
            send_message(&app, &member_token, &open, json!({"body": "yes"})).await;
        assert_eq!(status, StatusCode::CREATED, "{posted}");
        let (status, edited) = Call::new(Method::PATCH, &format!("/v1/channels/{staff}"))
            .token(&moderator_token)
            .json(json!({"topic": "moderated"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{edited}");
        let (status, refused) = Call::new(Method::PATCH, &format!("/v1/channels/{open}"))
            .token(&moderator_token)
            .json(json!({"topic": "no"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    })
    .await;
}

#[tokio::test]
async fn an_admin_can_lower_the_image_cap() {
    run(|db| async move {
        let dir =
            std::env::temp_dir().join(format!("tinyserver-uploads-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);
        let gif = include_bytes!("fixtures/tiny.gif").as_slice();

        let (status, server) = Call::new(Method::PATCH, "/v1/server")
            .token(&token)
            .json(json!({"image_max_bytes": 8}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{server}");
        assert_eq!(server["image_max_bytes"], 8);

        let (status, denied) = upload(&app, &token, "wave.gif", "image/gif", gif, &[]).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{denied}");
        assert_eq!(denied["error"], "too_large");

        let (status, server) = Call::new(Method::PATCH, "/v1/server")
            .token(&token)
            .json(json!({"image_max_bytes": 8 * 1024 * 1024}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{server}");
        let (status, saved) = upload(&app, &token, "wave.gif", "image/gif", gif, &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        assert_eq!(saved["kind"], "gif");
    })
    .await;
}

#[tokio::test]
async fn an_upload_that_says_it_is_over_the_cap_is_refused_unread() {
    use std::sync::atomic::{AtomicBool, Ordering};
    run(|db| async move {
        let owner = first_owner(&db).await;
        let token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);
        let (status, server) = Call::new(Method::PATCH, "/v1/server")
            .token(&token)
            .json(json!({"image_max_bytes": 1024, "file_max_bytes": 1024}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{server}");

        // 3 MiB by its header, far under the 100 MiB an admin may allow and over what this
        // server allows. The body says when it is first read.
        let read = std::sync::Arc::new(AtomicBool::new(false));
        let seen = read.clone();
        let body = Body::from_stream(futures_util::stream::once(async move {
            seen.store(true, Ordering::SeqCst);
            Ok::<_, std::io::Error>(vec![0u8; 16])
        }));
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/media")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "multipart/form-data; boundary=TinyBoundary")
                    .header("content-length", (3 * 1024 * 1024).to_string())
                    .body(body)
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let denied: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(denied["error"], "too_large");
        assert!(!read.load(Ordering::SeqCst), "the body was read");

        // A body that does not say its size is read no further than the cap and its headers.
        let big = vec![b'a'; 1024 + 1024 * 1024 + 1];
        let (status, denied) = upload(&app, &token, "big.txt", "text/plain", &big, &[]).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{denied}");
        // Under the cap still saves.
        let dir =
            std::env::temp_dir().join(format!("tinyserver-uploads-unread-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);
        let (status, saved) = upload(&app, &token, "note.txt", "text/plain", b"hello", &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
    })
    .await;
}

#[tokio::test]
async fn a_zip_is_unsupported_until_the_server_allows_archives() {
    run(|db| async move {
        let dir =
            std::env::temp_dir().join(format!("tinyserver-uploads-zip-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);
        let zip = stored_text_zip("hello.txt", b"hello");

        let (status, denied) =
            upload(&app, &token, "notes.zip", "application/zip", &zip, &[]).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{denied}");
        assert_eq!(denied["error"], "unsupported_media");

        let (status, server) = Call::new(Method::GET, "/v1/server")
            .token(&token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{server}");
        assert_eq!(server["allow_archives"], false);

        let (status, server) = Call::new(Method::PATCH, "/v1/server")
            .token(&token)
            .json(json!({"allow_archives": true}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{server}");
        assert_eq!(server["allow_archives"], true);

        let (status, saved) = upload(&app, &token, "notes.zip", "application/zip", &zip, &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        assert_eq!(saved["kind"], "file");

        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[tokio::test]
async fn an_eicar_upload_is_blocked() {
    run(|db| async move {
        let dir =
            std::env::temp_dir().join(format!("tinyserver-uploads-eicar-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (_member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let app = api::router(db.runtime.clone(), None);

        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let (status, denied) =
            upload(&app, &owner_token, "eicar.txt", "text/plain", eicar, &[]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
        assert_eq!(denied["error"], "blocked");

        let ids: Vec<String> = sqlx::query_scalar("SELECT id::text FROM attachments")
            .fetch_all(&db.owner)
            .await
            .expect("attachment ids");
        assert!(
            ids.is_empty(),
            "blocked upload must not commit a row: {ids:?}"
        );
        if let Some(id) = denied["id"].as_str() {
            let (status, _) = download(&app, &member_token, id).await;
            assert_ne!(
                status,
                StatusCode::OK,
                "member GET of blocked id must never be 200"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[tokio::test]
async fn a_message_cannot_name_an_unscanned_attachment() {
    run(|db| async move {
        let dir = std::env::temp_dir().join(format!(
            "tinyserver-uploads-unscanned-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);
        let (status, channel) = Call::new(Method::POST, "/v1/channels")
            .token(&token)
            .json(json!({"name": "files"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{channel}");
        let channel_id = channel["id"].as_str().expect("channel id").to_string();

        let (status, saved) =
            upload(&app, &token, "notes.txt", "text/plain", b"hello notes", &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        let id = saved["id"].as_str().expect("attachment id").to_string();

        sqlx::query("UPDATE attachments SET scan_status = 'scanning' WHERE id = $1::uuid")
            .bind(&id)
            .execute(&db.owner)
            .await
            .expect("mark scanning");

        let (status, denied) = send_message(
            &app,
            &token,
            &channel_id,
            json!({"body": "", "attachment_ids": [id]}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{denied}");
        assert_eq!(denied["error"], "invalid");

        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[tokio::test]
async fn a_scanning_attachment_download_is_locked() {
    run(|db| async move {
        let dir = std::env::temp_dir().join(format!(
            "tinyserver-uploads-scanning-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);

        let (status, saved) =
            upload(&app, &token, "notes.txt", "text/plain", b"hello notes", &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        let id = saved["id"].as_str().expect("attachment id").to_string();

        sqlx::query("UPDATE attachments SET scan_status = 'scanning' WHERE id = $1::uuid")
            .bind(&id)
            .execute(&db.owner)
            .await
            .expect("mark scanning");

        let (status, bytes) = download(&app, &token, &id).await;
        assert_eq!(
            status,
            StatusCode::LOCKED,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert_eq!(body["error"], "scanning");

        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[tokio::test]
async fn download_sends_attachment_disposition_for_files() {
    run(|db| async move {
        let dir = std::env::temp_dir().join(format!(
            "tinyserver-uploads-disposition-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);

        let pdf = b"%PDF-1.4\n";
        let (status, saved) = upload(&app, &token, "doc.pdf", "application/pdf", pdf, &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        assert_eq!(saved["kind"], "file");
        assert_eq!(saved["mime"], "application/pdf");
        let pdf_id = saved["id"].as_str().expect("pdf id").to_string();

        let (status, headers, _) = download_at(&app, &token, &format!("/v1/media/{pdf_id}")).await;
        assert_eq!(status, StatusCode::OK);
        let disposition = header_str(&headers, header::CONTENT_DISPOSITION);
        assert!(
            disposition.starts_with("attachment"),
            "pdf disposition: {disposition}"
        );
        assert_eq!(
            header_str(&headers, header::CONTENT_TYPE),
            "application/pdf"
        );

        let pdf_url = saved["url"].as_str().expect("signed url");
        assert!(
            pdf_url.starts_with(&format!("/v1/media/{pdf_id}?")),
            "{pdf_url}"
        );
        assert!(pdf_url.contains("ex="), "{pdf_url}");
        assert!(pdf_url.contains("is="), "{pdf_url}");
        assert!(pdf_url.contains("hm="), "{pdf_url}");

        let notes = b"hello notes";
        let (status, saved) = upload(&app, &token, "notes.txt", "text/plain", notes, &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        let notes_id = saved["id"].as_str().expect("notes id");
        let (status, headers, _) =
            download_at(&app, &token, &format!("/v1/media/{notes_id}")).await;
        assert_eq!(status, StatusCode::OK);
        let disposition = header_str(&headers, header::CONTENT_DISPOSITION);
        assert!(
            disposition.starts_with("attachment"),
            "file disposition: {disposition}"
        );

        let gif = include_bytes!("fixtures/tiny.gif").as_slice();
        let (status, saved) = upload(&app, &token, "wave.gif", "image/gif", gif, &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        assert_eq!(saved["kind"], "gif");
        let gif_id = saved["id"].as_str().expect("gif id");
        let (status, headers, _) = download_at(&app, &token, &format!("/v1/media/{gif_id}")).await;
        assert_eq!(status, StatusCode::OK);
        let disposition = header_str(&headers, header::CONTENT_DISPOSITION);
        assert!(
            disposition.starts_with("inline"),
            "gif disposition: {disposition}"
        );
        assert_eq!(header_str(&headers, header::CONTENT_TYPE), "image/gif");

        let png = include_bytes!("fixtures/tiny.png").as_slice();
        let (status, saved) = upload(&app, &token, "dot.png", "image/png", png, &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        assert_eq!(saved["kind"], "image");
        let png_id = saved["id"].as_str().expect("png id");
        let (status, headers, _) = download_at(&app, &token, &format!("/v1/media/{png_id}")).await;
        assert_eq!(status, StatusCode::OK);
        let disposition = header_str(&headers, header::CONTENT_DISPOSITION);
        assert!(
            disposition.starts_with("inline"),
            "png disposition: {disposition}"
        );
        assert_eq!(header_str(&headers, header::CONTENT_TYPE), "image/png");

        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[tokio::test]
async fn download_keeps_nosniff_and_no_store() {
    run(|db| async move {
        let dir =
            std::env::temp_dir().join(format!("tinyserver-uploads-nosniff-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);

        let (status, saved) =
            upload(&app, &token, "notes.txt", "text/plain", b"hello notes", &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        let id = saved["id"].as_str().expect("id");
        let (status, headers, _) = download_at(&app, &token, &format!("/v1/media/{id}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            header_str(&headers, header::X_CONTENT_TYPE_OPTIONS),
            "nosniff"
        );
        assert_eq!(header_str(&headers, header::CACHE_CONTROL), "no-store");

        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// What one read of an attachment file holds, and so one piece of a download: the server's
/// `CHUNK` in `crates/api/src/e2ee_link.rs`, which the link archive download already reads by.
const PIECE: usize = 64 * 1024;

#[tokio::test]
async fn a_download_is_sent_in_pieces_so_no_buffer_holds_the_whole_file() {
    run(|db| async move {
        let dir =
            std::env::temp_dir().join(format!("tinyserver-uploads-pieces-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);

        // Three whole pieces and part of a fourth: lowercase letters, so a plain text file.
        let file: Vec<u8> = (0..4 * PIECE - 100)
            .map(|index| b'a' + (index % 26) as u8)
            .collect();
        let (status, saved) = upload(&app, &token, "long.txt", "text/plain", &file, &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        assert_eq!(saved["kind"], "file");
        let id = saved["id"].as_str().expect("id").to_string();

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/v1/media/{id}"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers().clone();
        let mut body = response.into_body();
        let mut got = Vec::new();
        let mut pieces = 0;
        while let Some(frame) = body.frame().await {
            let piece = frame.expect("a piece").into_data().expect("file bytes");
            assert!(
                piece.len() <= PIECE,
                "one piece held {} of the file's {} bytes: the download was read whole",
                piece.len(),
                file.len()
            );
            got.extend_from_slice(&piece);
            pieces += 1;
        }
        assert_eq!(got, file, "the pieces are the file, in order");
        assert!(
            pieces > 1,
            "a file of this size comes in more than one piece; it came in {pieces}"
        );
        // The pieces do not know how long they are, so the handler says it. Without it the
        // client would be told to read until the server closes, which is not what it gets today.
        assert_eq!(
            header_str(&headers, header::CONTENT_LENGTH),
            file.len().to_string()
        );

        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// A named pipe where an attachment's file is. Opening a pipe returns only when the other end is
/// open too, so a read or a write there waits for as long as the other end holds it.
#[cfg(unix)]
mod slow_disk {
    use std::io::Read;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    /// How long the server is kept waiting at its file.
    pub const HELD: Duration = Duration::from_millis(300);

    /// How often a task on the test's runtime got to run. These tests use a one-thread runtime,
    /// so it stops counting the moment the runtime's own thread is held by a system call.
    pub struct Heartbeat {
        beats: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Heartbeat {
        pub fn start() -> Self {
            let beats = Arc::new(AtomicUsize::new(0));
            let counted = beats.clone();
            let task = tokio::spawn(async move {
                loop {
                    counted.fetch_add(1, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                }
            });
            Heartbeat { beats, task }
        }
    }

    impl Drop for Heartbeat {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// What came of holding the server at a file.
    pub struct Held {
        /// Whether the runtime ran anything while the server waited.
        pub ran: bool,
        /// What the pipe passed on, when the server was the one writing.
        pub received: Vec<u8>,
    }

    /// The other end of the pipe, and what it saw.
    pub struct OtherEnd {
        finished: tokio::sync::oneshot::Receiver<Held>,
        thread: std::thread::JoinHandle<()>,
    }

    impl OtherEnd {
        /// Waits for the thread to let go of the pipe.
        pub async fn held(self) -> Held {
            let OtherEnd { finished, thread } = self;
            let held = finished
                .await
                .expect("the thread at the other end of the pipe");
            thread.join().expect("that thread");
            held
        }
    }

    /// Puts a pipe at `path`, and a thread at its other end: the writing end when the server
    /// will read the file, the reading end when it will write one. The thread's `open` returns
    /// once the server has opened its end. It keeps the pipe for `HELD` before passing anything
    /// on, and notes the heartbeat either side of that.
    pub fn pipe_at(path: &Path, write: bool, heartbeat: &Heartbeat) -> OtherEnd {
        let made = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("mkfifo");
        assert!(made.success(), "mkfifo {}", path.display());
        let path = path.to_path_buf();
        let beats = heartbeat.beats.clone();
        let (done, finished) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            let mut options = std::fs::OpenOptions::new();
            options.read(!write).write(write);
            let mut end = options
                .open(&path)
                .expect("the server opened its end of the pipe");
            let before = beats.load(Ordering::SeqCst);
            std::thread::sleep(HELD);
            let ran = beats.load(Ordering::SeqCst) > before;
            let mut received = Vec::new();
            if !write {
                end.read_to_end(&mut received)
                    .expect("what the server wrote");
            }
            let _ = done.send(Held { ran, received });
        });
        OtherEnd { finished, thread }
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn a_download_waiting_at_its_file_leaves_the_runtime_running() {
    use std::time::Duration;

    use slow_disk::Heartbeat;

    run(|db| async move {
        let dir = std::env::temp_dir().join(format!(
            "tinyserver-uploads-slow-read-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);
        let (status, saved) =
            upload(&app, &token, "notes.txt", "text/plain", b"hello notes", &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        let id = saved["id"].as_str().expect("id").to_string();

        // The file becomes a pipe nobody writes to, so reading it waits.
        let path = dir.join(&id);
        std::fs::remove_file(&path).expect("the stored file");
        let heartbeat = Heartbeat::start();
        let other_end = slow_disk::pipe_at(&path, true, &heartbeat);

        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("/v1/media/{id}"))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request");
        let response = app
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let held = match tokio::time::timeout(Duration::from_secs(30), other_end.held()).await {
            Ok(held) => held,
            Err(_) => {
                // The server never opened the pipe, so the thread at the other end is still
                // waiting in its own open. Take the reading end here so that it lets go.
                let _ = std::fs::OpenOptions::new().read(true).open(&path);
                panic!("the download never opened its file");
            }
        };

        assert_eq!(status, StatusCode::OK);
        assert!(
            bytes.is_empty(),
            "nothing was written into the pipe: {} bytes",
            bytes.len()
        );
        assert!(
            held.ran,
            "nothing else ran for the {} ms the download waited at its file: the read was on the runtime's own thread",
            slow_disk::HELD.as_millis()
        );

        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn an_upload_waiting_at_its_file_leaves_the_runtime_running() {
    use std::time::Duration;

    use common::sealed;
    use slow_disk::Heartbeat;

    run(|db| async move {
        let dir = std::env::temp_dir().join(format!(
            "tinyserver-uploads-slow-write-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);

        // A sealed upload names its own id, so the file's path is known before the upload: a
        // pipe nobody reads from, so writing it waits. More than a pipe holds.
        let id = "0f0e0d0c-0b0a-4908-8706-050403020100";
        let plain = vec![0x5a; 3 * 1024 * 1024 + 1000];
        let blob = sealed::seal(&[7; 32], b"", &plain);
        let path = dir.join(id);
        let heartbeat = Heartbeat::start();
        let other_end = slow_disk::pipe_at(&path, false, &heartbeat);

        let body = multipart(
            "sealed",
            "application/octet-stream",
            &blob,
            &[("sealed", "1"), ("id", id)],
        );
        let request = Request::builder()
            .method(Method::POST)
            .uri("/v1/media")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "multipart/form-data; boundary=TinyBoundary")
            .body(Body::from(body))
            .expect("request");
        let response = app
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let held = match tokio::time::timeout(Duration::from_secs(30), other_end.held()).await {
            Ok(held) => held,
            Err(_) => {
                // The server never opened the pipe, so the thread at the other end is still
                // waiting in its own open. Take the writing end here so that it lets go.
                let _ = std::fs::OpenOptions::new().write(true).open(&path);
                panic!("the upload never opened its file");
            }
        };

        assert_eq!(
            status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        assert_eq!(
            held.received, blob,
            "the pipe was to pass the sealed bytes on as they came"
        );
        assert!(
            held.ran,
            "nothing else ran for the {} ms the upload waited at its file: the write was on the runtime's own thread",
            slow_disk::HELD.as_millis()
        );

        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[tokio::test]
async fn a_bad_hmac_is_refused() {
    run(|db| async move {
        let dir =
            std::env::temp_dir().join(format!("tinyserver-uploads-hmac-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("upload dir");
        std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);

        let owner = first_owner(&db).await;
        let token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);

        let (status, saved) =
            upload(&app, &token, "notes.txt", "text/plain", b"hello notes", &[]).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        let id = saved["id"].as_str().expect("id").to_string();

        let (status, _, bytes) = download_at(
            &app,
            &token,
            &format!("/v1/media/{id}?ex=2000000000&is=1&hm=00"),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "invalid hm must 401: {}",
            String::from_utf8_lossy(&bytes)
        );

        let (status, _, bytes) = download_at(&app, &token, &format!("/v1/media/{id}?ex=1")).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "partial hmac params must 401: {}",
            String::from_utf8_lossy(&bytes)
        );

        let (status, _) = download(&app, &token, &id).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "missing hmac params stay Bearer-compat"
        );

        let url = saved["url"].as_str().expect("signed url");
        let (status, _, _) = download_at(&app, &token, url).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "a minted url still downloads with Bearer"
        );

        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[tokio::test]
async fn a_moderator_can_delete_another_members_message() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (moderator, moderator_token) = join(&db, &owner, "mod@tinyserver.test", "member").await;
        let (author, author_token) = join(&db, &owner, "author@tinyserver.test", "member").await;
        let server = serve(&db, api::Limits::default()).await;
        let (mut author_ws, _) = connect(&server, &author_token, None).await;
        let app = api::router(db.runtime.clone(), None);

        // The moderator holds manage_messages and nothing else; view comes from @everyone.
        let (status, role) = Call::new(Method::POST, "/v1/roles")
            .token(&owner_token)
            .json(json!({"name": "Mods", "permissions": perm::MANAGE_MESSAGES}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{role}");
        let role = role["id"].as_str().expect("role id").to_string();
        let (status, given) =
            Call::new(Method::PUT, &format!("/v1/members/{}/roles", moderator.user_id))
                .token(&owner_token)
                .json(json!({ "role_ids": [role] }))
                .send(&app)
                .await;
        assert_eq!(status, StatusCode::OK, "{given}");

        let (status, channel) = Call::new(Method::POST, "/v1/channels")
            .token(&owner_token)
            .json(json!({ "name": "general" }))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{channel}");
        let channel_id = channel["id"].as_str().expect("channel id").to_string();

        let (status, posted) =
            send_message(&app, &author_token, &channel_id, json!({"body": "has to go"})).await;
        assert_eq!(status, StatusCode::CREATED, "{posted}");
        assert_eq!(
            next_type(&mut author_ws, "message.created").await["message"]["body"],
            "has to go"
        );
        let message_id = posted["id"].as_str().expect("message id").to_string();

        let (status, removed) = Call::new(Method::DELETE, &format!("/v1/messages/{message_id}"))
            .token(&moderator_token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{removed}");

        // The frame reaches the channel's members with the actor and none of the content.
        let deleted = next_type(&mut author_ws, "message.deleted").await;
        assert_eq!(deleted["message"]["id"], message_id);
        assert_eq!(deleted["message"]["body"], "");
        assert_eq!(deleted["message"]["attachments"], json!([]));
        assert_eq!(deleted["message"]["deleted_by"], moderator.user_id);

        // The stored page says the same: tombstone, no text, no attachments, who removed it.
        let (status, page) = get_messages(&app, &author_token, &channel_id).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let tombstone = page
            .as_array()
            .expect("page")
            .iter()
            .find(|message| message["id"] == message_id)
            .expect("tombstone");
        assert_eq!(tombstone["body"], "");
        assert!(tombstone["deleted_at"].is_string());
        assert_eq!(tombstone["deleted_by"], moderator.user_id);

        // The audit row names the actor and the author and carries ids, never the text.
        let (actor, subject): (String, String) = sqlx::query_as(
            "SELECT actor_id::text, subject_user_id::text FROM audit_log WHERE action = 'message.delete'",
        )
        .fetch_one(&db.owner)
        .await
        .expect("audit row");
        assert_eq!(actor, moderator.user_id);
        assert_eq!(subject, author.user_id);
        let (in_detail, channel_in_detail): (String, String) = sqlx::query_as(
            "SELECT detail #>> '{message_id}', detail #>> '{channel_id}' FROM audit_log WHERE action = 'message.delete'",
        )
        .fetch_one(&db.owner)
        .await
        .expect("audit detail");
        assert_eq!(in_detail, message_id);
        assert_eq!(channel_in_detail, channel_id);

        // Deleting scrubs the text out of the stored frames, and the audit row never had it.
        let leaks: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM outbox WHERE payload::text LIKE '%has to go%'), \
             (SELECT count(*) FROM audit_log WHERE detail::text LIKE '%has to go%')",
        )
        .fetch_one(&db.owner)
        .await
        .expect("leaks");
        assert_eq!(leaks, (0, 0), "{leaks:?}");

        // The author's own delete is unchanged: no actor on the frame, no audit row for it.
        let (status, mine) =
            send_message(&app, &author_token, &channel_id, json!({"body": "my own"})).await;
        assert_eq!(status, StatusCode::CREATED, "{mine}");
        next_type(&mut author_ws, "message.created").await;
        let mine_id = mine["id"].as_str().expect("message id").to_string();
        let (status, _) = Call::new(Method::DELETE, &format!("/v1/messages/{mine_id}"))
            .token(&author_token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let self_deleted = next_type(&mut author_ws, "message.deleted").await;
        assert_eq!(self_deleted["message"]["deleted_by"], Value::Null);
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'message.delete'")
            .fetch_one(&db.owner)
            .await
            .expect("audit count");
        assert_eq!(rows, 1);
    })
    .await;
}

#[tokio::test]
async fn a_member_without_the_bit_cannot_delete_and_a_direct_stays_author_only() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (moderator, moderator_token) = join(&db, &owner, "mod@tinyserver.test", "member").await;
        let (author, author_token) = join(&db, &owner, "author@tinyserver.test", "member").await;
        let (_member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let app = api::router(db.runtime.clone(), None);

        let (status, role) = Call::new(Method::POST, "/v1/roles")
            .token(&owner_token)
            .json(json!({"name": "Mods", "permissions": perm::MANAGE_MESSAGES}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{role}");
        let mods = role["id"].as_str().expect("role id").to_string();
        let (status, given) = Call::new(
            Method::PUT,
            &format!("/v1/members/{}/roles", moderator.user_id),
        )
        .token(&owner_token)
        .json(json!({ "role_ids": [mods] }))
        .send(&app)
        .await;
        assert_eq!(status, StatusCode::OK, "{given}");

        let (status, channel) = Call::new(Method::POST, "/v1/channels")
            .token(&owner_token)
            .json(json!({ "name": "general" }))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{channel}");
        let channel_id = channel["id"].as_str().expect("channel id").to_string();
        let (status, posted) =
            send_message(&app, &author_token, &channel_id, json!({"body": "kept"})).await;
        assert_eq!(status, StatusCode::CREATED, "{posted}");
        let message_id = posted["id"].as_str().expect("message id").to_string();

        // A member without the bit gets the refusal a non-author always got, and a message
        // that is not there stays "not found" for them.
        let (status, refused) = Call::new(Method::DELETE, &format!("/v1/messages/{message_id}"))
            .token(&member_token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
        assert_eq!(refused["error"], "forbidden");
        let (status, missing) = Call::new(
            Method::DELETE,
            "/v1/messages/00000000-0000-0000-0000-000000000000",
        )
        .token(&member_token)
        .send(&app)
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
        assert_eq!(missing["error"], "not_found");

        // A member who cannot view the channel still gets "not found", so a refusal never
        // says whether a message they may not see is there.
        let (status, private) = Call::new(Method::POST, "/v1/channels")
            .token(&owner_token)
            .json(json!({ "name": "private" }))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{private}");
        let private_id = private["id"].as_str().expect("channel id").to_string();
        let roles = get_json(&app, &owner_token, "/v1/roles").await;
        let everyone = roles
            .as_array()
            .expect("roles")
            .iter()
            .find(|role| role["name"] == "@everyone")
            .and_then(|role| role["id"].as_str())
            .expect("everyone")
            .to_string();
        let (status, seers) = Call::new(Method::POST, "/v1/roles")
            .token(&owner_token)
            .json(json!({"name": "Seers", "permissions": perm::VIEW_CHANNEL}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{seers}");
        let seers = seers["id"].as_str().expect("role id").to_string();
        let (status, given) = Call::new(
            Method::PUT,
            &format!("/v1/members/{}/roles", author.user_id),
        )
        .token(&owner_token)
        .json(json!({ "role_ids": [seers] }))
        .send(&app)
        .await;
        assert_eq!(status, StatusCode::OK, "{given}");
        for (role, allow, deny) in [(&everyone, 0, 1), (&seers, 1, 0)] {
            let (status, put) = Call::new(
                Method::PUT,
                &format!("/v1/channels/{private_id}/overrides/{role}"),
            )
            .token(&owner_token)
            .json(json!({"allow": allow, "deny": deny}))
            .send(&app)
            .await;
            assert_eq!(status, StatusCode::OK, "{put}");
        }
        let (status, hidden) = send_message(
            &app,
            &author_token,
            &private_id,
            json!({"body": "in private"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{hidden}");
        let hidden_id = hidden["id"].as_str().expect("message id").to_string();
        let (status, refused) = Call::new(Method::DELETE, &format!("/v1/messages/{hidden_id}"))
            .token(&member_token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");

        // The bit denied in the channel is a refusal. Allowed there, it works, so a server
        // can hand the delete to one channel only.
        for (allow, deny, want) in [
            (0, perm::MANAGE_MESSAGES, StatusCode::FORBIDDEN),
            (perm::MANAGE_MESSAGES, 0, StatusCode::NO_CONTENT),
        ] {
            let (status, put) = Call::new(
                Method::PUT,
                &format!("/v1/channels/{channel_id}/overrides/{mods}"),
            )
            .token(&owner_token)
            .json(json!({"allow": allow, "deny": deny}))
            .send(&app)
            .await;
            assert_eq!(status, StatusCode::OK, "{put}");
            let (status, gone) = Call::new(Method::DELETE, &format!("/v1/messages/{message_id}"))
                .token(&moderator_token)
                .send(&app)
                .await;
            assert_eq!(status, want, "{gone}");
        }
        let rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'message.delete'")
                .fetch_one(&db.owner)
                .await
                .expect("audit count");
        assert_eq!(rows, 1, "the refusals wrote no audit row");

        // A direct stays author-only: the other person in it has no bit to hold.
        let (status, direct) = Call::new(Method::POST, "/v1/directs")
            .token(&member_token)
            .json(json!({"user_id": author.user_id}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{direct}");
        let direct_id = direct["id"].as_str().expect("direct id").to_string();
        let (status, said) =
            send_message(&app, &author_token, &direct_id, json!({"body": "just us"})).await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        let said_id = said["id"].as_str().expect("message id").to_string();
        let (status, refused) = Call::new(Method::DELETE, &format!("/v1/messages/{said_id}"))
            .token(&member_token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
        let (status, _) = Call::new(Method::DELETE, &format!("/v1/messages/{said_id}"))
            .token(&author_token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);

        // An old all-bits value still validates, and a bit the server does not know is
        // dropped, not refused.
        let (status, legacy) = Call::new(Method::POST, "/v1/roles")
            .token(&owner_token)
            .json(json!({"name": "Legacy", "permissions": 2097151}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{legacy}");
        assert_eq!(legacy["permissions"], 2097151);
        let (status, high) = Call::new(Method::POST, "/v1/roles")
            .token(&owner_token)
            .json(json!({"name": "High", "permissions": 8388607}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{high}");
        assert_eq!(high["permissions"], perm::ALL);

        // A room override holds the bit now too.
        let (status, room) = Call::new(Method::POST, "/v1/rooms")
            .token(&owner_token)
            .json(json!({"name": "Lounge"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{room}");
        let room_id = room["id"].as_str().expect("room id").to_string();
        let (status, put) = Call::new(
            Method::PUT,
            &format!("/v1/rooms/{room_id}/overrides/{mods}"),
        )
        .token(&owner_token)
        .json(json!({"allow": perm::MANAGE_MESSAGES, "deny": 0}))
        .send(&app)
        .await;
        assert_eq!(status, StatusCode::OK, "{put}");
        let rooms = get_json(&app, &owner_token, "/v1/rooms").await;
        let stored = rooms
            .as_array()
            .expect("rooms")
            .iter()
            .find(|room| room["id"] == room_id)
            .expect("room")["overrides"]
            .as_array()
            .expect("overrides")
            .iter()
            .find(|stored| stored["role_id"] == mods)
            .expect("override")
            .clone();
        assert_eq!(stored["allow"], perm::MANAGE_MESSAGES);
    })
    .await;
}

#[tokio::test]
async fn a_message_can_be_pinned_listed_and_unpinned_and_a_delete_takes_its_pin() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (member, member_token) = join(&db, &owner, "pinner@tinyserver.test", "member").await;
        let app = api::router(db.runtime.clone(), None);

        let (status, channel) = Call::new(Method::POST, "/v1/channels")
            .token(&owner_token)
            .json(json!({"name": "general"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{channel}");
        let channel_id = channel["id"].as_str().expect("channel id").to_string();

        let (status, rules) = send_message(
            &app,
            &owner_token,
            &channel_id,
            json!({"body": "the rules"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{rules}");
        let rules_id = rules["id"].as_str().expect("message id").to_string();
        let (status, hello) =
            send_message(&app, &member_token, &channel_id, json!({"body": "hello"})).await;
        assert_eq!(status, StatusCode::CREATED, "{hello}");
        let hello_id = hello["id"].as_str().expect("message id").to_string();

        let (status, pinned) = pin(&app, &owner_token, &rules_id).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{pinned}");
        // Idempotent: the same pin again is still 204, and pins nothing twice.
        let (status, pinned) = pin(&app, &owner_token, &rules_id).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{pinned}");
        let (status, pinned) = pin(&app, &owner_token, &hello_id).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{pinned}");

        let pins = get_json(
            &app,
            &member_token,
            &format!("/v1/conversations/{channel_id}/pins"),
        )
        .await;
        assert_eq!(pins.as_array().expect("pins").len(), 2, "{pins}");
        // Newest pin first.
        assert_eq!(pins[0]["id"], hello_id);
        assert_eq!(pins[1]["id"], rules_id);
        assert_eq!(pins[1]["body"], "the rules");

        let (status, unpinned) = unpin(&app, &owner_token, &hello_id).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{unpinned}");
        // Idempotent: unpinning again is still 204.
        let (status, unpinned) = unpin(&app, &owner_token, &hello_id).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{unpinned}");
        let pins = get_json(
            &app,
            &owner_token,
            &format!("/v1/conversations/{channel_id}/pins"),
        )
        .await;
        assert_eq!(pins.as_array().expect("pins").len(), 1, "{pins}");
        assert_eq!(pins[0]["id"], rules_id);

        // Deleting a pinned message takes the pin with it.
        let (status, gone) = Call::new(Method::DELETE, &format!("/v1/messages/{rules_id}"))
            .token(&owner_token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{gone}");
        let pins = get_json(
            &app,
            &owner_token,
            &format!("/v1/conversations/{channel_id}/pins"),
        )
        .await;
        assert_eq!(pins.as_array().expect("pins").len(), 0, "{pins}");

        // A direct lets either person pin, with no permission bit.
        let (status, direct) = Call::new(Method::POST, "/v1/directs")
            .token(&owner_token)
            .json(json!({"user_id": member.user_id}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{direct}");
        let direct_id = direct["id"].as_str().expect("direct id").to_string();
        let (status, note) = send_message(
            &app,
            &owner_token,
            &direct_id,
            json!({"body": "for tonight"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{note}");
        let note_id = note["id"].as_str().expect("message id").to_string();
        let (status, pinned) = pin(&app, &member_token, &note_id).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{pinned}");
        let pins = get_json(
            &app,
            &member_token,
            &format!("/v1/conversations/{direct_id}/pins"),
        )
        .await;
        assert_eq!(pins.as_array().expect("pins").len(), 1, "{pins}");
        assert_eq!(pins[0]["id"], note_id);

        // A message that is not there is not pinned either.
        let (status, missing) =
            pin(&app, &owner_token, "00000000-0000-0000-0000-000000000001").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
        assert_eq!(missing["error"], "not_found");
    })
    .await;
}

#[tokio::test]
async fn the_51st_pin_is_pin_limit_and_an_unpin_frees_a_slot() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let app = api::router(db.runtime.clone(), None);
        let (status, channel) = Call::new(Method::POST, "/v1/channels")
            .token(&owner_token)
            .json(json!({"name": "general"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{channel}");
        let channel_id = channel["id"].as_str().expect("channel id").to_string();

        let mut ids = Vec::new();
        for n in 0..51 {
            let (status, message) = send_message(
                &app,
                &owner_token,
                &channel_id,
                json!({"body": format!("m{n}")}),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{message}");
            ids.push(message["id"].as_str().expect("message id").to_string());
        }
        for id in &ids[..50] {
            let (status, pinned) = pin(&app, &owner_token, id).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{pinned}");
        }
        let (status, refused) = pin(&app, &owner_token, &ids[50]).await;
        assert_eq!(status, StatusCode::CONFLICT, "{refused}");
        assert_eq!(refused["error"], "pin_limit");

        // One pin fewer, and the next fits again.
        let (status, unpinned) = unpin(&app, &owner_token, &ids[0]).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{unpinned}");
        let (status, pinned) = pin(&app, &owner_token, &ids[50]).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{pinned}");
        let pins = get_json(
            &app,
            &owner_token,
            &format!("/v1/conversations/{channel_id}/pins"),
        )
        .await;
        assert_eq!(pins.as_array().expect("pins").len(), 50);
    })
    .await;
}

#[tokio::test]
async fn pinning_follows_the_channel_override_mask() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (moderator, moderator_token) =
            join(&db, &owner, "mod@tinyserver.test", "member").await;
        let (_plain, plain_token) = join(&db, &owner, "plain@tinyserver.test", "member").await;
        let app = api::router(db.runtime.clone(), None);

        let (status, channel) = Call::new(Method::POST, "/v1/channels")
            .token(&owner_token)
            .json(json!({"name": "general"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{channel}");
        let channel_id = channel["id"].as_str().expect("channel id").to_string();
        let (status, notice) =
            send_message(&app, &owner_token, &channel_id, json!({"body": "read this"})).await;
        assert_eq!(status, StatusCode::CREATED, "{notice}");
        let notice_id = notice["id"].as_str().expect("message id").to_string();
        let (status, second) =
            send_message(&app, &owner_token, &channel_id, json!({"body": "and this"})).await;
        assert_eq!(status, StatusCode::CREATED, "{second}");
        let second_id = second["id"].as_str().expect("message id").to_string();

        // Crew holds manage_channels; Ghost holds it too, and nobody holds Ghost.
        let mut crew = String::new();
        let mut ghost = String::new();
        for (name, id) in [("Crew", &mut crew), ("Ghost", &mut ghost)] {
            let (status, role) = Call::new(Method::POST, "/v1/roles")
                .token(&owner_token)
                .json(json!({"name": name, "permissions": 512}))
                .send(&app)
                .await;
            assert_eq!(status, StatusCode::CREATED, "{role}");
            *id = role["id"].as_str().expect("role id").to_string();
        }
        let (status, given) = Call::new(
            Method::PUT,
            &format!("/v1/members/{}/roles", moderator.user_id),
        )
        .token(&owner_token)
        .json(json!({"role_ids": [crew]}))
        .send(&app)
        .await;
        assert_eq!(status, StatusCode::OK, "{given}");

        // A plain member may not pin; the moderator may.
        let (status, denied) = pin(&app, &plain_token, &notice_id).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
        assert_eq!(denied["error"], "forbidden");
        let (status, pinned) = pin(&app, &moderator_token, &notice_id).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{pinned}");

        // An allow on a role the member does not hold grants nothing.
        let (status, put) = Call::new(
            Method::PUT,
            &format!("/v1/channels/{channel_id}/overrides/{ghost}"),
        )
        .token(&owner_token)
        .json(json!({"allow": 512, "deny": 0}))
        .send(&app)
        .await;
        assert_eq!(status, StatusCode::OK, "{put}");
        let (status, denied) = pin(&app, &plain_token, &second_id).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

        // A deny on the role the moderator holds takes the permission away here.
        let (status, put) = Call::new(
            Method::PUT,
            &format!("/v1/channels/{channel_id}/overrides/{crew}"),
        )
        .token(&owner_token)
        .json(json!({"allow": 0, "deny": 512}))
        .send(&app)
        .await;
        assert_eq!(status, StatusCode::OK, "{put}");
        let (status, denied) = pin(&app, &moderator_token, &second_id).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

        // A timed out moderator may not pin or unpin either.
        sqlx::query(
            "UPDATE memberships SET timeout_until = now() + interval '1 day' WHERE user_id = $1::uuid",
        )
        .bind(&moderator.user_id)
        .execute(&db.owner)
        .await
        .expect("timeout");
        let (status, denied) = unpin(&app, &moderator_token, &notice_id).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

        // The list needs only view, and the still-pinned message is on it.
        let pins = get_json(
            &app,
            &plain_token,
            &format!("/v1/conversations/{channel_id}/pins"),
        )
        .await;
        assert_eq!(pins.as_array().expect("pins").len(), 1, "{pins}");
        assert_eq!(pins[0]["id"], notice_id);
    })
    .await;
}

#[tokio::test]
async fn pin_events_carry_ids_and_reach_only_the_conversations_audience() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (viewer, viewer_token) = join(&db, &owner, "viewer@tinyserver.test", "member").await;
        let (barred, barred_token) = join(&db, &owner, "barred@tinyserver.test", "member").await;
        let server = serve(&db, api::Limits::default()).await;
        let app = api::router(db.runtime.clone(), None);

        // A channel @everyone cannot view; Crew can. Set up before anyone connects.
        let (_, roles) = Call::new(Method::GET, "/v1/roles")
            .token(&owner_token)
            .send(&app)
            .await;
        let everyone = roles
            .as_array()
            .expect("roles")
            .iter()
            .find(|role| role["name"] == "@everyone")
            .and_then(|role| role["id"].as_str())
            .expect("everyone")
            .to_string();
        let (status, crew) = Call::new(Method::POST, "/v1/roles")
            .token(&owner_token)
            .json(json!({"name": "Crew", "permissions": 0, "color": "#22c55e"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{crew}");
        let crew = crew["id"].as_str().expect("crew id").to_string();
        let (status, given) = Call::new(
            Method::PUT,
            &format!("/v1/members/{}/roles", viewer.user_id),
        )
        .token(&owner_token)
        .json(json!({"role_ids": [crew]}))
        .send(&app)
        .await;
        assert_eq!(status, StatusCode::OK, "{given}");
        let (status, staff) = Call::new(Method::POST, "/v1/channels")
            .token(&owner_token)
            .json(json!({"name": "staff"}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{staff}");
        let staff_id = staff["id"].as_str().expect("channel id").to_string();
        for (role, allow, deny) in [(&everyone, 0, 1), (&crew, 1, 0)] {
            let (status, put) = Call::new(
                Method::PUT,
                &format!("/v1/channels/{staff_id}/overrides/{role}"),
            )
            .token(&owner_token)
            .json(json!({"allow": allow, "deny": deny}))
            .send(&app)
            .await;
            assert_eq!(status, StatusCode::OK, "{put}");
        }
        let (status, notice) =
            send_message(&app, &owner_token, &staff_id, json!({"body": "the plan"})).await;
        assert_eq!(status, StatusCode::CREATED, "{notice}");
        let notice_id = notice["id"].as_str().expect("message id").to_string();

        let (mut owner_ws, _) = connect(&server, &owner_token, None).await;
        let (mut viewer_ws, _) = connect(&server, &viewer_token, None).await;
        let (mut barred_ws, _) = connect(&server, &barred_token, None).await;

        let (status, pinned) = pin(&app, &owner_token, &notice_id).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{pinned}");
        for ws in [&mut owner_ws, &mut viewer_ws] {
            let event = next_type(ws, "pin.added").await;
            assert_eq!(event["conversation_id"], staff_id);
            assert_eq!(event["kind"], "channel");
            assert_eq!(event["message_id"], notice_id);
            assert_eq!(event["pinned_by"], owner.user_id);
            // Ids only: no message object, no text, no ciphertext.
            assert!(event.get("message").is_none(), "{event}");
            assert!(event.get("body").is_none(), "{event}");
            assert!(event.get("ciphertext").is_none(), "{event}");
        }
        // The member who cannot view the channel learns nothing.
        ping(&mut barred_ws).await;

        let (status, unpinned) = unpin(&app, &owner_token, &notice_id).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{unpinned}");
        let removed = next_type(&mut owner_ws, "pin.removed").await;
        assert_eq!(removed["message_id"], notice_id);
        assert_eq!(removed["pinned_by"], owner.user_id);
        next_type(&mut viewer_ws, "pin.removed").await;
        ping(&mut barred_ws).await;

        // A direct: the event goes to the two people and to no one else.
        let (status, direct) = Call::new(Method::POST, "/v1/directs")
            .token(&owner_token)
            .json(json!({"user_id": viewer.user_id}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{direct}");
        let direct_id = direct["id"].as_str().expect("direct id").to_string();
        let (status, note) =
            send_message(&app, &owner_token, &direct_id, json!({"body": "psst"})).await;
        assert_eq!(status, StatusCode::CREATED, "{note}");
        let note_id = note["id"].as_str().expect("message id").to_string();
        let (status, pinned) = pin(&app, &owner_token, &note_id).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{pinned}");
        for ws in [&mut owner_ws, &mut viewer_ws] {
            let event = next_type(ws, "pin.added").await;
            assert_eq!(event["kind"], "direct");
            assert_eq!(event["message_id"], note_id);
        }
        ping(&mut barred_ws).await;

        // Every stored pin event names its audience, and none names the barred member.
        let rows: Vec<(String, Option<Vec<String>>)> = sqlx::query_as(
            "SELECT topic, audience::text[] FROM outbox WHERE topic IN ('pin.added', 'pin.removed') ORDER BY id",
        )
        .fetch_all(&db.owner)
        .await
        .expect("outbox");
        assert!(rows.len() >= 3, "{rows:?}");
        for (topic, audience) in rows {
            let audience = audience.unwrap_or_else(|| panic!("{topic} has no audience"));
            assert!(!audience.is_empty(), "{topic} has an empty audience");
            assert!(
                audience.iter().all(|id| id != &barred.user_id),
                "{topic} names the barred member"
            );
        }

        // Whoever cannot view the channel gets not_found on the list, which says nothing.
        let (status, hidden) = Call::new(
            Method::GET,
            &format!("/v1/conversations/{staff_id}/pins"),
        )
        .token(&barred_token)
        .send(&app)
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{hidden}");
        assert_eq!(hidden["error"], "not_found");
    })
    .await;
}

async fn send_message(
    app: &Router,
    token: &str,
    conversation: &str,
    body: Value,
) -> (StatusCode, Value) {
    let path = format!("/v1/conversations/{conversation}/messages");
    Call::new(Method::POST, &path)
        .token(token)
        .json(body)
        .send(app)
        .await
}

async fn get_json(app: &Router, token: &str, path: &str) -> Value {
    let (status, value) = Call::new(Method::GET, path).token(token).send(app).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

async fn get_messages(app: &Router, token: &str, conversation: &str) -> (StatusCode, Value) {
    let path = format!("/v1/conversations/{conversation}/messages");
    Call::new(Method::GET, &path).token(token).send(app).await
}

async fn mark_read(app: &Router, token: &str, conversation: &str, message_id: &str) {
    let path = format!("/v1/conversations/{conversation}/read");
    let (status, value) = Call::new(Method::POST, &path)
        .token(token)
        .json(json!({"message_id": message_id}))
        .send(app)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{value}");
}

async fn pin(app: &Router, token: &str, message: &str) -> (StatusCode, Value) {
    let path = format!("/v1/messages/{message}/pin");
    Call::new(Method::PUT, &path).token(token).send(app).await
}

async fn unpin(app: &Router, token: &str, message: &str) -> (StatusCode, Value) {
    let path = format!("/v1/messages/{message}/pin");
    Call::new(Method::DELETE, &path)
        .token(token)
        .send(app)
        .await
}

async fn next_type(ws: &mut Ws, kind: &str) -> Value {
    loop {
        let value = durable(ws).await;
        if value["type"] == kind {
            return value;
        }
    }
}

/// One stored text file, built in memory. CRC-32 matches the ZIP spec.
fn stored_text_zip(name: &str, data: &[u8]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                if crc & 1 == 1 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    let name_bytes = name.as_bytes();
    let crc = crc32(data);
    let size = u32::try_from(data.len()).expect("zip size");
    let name_len = u16::try_from(name_bytes.len()).expect("zip name");
    let mut out = Vec::new();
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(data);
    let cd_offset = u32::try_from(out.len()).expect("cd offset");
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name_bytes);
    let cd_size = u32::try_from(out.len()).expect("cd size") - cd_offset;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn multipart(filename: &str, mime: &str, bytes: &[u8], fields: &[(&str, &str)]) -> Vec<u8> {
    let boundary = "TinyBoundary";
    let mut body = Vec::new();
    body.extend(format!("--{boundary}\r\n").as_bytes());
    body.extend(
        format!(
            "Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {mime}\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend(bytes);
    for (name, value) in fields {
        body.extend(
            format!("\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}")
                .as_bytes(),
        );
    }
    body.extend(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

async fn upload(
    app: &Router,
    token: &str,
    filename: &str,
    mime: &str,
    bytes: &[u8],
    fields: &[(&str, &str)],
) -> (StatusCode, Value) {
    let body = multipart(filename, mime, bytes, fields);
    let (status, _headers, bytes) = exchange(
        app,
        Method::POST,
        "/v1/media",
        token,
        "multipart/form-data; boundary=TinyBoundary",
        body,
    )
    .await;
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn download(app: &Router, token: &str, id: &str) -> (StatusCode, Vec<u8>) {
    let path = format!("/v1/media/{id}");
    let (status, headers, bytes) = download_at(app, token, &path).await;
    if status == StatusCode::OK {
        let mime = headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        assert!(!mime.is_empty(), "download content type");
    }
    (status, bytes)
}

async fn download_at(
    app: &Router,
    token: &str,
    path: &str,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    exchange(app, Method::GET, path, token, "", Vec::new()).await
}

fn header_str(headers: &axum::http::HeaderMap, name: axum::http::HeaderName) -> &str {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
}

async fn exchange(
    app: &Router,
    method: Method,
    path: &str,
    token: &str,
    content_type: &str,
    body: Vec<u8>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"));
    if !content_type.is_empty() {
        request = request.header("content-type", content_type);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body)).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

async fn insert_test_group(
    owner_pool: &db::PgPool,
    creator: &str,
    members: &[&str],
    name: &str,
) -> String {
    let group_id: String = sqlx::query_scalar(
        "INSERT INTO group_dms (name, created_by, member_key)
         VALUES ($1, $2::uuid, app_group_member_key($3::uuid[]))
         RETURNING id::text",
    )
    .bind(name)
    .bind(creator)
    .bind(members)
    .fetch_one(owner_pool)
    .await
    .expect("insert group_dms");
    for member in members {
        sqlx::query("UPDATE memberships SET groups_seen_at = now() WHERE user_id = $1::uuid")
            .bind(member)
            .execute(owner_pool)
            .await
            .expect("mark test member groups-capable");
        sqlx::query(
            "INSERT INTO group_dm_members (group_dm_id, user_id) VALUES ($1::uuid, $2::uuid)",
        )
        .bind(&group_id)
        .bind(member)
        .execute(owner_pool)
        .await
        .expect("insert group_dm_members");
    }
    group_id
}

#[tokio::test]
async fn group_conversation_messages_audience_reads_typing_and_isolation() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (ada, ada_token) = join(&db, &owner, "ada-g61@tinyserver.test", "member").await;
        let (bea, bea_token) = join(&db, &owner, "bea-g61@tinyserver.test", "member").await;
        let (cy, cy_token) = join(&db, &owner, "cy-g61@tinyserver.test", "member").await;
        let (outsider, outsider_token) =
            join(&db, &owner, "out-g61@tinyserver.test", "member").await;
        let app = api::router(db.runtime.clone(), None);

        let group_id = insert_test_group(
            &db.owner,
            &ada.user_id,
            &[&ada.user_id, &bea.user_id, &cy.user_id],
            "Crew",
        )
        .await;

        // Upload a clean attachment as Ada and attach it to a group message.
        let (up_status, uploaded) = upload(
            &app,
            &ada_token,
            "note.txt",
            "text/plain",
            b"hello group",
            &[],
        )
        .await;
        assert_eq!(up_status, StatusCode::CREATED, "{uploaded}");
        let file_id = uploaded["id"].as_str().expect("attachment id").to_string();

        // Ada posts, lists, edits, reacts, and deletes in the group.
        let (status, msg) = send_message(
            &app,
            &ada_token,
            &group_id,
            json!({"body": "hello crew", "attachment_ids": [file_id]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{msg}");
        let msg_id = msg["id"].as_str().expect("msg id").to_string();

        let (status, listed) = get_messages(&app, &bea_token, &group_id).await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        assert_eq!(listed.as_array().map(Vec::len), Some(1));
        assert_eq!(listed[0]["id"], msg_id);

        // Media is downloadable by group members, 404 for outsider and owner outside the group.
        let (status, bytes) = download(&app, &cy_token, &file_id).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, b"hello group");

        for (label, tok) in [("outsider", &outsider_token), ("owner", &owner_token)] {
            let (st, _) = get_messages(&app, tok, &group_id).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{label} list messages");
            let (st, _) = send_message(&app, tok, &group_id, json!({"body": "hi"})).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{label} post message");
            let (st, _) = Call::new(Method::PATCH, &format!("/v1/messages/{msg_id}"))
                .token(tok)
                .json(json!({"body": "tamper"}))
                .send(&app)
                .await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{label} edit message");
            let (st, _) = Call::new(Method::PUT, &format!("/v1/messages/{msg_id}/reactions"))
                .token(tok)
                .json(json!({"emoji": "👍"}))
                .send(&app)
                .await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{label} react");
            let (st, _) = Call::new(Method::DELETE, &format!("/v1/messages/{msg_id}"))
                .token(tok)
                .send(&app)
                .await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{label} delete");
            let (st, _) = download(&app, tok, &file_id).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{label} media");
        }

        // Edit and react as members; Bea cannot edit or delete Ada's message (author-only).
        let (st, edited) = Call::new(Method::PATCH, &format!("/v1/messages/{msg_id}"))
            .token(&ada_token)
            .json(json!({"body": "hello crew edited"}))
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::OK, "{edited}");
        let (st, denied) = Call::new(Method::DELETE, &format!("/v1/messages/{msg_id}"))
            .token(&bea_token)
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{denied}");

        let (st, reaction) = Call::new(Method::PUT, &format!("/v1/messages/{msg_id}/reactions"))
            .token(&bea_token)
            .json(json!({"emoji": "🎉"}))
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::OK, "{reaction}");

        // Mark read writes `kind = 'group'` and emits NO outbox row.
        let before_read: i64 = sqlx::query_scalar("SELECT coalesce(max(id), 0) FROM outbox")
            .fetch_one(&db.owner)
            .await
            .expect("max outbox");
        mark_read(&app, &bea_token, &group_id, &msg_id).await;
        let read_kind: String = sqlx::query_scalar(
            "SELECT kind FROM reads WHERE user_id = $1::uuid AND conversation_id = $2::uuid",
        )
        .bind(&bea.user_id)
        .bind(&group_id)
        .fetch_one(&db.owner)
        .await
        .expect("read row");
        assert_eq!(read_kind, "group");
        let after_read: i64 = sqlx::query_scalar("SELECT coalesce(max(id), 0) FROM outbox")
            .fetch_one(&db.owner)
            .await
            .expect("max outbox after read");
        assert_eq!(
            before_read, after_read,
            "group read must emit no outbox row"
        );

        // Typing recipients are the other group members only.
        let mut recipients = db::typing_recipients(&db.runtime, &ada, &group_id)
            .await
            .expect("typing recipients");
        recipients.sort();
        let mut expected_others = vec![bea.user_id.clone(), cy.user_id.clone()];
        expected_others.sort();
        assert_eq!(recipients, expected_others);

        // Delete the message as Ada and verify every group outbox row has the exact member audience.
        let (st, _) = Call::new(Method::DELETE, &format!("/v1/messages/{msg_id}"))
            .token(&ada_token)
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        let rows: Vec<(String, Option<Vec<String>>)> = sqlx::query_as(
            "SELECT topic, ARRAY(SELECT u::text FROM unnest(audience) AS u ORDER BY u::text)
             FROM outbox
             WHERE payload ->> 'conversation_id' = $1",
        )
        .bind(&group_id)
        .fetch_all(&db.owner)
        .await
        .expect("outbox rows");
        assert!(!rows.is_empty());
        let mut expected_all = vec![ada.user_id.clone(), bea.user_id.clone(), cy.user_id.clone()];
        expected_all.sort();
        for (topic, audience) in rows {
            let audience = audience.unwrap_or_default();
            assert!(!audience.is_empty(), "{topic} had empty/null audience");
            assert_eq!(audience, expected_all, "{topic} audience mismatch");
        }

        // Guard: app_outbox_append refuses a group payload with NULL or empty audience.
        let null_err = sqlx::query(
            "SELECT app_outbox_append('group.updated', jsonb_build_object('group_id', $1), NULL)",
        )
        .bind(&group_id)
        .execute(&db.owner)
        .await;
        assert!(null_err.is_err(), "NULL audience on group event must fail");

        // Channel id does not open as group and group id does not open as channel.
        let (st, ch) = Call::new(Method::POST, "/v1/channels")
            .token(&owner_token)
            .json(json!({"name": "not-a-group"}))
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::CREATED, "{ch}");
        let channel_id = ch["id"].as_str().expect("channel id").to_string();
        let (st, _) = Call::new(Method::PATCH, &format!("/v1/channels/{group_id}"))
            .token(&owner_token)
            .json(json!({"name": "nope"}))
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let is_group_member: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM group_dms WHERE id = $1::uuid)")
                .bind(&channel_id)
                .fetch_one(&db.owner)
                .await
                .expect("check");
        assert!(!is_group_member);

        // Suppress unused variable warning for outsider.
        assert_ne!(outsider.user_id, ada.user_id);
    })
    .await;
}

#[tokio::test]
async fn group_membership_follows_kick_ban_account_delete_timeout_and_sweep() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = session(&db, &owner.user_id).await;
        let (ada, ada_token) = join(&db, &owner, "ada-g61b@tinyserver.test", "member").await;
        let (bea, bea_token) = join(&db, &owner, "bea-g61b@tinyserver.test", "member").await;
        let (cy, cy_token) = join(&db, &owner, "cy-g61b@tinyserver.test", "member").await;
        let (dee, dee_token) = join(&db, &owner, "dee-g61b@tinyserver.test", "member").await;
        let app = api::router(db.runtime.clone(), None);

        let group_id = insert_test_group(
            &db.owner,
            &ada.user_id,
            &[&ada.user_id, &bea.user_id, &cy.user_id, &dee.user_id],
            "Squad",
        )
        .await;

        let (st, msg) = send_message(&app, &ada_token, &group_id, json!({"body": "first"})).await;
        assert_eq!(st, StatusCode::CREATED, "{msg}");
        let msg_id = msg["id"].as_str().expect("msg id").to_string();
        mark_read(&app, &bea_token, &group_id, &msg_id).await;
        mark_read(&app, &cy_token, &group_id, &msg_id).await;

        let key_before: Vec<u8> =
            sqlx::query_scalar("SELECT member_key FROM group_dms WHERE id = $1::uuid")
                .bind(&group_id)
                .fetch_one(&db.owner)
                .await
                .expect("member_key");

        // Timeout keeps membership, blocks post, allows read.
        sqlx::query(
            "UPDATE memberships SET timeout_until = now() + interval '1 day' WHERE user_id = $1::uuid",
        )
        .bind(&dee.user_id)
        .execute(&db.owner)
        .await
        .expect("timeout");
        let (st, _) = get_messages(&app, &dee_token, &group_id).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = send_message(&app, &dee_token, &group_id, json!({"body": "muted"})).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let key_after_timeout: Vec<u8> =
            sqlx::query_scalar("SELECT member_key FROM group_dms WHERE id = $1::uuid")
                .bind(&group_id)
                .fetch_one(&db.owner)
                .await
                .expect("member_key");
        assert_eq!(key_before, key_after_timeout);

        // Kick Bea: removes group_dm_members row, removes reads row, updates member_key.
        let (st, _) = Call::new(Method::DELETE, &format!("/v1/members/{}", bea.user_id))
            .token(&owner_token)
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        let bea_read_left: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM reads WHERE user_id = $1::uuid AND kind = 'group' AND conversation_id = $2::uuid",
        )
        .bind(&bea.user_id)
        .bind(&group_id)
        .fetch_one(&db.owner)
        .await
        .expect("reads count");
        assert_eq!(bea_read_left, 0);
        let key_after_kick: Vec<u8> =
            sqlx::query_scalar("SELECT member_key FROM group_dms WHERE id = $1::uuid")
                .bind(&group_id)
                .fetch_one(&db.owner)
                .await
                .expect("member_key");
        assert_ne!(key_before, key_after_kick);

        // Ban Cy: removes membership & reads.
        let (st, _) = Call::new(Method::POST, "/v1/bans")
            .token(&owner_token)
            .json(json!({"user_id": cy.user_id}))
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::CREATED);
        let cy_in: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM group_dm_members WHERE group_dm_id = $1::uuid AND user_id = $2::uuid)",
        )
        .bind(&group_id)
        .bind(&cy.user_id)
        .fetch_one(&db.owner)
        .await
        .expect("cy membership");
        assert!(!cy_in);

        // Account deletion of Dee: removes membership.
        let (st, _) = Call::new(Method::DELETE, "/v1/me")
            .token(&dee_token)
            .json(json!({"confirm": "delete my account"}))
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // Kick Ada (last member): group is now memberless and cleaned up by sweep.
        let (st, _) = Call::new(Method::DELETE, &format!("/v1/members/{}", ada.user_id))
            .token(&owner_token)
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        db::sweep(&db.runtime).await.expect("sweep");
        let group_exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM group_dms WHERE id = $1::uuid)")
                .bind(&group_id)
                .fetch_one(&db.owner)
                .await
                .expect("group exists");
        assert!(!group_exists, "memberless group should be removed by sweep");
    })
    .await;
}
