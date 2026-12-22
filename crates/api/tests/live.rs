//! `GET /v1/live` through a bound listener against a real Postgres. See `common` for the
//! environment.

mod common;

use std::time::Duration;

use api::Limits;
use common::live::*;
use common::{first_owner, invite_hash, join, profile, run, session, ISSUER};
use db::Wrote;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::{self, Message};

#[tokio::test]
async fn a_socket_gets_ready_and_answers_ping() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;

        let (mut ws, ready) = connect(&server, &token, None).await;
        assert!(ready["seq"].is_i64(), "{ready}");
        assert_eq!(
            ready["me"],
            json!({"user_id": owner.user_id, "role": "owner"})
        );
        assert_eq!(ready["online"], json!([owner.user_id]));
        assert_eq!(ready["calls"], json!([]));

        ping(&mut ws).await;
        ws.send(Message::text(r#"{"type":"call.candidate","ref":"7"}"#))
            .await
            .expect("send");
        assert_eq!(
            durable(&mut ws).await,
            json!({"type": "error", "ref": "7", "code": "unknown_type"})
        );
        ws.send(Message::text(r#"{"type":"call.join","ref":"8"}"#))
            .await
            .expect("send");
        assert_eq!(
            durable(&mut ws).await,
            json!({"type": "error", "ref": "8", "code": "bad_frame"})
        );
        ws.send(Message::text("not json")).await.expect("send");
        assert_eq!(
            durable(&mut ws).await,
            json!({"type": "error", "code": "bad_frame"})
        );
    })
    .await;
}

#[tokio::test]
async fn a_bad_token_is_refused_before_the_upgrade() {
    run(|db| async move {
        first_owner(&db).await;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;

        for (token, query, status) in [
            ("not-a-session", "", 401),
            ("", "", 401),
            (token.as_str(), "?since=-1", 400),
        ] {
            match attempt(&server, token, query).await {
                Err(tungstenite::Error::Http(response)) => {
                    assert_eq!(response.status().as_u16(), status, "{token} {query}");
                }
                Err(error) => panic!("unexpected error: {error}"),
                Ok(_) => panic!("upgraded with {token:?} {query:?}"),
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_room_the_owner_makes_reaches_a_member() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let server = serve(&db, Limits::default()).await;

        let (mut ws, ready) = connect(&server, &member_token, None).await;
        let made = room(&db, &owner, "Lobby").await;
        let event = durable(&mut ws).await;
        assert_eq!(event["type"], "room.created", "{event}");
        assert!(seq(&event) > seq(&ready));
        assert_eq!(
            event["room"],
            json!({
                "id": made.id,
                "name": "Lobby",
                "created_by": owner.user_id,
                "created_at": made.created_at,
                "category_id": null,
                "position": 1,
                "topic": "",
                "user_limit": 0,
                "bitrate_kbps": 64,
                "ptt_only": false,
                "video_enabled": true,
                "e2ee_required": false,
                "overrides": [],
            })
        );

        db::rename_me(&db.runtime, &member, "Renamed")
            .await
            .expect("rename");
        let event = durable(&mut ws).await;
        assert_eq!(event["type"], "member.renamed", "{event}");
        assert_eq!(
            event["member"],
            json!({"user_id": member.user_id, "display_name": "Renamed", "role": "member",
                   "owner": false, "roles": [], "avatar": null})
        );
    })
    .await;
}

#[tokio::test]
async fn invite_events_reach_admins_and_not_members() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (_, admin_token) = join(&db, &owner, "admin@tinyserver.test", "admin").await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let server = serve(&db, Limits::default()).await;
        let (mut admin_ws, _) = connect(&server, &admin_token, None).await;
        let (mut member_ws, _) = connect(&server, &member_token, None).await;

        let Ok(Wrote::Fresh(issued)) = db::create_invite(&db.runtime, &owner, "member", None).await
        else {
            panic!("invite");
        };
        let event = durable(&mut admin_ws).await;
        assert_eq!(event["type"], "invite.created", "{event}");
        assert_eq!(event["invite"]["id"], issued.id);
        assert_eq!(event["invite"]["role"], "member");
        assert_eq!(event["invite"]["accepted_by"], Value::Null);

        let mut new = profile("new@tinyserver.test");
        new.name = Some("New".to_string());
        db::sign_in(
            &db.runtime,
            &new,
            Some(&invite_hash(&issued.token)),
            db::Groups::default(),
        )
        .await
        .expect("accept");
        let event = durable(&mut admin_ws).await;
        assert_eq!(event["type"], "invite.accepted", "{event}");
        let joined_id = event["invite"]["accepted_by"].clone();
        assert!(joined_id.is_string(), "{event}");
        let event = durable(&mut admin_ws).await;
        assert_eq!(event["type"], "member.joined", "{event}");
        assert_eq!(
            event["member"],
            json!({"user_id": joined_id, "display_name": "New", "role": "member", "owner": false, "roles": [], "avatar": null})
        );

        let Ok(Wrote::Fresh(second)) = db::create_invite(&db.runtime, &owner, "admin", None).await
        else {
            panic!("invite");
        };
        db::revoke_invite(&db.runtime, &owner, &second.id)
            .await
            .expect("revoke");
        assert_eq!(durable(&mut admin_ws).await["type"], "invite.created");
        let event = durable(&mut admin_ws).await;
        assert_eq!(
            event,
            json!({"type": "invite.revoked", "seq": event["seq"], "invite_id": second.id})
        );

        room(&db, &owner, "After").await;
        // The member saw the join but none of the invite events.
        assert_eq!(durable(&mut member_ws).await["type"], "member.joined");
        assert_eq!(durable(&mut member_ws).await["type"], "room.created");

        // A member promoted to admin starts getting invite events on the same socket.
        db::set_member_role(&db.runtime, &owner, &member.user_id, "admin")
            .await
            .expect("promote");
        let event = durable(&mut member_ws).await;
        assert_eq!(event["type"], "member.role", "{event}");
        assert_eq!(event["member"]["role"], "admin");
        let event = durable(&mut member_ws).await;
        assert_eq!(event["type"], "member.roles", "{event}");
        assert_eq!(event["member"]["roles"].as_array().map(Vec::len), Some(1));
        db::create_invite(&db.runtime, &owner, "member", None)
            .await
            .expect("invite");
        assert_eq!(durable(&mut member_ws).await["type"], "invite.created");
    })
    .await;
}

#[tokio::test]
async fn a_socket_resumes_from_since() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (_, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let server = serve(&db, Limits::default()).await;

        let (mut ws, ready) = connect(&server, &member_token, None).await;
        let since = seq(&ready);
        ws.close(None).await.expect("close");

        let made = room(&db, &owner, "First").await;
        db::rename_room(&db.runtime, &owner, &made.id, "Second")
            .await
            .expect("rename");

        let (mut ws, ready) = connect(&server, &member_token, Some(since)).await;
        assert_eq!(seq(&ready), since);
        let created = durable(&mut ws).await;
        assert_eq!(created["type"], "room.created", "{created}");
        assert_eq!(created["room"]["name"], "First");
        let renamed = durable(&mut ws).await;
        assert_eq!(renamed["type"], "room.renamed", "{renamed}");
        assert_eq!(renamed["room"]["name"], "Second");
        assert!(since < seq(&created) && seq(&created) < seq(&renamed));
        // Clients from before room.updated read room.renamed; newer ones refetch on either.
        let updated = durable(&mut ws).await;
        assert_eq!(updated["type"], "room.updated", "{updated}");
        assert_eq!(updated["room"]["name"], "Second");

        // Caught up, the same socket carries what happens next.
        db::delete_room(&db.runtime, &owner, &made.id)
            .await
            .expect("delete");
        let deleted = durable(&mut ws).await;
        assert_eq!(
            deleted,
            json!({"type": "room.deleted", "seq": deleted["seq"], "room_id": made.id})
        );
        assert!(seq(&deleted) > seq(&renamed));

        // Resuming from the newest seq replays nothing.
        ws.close(None).await.expect("close");
        let (mut ws, ready) = connect(&server, &member_token, Some(seq(&deleted))).await;
        assert_eq!(seq(&ready), seq(&deleted));
        ping(&mut ws).await;
    })
    .await;
}

#[tokio::test]
async fn too_old_a_since_gets_resync() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (_, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        room(&db, &owner, "Old").await;
        let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM outbox")
            .fetch_one(&db.owner)
            .await
            .expect("count");
        sqlx::query("UPDATE outbox SET created_at = now() - interval '2 days'")
            .execute(&db.owner)
            .await
            .expect("age the outbox");
        let swept = db::sweep(&db.runtime).await.expect("sweep");
        assert_eq!(swept.events, kept);
        assert!(kept >= 3);
        let server = serve(&db, Limits::default()).await;

        let mut ws = attempt(&server, &member_token, "?since=0")
            .await
            .expect("connect");
        assert_eq!(frame(&mut ws).await, json!({"type": "resync"}));
        assert_eq!(close_code(&mut ws).await, 4002);

        // A seq the server never issued is also resync.
        let mut ws = attempt(&server, &member_token, "?since=999999")
            .await
            .expect("connect");
        assert_eq!(frame(&mut ws).await, json!({"type": "resync"}));
        assert_eq!(close_code(&mut ws).await, 4002);

        // Without since, the socket starts at the pruned head.
        let (_, ready) = connect(&server, &member_token, None).await;
        assert!(seq(&ready) >= kept);
    })
    .await;
}

#[tokio::test]
async fn a_removed_member_is_closed_with_4003() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut ws, _) = connect(&server, &member_token, None).await;

        db::remove_member(&db.runtime, &owner, &member.user_id, None)
            .await
            .expect("remove");
        let event = durable(&mut ws).await;
        assert_eq!(event["type"], "member.removed", "{event}");
        assert_eq!(event["user_id"], member.user_id);
        assert_eq!(close_code(&mut ws).await, 4003);

        let event = durable(&mut owner_ws).await;
        assert_eq!(event["type"], "member.removed", "{event}");
        ping(&mut owner_ws).await;

        match attempt(&server, &member_token, "").await {
            Err(tungstenite::Error::Http(response)) => assert_eq!(response.status(), 401),
            other => panic!("expected 401, got {:?}", other.map(|_| ())),
        }
    })
    .await;
}

#[tokio::test]
async fn sign_out_and_a_provider_logout_close_other_sockets() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, first) = join(&db, &owner, "member@tinyserver.test", "member").await;
        // A session from the provider session "sid-1", as a redeemed one-time code opens it.
        let verifier = "v".repeat(43);
        let code = db::issue_code(
            &db.runtime,
            &member.user_id,
            &db::s256(&verifier),
            ISSUER,
            Some("sid-1"),
        )
        .await
        .expect("code");
        let second = db::redeem_code(&db.runtime, &code, &verifier, 30)
            .await
            .expect("second session")
            .token;
        let third = session(&db, &member.user_id).await;
        let server = serve(&db, Limits::default()).await;
        let (mut first_ws, _) = connect(&server, &first, None).await;
        let (mut second_ws, _) = connect(&server, &second, None).await;
        let (mut third_ws, _) = connect(&server, &third, None).await;

        db::close_session(&db.runtime, &third)
            .await
            .expect("sign out");
        assert_eq!(close_code(&mut third_ws).await, 4001);

        let ended = db::end_provider_sessions(&db.runtime, ISSUER, None, Some("sid-1"))
            .await
            .expect("back-channel logout");
        assert_eq!(ended, 1);
        assert_eq!(close_code(&mut second_ws).await, 4001);
        ping(&mut first_ws).await;

        db::close_all_sessions(&db.runtime, &member)
            .await
            .expect("sign out everywhere");
        assert_eq!(close_code(&mut first_ws).await, 4001);
    })
    .await;
}

#[tokio::test]
async fn a_session_deleted_without_an_event_closes_on_the_next_check() {
    run(|db| async move {
        first_owner(&db).await;
        let limits = Limits {
            recheck: Duration::from_millis(200),
            ..Limits::default()
        };
        let server = serve(&db, limits).await;
        let token = owner_token(&db).await;
        let (mut ws, _) = connect(&server, &token, None).await;
        ping(&mut ws).await;

        sqlx::query("DELETE FROM sessions")
            .execute(&db.owner)
            .await
            .expect("delete sessions");
        assert_eq!(close_code(&mut ws).await, 4001);
    })
    .await;
}

#[tokio::test]
async fn two_sockets_for_one_person_are_one_presence() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let limits = Limits {
            presence_grace: Duration::from_millis(200),
            ..Limits::default()
        };
        let server = serve(&db, limits).await;
        let token = owner_token(&db).await;
        let (mut watcher, ready) = connect(&server, &token, None).await;
        assert_eq!(ready["online"], json!([owner.user_id]));

        let (mut one, _) = connect(&server, &member_token, None).await;
        assert_eq!(
            frame(&mut watcher).await,
            json!({"type": "presence", "user_id": member.user_id, "online": true})
        );
        let (mut two, _) = connect(&server, &member_token, None).await;
        room(&db, &owner, "Marker").await;
        assert_eq!(frame(&mut watcher).await["type"], "room.created");

        let (_, ready) = connect(&server, &token, None).await;
        let mut expected = vec![owner.user_id.clone(), member.user_id.clone()];
        expected.sort();
        assert_eq!(ready["online"], json!(expected));

        one.close(None).await.expect("close");
        tokio::time::sleep(Duration::from_millis(400)).await;
        room(&db, &owner, "Still online").await;
        assert_eq!(frame(&mut watcher).await["type"], "room.created");

        two.close(None).await.expect("close");
        assert_eq!(
            frame(&mut watcher).await,
            json!({"type": "presence", "user_id": member.user_id, "online": false})
        );
    })
    .await;
}

#[tokio::test]
async fn a_member_sets_a_state_and_a_text_and_the_other_sockets_hear_it() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;
        let (mut watcher, _) = connect(&server, &token, None).await;

        let (mut member_ws, _) = connect(&server, &member_token, None).await;
        assert_eq!(
            frame(&mut watcher).await,
            json!({"type": "presence", "user_id": member.user_id, "online": true})
        );

        let reply = answer(
            &mut member_ws,
            json!({"type": "presence.set", "ref": "p1", "state": "idle"}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "p1"}));
        assert_eq!(
            frame(&mut watcher).await,
            json!({"type": "presence", "user_id": member.user_id, "online": true, "state": "idle"})
        );

        let reply = answer(
            &mut member_ws,
            json!({"type": "presence.set", "ref": "p2", "state": "dnd", "text": "  back at 4  "}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "p2"}));
        assert_eq!(
            frame(&mut watcher).await,
            json!({"type": "presence", "user_id": member.user_id, "online": true, "state": "dnd", "text": "back at 4"})
        );

        // Over the cap, and a control character: refused, and nothing broadcast.
        let long = "x".repeat(129);
        let reply = answer(
            &mut member_ws,
            json!({"type": "presence.set", "ref": "p3", "state": "idle", "text": long}),
        )
        .await;
        assert_eq!(reply, json!({"type": "error", "ref": "p3", "code": "bad_frame"}));
        let reply = answer(
            &mut member_ws,
            json!({"type": "presence.set", "ref": "p4", "state": "idle", "text": "line\nbreak"}),
        )
        .await;
        assert_eq!(reply, json!({"type": "error", "ref": "p4", "code": "bad_frame"}));
        let reply = answer(
            &mut member_ws,
            json!({"type": "presence.set", "ref": "p5", "state": "away"}),
        )
        .await;
        assert_eq!(reply, json!({"type": "error", "ref": "p5", "code": "bad_frame"}));

        // The refused frames reached nobody: the next frame the watcher sees is the clear.
        let reply = answer(
            &mut member_ws,
            json!({"type": "presence.set", "ref": "p6", "state": "online"}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "p6"}));
        assert_eq!(
            frame(&mut watcher).await,
            json!({"type": "presence", "user_id": member.user_id, "online": true, "state": "online"})
        );
    })
    .await;
}

/// `typing` has a rate of its own. Every frame costs a database round trip and a fan-out to the
/// conversation, so the 20 a second that every client frame shares is too many (issue #99,
/// SF-6). A released client sends one every 8 s at most and never meets the rate: its first
/// frame is relayed at once. A frame past it is `slow_down`, reaches nobody, and closes nothing.
#[tokio::test]
async fn typing_past_its_own_rate_is_refused_and_reaches_nobody() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let (_, other_token) = join(&db, &owner, "other@tinyserver.test", "member").await;
        let server = serve(&db, Limits::default()).await;
        let (mut owner_ws, _) = connect(&server, &owner_token(&db).await, None).await;
        let (mut other_ws, _) = connect(&server, &other_token, None).await;
        let (mut member_ws, _) = connect(&server, &member_token, None).await;
        let channels = db::list_channels(&db.runtime, &member)
            .await
            .expect("channels");
        let general = channels
            .as_array()
            .expect("channels")
            .iter()
            .find(|channel| channel["name"] == "general")
            .expect("the seeded general channel")["id"]
            .as_str()
            .expect("channel id")
            .to_string();

        // Twenty in a row: far past any typing rate, and inside the 40-frame burst of the
        // socket's message rate, so each one is answered on its own.
        let mut replies = Vec::new();
        for n in 0..20_u32 {
            replies.push(
                answer(
                    &mut member_ws,
                    json!({"type": "typing", "ref": format!("t{n}"), "conversation_id": general}),
                )
                .await,
            );
        }
        assert_eq!(replies[0], json!({"type": "ok", "ref": "t0"}));
        let mut relayed = 0;
        let mut refused = 0;
        for (n, reply) in replies.iter().enumerate() {
            let reference = format!("t{n}");
            if reply["type"] == "ok" {
                assert_eq!(*reply, json!({"type": "ok", "ref": reference}), "reply {n}");
                relayed += 1;
            } else {
                assert_eq!(
                    *reply,
                    json!({"type": "error", "ref": reference, "code": "slow_down"}),
                    "reply {n}"
                );
                refused += 1;
            }
        }
        assert!(
            refused > 0,
            "twenty typing frames in a row were all relayed: typing has no rate of its own"
        );
        assert!(relayed > 0, "the first frames pass the burst");

        // Each relayed frame reached the other members exactly once, in the shape every
        // client knows. A refused one reached nobody: the next frame on each socket is the
        // pong, and the sender's socket is still open.
        for ws in [&mut owner_ws, &mut other_ws] {
            for _ in 0..relayed {
                assert_eq!(
                    durable(ws).await,
                    json!({"type": "typing", "conversation_id": general, "user_id": member.user_id})
                );
            }
            ping(ws).await;
        }
        ping(&mut member_ws).await;
    })
    .await;
}

#[tokio::test]
async fn a_rolled_back_write_emits_nothing() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;
        let (mut ws, _) = connect(&server, &token, None).await;

        let mut tx = db.runtime.begin().await.expect("begin");
        sqlx::query("SELECT app_emit('room.created', '{\"room\": {\"name\": \"Ghost\"}}')")
            .execute(&mut *tx)
            .await
            .expect("emit");
        tx.rollback().await.expect("rollback");
        let refused = db::set_member_role(&db.runtime, &owner, &owner.user_id, "member").await;
        assert!(matches!(refused, Err(db::CommunityError::LastOwner)));

        room(&db, &owner, "Real").await;
        let event = durable(&mut ws).await;
        assert_eq!(event["room"]["name"], "Real", "{event}");
    })
    .await;
}

#[tokio::test]
async fn the_runtime_role_cannot_write_the_outbox_directly() {
    run(|db| async move {
        first_owner(&db).await;
        let error =
            sqlx::query("INSERT INTO outbox (topic, payload) VALUES ('room.created', '{}')")
                .execute(&db.runtime)
                .await
                .expect_err("insert is revoked");
        assert_eq!(common::sqlstate(&error), "42501");
        let error = sqlx::query("DELETE FROM outbox")
            .execute(&db.runtime)
            .await
            .expect_err("delete is revoked");
        assert_eq!(common::sqlstate(&error), "42501");
    })
    .await;
}

#[tokio::test]
async fn a_fourth_socket_closes_the_oldest() {
    run(|db| async move {
        first_owner(&db).await;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;
        let (mut oldest, _) = connect(&server, &token, None).await;
        let (mut b, _) = connect(&server, &token, None).await;
        let (mut c, _) = connect(&server, &token, None).await;
        let (mut d, _) = connect(&server, &token, None).await;
        assert_eq!(close_code(&mut oldest).await, 4008);
        for ws in [&mut b, &mut c, &mut d] {
            ping(ws).await;
        }
    })
    .await;
}

#[tokio::test]
async fn the_total_cap_refuses_before_the_upgrade() {
    run(|db| async move {
        first_owner(&db).await;
        let limits = Limits {
            sockets_total: 1,
            ..Limits::default()
        };
        let server = serve(&db, limits).await;
        let token = owner_token(&db).await;
        let (mut ws, _) = connect(&server, &token, None).await;
        match attempt(&server, &token, "").await {
            Err(tungstenite::Error::Http(response)) => assert_eq!(response.status(), 503),
            other => panic!("expected 503, got {:?}", other.map(|_| ())),
        }
        ping(&mut ws).await;
    })
    .await;
}

#[tokio::test]
async fn an_oversized_frame_closes_the_socket() {
    run(|db| async move {
        first_owner(&db).await;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;
        let (mut ws, _) = connect(&server, &token, None).await;
        let big = format!(r#"{{"type":"ping","pad":"{}"}}"#, "x".repeat(70 * 1024));
        let _ = ws.send(Message::text(big)).await;
        let code = close_code(&mut ws).await;
        assert_eq!(code, 1009);
    })
    .await;
}

#[tokio::test]
async fn closing_the_hub_closes_sockets_with_restart() {
    run(|db| async move {
        first_owner(&db).await;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;
        let (mut ws, _) = connect(&server, &token, None).await;

        server.live.close();
        assert_eq!(close_code(&mut ws).await, 1012);
        assert!(server.live.closed(WAIT).await);
        assert_eq!(server.live.sockets(), 0);
        match attempt(&server, &token, "").await {
            Err(tungstenite::Error::Http(response)) => assert_eq!(response.status(), 503),
            other => panic!("expected 503, got {:?}", other.map(|_| ())),
        }
    })
    .await;
}

#[tokio::test]
async fn a_join_reaches_everyone_and_later_ready_frames() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, ready) = connect(&server, &token, None).await;
        assert_eq!(ready["calls"], json!([]));
        let (mut member_ws, _) = connect(&server, &member_token, None).await;

        enter(&mut member_ws, &lobby.id, &member.user_id).await;
        assert_eq!(durable(&mut owner_ws).await, joined(&lobby.id, &member.user_id));

        let (_, ready) = connect(&server, &token, None).await;
        assert_eq!(
            ready["calls"],
            json!([occupancy(&lobby.id, &[&member.user_id])])
        );

        let reply = ask(
            &mut member_ws,
            json!({"type": "call.join", "ref": 1, "room_id": "00000000-0000-0000-0000-000000000000"}),
        )
        .await;
        assert_eq!(reply, json!({"type": "error", "ref": 1, "code": "not_found"}));
        let reply = ask(
            &mut member_ws,
            json!({"type": "call.join", "ref": 2, "room_id": "not-a-uuid"}),
        )
        .await;
        assert_eq!(reply, json!({"type": "error", "ref": 2, "code": "not_found"}));

        let reply = ask(&mut member_ws, json!({"type": "call.leave", "ref": 3})).await;
        assert_eq!(reply, json!({"type": "ok", "ref": 3}));
        let gone = left(&lobby.id, &member.user_id, "left");
        assert_eq!(durable(&mut member_ws).await, gone);
        assert_eq!(durable(&mut owner_ws).await, gone);
    })
    .await;
}

#[tokio::test]
async fn joining_another_room_leaves_the_first() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let games = room(&db, &owner, "Games").await;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut member_ws, _) = connect(&server, &member_token, None).await;

        enter(&mut member_ws, &lobby.id, &member.user_id).await;
        assert_eq!(
            durable(&mut owner_ws).await,
            joined(&lobby.id, &member.user_id)
        );

        let reply = ask(
            &mut member_ws,
            json!({"type": "call.join", "ref": "m", "room_id": games.id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "m"}));
        for ws in [&mut member_ws, &mut owner_ws] {
            assert_eq!(
                durable(ws).await,
                left(&lobby.id, &member.user_id, "joined_elsewhere")
            );
            assert_eq!(durable(ws).await, joined(&games.id, &member.user_id));
        }
        let (_, ready) = connect(&server, &token, None).await;
        assert_eq!(
            ready["calls"],
            json!([occupancy(&games.id, &[&member.user_id])])
        );
    })
    .await;
}

#[tokio::test]
async fn a_second_socket_for_one_person_is_one_seat() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let limits = Limits {
            presence_grace: Duration::from_millis(200),
            ..Limits::default()
        };
        let server = serve(&db, limits).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut first, _) = connect(&server, &member_token, None).await;
        let (mut second, _) = connect(&server, &member_token, None).await;

        enter(&mut first, &lobby.id, &member.user_id).await;
        assert_eq!(
            durable(&mut owner_ws).await,
            joined(&lobby.id, &member.user_id)
        );
        assert_eq!(
            durable(&mut second).await,
            joined(&lobby.id, &member.user_id)
        );

        // The seat moves to the second socket with nothing sent to anyone.
        let reply = ask(
            &mut second,
            json!({"type": "call.join", "ref": "again", "room_id": lobby.id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "again"}));
        ping(&mut owner_ws).await;

        // The first socket closing does not end a seat it no longer holds.
        first.close(None).await.expect("close");
        tokio::time::sleep(Duration::from_millis(600)).await;
        ping(&mut owner_ws).await;
        let (_, ready) = connect(&server, &token, None).await;
        assert_eq!(
            ready["calls"],
            json!([occupancy(&lobby.id, &[&member.user_id])])
        );
    })
    .await;
}

#[tokio::test]
async fn a_dropped_socket_leaves_its_call_after_the_grace() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let limits = Limits {
            presence_grace: Duration::from_millis(300),
            ..Limits::default()
        };
        let server = serve(&db, limits).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut member_ws, _) = connect(&server, &member_token, None).await;
        enter(&mut member_ws, &lobby.id, &member.user_id).await;
        assert_eq!(
            durable(&mut owner_ws).await,
            joined(&lobby.id, &member.user_id)
        );

        drop(member_ws);
        let dropped = tokio::time::Instant::now();
        assert_eq!(
            durable(&mut owner_ws).await,
            left(&lobby.id, &member.user_id, "disconnected")
        );
        assert!(dropped.elapsed() >= Duration::from_millis(250));
        let (_, ready) = connect(&server, &token, None).await;
        assert_eq!(ready["calls"], json!([]));
    })
    .await;
}

#[tokio::test]
async fn the_same_session_back_on_a_new_socket_keeps_its_seat() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let limits = Limits {
            presence_grace: Duration::from_millis(300),
            ..Limits::default()
        };
        let server = serve(&db, limits).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut member_ws, _) = connect(&server, &member_token, None).await;
        enter(&mut member_ws, &lobby.id, &member.user_id).await;
        assert_eq!(
            durable(&mut owner_ws).await,
            joined(&lobby.id, &member.user_id)
        );

        // The socket drops and comes back within the grace. Nothing joins again.
        drop(member_ws);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (_member_ws, ready) = connect(&server, &member_token, None).await;
        assert_eq!(
            ready["calls"],
            json!([occupancy(&lobby.id, &[&member.user_id])])
        );
        tokio::time::sleep(Duration::from_millis(600)).await;
        ping(&mut owner_ws).await;
        let (_, ready) = connect(&server, &token, None).await;
        assert_eq!(
            ready["calls"],
            json!([occupancy(&lobby.id, &[&member.user_id])])
        );
    })
    .await;
}

#[tokio::test]
async fn the_same_session_takes_its_seat_from_a_socket_not_yet_closed() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let limits = Limits {
            presence_grace: Duration::from_millis(200),
            ..Limits::default()
        };
        let server = serve(&db, limits).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut old_ws, _) = connect(&server, &member_token, None).await;
        enter(&mut old_ws, &lobby.id, &member.user_id).await;
        assert_eq!(
            durable(&mut owner_ws).await,
            joined(&lobby.id, &member.user_id)
        );

        // A half-open socket: the client has moved on before the server notices.
        let (_new_ws, _) = connect(&server, &member_token, None).await;
        drop(old_ws);
        tokio::time::sleep(Duration::from_millis(500)).await;
        ping(&mut owner_ws).await;
        let (_, ready) = connect(&server, &token, None).await;
        assert_eq!(
            ready["calls"],
            json!([occupancy(&lobby.id, &[&member.user_id])])
        );
    })
    .await;
}

/// A second instance on the same session: the first answers its ping, so the seat and the call
/// stay with it, and the second going away changes nothing.
#[tokio::test]
async fn a_socket_that_answers_keeps_its_seat_from_the_same_session() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let limits = Limits {
            presence_grace: Duration::from_millis(100),
            ..Limits::default()
        };
        let server = serve(&db, limits).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut first, _) = connect(&server, &member_token, None).await;
        enter(&mut first, &lobby.id, &member.user_id).await;
        assert_eq!(
            durable(&mut owner_ws).await,
            joined(&lobby.id, &member.user_id)
        );

        let (mut second, _) = connect(&server, &member_token, None).await;
        // Reading answers the server's ping, as any WebSocket client does.
        let reading = async { while first.next().await.is_some() {} };
        let started = tokio::time::Instant::now();
        tokio::select! {
            () = ping(&mut second) => {}
            () = reading => panic!("the first socket closed"),
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "no answer heard"
        );
        drop(second);
        tokio::time::sleep(Duration::from_millis(400)).await;

        ping(&mut first).await;
        let (_, ready) = connect(&server, &token, None).await;
        assert_eq!(
            ready["calls"],
            json!([occupancy(&lobby.id, &[&member.user_id])])
        );
    })
    .await;
}

/// The half-open socket an old client leaves behind when its link dies: the server would not
/// notice for a minute, and the client has already reconnected. It does not answer the ping, so
/// the seat moves in `seat_proof`, and the socket is told why if anyone is still reading.
#[tokio::test]
async fn a_socket_that_does_not_answer_is_replaced_and_loses_the_seat() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let limits = Limits {
            presence_grace: Duration::from_millis(100),
            seat_proof: Duration::from_millis(200),
            ..Limits::default()
        };
        let server = serve(&db, limits).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut old_ws, _) = connect(&server, &member_token, None).await;
        enter(&mut old_ws, &lobby.id, &member.user_id).await;
        assert_eq!(
            durable(&mut owner_ws).await,
            joined(&lobby.id, &member.user_id)
        );

        let started = tokio::time::Instant::now();
        let (mut new_ws, _) = connect(&server, &member_token, None).await;
        ping(&mut new_ws).await;
        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "the socket was not given its chance"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(close_code(&mut old_ws).await, 4008);

        // The seat is the new socket's: the old one closing leaves it alone.
        tokio::time::sleep(Duration::from_millis(400)).await;
        ping(&mut new_ws).await;
        let (_, ready) = connect(&server, &token, None).await;
        assert_eq!(
            ready["calls"],
            json!([occupancy(&lobby.id, &[&member.user_id])])
        );
    })
    .await;
}

/// A socket that ends before it has sent `ready` takes nothing from the seat.
#[tokio::test]
async fn a_socket_that_fails_at_the_start_leaves_the_seat_for_the_next_one() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let limits = Limits {
            presence_grace: Duration::from_millis(400),
            ..Limits::default()
        };
        let server = serve(&db, limits).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut member_ws, _) = connect(&server, &member_token, None).await;
        enter(&mut member_ws, &lobby.id, &member.user_id).await;
        assert_eq!(
            durable(&mut owner_ws).await,
            joined(&lobby.id, &member.user_id)
        );
        drop(member_ws);
        tokio::time::sleep(Duration::from_millis(50)).await;

        // A cursor past the head: `resync` and a close, with no `ready`.
        let mut failed = attempt(&server, &member_token, "?since=999999999")
            .await
            .expect("connect");
        assert_eq!(close_code(&mut failed).await, 4002);
        let (_back, ready) = connect(&server, &member_token, None).await;
        assert_eq!(
            ready["calls"],
            json!([occupancy(&lobby.id, &[&member.user_id])])
        );

        tokio::time::sleep(Duration::from_millis(600)).await;
        ping(&mut owner_ws).await;
        let (_, ready) = connect(&server, &token, None).await;
        assert_eq!(
            ready["calls"],
            json!([occupancy(&lobby.id, &[&member.user_id])])
        );
    })
    .await;
}

#[tokio::test]
async fn another_device_of_the_same_person_does_not_take_the_seat() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let other_device = db::open_session(&db.runtime, &member.user_id)
            .await
            .expect("a second session")
            .token;
        let lobby = room(&db, &owner, "Lobby").await;
        let limits = Limits {
            presence_grace: Duration::from_millis(300),
            ..Limits::default()
        };
        let server = serve(&db, limits).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut member_ws, _) = connect(&server, &member_token, None).await;
        enter(&mut member_ws, &lobby.id, &member.user_id).await;
        assert_eq!(
            durable(&mut owner_ws).await,
            joined(&lobby.id, &member.user_id)
        );

        drop(member_ws);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (_phone, _) = connect(&server, &other_device, None).await;
        assert_eq!(
            durable(&mut owner_ws).await,
            left(&lobby.id, &member.user_id, "disconnected")
        );
    })
    .await;
}

#[tokio::test]
async fn caps_refuse_a_full_room_and_a_full_server() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let lobby = room(&db, &owner, "Lobby").await;
        let games = room(&db, &owner, "Games").await;
        let mut people = Vec::new();
        for n in 0..3 {
            people.push(join(&db, &owner, &format!("p{n}@tinyserver.test"), "member").await);
        }
        let limits = Limits {
            call_room_max: Some(2),
            call_server_max: Some(3),
            ..Limits::default()
        };
        let server = serve(&db, limits).await;
        let mut sockets = Vec::new();
        for (_, token) in &people {
            sockets.push(connect(&server, token, None).await.0);
        }
        let (mut owner_ws, _) = connect(&server, &owner_token(&db).await, None).await;

        for (ws, (person, _)) in sockets.iter_mut().zip(&people).take(2) {
            let reply = answer(
                ws,
                json!({"type": "call.join", "ref": "j", "room_id": lobby.id}),
            )
            .await;
            assert_eq!(
                reply,
                json!({"type": "ok", "ref": "j"}),
                "{}",
                person.user_id
            );
        }
        let third = &mut sockets[2];
        let reply = answer(
            third,
            json!({"type": "call.join", "ref": "x", "room_id": lobby.id}),
        )
        .await;
        assert_eq!(
            reply,
            json!({"type": "error", "ref": "x", "code": "room_full"})
        );
        let reply = ask(
            third,
            json!({"type": "call.join", "ref": "y", "room_id": games.id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "y"}));

        let reply = answer(
            &mut owner_ws,
            json!({"type": "call.join", "ref": "z", "room_id": games.id}),
        )
        .await;
        assert_eq!(
            reply,
            json!({"type": "error", "ref": "z", "code": "server_full"})
        );
    })
    .await;
}

#[tokio::test]
async fn joins_and_leaves_past_the_burst_get_slow_down() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let lobby = room(&db, &owner, "Lobby").await;
        let limits = Limits {
            call_move_burst: 2,
            call_move_every: Duration::from_secs(60),
            ..Limits::default()
        };
        let server = serve(&db, limits).await;
        let (mut ws, _) = connect(&server, &owner_token(&db).await, None).await;

        enter(&mut ws, &lobby.id, &owner.user_id).await;
        let reply = ask(&mut ws, json!({"type": "call.leave", "ref": "l"})).await;
        assert_eq!(reply, json!({"type": "ok", "ref": "l"}));
        assert_eq!(
            durable(&mut ws).await,
            left(&lobby.id, &owner.user_id, "left")
        );
        let reply = ask(
            &mut ws,
            json!({"type": "call.join", "ref": "f", "room_id": lobby.id}),
        )
        .await;
        assert_eq!(
            reply,
            json!({"type": "error", "ref": "f", "code": "slow_down"})
        );
        ping(&mut ws).await;
    })
    .await;
}

#[tokio::test]
async fn deleting_a_room_empties_its_call() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut member_ws, _) = connect(&server, &member_token, None).await;
        enter(&mut owner_ws, &lobby.id, &owner.user_id).await;
        assert_eq!(
            durable(&mut member_ws).await,
            joined(&lobby.id, &owner.user_id)
        );
        enter(&mut member_ws, &lobby.id, &member.user_id).await;
        assert_eq!(
            durable(&mut owner_ws).await,
            joined(&lobby.id, &member.user_id)
        );

        db::delete_room(&db.runtime, &owner, &lobby.id)
            .await
            .expect("delete room");
        // Durable and call frames travel on separate paths, so their order is not fixed.
        let mut seen = Vec::new();
        for _ in 0..3 {
            let mut value = durable(&mut member_ws).await;
            if let Some(object) = value.as_object_mut() {
                object.remove("seq");
            }
            seen.push(value);
        }
        for expected in [
            json!({"type": "room.deleted", "room_id": lobby.id}),
            left(&lobby.id, &owner.user_id, "room_deleted"),
            left(&lobby.id, &member.user_id, "room_deleted"),
        ] {
            assert!(seen.contains(&expected), "{expected} not in {seen:?}");
        }
        let (_, ready) = connect(&server, &token, None).await;
        assert_eq!(ready["calls"], json!([]));
    })
    .await;
}

#[tokio::test]
async fn a_removed_member_leaves_their_call() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut member_ws, _) = connect(&server, &member_token, None).await;
        enter(&mut member_ws, &lobby.id, &member.user_id).await;
        assert_eq!(
            durable(&mut owner_ws).await,
            joined(&lobby.id, &member.user_id)
        );

        db::remove_member(&db.runtime, &owner, &member.user_id, None)
            .await
            .expect("remove");
        assert_eq!(close_code(&mut member_ws).await, 4003);
        let gone = left(&lobby.id, &member.user_id, "removed");
        loop {
            let value = durable(&mut owner_ws).await;
            if value["type"] == "call.left" {
                assert_eq!(value, gone);
                break;
            }
            assert_eq!(value["type"], "member.removed", "{value}");
        }
        let (_, ready) = connect(&server, &token, None).await;
        assert_eq!(ready["calls"], json!([]));
    })
    .await;
}

#[tokio::test]
async fn owners_and_admins_kick_and_the_kick_is_audited() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (admin, admin_token) = join(&db, &owner, "admin@tinyserver.test", "admin").await;
        let (member, member_token) = join(&db, &owner, "member@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let server = serve(&db, Limits::default()).await;
        let (mut owner_ws, _) = connect(&server, &owner_token(&db).await, None).await;
        let (mut admin_ws, _) = connect(&server, &admin_token, None).await;
        let (mut member_ws, _) = connect(&server, &member_token, None).await;
        enter(&mut owner_ws, &lobby.id, &owner.user_id).await;
        assert_eq!(durable(&mut admin_ws).await, joined(&lobby.id, &owner.user_id));
        assert_eq!(durable(&mut member_ws).await, joined(&lobby.id, &owner.user_id));
        enter(&mut member_ws, &lobby.id, &member.user_id).await;
        assert_eq!(durable(&mut admin_ws).await, joined(&lobby.id, &member.user_id));
        assert_eq!(durable(&mut owner_ws).await, joined(&lobby.id, &member.user_id));

        let kick = |user_id: &str, reference: &str| {
            json!({"type": "call.kick", "ref": reference, "room_id": lobby.id, "user_id": user_id})
        };
        let reply = ask(&mut member_ws, kick(&owner.user_id, "m")).await;
        assert_eq!(reply, json!({"type": "error", "ref": "m", "code": "forbidden"}));
        // An admin ranks below an owner.
        let reply = ask(&mut admin_ws, kick(&owner.user_id, "o")).await;
        assert_eq!(reply, json!({"type": "error", "ref": "o", "code": "hierarchy"}));
        let reply = ask(&mut admin_ws, kick(&admin.user_id, "n")).await;
        assert_eq!(reply, json!({"type": "error", "ref": "n", "code": "not_found"}));

        let reply = ask(&mut admin_ws, kick(&member.user_id, "k")).await;
        assert_eq!(reply, json!({"type": "ok", "ref": "k"}));
        let gone = left(&lobby.id, &member.user_id, "kicked");
        for ws in [&mut admin_ws, &mut member_ws, &mut owner_ws] {
            assert_eq!(durable(ws).await, gone);
        }
        ping(&mut member_ws).await;

        let rows: Vec<(Option<String>, String, Value)> = sqlx::query_as(
            "SELECT actor_id::text, subject, detail FROM audit_log
             WHERE action LIKE 'call.%' ORDER BY id",
        )
        .fetch_all(&db.owner)
        .await
        .expect("audit");
        assert_eq!(
            rows,
            vec![(
                Some(admin.user_id.clone()),
                "call".to_string(),
                json!({"room_id": lobby.id, "user_id": member.user_id}),
            )]
        );
    })
    .await;
}

#[tokio::test]
async fn closing_the_hub_ends_every_call() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let lobby = room(&db, &owner, "Lobby").await;
        let server = serve(&db, Limits::default()).await;
        let (mut ws, _) = connect(&server, &owner_token(&db).await, None).await;
        enter(&mut ws, &lobby.id, &owner.user_id).await;

        server.live.close();
        assert_eq!(close_code(&mut ws).await, 1012);
        assert!(server.live.closed(WAIT).await);
    })
    .await;
}

/// The next frame of type `kind`, skipping others.
async fn until(ws: &mut Ws, kind: &str) -> Value {
    loop {
        let frame = durable(ws).await;
        if frame["type"] == kind {
            return frame;
        }
    }
}

/// Joins `room_id` with other sockets' frames possibly waiting, and reads to its own
/// `call.joined`.
async fn sit(ws: &mut Ws, room_id: &str, user_id: &str) {
    let reply = answer(
        ws,
        json!({"type": "call.join", "ref": "j", "room_id": room_id}),
    )
    .await;
    assert_eq!(reply, json!({"type": "ok", "ref": "j"}));
    loop {
        let frame = until(ws, "call.joined").await;
        if frame["user_id"] == user_id {
            assert_eq!(frame, joined(room_id, user_id));
            return;
        }
    }
}

/// Reads frames until one of each type in `kinds` has come, in any order.
async fn gather(ws: &mut Ws, kinds: &[&str]) -> Vec<Value> {
    let mut found: Vec<Option<Value>> = vec![None; kinds.len()];
    while found.iter().any(Option::is_none) {
        let frame = durable(ws).await;
        if let Some(at) = kinds.iter().position(|kind| frame["type"] == *kind) {
            if found[at].is_none() {
                found[at] = Some(frame);
            }
        }
    }
    found.into_iter().flatten().collect()
}

#[tokio::test]
async fn server_mute_sticks_through_a_move_past_the_room_limit() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let lobby = room(&db, &owner, "Lobby").await;
        let games = room(&db, &owner, "Games").await;
        let limit = db::RoomPatch {
            user_limit: Some(1),
            ..db::RoomPatch::default()
        };
        db::update_room(&db.runtime, &owner, &games.id, &limit)
            .await
            .expect("limit");
        let (a, a_token) = join(&db, &owner, "a@tinyserver.test", "member").await;
        let (b, b_token) = join(&db, &owner, "b@tinyserver.test", "member").await;
        let server = serve(&db, Limits::default()).await;
        let (mut owner_ws, _) = connect(&server, &owner_token(&db).await, None).await;
        let (mut a_ws, _) = connect(&server, &a_token, None).await;
        let (mut b_ws, _) = connect(&server, &b_token, None).await;

        sit(&mut b_ws, &games.id, &b.user_id).await;
        sit(&mut a_ws, &lobby.id, &a.user_id).await;
        // Games holds one, the owner too.
        let reply = answer(
            &mut owner_ws,
            json!({"type": "call.join", "ref": "g", "room_id": games.id}),
        )
        .await;
        assert_eq!(
            reply,
            json!({"type": "error", "ref": "g", "code": "room_full"})
        );

        let mute = json!({"type": "call.moderate", "ref": "m", "room_id": lobby.id,
                          "user_id": a.user_id, "server_muted": true});
        let reply = answer(&mut b_ws, mute.clone()).await;
        assert_eq!(
            reply,
            json!({"type": "error", "ref": "m", "code": "forbidden"})
        );
        let reply = answer(&mut owner_ws, mute).await;
        assert_eq!(reply, json!({"type": "ok", "ref": "m"}));
        let state = until(&mut a_ws, "call.state").await;
        assert_eq!(state["user_id"], a.user_id);
        assert_eq!(state["server_muted"], true);
        assert_eq!(state["server_deafened"], false);
        let reply = answer(
            &mut owner_ws,
            json!({"type": "call.moderate", "ref": "w", "room_id": games.id,
                   "user_id": a.user_id, "server_deafened": true}),
        )
        .await;
        assert_eq!(
            reply,
            json!({"type": "error", "ref": "w", "code": "not_found"})
        );
        let reply = answer(
            &mut owner_ws,
            json!({"type": "call.moderate", "ref": "e", "room_id": lobby.id,
                   "user_id": a.user_id}),
        )
        .await;
        assert_eq!(
            reply,
            json!({"type": "error", "ref": "e", "code": "bad_frame"})
        );

        // A member cannot move people; the owner moves a into the full room.
        let to_games = json!({"type": "call.move", "ref": "v", "user_id": a.user_id,
                              "room_id": games.id});
        let reply = answer(&mut b_ws, to_games.clone()).await;
        assert_eq!(
            reply,
            json!({"type": "error", "ref": "v", "code": "forbidden"})
        );
        let reply = answer(&mut owner_ws, to_games).await;
        assert_eq!(reply, json!({"type": "ok", "ref": "v"}));
        let moved = until(&mut a_ws, "call.moved").await;
        assert_eq!(moved, json!({"type": "call.moved", "room_id": games.id}));
        let reply = answer(
            &mut a_ws,
            json!({"type": "call.join", "ref": "j", "room_id": games.id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "j"}));
        assert_eq!(
            until(&mut owner_ws, "call.left").await,
            left(&lobby.id, &a.user_id, "moved")
        );
        let arrived = until(&mut owner_ws, "call.joined").await;
        assert_eq!(arrived["room_id"], games.id);
        assert_eq!(arrived["user_id"], a.user_id);
        assert_eq!(arrived["server_muted"], true, "{arrived}");

        let rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT action, subject_user_id::text FROM audit_log
             WHERE action IN ('call.server_mute', 'call.move') ORDER BY id",
        )
        .fetch_all(&db.owner)
        .await
        .expect("audit");
        assert_eq!(
            rows,
            vec![
                ("call.server_mute".to_string(), Some(a.user_id.clone())),
                ("call.move".to_string(), Some(a.user_id.clone())),
            ]
        );
    })
    .await;
}

#[tokio::test]
async fn connect_and_speak_come_from_room_permissions() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let lobby = room(&db, &owner, "Lobby").await;
        let stage = room(&db, &owner, "Stage").await;
        let hidden = room(&db, &owner, "Hidden").await;
        let everyone = db::list_roles(&db.runtime, &owner)
            .await
            .expect("roles")
            .into_iter()
            .find(|role| role.default)
            .expect("@everyone")
            .id;
        for (room_id, deny) in [
            (&lobby.id, db::perm::CONNECT),
            (&stage.id, db::perm::SPEAK),
            (&hidden.id, db::perm::VIEW_CHANNEL),
        ] {
            db::set_override(&db.runtime, &owner, room_id, &everyone, Some((0, deny)))
                .await
                .expect("override");
        }
        let (a, a_token) = join(&db, &owner, "a@tinyserver.test", "member").await;
        let server = serve(&db, Limits::default()).await;
        let (mut a_ws, _) = connect(&server, &a_token, None).await;

        for (room_id, code) in [(&lobby.id, "forbidden"), (&hidden.id, "not_found")] {
            let reply = answer(
                &mut a_ws,
                json!({"type": "call.join", "ref": "x", "room_id": room_id}),
            )
            .await;
            assert_eq!(reply, json!({"type": "error", "ref": "x", "code": code}));
        }
        let reply = answer(
            &mut a_ws,
            json!({"type": "call.join", "ref": "s", "room_id": stage.id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "s"}));
        let joined = until(&mut a_ws, "call.joined").await;
        assert_eq!(joined["suppressed"], true, "{joined}");

        // Speak given back while they are in the call.
        db::set_override(&db.runtime, &owner, &stage.id, &everyone, None)
            .await
            .expect("clear");
        let state = until(&mut a_ws, "call.state").await;
        assert_eq!(state["user_id"], a.user_id);
        assert_eq!(state["suppressed"], false, "{state}");
        // Priority needs priority_speaker: asking for it changes nothing.
        let reply = answer(
            &mut a_ws,
            json!({"type": "call.state", "ref": "p", "muted": true, "deafened": false,
                   "priority": true}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "p"}));
        let state = until(&mut a_ws, "call.state").await;
        assert_eq!(state["muted"], true);
        assert_eq!(state["priority"], false);
    })
    .await;
}

/// Sends `request` from `ws` and returns once its room check is held, with the transaction
/// whose lock holds it: commit that to let the join go on. `rooms` is locked here, so
/// `app_call_access` waits before it reads a row. The check took its snapshot before it waited,
/// so what the transaction commits is not seen by it. The session re-read beside it reads no
/// room and is back already. The second room read, the one after the seat, is a new statement:
/// that is what sees the commit.
async fn held_join(
    db: &common::TestDb,
    ws: &mut Ws,
    request: Value,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut gate = db.owner.begin().await.expect("gate");
    sqlx::query("LOCK TABLE rooms IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *gate)
        .await
        .expect("lock rooms");
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .expect("gate pid");
    ws.send(Message::text(request.to_string()))
        .await
        .expect("send");
    tokio::time::timeout(WAIT, async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                                WHERE $1 = ANY (pg_blocking_pids(pid)))",
            )
            .bind(holder)
            .fetch_one(&db.owner)
            .await
            .expect("activity");
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the room check reached the gate");
    gate
}

#[tokio::test]
async fn losing_sight_of_a_room_while_joining_ends_only_the_joiners_seat() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (a, a_token) = join(&db, &owner, "a@tinyserver.test", "member").await;
        let (b, b_token) = join(&db, &owner, "b@tinyserver.test", "member").await;
        let (c, c_token) = join(&db, &owner, "c@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let everyone = db::list_roles(&db.runtime, &owner)
            .await
            .expect("roles")
            .into_iter()
            .find(|role| role.default)
            .expect("@everyone")
            .id;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut a_ws, _) = connect(&server, &a_token, None).await;
        let (mut b_ws, _) = connect(&server, &b_token, None).await;
        let (mut c_ws, _) = connect(&server, &c_token, None).await;
        sit(&mut a_ws, &lobby.id, &a.user_id).await;
        assert_eq!(durable(&mut owner_ws).await, joined(&lobby.id, &a.user_id));
        sit(&mut b_ws, &lobby.id, &b.user_id).await;
        assert_eq!(durable(&mut owner_ws).await, joined(&lobby.id, &b.user_id));
        // c has heard of both, so what it reads next is all its own join.
        for who in [&a.user_id, &b.user_id] {
            assert_eq!(
                until(&mut c_ws, "call.joined").await,
                joined(&lobby.id, who)
            );
        }

        // c's room check is held: it has started and waits on the lock before it reads. Meanwhile
        // the room is hidden from @everyone. The check does not see that; the read after the
        // seat does.
        let mut gate = held_join(
            &db,
            &mut c_ws,
            json!({"type": "call.join", "ref": "j", "room_id": lobby.id}),
        )
        .await;
        sqlx::query(
            "INSERT INTO room_overrides (room_id, role_id, allow, deny)
             VALUES ($1::uuid, $2::uuid, 0, $3)",
        )
        .bind(&lobby.id)
        .bind(&everyone)
        .bind(db::perm::VIEW_CHANNEL)
        .execute(&mut *gate)
        .await
        .expect("hide the room");
        gate.commit().await.expect("open the gate");

        // The join is refused after its seat was taken: `call.joined`, then its own `call.left`.
        let reply = loop {
            let value = durable(&mut c_ws).await;
            if matches!(value["type"].as_str(), Some("ok" | "error")) {
                break value;
            }
        };
        assert_eq!(
            reply,
            json!({"type": "error", "ref": "j", "code": "not_found"})
        );
        // The seat was taken first. If this times out, the held check saw the override: the
        // barrier this test rests on is gone.
        let seated = tokio::time::timeout(WAIT, until(&mut c_ws, "call.joined")).await;
        assert_eq!(
            seated.expect("c took a seat"),
            joined(&lobby.id, &c.user_id)
        );
        assert_eq!(
            until(&mut c_ws, "call.left").await,
            left(&lobby.id, &c.user_id, "removed")
        );
        // Nobody else leaves: the room is still there, so its call goes on.
        assert_eq!(
            until(&mut owner_ws, "call.left").await,
            left(&lobby.id, &c.user_id, "removed")
        );
        let another = tokio::time::timeout(Duration::from_millis(400), async {
            loop {
                let value = durable(&mut owner_ws).await;
                if value["type"] == "call.left" {
                    break value;
                }
            }
        })
        .await;
        assert!(another.is_err(), "another seat ended: {another:?}");
        let (_, ready) = connect(&server, &token, None).await;
        assert_eq!(
            ready["calls"],
            json!([occupancy(&lobby.id, &[&a.user_id, &b.user_id])])
        );
    })
    .await;
}

/// The other half of the read after the seat: a room that is really gone ends its call.
#[tokio::test]
async fn a_room_deleted_while_its_joiners_room_check_is_held_ends_as_room_deleted() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let (a, a_token) = join(&db, &owner, "a@tinyserver.test", "member").await;
        let (c, c_token) = join(&db, &owner, "c@tinyserver.test", "member").await;
        let lobby = room(&db, &owner, "Lobby").await;
        let server = serve(&db, Limits::default()).await;
        let token = owner_token(&db).await;
        let (mut owner_ws, _) = connect(&server, &token, None).await;
        let (mut a_ws, _) = connect(&server, &a_token, None).await;
        let (mut c_ws, _) = connect(&server, &c_token, None).await;
        sit(&mut a_ws, &lobby.id, &a.user_id).await;
        assert_eq!(durable(&mut owner_ws).await, joined(&lobby.id, &a.user_id));
        assert_eq!(
            until(&mut c_ws, "call.joined").await,
            joined(&lobby.id, &a.user_id)
        );

        // The room is deleted while c's room check is held. The check does not see that; the
        // read after the seat does.
        let mut gate = held_join(
            &db,
            &mut c_ws,
            json!({"type": "call.join", "ref": "j", "room_id": lobby.id}),
        )
        .await;
        sqlx::query("DELETE FROM rooms WHERE id = $1::uuid")
            .bind(&lobby.id)
            .execute(&mut *gate)
            .await
            .expect("delete the room");
        gate.commit().await.expect("open the gate");

        let reply = loop {
            let value = durable(&mut c_ws).await;
            if matches!(value["type"].as_str(), Some("ok" | "error")) {
                break value;
            }
        };
        assert_eq!(
            reply,
            json!({"type": "error", "ref": "j", "code": "not_found"})
        );
        let seated = tokio::time::timeout(WAIT, until(&mut c_ws, "call.joined")).await;
        assert_eq!(
            seated.expect("c took a seat"),
            joined(&lobby.id, &c.user_id)
        );
        // Both seats end, a's along with c's, and only because the room is gone.
        let mut ended = Vec::new();
        for _ in 0..2 {
            let frame = until(&mut owner_ws, "call.left").await;
            assert_eq!(frame["reason"], "room_deleted", "{frame}");
            ended.push(frame["user_id"].as_str().expect("user").to_string());
        }
        ended.sort();
        // The ids are random, so the expected side is sorted as well.
        let mut seats = vec![a.user_id.clone(), c.user_id.clone()];
        seats.sort();
        assert_eq!(ended, seats);
        let (_, ready) = connect(&server, &token, None).await;
        assert_eq!(ready["calls"], json!([]));
    })
    .await;
}

#[tokio::test]
async fn a_timeout_and_a_ban_end_calls_and_a_ban_closes_sockets() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let lobby = room(&db, &owner, "Lobby").await;
        let (a, a_token) = join(&db, &owner, "a@tinyserver.test", "member").await;
        let (b, b_token) = join(&db, &owner, "b@tinyserver.test", "member").await;
        let server = serve(&db, Limits::default()).await;
        let (mut owner_ws, _) = connect(&server, &owner_token(&db).await, None).await;
        let (mut a_ws, _) = connect(&server, &a_token, None).await;
        let (mut b_ws, _) = connect(&server, &b_token, None).await;
        sit(&mut a_ws, &lobby.id, &a.user_id).await;
        sit(&mut b_ws, &lobby.id, &b.user_id).await;

        let soon = (chrono::Utc::now() + chrono::Duration::minutes(10))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        db::set_timeout(&db.runtime, &owner, &a.user_id, Some(&soon), Some("calm"))
            .await
            .expect("timeout");
        let frames = gather(&mut owner_ws, &["call.left", "member.timeout"]).await;
        assert_eq!(frames[0], left(&lobby.id, &a.user_id, "timed_out"));
        assert_eq!(frames[1]["timeout_until"], soon);
        let reply = answer(
            &mut a_ws,
            json!({"type": "call.join", "ref": "t", "room_id": lobby.id}),
        )
        .await;
        assert_eq!(
            reply,
            json!({"type": "error", "ref": "t", "code": "timed_out"})
        );

        db::ban(&db.runtime, &owner, &b.user_id, Some("bye"), None)
            .await
            .expect("ban");
        let frames = gather(
            &mut owner_ws,
            &["call.left", "member.banned", "member.removed"],
        )
        .await;
        assert_eq!(frames[0], left(&lobby.id, &b.user_id, "banned"));
        assert_eq!(frames[1]["ban"]["reason"], "bye");
        assert_eq!(close_code(&mut b_ws).await, 4003);
        // A member without ban_members does not see the ban, only the removal.
        let removed = until(&mut a_ws, "member.removed").await;
        assert_eq!(removed["user_id"], b.user_id);
        let refused = attempt(&server, &b_token, "").await;
        assert!(refused.is_err(), "the banned person's session is gone");
    })
    .await;
}

/// A direct call rings the two people, then joins a media room named `d:{ring_id}`. A third
/// member hears none of it. Moderating that room is `not_found` and writes no audit.
#[tokio::test]
async fn a_direct_call_rings_the_pair_and_a_third_person_hears_nothing() {
    // The operator cache is read when the hub starts. Zero makes the later read-only check
    // see the row this test writes.
    std::env::set_var("TINYSERVER_OPERATOR_REFRESH_MS", "0");
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = owner_token(&db).await;
        let (peer, peer_token) = join(&db, &owner, "peer@tinyserver.test", "member").await;
        let (other, other_token) = join(&db, &owner, "other@tinyserver.test", "member").await;
        let server = serve(&db, Limits::default()).await;
        let (mut owner_ws, _) = connect(&server, &owner_token, None).await;
        let (mut peer_ws, _) = connect(&server, &peer_token, None).await;
        let (mut other_ws, _) = connect(&server, &other_token, None).await;

        let (direct, created) =
            db::open_direct(&db.runtime, &owner, &peer.user_id, false)
                .await
                .expect("direct");
        assert!(created);
        let direct_id = direct["id"].as_str().expect("direct id").to_string();
        let made = until(&mut owner_ws, "direct.created").await;
        assert_eq!(made["direct"]["id"], direct_id);
        assert_eq!(until(&mut peer_ws, "direct.created").await["direct"]["id"], direct_id);

        let reply = ask_call(
            &mut owner_ws,
            json!({"type": "call.ring", "ref": "r", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "r"}));
        let ringing = until(&mut owner_ws, "call.ringing").await;
        assert_eq!(ringing["direct_id"], direct_id);
        assert_eq!(ringing["caller_id"], owner.user_id);
        assert_eq!(ringing["callee_id"], peer.user_id);
        let ring_id = ringing["ring_id"].as_str().expect("ring id").to_string();
        assert_eq!(until(&mut peer_ws, "call.ringing").await["ring_id"], ring_id);
        hears_nothing(&mut other_ws).await;

        // The callee is offline for a moment. Coming back still shows the ring, and does not
        // start a call.
        drop(peer_ws);
        let (mut peer_ws, ready) = connect(&server, &peer_token, None).await;
        assert_eq!(ready["ring"]["ring_id"], ring_id);
        assert_eq!(ready["ring"]["accepted"], false);
        assert!(ready["direct_call"].is_null());
        assert_eq!(ready["calls"], json!([]));

        let reply = ask_call(
            &mut peer_ws,
            json!({"type": "call.decline", "ref": "d", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "d"}));
        for ws in [&mut owner_ws, &mut peer_ws] {
            let frame = until(ws, "call.declined").await;
            assert_eq!(frame["ring_id"], ring_id);
        }
        hears_nothing(&mut other_ws).await;

        let reply = ask_call(
            &mut owner_ws,
            json!({"type": "call.ring", "ref": "r2", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "r2"}));
        let again = until(&mut owner_ws, "call.ringing").await;
        let _ = until(&mut peer_ws, "call.ringing").await;
        let reply = ask_call(
            &mut owner_ws,
            json!({"type": "call.cancel", "ref": "c", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "c"}));
        assert_eq!(until(&mut owner_ws, "call.cancelled").await["ring_id"], again["ring_id"]);
        assert_eq!(until(&mut peer_ws, "call.cancelled").await["ring_id"], again["ring_id"]);

        // The other member ringing the owner, who is already ringing the peer, is busy.
        let (second, _) = db::open_direct(&db.runtime, &owner, &other.user_id, false)
            .await
            .expect("second direct");
        // Drain the pair's `direct.created` so the next ring frames are the call.
        let _ = until(&mut owner_ws, "direct.created").await;
        let _ = until(&mut other_ws, "direct.created").await;
        // Ring, ring, and cancel spent the first socket's burst of three. This socket opens
        // after that frame, so it does not replay it, and it has its own burst.
        let (mut owner_ring, _) = connect(&server, &owner_token, None).await;
        let reply = ask_call(
            &mut owner_ring,
            json!({"type": "call.ring", "ref": "r3", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "r3"}));
        let live = until(&mut owner_ws, "call.ringing").await;
        let _ = until(&mut owner_ring, "call.ringing").await;
        let _ = until(&mut peer_ws, "call.ringing").await;
        let second_id = second["id"].as_str().expect("second direct id");
        let reply = ask_call(
            &mut other_ws,
            json!({"type": "call.ring", "ref": "b", "direct_id": second_id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "error", "ref": "b", "code": "busy"}));
        assert_eq!(
            until(&mut other_ws, "call.busy").await["direct_id"],
            second["id"]
        );
        // The peer is in the pair, so a late `direct.call` for the cancelled ring may still
        // arrive. Someone outside the pair must hear neither.
        hears_nothing_but_history(&mut peer_ws).await;
        hears_nothing(&mut other_ws).await;

        let reply = ask_call(
            &mut peer_ws,
            json!({"type": "call.accept", "ref": "a", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "a"}));
        assert_eq!(until(&mut owner_ws, "call.accepted").await["ring_id"], live["ring_id"]);
        assert_eq!(until(&mut peer_ws, "call.accepted").await["ring_id"], live["ring_id"]);

        let reply = answer(
            &mut owner_ws,
            json!({"type": "call.join", "ref": "j", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "j"}));
        let joined_owner = until(&mut owner_ws, "call.joined").await;
        assert_eq!(joined_owner["user_id"], owner.user_id);
        assert_eq!(joined_owner["direct_id"], direct_id);
        let room_id = joined_owner["room_id"].as_str().expect("media room").to_string();
        let live_ring = live["ring_id"].as_str().expect("ring id");
        assert_eq!(room_id, format!("d:{live_ring}"));
        assert!(ready_calls_skip_directs(&server, &owner_token).await);

        for (kind, body) in [
            (
                "call.kick",
                json!({"type": "call.kick", "ref": "k", "room_id": room_id, "user_id": peer.user_id}),
            ),
            (
                "call.moderate",
                json!({"type": "call.moderate", "ref": "m", "room_id": room_id, "user_id": peer.user_id, "server_muted": true}),
            ),
            (
                "call.move",
                json!({"type": "call.move", "ref": "v", "room_id": room_id, "user_id": peer.user_id}),
            ),
            (
                "call.share_end",
                json!({"type": "call.share_end", "ref": "s", "room_id": room_id}),
            ),
        ] {
            let reply = ask_call(&mut owner_ws, body).await;
            assert_eq!(reply["type"], "error", "{kind}");
            assert_eq!(reply["code"], "not_found", "{kind} {reply}");
        }
        let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action LIKE 'call.%'")
            .fetch_one(&db.owner)
            .await
            .expect("audit");
        assert_eq!(audited, 0, "moderating a direct call writes no audit");

        db::set_operator_mode(&db.owner, db::Mode::ReadOnly, Some("held"))
            .await
            .expect("read only");
        let reply = ask_call(
            &mut owner_ws,
            json!({"type": "call.ring", "ref": "ro", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "error", "ref": "ro", "code": "read_only"}));
    })
    .await;
}

/// `ready.calls` stays rooms. A seated direct is `direct_call`, not a voice channel.
async fn ready_calls_skip_directs(server: &common::live::Server, token: &str) -> bool {
    let (_ws, ready) = connect(server, token, None).await;
    ready["calls"]
        .as_array()
        .expect("calls")
        .iter()
        .all(|call| !call["room_id"].as_str().unwrap_or("").starts_with("d:"))
}

/// The next `ok` or `error`. A `direct.call` row is written after the ring frame, so it can
/// sit ahead of the reply.
async fn ask_call(ws: &mut Ws, request: Value) -> Value {
    let mut value = ask(ws, request).await;
    while value["type"] == "direct.call" {
        value = durable(ws).await;
    }
    value
}

/// No direct-call frame arrives. Presence is not one.
async fn hears_nothing(ws: &mut Ws) {
    quiet(ws, false).await;
}

/// A person in the pair may still be handed the call's history row. Nothing else.
async fn hears_nothing_but_history(ws: &mut Ws) {
    quiet(ws, true).await;
}

async fn quiet(ws: &mut Ws, history: bool) {
    let waited = tokio::time::timeout(Duration::from_millis(400), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Text(text))) => {
                    let value: Value = serde_json::from_str(text.as_str()).expect("json");
                    if value["type"] == "presence" {
                        continue;
                    }
                    if history && value["type"] == "direct.call" {
                        continue;
                    }
                    panic!("unexpected frame {value}");
                }
                Some(Ok(_)) => {}
                other => panic!("socket: {other:?}"),
            }
        }
    })
    .await;
    assert!(waited.is_err(), "a frame arrived");
}

/// `direct.call` is replayed from `since` to the two people only.
#[tokio::test]
async fn a_direct_call_is_replayed_to_the_pair_only() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = owner_token(&db).await;
        let (peer, peer_token) = join(&db, &owner, "peer@tinyserver.test", "member").await;
        let (_other, other_token) = join(&db, &owner, "other@tinyserver.test", "member").await;
        let server = serve(&db, Limits::default()).await;
        let (mut owner_ws, ready) = connect(&server, &owner_token, None).await;
        let (mut peer_ws, _) = connect(&server, &peer_token, None).await;
        let (mut other_ws, other_ready) = connect(&server, &other_token, None).await;
        let since = seq(&ready);
        let other_since = seq(&other_ready);
        let (direct, _) = db::open_direct(&db.runtime, &owner, &peer.user_id, false)
            .await
            .expect("direct");
        let direct_id = direct["id"].as_str().expect("direct id").to_string();
        let _ = until(&mut owner_ws, "direct.created").await;
        let _ = until(&mut peer_ws, "direct.created").await;

        let reply = ask_call(
            &mut owner_ws,
            json!({"type": "call.ring", "ref": "r", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "r"}));
        let ring_id = until(&mut owner_ws, "call.ringing").await["ring_id"]
            .as_str()
            .expect("ring id")
            .to_string();
        let _ = until(&mut peer_ws, "call.ringing").await;
        let reply = ask_call(
            &mut peer_ws,
            json!({"type": "call.decline", "ref": "d", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "d"}));
        let logged = until(&mut owner_ws, "direct.call").await;
        assert_eq!(logged["direct_id"], direct_id.as_str());
        assert_eq!(logged["ring_id"], ring_id.as_str());
        assert_eq!(logged["outcome"], "declined");
        hears_nothing(&mut other_ws).await;

        let (mut owner_ws, ready) = connect(&server, &owner_token, Some(since)).await;
        assert_eq!(seq(&ready), since);
        let replayed = until(&mut owner_ws, "direct.call").await;
        assert_eq!(replayed["ring_id"], ring_id.as_str());
        assert_eq!(replayed["outcome"], "declined");
        let (mut peer_ws, _) = connect(&server, &peer_token, Some(since)).await;
        assert_eq!(
            until(&mut peer_ws, "direct.call").await["ring_id"],
            ring_id.as_str()
        );
        let (mut other_ws, _) = connect(&server, &other_token, Some(other_since)).await;
        hears_nothing(&mut other_ws).await;
    })
    .await;
}

/// A restart drops a ring that nobody answered. Nothing is written.
#[tokio::test]
async fn a_restart_mid_ring_writes_no_direct_call() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = owner_token(&db).await;
        let (peer, peer_token) = join(&db, &owner, "peer@tinyserver.test", "member").await;
        let server = serve(&db, Limits::default()).await;
        let (mut owner_ws, _) = connect(&server, &owner_token, None).await;
        let (mut peer_ws, _) = connect(&server, &peer_token, None).await;
        let (direct, _) = db::open_direct(&db.runtime, &owner, &peer.user_id, false)
            .await
            .expect("direct");
        let direct_id = direct["id"].as_str().expect("direct id").to_string();
        let _ = until(&mut owner_ws, "direct.created").await;
        let _ = until(&mut peer_ws, "direct.created").await;
        let reply = ask_call(
            &mut owner_ws,
            json!({"type": "call.ring", "ref": "r", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(reply, json!({"type": "ok", "ref": "r"}));
        let _ = until(&mut owner_ws, "call.ringing").await;
        let _ = until(&mut peer_ws, "call.ringing").await;

        server.live.close();
        assert_eq!(close_code(&mut owner_ws).await, 1012);
        assert_eq!(close_code(&mut peer_ws).await, 1012);
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM direct_call_log")
            .fetch_one(&db.owner)
            .await
            .expect("log");
        assert_eq!(rows, 0, "a restart mid-ring writes no row");
    })
    .await;
}

/// Text enrollment is not a prerequisite for ringing a direct, including on a text-required
/// server. Opening the encrypted conversation does not authorize plaintext text sends.
#[tokio::test]
async fn an_encrypted_direct_call_needs_no_text_device() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let owner_token = owner_token(&db).await;
        let (peer, peer_token) = join(&db, &owner, "peer@tinyserver.test", "member").await;
        let (_other, other_token) = join(&db, &owner, "other@tinyserver.test", "member").await;
        sqlx::query("UPDATE server_settings SET e2ee_text = 'required'")
            .execute(&db.owner)
            .await
            .expect("require encrypted text");
        let devices: i64 = sqlx::query_scalar("SELECT count(*) FROM e2ee_devices")
            .fetch_one(&db.owner)
            .await
            .expect("devices");
        assert_eq!(devices, 0, "nobody has enrolled a text device");
        let server = serve(&db, Limits::default()).await;
        let http = reqwest::Client::new();
        let base = format!("http://{}", server.addr);
        let caps = http
            .get(format!("{base}/v1/capabilities"))
            .bearer_auth(&owner_token)
            .send()
            .await
            .expect("capabilities");
        assert_eq!(caps.status(), 200);
        let caps: Value = serde_json::from_str(&caps.text().await.expect("body")).expect("json");
        assert!(caps["features"]
            .as_array()
            .expect("features")
            .contains(&json!("direct_calls")));
        let made = http
            .post(format!("{base}/v1/directs"))
            .bearer_auth(&owner_token)
            .header("content-type", "application/json")
            .body(json!({"user_id": peer.user_id, "e2ee": true}).to_string())
            .send()
            .await
            .expect("open encrypted direct");
        assert_eq!(made.status(), 201);
        let direct: Value = serde_json::from_str(&made.text().await.expect("body")).expect("json");
        assert_eq!(direct["e2ee"], true);
        let direct_id = direct["id"].as_str().expect("direct id");
        let (mut caller, _) = connect(&server, &owner_token, None).await;
        let (mut callee, _) = connect(&server, &peer_token, None).await;
        let (mut outsider, _) = connect(&server, &other_token, None).await;
        let denied = ask_call(
            &mut outsider,
            json!({"type": "call.ring", "ref": "foreign", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(denied["code"], "not_found");
        let placed = ask_call(
            &mut caller,
            json!({"type": "call.ring", "ref": "r", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(placed["type"], "ok");
        let ringing = until(&mut caller, "call.ringing").await;
        assert_eq!(
            until(&mut callee, "call.ringing").await["ring_id"],
            ringing["ring_id"]
        );
        let early = ask_call(
            &mut caller,
            json!({"type": "call.join", "ref": "early", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(
            early["code"], "not_found",
            "no media seat before acceptance"
        );
        let accepted = ask_call(
            &mut callee,
            json!({"type": "call.accept", "ref": "a", "direct_id": direct_id}),
        )
        .await;
        assert_eq!(accepted["type"], "ok");
        assert_eq!(
            until(&mut caller, "call.accepted").await["ring_id"],
            ringing["ring_id"]
        );
        let posted = http
            .post(format!("{base}/v1/conversations/{direct_id}/messages"))
            .bearer_auth(&owner_token)
            .header("content-type", "application/json")
            .body(json!({"body": "must not send plaintext"}).to_string())
            .send()
            .await
            .expect("text request");
        assert!(
            !posted.status().is_success(),
            "call intent must not bypass text encryption"
        );
        hears_nothing(&mut outsider).await;
    })
    .await;
}

/// Accept can win a race with the caller cancelling before its media seat exists. Scoped
/// cleanup must end that direct without hanging up an unrelated voice-room seat.
#[tokio::test]
async fn leaving_an_accepted_direct_before_seating_keeps_the_other_room() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let token = owner_token(&db).await;
        let (peer, peer_token) = join(&db, &owner, "peer@tinyserver.test", "member").await;
        let voice = room(&db, &owner, "Existing room").await;
        let (direct, _) = db::open_direct(&db.runtime, &owner, &peer.user_id, false)
            .await
            .expect("direct");
        let direct_id = direct["id"].as_str().expect("direct id");
        let server = serve(&db, Limits::default()).await;
        let (mut caller, _) = connect(&server, &token, None).await;
        let (mut callee, _) = connect(&server, &peer_token, None).await;
        sit(&mut caller, &voice.id, &owner.user_id).await;
        assert_eq!(
            ask_call(
                &mut caller,
                json!({"type":"call.ring","ref":"r","direct_id":direct_id})
            )
            .await["type"],
            "ok"
        );
        let ringing = until(&mut caller, "call.ringing").await;
        until(&mut callee, "call.ringing").await;
        assert_eq!(
            ask_call(
                &mut callee,
                json!({"type":"call.accept","ref":"a","direct_id":direct_id})
            )
            .await["type"],
            "ok"
        );
        until(&mut caller, "call.accepted").await;
        until(&mut callee, "call.accepted").await;
        assert_eq!(
            ask_call(
                &mut callee,
                json!({"type":"call.join","ref":"j","direct_id":direct_id})
            )
            .await["type"],
            "ok"
        );
        until(&mut callee, "call.joined").await;
        until(&mut caller, "call.joined").await;
        let stale = ask_call(
            &mut caller,
            json!({"type":"call.leave","ref":"stale","direct_id":direct_id,"ring_id":"00000000-0000-0000-0000-000000000001"}),
        )
        .await;
        assert_eq!(stale["code"], "not_found", "a stale attempt cannot end the current one");
        let reply = ask_call(
            &mut caller,
            json!({"type":"call.leave","ref":"l","direct_id":direct_id,"ring_id":ringing["ring_id"]}),
        )
        .await;
        assert_eq!(reply, json!({"type":"ok","ref":"l"}));
        let (_, ready) = connect(&server, &token, None).await;
        assert!(
            ready["calls"]
                .as_array()
                .expect("rooms")
                .iter()
                .any(|call| {
                    call["room_id"] == voice.id
                        && call["participants"]
                            .as_array()
                            .expect("participants")
                            .iter()
                            .any(|participant| participant["user_id"] == owner.user_id)
                }),
            "scoped direct cleanup must preserve the existing room: {ready}"
        );
        let left = until(&mut callee, "call.left").await;
        assert_eq!(left["user_id"], peer.user_id);
        assert_eq!(left["reason"], "peer_left");
        assert_eq!(left["direct_id"], direct_id);
        let logged = until(&mut caller, "direct.call").await;
        assert_eq!(logged["ring_id"], ringing["ring_id"]);
        assert_eq!(logged["outcome"], "cancelled");
        assert!(ready["ring"].is_null());
    })
    .await;
}
