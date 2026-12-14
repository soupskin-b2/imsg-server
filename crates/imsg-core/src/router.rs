//! Multi-provider router sitting between `Hub` (`push.rs`), Apple iMessage (`apple.rs`),
//! and Google RCS (`rcs::RcsHandle`).
//!
//! Keeps `apple.rs` completely untouched while allowing:
//! - Apple-only (default when `[rcs].enabled = false`)
//! - RCS-only (`[apple].enabled = false`, `[rcs].enabled = true`)
//! - Dual-provider (both Apple iMessage and Google RCS active simultaneously on one phone socket)

use crate::body::{
    AppBody, REG_STATE_NEEDS_PHONE, REG_STATE_OK, SERVICE_IMESSAGE, SERVICE_RCS, SETUP_NEED_SIM,
    SETUP_READY,
};
use crate::rcs::{self, RcsHandle};
use crate::sink::{IncomingClientMsg, MessageSink};
use log::{info, warn};
use std::sync::Arc;
use tokio::sync::mpsc;

pub const RCS_1TO1_GUID: &str = "rcs:1to1";

async fn deliver(hub: &Arc<dyn MessageSink>, client_id: &str, body: AppBody) {
    match body.encode() {
        Ok(encoded) => {
            if let Err(e) = hub.deliver(client_id, encoded).await {
                warn!("[router] deliver to '{}' failed: {:#}", client_id, e);
            }
        }
        Err(e) => warn!("[router] encode failed: {:#}", e),
    }
}

/// Routes incoming phone messages between Apple (optional) and Google RCS (optional).
pub async fn run_router(
    hub: Arc<dyn MessageSink>,
    apple_tx: Option<mpsc::Sender<IncomingClientMsg>>,
    rcs: Option<RcsHandle>,
    mut incoming_rx: mpsc::Receiver<IncomingClientMsg>,
) {
    let mut connect_rx = hub.subscribe_connects();

    loop {
        tokio::select! {
            joined = connect_rx.recv() => {
                if let Ok(cid) = joined {
                    if let Some(ref rcs_h) = rcs {
                        let st = rcs_h.status().await;
                        deliver(&hub, &cid, st.to_body()).await;
                        // In RCS-only mode, also emit a compatible RegInfo so the phone UI shows Active.
                        if apple_tx.is_none() {
                            deliver(&hub, &cid, rcs_as_reg_info(&st)).await;
                        }
                    }
                }
            }
            maybe_msg = incoming_rx.recv() => {
                let Some(msg) = maybe_msg else { break };
                let body = match AppBody::decode(&msg.body) {
                    Ok(b) => b,
                    Err(e) => {
                        warn!("[router] client '{}' undecodable body: {:#}", msg.client_id, e);
                        continue;
                    }
                };
                let client = msg.client_id.clone();

                match body {
                    // --- RCS-specific control bodies ---
                    AppBody::RcsCreds { json } => {
                        if let Some(ref rcs_h) = rcs {
                            match rcs_h.update_credentials(&json).await {
                                Ok(st) => {
                                    deliver(&hub, &client, st.to_body()).await;
                                    if apple_tx.is_none() {
                                        if st.msisdn.is_empty() {
                                            deliver(&hub, &client, AppBody::SetupStatus {
                                                state: SETUP_NEED_SIM,
                                                detail: "RCS not set up".into(),
                                            }).await;
                                        } else {
                                            let handle = rcs::to_tel_handle(&st.msisdn);
                                            deliver(&hub, &client, AppBody::SetupStatus {
                                                state: SETUP_READY,
                                                detail: handle.clone(),
                                            }).await;
                                            deliver(&hub, &client, AppBody::Handles {
                                                handles: vec![handle.clone()],
                                                preferred: Some(handle),
                                            }).await;
                                        }
                                    }
                                }
                                Err(e) => {
                                    warn!("[router] client '{}' bad RCS_CREDS: {:#}", client, e);
                                    deliver(&hub, &client, AppBody::RcsStatus {
                                        connected: false,
                                        msisdn: String::new(),
                                        expires_at_ms: 0,
                                        state: crate::body::REG_STATE_FAILED,
                                        detail: format!("Bad credentials: {}", e),
                                    }).await;
                                }
                            }
                        } else {
                            warn!("[router] client '{}' sent RCS_CREDS but [rcs] is disabled", client);
                        }
                    }
                    AppBody::RcsStatusReq => {
                        if let Some(ref rcs_h) = rcs {
                            let st = rcs_h.status().await;
                            deliver(&hub, &client, st.to_body()).await;
                        }
                    }

                    // --- Capability checks ---
                    // Plain CHECK_TARGETS (older phones) asks every provider; CHECK_TARGETS_FOR
                    // asks only the services the phone sends with, so turning "Send with
                    // iMessage" off keeps its contacts' numbers away from Apple.
                    AppBody::CheckTargets { .. } | AppBody::CheckTargetsFor { .. } => {
                        let (req_id, targets, services) = match body {
                            AppBody::CheckTargetsFor { req_id, targets, services } => (req_id, targets, services),
                            AppBody::CheckTargets { req_id, targets } => {
                                (req_id, targets, SERVICE_IMESSAGE | SERVICE_RCS)
                            }
                            _ => unreachable!(),
                        };
                        if services & SERVICE_IMESSAGE != 0 {
                            if let Some(ref atx) = apple_tx {
                                match (AppBody::CheckTargets {
                                    req_id: req_id.clone(),
                                    targets: targets.clone(),
                                })
                                .encode()
                                {
                                    Ok(encoded) => {
                                        let _ = atx
                                            .send(IncomingClientMsg {
                                                client_id: msg.client_id.clone(),
                                                seq: msg.seq,
                                                body: encoded,
                                            })
                                            .await;
                                    }
                                    Err(e) => warn!("[router] encode CHECK_TARGETS failed: {:#}", e),
                                }
                            }
                        }
                        if services & SERVICE_RCS == 0 {
                            continue;
                        }
                        if let Some(ref rcs_h) = rcs {
                            let rcs_c = rcs_h.clone();
                            let hub_c = Arc::clone(&hub);
                            let cid = client.clone();
                            tokio::spawn(async move {
                                let (rcs_reg, rcs_unreg) = rcs_c.check_targets(&targets).await;
                                // Send TargetCaps with explicit RCS breakdown (never send legacy
                                // TargetStatus for RCS-only targets, which would overwrite CAP_RCS
                                // with CAP_REGISTERED/iMessage on the phone).
                                deliver(&hub_c, &cid, AppBody::TargetCaps {
                                    req_id,
                                    imessage: Vec::new(),
                                    rcs: rcs_reg,
                                    unregistered: rcs_unreg,
                                }).await;
                            });
                        }
                    }

                    // --- Messaging: SendMessage ---
                    AppBody::SendMessage {
                        client_msg_id,
                        participants,
                        sender_guid,
                        text,
                        attachments,
                    } => {
                        let explicit_rcs = sender_guid
                            .as_deref()
                            .map(rcs::is_rcs_id)
                            .unwrap_or(false);
                        let route_rcs = if explicit_rcs {
                            true
                        } else if apple_tx.is_none() {
                            true
                        } else {
                            false
                        };

                        if route_rcs {
                            if let Some(ref rcs_h) = rcs {
                                let rcs_c = rcs_h.clone();
                                let hub_c = Arc::clone(&hub);
                                let cid = client.clone();
                                let group_guid = sender_guid
                                    .as_deref()
                                    .filter(|g| *g != RCS_1TO1_GUID)
                                    .map(|s| s.to_string());
                                tokio::spawn(async move {
                                    info!(
                                        "[router] SEND_MESSAGE {} -> RCS ({} participant(s))",
                                        client_msg_id, participants.len()
                                    );
                                    let res = match rcs_c
                                        .send_message(
                                            &participants,
                                            group_guid.as_deref(),
                                            &text,
                                            &attachments,
                                        )
                                        .await
                                    {
                                        Ok((rcs_msg_id, _)) => AppBody::SendResult {
                                            client_msg_id,
                                            ok: true,
                                            apple_msg_id: Some(rcs_msg_id),
                                            error: None,
                                        },
                                        Err(e) => {
                                            warn!("[rcs] send failed: {:#}", e);
                                            AppBody::SendResult {
                                                client_msg_id,
                                                ok: false,
                                                apple_msg_id: None,
                                                error: Some(format!("{:#}", e)),
                                            }
                                        }
                                    };
                                    deliver(&hub_c, &cid, res).await;
                                });
                            } else {
                                deliver(&hub, &client, AppBody::SendResult {
                                    client_msg_id,
                                    ok: false,
                                    apple_msg_id: None,
                                    error: Some("RCS not enabled on server".into()),
                                }).await;
                            }
                        } else if let Some(ref atx) = apple_tx {
                            let _ = atx.send(msg).await;
                        }
                    }

                    // --- Reactions / Edits / Unsends ---
                    AppBody::SendReaction {
                        client_msg_id,
                        participants,
                        sender_guid,
                        target_id,
                        reaction,
                        emoji,
                        enable,
                        ..
                    } => {
                        if rcs::is_rcs_id(&target_id) || apple_tx.is_none() {
                            if let Some(ref rcs_h) = rcs {
                                let rcs_c = rcs_h.clone();
                                let hub_c = Arc::clone(&hub);
                                let cid = client.clone();
                                let group_guid = sender_guid
                                    .as_deref()
                                    .filter(|g| *g != RCS_1TO1_GUID)
                                    .map(|s| s.to_string());
                                tokio::spawn(async move {
                                    let res = match rcs_c
                                        .send_reaction(
                                            &participants,
                                            group_guid.as_deref(),
                                            &target_id,
                                            reaction,
                                            emoji.as_deref(),
                                            enable,
                                        )
                                        .await
                                    {
                                        Ok(id) => AppBody::SendResult {
                                            client_msg_id,
                                            ok: true,
                                            apple_msg_id: Some(id),
                                            error: None,
                                        },
                                        Err(e) => AppBody::SendResult {
                                            client_msg_id,
                                            ok: false,
                                            apple_msg_id: None,
                                            error: Some(format!("{:#}", e)),
                                        },
                                    };
                                    deliver(&hub_c, &cid, res).await;
                                });
                            }
                        } else if let Some(ref atx) = apple_tx {
                            let _ = atx.send(msg).await;
                        }
                    }

                    AppBody::SendEdit {
                        client_msg_id,
                        participants,
                        sender_guid,
                        target_id,
                        text,
                        ..
                    } => {
                        if rcs::is_rcs_id(&target_id) || apple_tx.is_none() {
                            if let Some(ref rcs_h) = rcs {
                                let rcs_c = rcs_h.clone();
                                let hub_c = Arc::clone(&hub);
                                let cid = client.clone();
                                let group_guid = sender_guid
                                    .as_deref()
                                    .filter(|g| *g != RCS_1TO1_GUID)
                                    .map(|s| s.to_string());
                                tokio::spawn(async move {
                                    let res = match rcs_c
                                        .send_edit(
                                            &participants,
                                            group_guid.as_deref(),
                                            &target_id,
                                            &text,
                                        )
                                        .await
                                    {
                                        Ok(id) => AppBody::SendResult {
                                            client_msg_id,
                                            ok: true,
                                            apple_msg_id: Some(id),
                                            error: None,
                                        },
                                        Err(e) => AppBody::SendResult {
                                            client_msg_id,
                                            ok: false,
                                            apple_msg_id: None,
                                            error: Some(format!("{:#}", e)),
                                        },
                                    };
                                    deliver(&hub_c, &cid, res).await;
                                });
                            }
                        } else if let Some(ref atx) = apple_tx {
                            let _ = atx.send(msg).await;
                        }
                    }

                    AppBody::SendUnsend {
                        client_msg_id,
                        participants,
                        sender_guid,
                        target_id,
                        ..
                    } => {
                        if rcs::is_rcs_id(&target_id) || apple_tx.is_none() {
                            if let Some(ref rcs_h) = rcs {
                                let rcs_c = rcs_h.clone();
                                let hub_c = Arc::clone(&hub);
                                let cid = client.clone();
                                let group_guid = sender_guid
                                    .as_deref()
                                    .filter(|g| *g != RCS_1TO1_GUID)
                                    .map(|s| s.to_string());
                                tokio::spawn(async move {
                                    let res = match rcs_c
                                        .send_unsend(
                                            &participants,
                                            group_guid.as_deref(),
                                            &target_id,
                                        )
                                        .await
                                    {
                                        Ok(id) => AppBody::SendResult {
                                            client_msg_id,
                                            ok: true,
                                            apple_msg_id: Some(id),
                                            error: None,
                                        },
                                        Err(e) => AppBody::SendResult {
                                            client_msg_id,
                                            ok: false,
                                            apple_msg_id: None,
                                            error: Some(format!("{:#}", e)),
                                        },
                                    };
                                    deliver(&hub_c, &cid, res).await;
                                });
                            }
                        } else if let Some(ref atx) = apple_tx {
                            let _ = atx.send(msg).await;
                        }
                    }

                    // --- Setup / Handles / RegInfo ---
                    AppBody::GetHandles => {
                        if let Some(ref atx) = apple_tx {
                            let _ = atx.send(msg).await;
                        } else if let Some(ref rcs_h) = rcs {
                            if let Some(msisdn) = rcs_h.handle_e164().await {
                                let h = rcs::to_tel_handle(&msisdn);
                                deliver(&hub, &client, AppBody::Handles {
                                    handles: vec![h.clone()],
                                    preferred: Some(h),
                                }).await;
                            } else {
                                deliver(&hub, &client, AppBody::SetupStatus {
                                    state: SETUP_NEED_SIM,
                                    detail: "Waiting for RCS credentials".into(),
                                }).await;
                            }
                        }
                    }
                    AppBody::SimInfo { .. } => {
                        if let Some(ref atx) = apple_tx {
                            let _ = atx.send(msg).await;
                        } else if let Some(ref rcs_h) = rcs {
                            if let Some(msisdn) = rcs_h.handle_e164().await {
                                let h = rcs::to_tel_handle(&msisdn);
                                deliver(&hub, &client, AppBody::SetupStatus {
                                    state: SETUP_READY,
                                    detail: h.clone(),
                                }).await;
                                deliver(&hub, &client, AppBody::Handles {
                                    handles: vec![h.clone()],
                                    preferred: Some(h),
                                }).await;
                            } else {
                                deliver(&hub, &client, AppBody::SetupStatus {
                                    state: SETUP_NEED_SIM,
                                    detail: "Import or sync RCS credentials".into(),
                                }).await;
                            }
                        }
                    }
                    AppBody::RegInfoReq => {
                        if let Some(ref atx) = apple_tx {
                            let _ = atx.send(msg).await;
                        } else if let Some(ref rcs_h) = rcs {
                            let st = rcs_h.status().await;
                            deliver(&hub, &client, rcs_as_reg_info(&st)).await;
                        }
                        if let Some(ref rcs_h) = rcs {
                            let st = rcs_h.status().await;
                            deliver(&hub, &client, st.to_body()).await;
                        }
                    }
                    _ => {
                        if let Some(ref atx) = apple_tx {
                            let _ = atx.send(msg).await;
                        }
                    }
                }
            }
        }
    }
}

fn rcs_as_reg_info(st: &rcs::RcsStatusSnapshot) -> AppBody {
    AppBody::RegInfo {
        auth_expires_at_ms: st.expires_at_ms,
        next_rereg_at_ms: 0,
        renew_at_ms: st.expires_at_ms,
        provider_connected: st.connected,
        state: if st.connected {
            REG_STATE_OK
        } else if st.msisdn.is_empty() {
            REG_STATE_NEEDS_PHONE
        } else {
            st.state
        },
        detail: if st.detail.is_empty() {
            "Google RCS".into()
        } else {
            format!("RCS: {}", st.detail)
        },
    }
}
