use std::sync::Arc;

use futures_util::lock::Mutex;
use regex::Regex;
use tokio_util::compat::FuturesAsyncReadCompatExt;
use wisp_mux::{
    packet::{CloseReason, ConnectPacket, StreamType},
    stream::MuxStream,
    ws::TransportWrite,
    ServerMux, WispError,
};
use worker::{
    console_log, console_warn, event, wasm_bindgen_futures::spawn_local,
    worker_sys::web_sys::WebSocket, Context, Env, Error, Request, Response,
    Result, Socket, WebSocketPair,
};

use ws_wrapper::WebSocketWrapper;

mod ws_wrapper;

fn to_worker(val: WispError) -> Error {
    Error::RustError(val.to_string())
}

async fn stream_handler(
    packet: ConnectPacket,
    stream: MuxStream<impl TransportWrite>,
) -> Result<()> {
    match packet.stream_type {
        StreamType::Tcp => {
            let host = packet.host.clone();
            let port = packet.port;

            console_log!("Opening TCP connection");

            let mut socket = Socket::builder()
                .allow_half_open(true)
                .connect(host.clone(), port)?;

            socket.opened().await?;

            console_log!("TCP connection opened");

            let mut wisp_socket = stream.into_async_rw().compat();

            tokio::io::copy_bidirectional(
                &mut socket,
                &mut wisp_socket,
            )
            .await?;

            console_log!("TCP relay completed");
        }

        StreamType::Udp | StreamType::Other(_) => {
            stream
                .close(CloseReason::ServerStreamInvalidInfo)
                .await
                .map_err(to_worker)?;
        }
    }

    Ok(())
}
            

async fn ws_handler(ws: WebSocket, env: Env) -> Result<()> {
    let (tx, rx) = WebSocketWrapper::connect(ws);

    console_log!("Accepted websocket");

    let (server, fut) = ServerMux::new(
        rx.into_read(),
        tx.into_write(),
        128,
        None,
    )
    .await
    .map_err(to_worker)?
    .with_no_required_extensions();

    console_log!("Created mux");

    spawn_local(async move {
        console_warn!("Mux future result: {:?}", fut.await);
    });

    let connected_vec = Arc::new(Mutex::new(Vec::new()));

    let allowed_host_regex = env
        .var("allowed_host_regex")
        .ok()
        .and_then(|x| {
            let regex = Regex::try_from(x.to_string()).ok();

            if regex.is_none() {
                console_warn!(
                    "allowed_host_regex was invalid"
                );
            }

            regex
        });

    while let Some((packet, stream)) = server.wait_for_stream().await {
        let connected_vec = connected_vec.clone();
        let stream_ident = (packet.host.clone(), packet.port);

        let mut locked = connected_vec.lock().await;

        if locked.contains(&stream_ident) || locked.len() >= 6 {
            stream
                .close(CloseReason::ServerStreamThrottled)
                .await
                .map_err(to_worker)?;

            console_warn!("Stream limit reached");
            continue;
        }

        if let Some(ref regex) = allowed_host_regex {
            if !regex.is_match(&packet.host) {
                stream
                    .close(CloseReason::ServerStreamBlockedAddress)
                    .await
                    .map_err(to_worker)?;

                continue;
            }
        }

        locked.push(stream_ident.clone());
        drop(locked);

        console_log!("Created stream");

        spawn_local(async move {
            console_warn!(
                "Stream result: {:?}",
                stream_handler(packet, stream).await
            );

            connected_vec
                .lock()
                .await
                .retain(|x| *x != stream_ident);
        });
    }

    Ok(())
}

#[event(fetch)]
async fn main(
    req: Request,
    env: Env,
    _ctx: Context,
) -> Result<Response> {
    if req.headers().get("Upgrade")?.unwrap_or_default()
        != "websocket"
    {
        return Response::error(
            "WebSocket upgrade required",
            426,
        );
    }

    let pair = WebSocketPair::new()?;
    pair.server.accept()?;

    let server = pair.server;

    spawn_local(async move {
        let _ = ws_handler(server.as_ref().clone(), env).await;
    });

    Response::from_websocket(pair.client)
}
