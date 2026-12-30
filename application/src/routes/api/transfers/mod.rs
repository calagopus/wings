use super::State;
use crate::{
    io::{
        abort::{AbortListener, AbortReader},
        hash_reader::HashReader,
        limited_reader::LimitedReader,
        shared_reader::SharedReader,
    },
    server::{
        filesystem::{
            archive::{Archive, ExtractOptions, create::ArchiveProgress},
            virtualfs::VirtualWritableFilesystem,
        },
        transfer::TransferArchiveFormat,
    },
};
use axum::extract::{DefaultBodyLimit, multipart::Field};
use futures::TryStreamExt;
use sha2::Digest;
use std::{path::PathBuf, str::FromStr, sync::Arc};
use utoipa_axum::{
    router::{OpenApiRouter, UtoipaMethodRouterExt},
    routes,
};

const MAX_CHECKSUM_LEN: usize = 1024;
const MAX_ROOT_FILES_LEN: usize = 4 * 1024 * 1024;

mod _server_;
mod capabilities;
mod ddup_bak;
mod files;
mod query;
mod ws;

#[allow(clippy::too_many_arguments)]
fn extract_transfer_archive(
    runtime: &tokio::runtime::Handle,
    field: Field<'_>,
    server: &crate::server::Server,
    listener: &AbortListener,
    download_limit: u64,
    destination: PathBuf,
    destination_filesystem: Arc<dyn VirtualWritableFilesystem>,
    progress: ArchiveProgress,
    options: ExtractOptions,
) -> Result<sha2::digest::Output<sha2::Sha256>, anyhow::Error> {
    let format = TransferArchiveFormat::from_str(field.file_name().unwrap_or("archive.tar.gz"))
        .unwrap_or_default();

    let (reader, writer) = crate::io::pipe::pipe(crate::TRANSFER_BUFFER_SIZE);
    let reader = tokio_util::io::SyncIoBridge::new_with_handle(reader, runtime.clone());
    let reader = AbortReader::new(reader, listener.clone());
    let reader = LimitedReader::new_with_bytes_per_second(reader, download_limit);
    let reader = SharedReader::new(HashReader::new_with_hasher(reader, sha2::Sha256::new()));
    let archive = Archive::from_stream(
        server.clone(),
        format.compression_format(),
        format.archive_type(),
        reader.clone(),
        None,
    );

    let consumer = runtime.spawn(async move {
        archive
            .extract(destination, destination_filesystem, progress, None, options)
            .await?;

        let Some(mut reader) = reader.into_inner() else {
            return Err(anyhow::anyhow!("transfer archive reader is still in use"));
        };

        tokio::task::spawn_blocking(move || {
            crate::io::copy_shared(
                &mut crate::io::mem_buffer(crate::TRANSFER_BUFFER_SIZE),
                &mut reader,
                &mut std::io::sink(),
            )?;

            Ok(reader.finish())
        })
        .await?
    });

    let mut field = tokio_util::io::SyncIoBridge::new_with_handle(
        tokio_util::io::StreamReader::new(field.into_stream().map_err(|err| {
            std::io::Error::other(format!("failed to read multipart field: {err}"))
        })),
        runtime.clone(),
    );
    let produced = crate::io::pipe::copy_and_shutdown(&mut field, &mut writer.into_sync());
    let checksum = runtime.block_on(consumer)??;
    produced?;

    Ok(checksum)
}

mod get {
    use crate::{
        response::{ApiResponse, ApiResponseResult},
        routes::{ApiError, GetState},
    };
    use std::{collections::BTreeMap, sync::atomic::Ordering};

    #[utoipa::path(get, path = "/", responses(
        (status = OK, body = BTreeMap<uuid::Uuid, crate::models::TransferProgress>),
        (status = NOT_FOUND, body = ApiError),
    ))]
    pub async fn route(state: GetState) -> ApiResponseResult {
        let mut transfers = BTreeMap::new();

        for server in state.server_manager.get_servers().await.iter() {
            if let Some(outgoing_transfer) = server.outgoing_transfer.read().await.as_ref() {
                transfers.insert(
                    server.uuid,
                    crate::models::TransferProgress {
                        archive_bytes_processed: outgoing_transfer
                            .bytes_archived
                            .load(Ordering::Relaxed),
                        network_bytes_processed: outgoing_transfer
                            .bytes_sent
                            .load(Ordering::Relaxed),
                        bytes_total: outgoing_transfer.bytes_total.load(Ordering::Relaxed),
                        files_processed: outgoing_transfer.files_archived.load(Ordering::Relaxed),
                    },
                );
            }
        }

        ApiResponse::new_serialized(transfers).ok()
    }
}

mod post {
    use crate::{
        io::abort::AbortGuard,
        response::{ApiResponse, ApiResponseResult},
        routes::{ApiError, GetState},
        server::filesystem::archive::{ExtractOptions, create::ArchiveProgress},
    };
    use axum::{
        extract::Multipart,
        http::{HeaderMap, StatusCode},
    };
    use serde::Serialize;
    use std::{io::Write, path::PathBuf, sync::Arc};
    use utoipa::ToSchema;

    #[derive(ToSchema, Serialize)]
    struct Response {}

    #[utoipa::path(post, path = "/", responses(
        (status = OK, body = inline(Response)),
        (status = UNAUTHORIZED, body = ApiError),
        (status = CONFLICT, body = ApiError),
    ))]
    pub async fn route(
        state: GetState,
        headers: HeaderMap,
        mut multipart: Multipart,
    ) -> ApiResponseResult {
        let key = headers
            .get("Authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let (r#type, token) = match key.split_once(' ') {
            Some((t, tok)) => (t, tok),
            None => {
                return ApiResponse::error("invalid authorization header")
                    .with_status(StatusCode::UNAUTHORIZED)
                    .with_header("WWW-Authenticate", "Bearer")
                    .ok();
            }
        };

        if r#type != "Bearer" {
            return ApiResponse::error("invalid authorization header")
                .with_status(StatusCode::UNAUTHORIZED)
                .ok();
        }

        let payload: crate::remote::jwt::BasePayload =
            crate::routes::token::verify(&state, token, "transfer")?;

        let subject = crate::routes::token::subject_uuid(&payload)?;

        let is_multiplex = headers.contains_key("Multiplex-Stream");
        let multiplex_stream_count: usize = headers
            .get("Multiplex-Stream-Count")
            .map_or(Ok(0), |v| v.to_str().unwrap_or_default().parse::<usize>())?
            .min(crate::server::transfer::MAX_MULTIPLEX_STREAMS);

        let server = if !is_multiplex {
            if state.server_manager.get_server(subject).await.is_some() {
                return ApiResponse::error("server with this uuid already exists")
                    .with_status(StatusCode::CONFLICT)
                    .ok();
            }

            let server_data = state.config.client.server(subject).await?;
            let server = state
                .server_manager
                .create_server(
                    &state,
                    server_data,
                    crate::server::manager::ServerCreation::Transferred,
                )
                .await;

            server.set_transferring(true).await;
            server
        } else {
            let mut tries = 0;

            loop {
                if let Some(server) = state.server_manager.get_server(subject).await
                    && server.is_transferring()
                    && server.incoming_transfer.read().await.is_some()
                {
                    break server;
                }

                tries += 1;

                if tries >= 40 {
                    return ApiResponse::error("unable to find transfer for multiplex")
                        .with_status(StatusCode::CONFLICT)
                        .ok();
                }

                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        };

        let (allowed_backups, database_backups) = {
            let configuration = server.configuration.read().await;
            let allowed: std::collections::HashSet<uuid::Uuid> = configuration
                .backups
                .iter()
                .chain(&configuration.database_backups)
                .copied()
                .collect();
            let database: std::collections::HashSet<uuid::Uuid> =
                configuration.database_backups.iter().copied().collect();

            (allowed, database)
        };

        let handle = tokio::spawn({
            let runtime = tokio::runtime::Handle::current();
            let server = server.clone();
            let state = state.clone();

            async move {
                let (guard, listener) = AbortGuard::new();
                let cap_filesystem = (*server.filesystem).clone();

                let handle = tokio::task::spawn_blocking(
                    move || -> Result<
                        crate::server::backup::transfer::ReceivedBackups,
                        anyhow::Error,
                    > {
                        let mut archive_checksum = None;
                        let mut archive_received = false;
                        let mut backup_receiver =
                            crate::server::backup::transfer::BackupReceiver::new(
                                state.0.clone(),
                                listener.clone(),
                                allowed_backups,
                                database_backups,
                            );

                        loop {
                            let mut field = match runtime.block_on(multipart.next_field()) {
                                Ok(Some(field)) => field,
                                Ok(None) => break,
                                Err(err) => {
                                    return Err(anyhow::anyhow!(
                                        "failed to read transfer multipart field: {err}"
                                    ));
                                }
                            };

                            if field.name() == Some("archive") {
                                archive_received = true;
                                archive_checksum = Some(super::extract_transfer_archive(
                                    &runtime,
                                    field,
                                    &server,
                                    &listener,
                                    state
                                        .config
                                        .load()
                                        .system
                                        .transfers
                                        .download_limit
                                        .as_bytes(),
                                    PathBuf::new(),
                                    server.filesystem.transfer_writable_fs(&server),
                                    ArchiveProgress::default(),
                                    ExtractOptions {
                                        threads: (is_multiplex || multiplex_stream_count > 0)
                                            .then_some(1),
                                        map_path: Some(Arc::new({
                                            let server = server.clone();

                                            move |path| server.filesystem.relative_path(path)
                                        })),
                                        ..Default::default()
                                    },
                                )?);
                            } else if field.name() == Some("checksum") {
                                let archive_checksum = match archive_checksum.take() {
                                    Some(checksum) => hex::encode(checksum),
                                    None => {
                                        return Err(anyhow::anyhow!(
                                            "archive checksum does not match multipart checksum, None to be found"
                                        ));
                                    }
                                };
                                let checksum = runtime.block_on(
                                    crate::utils::read_limited_multipart_field(
                                        &mut field,
                                        super::MAX_CHECKSUM_LEN,
                                    ),
                                )?;

                                if archive_checksum != checksum {
                                    return Err(anyhow::anyhow!(
                                        "archive checksum does not match multipart checksum, {checksum} != {archive_checksum}"
                                    ));
                                }
                            } else if field.name() == Some("install-logs") {
                                let file = match runtime.block_on(crate::server::installation::ServerInstaller::create_install_logs(&server)) {
                                    Ok(file) => file,
                                    Err(err) => {
                                        tracing::error!(
                                            "failed to create install logs file: {:#?}",
                                            err
                                        );
                                        continue;
                                    }
                                };
                                let mut file = runtime.block_on(file.into_std());

                                while let Some(chunk) = runtime.block_on(field.chunk())? {
                                    if let Err(err) = file.write_all(&chunk) {
                                        tracing::error!(
                                            "failed to write install logs chunk: {:#?}",
                                            err
                                        );
                                        break;
                                    }
                                }

                                if let Err(err) = file.flush() {
                                    tracing::error!(
                                        "failed to flush install logs file: {:#?}",
                                        err
                                    );
                                }
                            } else if field.name() == Some("diff-db") {
                                let file = match runtime.block_on(server.diff.prepare_import()) {
                                    Ok(file) => file,
                                    Err(err) => {
                                        tracing::error!(
                                            "failed to create file history database: {:#?}",
                                            err
                                        );
                                        continue;
                                    }
                                };
                                let mut file = runtime.block_on(file.into_std());

                                let mut written = true;
                                while let Some(chunk) = runtime.block_on(field.chunk())? {
                                    if let Err(err) = file.write_all(&chunk) {
                                        tracing::error!(
                                            "failed to write file history database chunk: {:#?}",
                                            err
                                        );
                                        written = false;
                                        break;
                                    }
                                }
                                drop(file);

                                if !written {
                                    runtime.block_on(server.diff.destroy());
                                }
                            } else if field.name() == Some("resource-history") {
                                let path = state.resource_history.import_path(server.uuid);
                                let mut file = match std::fs::File::create(&path) {
                                    Ok(file) => file,
                                    Err(err) => {
                                        tracing::error!(
                                            "failed to create resource history database: {:#?}",
                                            err
                                        );
                                        continue;
                                    }
                                };

                                let mut written = true;
                                while let Some(chunk) = runtime.block_on(field.chunk())? {
                                    if let Err(err) = file.write_all(&chunk) {
                                        tracing::error!(
                                            "failed to write resource history database chunk: {:#?}",
                                            err
                                        );
                                        written = false;
                                        break;
                                    }
                                }
                                drop(file);

                                if !written {
                                    std::fs::remove_file(&path).ok();
                                } else if let Err(err) =
                                    runtime.block_on(state.resource_history.import(server.uuid))
                                {
                                    tracing::error!(
                                        "failed to import resource history database: {:#?}",
                                        err
                                    );
                                }
                            } else if field.name() == Some("crash-history") {
                                let path = state.crash_history.import_path(server.uuid);
                                let mut file = match std::fs::File::create(&path) {
                                    Ok(file) => file,
                                    Err(err) => {
                                        tracing::error!(
                                            "failed to create crash history database: {:#?}",
                                            err
                                        );
                                        continue;
                                    }
                                };

                                let mut written = true;
                                while let Some(chunk) = runtime.block_on(field.chunk())? {
                                    if let Err(err) = file.write_all(&chunk) {
                                        tracing::error!(
                                            "failed to write crash history database chunk: {:#?}",
                                            err
                                        );
                                        written = false;
                                        break;
                                    }
                                }
                                drop(file);

                                if !written {
                                    std::fs::remove_file(&path).ok();
                                } else if let Err(err) =
                                    runtime.block_on(state.crash_history.import(server.uuid))
                                {
                                    tracing::error!(
                                        "failed to import crash history database: {:#?}",
                                        err
                                    );
                                }
                            } else if field.name().is_some_and(|n| n.starts_with("backup-")) {
                                if is_multiplex {
                                    return Err(anyhow::anyhow!(
                                        "multiplex streams cannot contain backups"
                                    ));
                                }

                                backup_receiver.handle_field(&runtime, field)?;
                            }
                        }

                        if !archive_received {
                            return Err(anyhow::anyhow!("transfer did not contain an archive"));
                        }

                        if archive_checksum.is_some() {
                            return Err(anyhow::anyhow!(
                                "transfer did not contain an archive checksum, cannot verify integrity"
                            ));
                        }

                        backup_receiver.into_received()
                    },
                );

                let backups = handle.await??;
                cap_filesystem.async_sync_filesystem().await?;

                drop(guard);
                Ok(backups)
            }
        });

        if is_multiplex {
            let (sender, receiver) = tokio::sync::oneshot::channel();

            {
                let mut server_transfer = server.incoming_transfer.write().await;

                let incoming_transfer = match &mut *server_transfer {
                    Some(transfer)
                        if transfer.multiplex_receivers.len() < transfer.expected_streams =>
                    {
                        transfer
                    }
                    _ => {
                        drop(server_transfer);
                        handle.abort();

                        return ApiResponse::error("unable to get incoming transfer for multiplex")
                            .with_status(StatusCode::CONFLICT)
                            .ok();
                    }
                };

                incoming_transfer
                    .multiplex_abort_handles
                    .push(handle.abort_handle());
                incoming_transfer.multiplex_receivers.push(receiver);
            }

            match handle.await {
                Ok(Ok(_)) => {
                    tracing::info!(
                        server = %server.uuid,
                        "server transfer completed successfully"
                    );

                    sender.send(Ok(())).ok();
                }
                Ok(Err(err)) => {
                    tracing::error!(
                        server = %server.uuid,
                        "failed to complete server transfer: {:#?}",
                        err
                    );

                    sender.send(Err(err)).ok();

                    return ApiResponse::error("failed to complete server transfer")
                        .with_status(StatusCode::EXPECTATION_FAILED)
                        .ok();
                }
                Err(err) => {
                    tracing::error!(
                        server = %server.uuid,
                        "failed to complete server transfer: {:#?}",
                        err
                    );

                    sender.send(Err(err.into())).ok();

                    return ApiResponse::error("failed to complete server transfer")
                        .with_status(StatusCode::EXPECTATION_FAILED)
                        .ok();
                }
            }
        } else {
            server.incoming_transfer.write().await.replace(
                crate::server::transfer::IncomingServerTransfer {
                    main_handle: handle.abort_handle(),
                    expected_streams: multiplex_stream_count,
                    multiplex_abort_handles: vec![],
                    multiplex_receivers: vec![],
                },
            );

            let (result_tx, result_rx) = tokio::sync::oneshot::channel::<bool>();

            if multiplex_stream_count > 0 {
                tokio::spawn({
                    let server = server.clone();
                    let state = state.clone();
                    async move {
                        let mut tries = 0;

                        loop {
                            {
                                let guard = server.incoming_transfer.read().await;
                                if guard.as_ref().is_some_and(|t| {
                                    t.multiplex_receivers.len() >= multiplex_stream_count
                                }) {
                                    break;
                                }
                            }
                            tries += 1;
                            if tries > 10 {
                                tracing::error!(
                                    server = %server.uuid,
                                    "timed out waiting for multiplex streams to connect"
                                );
                                state
                                    .config
                                    .client
                                    .set_server_transfer(subject, false, &Default::default())
                                    .await
                                    .ok();

                                result_tx.send(false).ok();
                                return;
                            }
                            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        }

                        let mut incoming = match server.incoming_transfer.write().await.take() {
                            Some(t) => t,
                            None => {
                                result_tx.send(false).ok();
                                return;
                            }
                        };

                        match incoming.try_join_handles(handle).await {
                            Ok(received_backups) => {
                                tracing::info!(
                                    server = %server.uuid,
                                    "server transfer completed successfully"
                                );
                                server.filesystem.trash.load(&server.filesystem).await;
                                if state
                                    .config
                                    .client
                                    .set_server_transfer(subject, true, &received_backups)
                                    .await
                                    .is_ok()
                                {
                                    server.set_transferring(false).await;
                                    server
                                        .websocket
                                        .send(
                                            crate::server::websocket::WebsocketMessage::builder(
                                                crate::server::websocket::WebsocketEvent::ServerTransferStatus,
                                            )
                                            .arg("completed")
                                            .build(),
                                        )
                                        .ok();
                                    result_tx.send(true).ok();
                                } else {
                                    state
                                        .config
                                        .client
                                        .set_server_transfer(subject, false, &Default::default())
                                        .await
                                        .ok();

                                    result_tx.send(false).ok();
                                }
                            }
                            Err(err) => {
                                tracing::error!(
                                    server = %server.uuid,
                                    "failed to complete server transfer: {:#?}",
                                    err
                                );
                                state
                                    .config
                                    .client
                                    .set_server_transfer(subject, false, &Default::default())
                                    .await
                                    .ok();

                                result_tx.send(false).ok();
                            }
                        }
                    }
                });
            } else {
                tokio::spawn({
                    let server = server.clone();
                    let state = state.clone();
                    async move {
                        match handle.await {
                            Ok(Ok(received_backups)) => {
                                tracing::info!(
                                    server = %server.uuid,
                                    "server transfer completed successfully"
                                );
                                server.filesystem.trash.load(&server.filesystem).await;
                                if state
                                    .config
                                    .client
                                    .set_server_transfer(subject, true, &received_backups)
                                    .await
                                    .is_ok()
                                {
                                    server.set_transferring(false).await;
                                    server
                                        .websocket
                                        .send(
                                            crate::server::websocket::WebsocketMessage::builder(
                                                crate::server::websocket::WebsocketEvent::ServerTransferStatus,
                                            )
                                            .arg("completed")
                                            .build(),
                                        )
                                        .ok();
                                    result_tx.send(true).ok();
                                } else {
                                    state
                                        .config
                                        .client
                                        .set_server_transfer(subject, false, &Default::default())
                                        .await
                                        .ok();

                                    result_tx.send(false).ok();
                                }
                            }
                            Ok(Err(err)) => {
                                tracing::error!(
                                    server = %server.uuid,
                                    "failed to complete server transfer: {:#?}",
                                    err
                                );
                                state
                                    .config
                                    .client
                                    .set_server_transfer(subject, false, &Default::default())
                                    .await
                                    .ok();

                                result_tx.send(false).ok();
                            }
                            Err(err) => {
                                tracing::error!(
                                    server = %server.uuid,
                                    "failed to complete server transfer: {:#?}",
                                    err
                                );
                                state
                                    .config
                                    .client
                                    .set_server_transfer(subject, false, &Default::default())
                                    .await
                                    .ok();

                                result_tx.send(false).ok();
                            }
                        }
                    }
                });
            }

            if !result_rx.await.unwrap_or(false) {
                return ApiResponse::error("failed to complete server transfer")
                    .with_status(StatusCode::EXPECTATION_FAILED)
                    .ok();
            }
        }

        ApiResponse::new_serialized(Response {}).ok()
    }
}

pub fn router(state: &State) -> OpenApiRouter<State> {
    OpenApiRouter::new()
        .routes(
            routes!(get::route).layer(axum::middleware::from_fn_with_state(
                state.clone(),
                crate::routes::api::auth,
            )),
        )
        .routes(routes!(post::route).layer(DefaultBodyLimit::disable()))
        .nest(
            "/capabilities",
            capabilities::router(state).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                crate::routes::api::auth,
            )),
        )
        .nest("/query", query::router(state))
        .nest("/ddup-bak", ddup_bak::router(state))
        .nest(
            "/ws",
            ws::router(state).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                crate::routes::api::auth,
            )),
        )
        .nest("/files", files::router(state))
        .nest(
            "/{server}",
            _server_::router(state).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                crate::routes::api::auth,
            )),
        )
        .with_state(state.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::filesystem::RequestIgnored;
    use axum::extract::FromRequest;

    async fn destination(uuid: uuid::Uuid) -> (tempfile::TempDir, State) {
        let raw_server = serde_json::json!({
            "settings": crate::server::configuration::ServerConfiguration::mock(uuid),
            "process_configuration": {},
        });
        let panel = axum::Router::new()
            .route(
                &format!("/api/remote/servers/{uuid}"),
                axum::routing::get(|| async { axum::Json(raw_server) }),
            )
            .route(
                &format!("/api/remote/servers/{uuid}/transfer/success"),
                axum::routing::post(|| async { axum::Json(serde_json::json!({})) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, panel).await });

        let temp = tempfile::tempdir().unwrap();
        let mut state = crate::routes::AppState::mock();
        let config = Arc::get_mut(&mut Arc::get_mut(&mut state).unwrap().config).unwrap();
        {
            let inner = config.mutate_in_place_for_testing();
            inner.remote = remote;
            inner.system.root_directory =
                crate::config::SystemPath::new(temp.path().to_string_lossy().into_owned());
            inner.system.disk_check_use_inotify = false;
            #[cfg(unix)]
            {
                inner.system.user.uid = rustix::process::geteuid().as_raw();
                inner.system.user.gid = rustix::process::getegid().as_raw();
            }
        }
        config.client = crate::remote::client::Client::new(&config.load(), true);

        (temp, state)
    }

    fn archive(files: &[(&str, &str)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            builder
                .append_data(&mut header, path, data.as_bytes())
                .unwrap();
        }

        builder.into_inner().unwrap()
    }

    fn trash_archive(entry: uuid::Uuid) -> Vec<u8> {
        let meta = serde_json::json!({
            "path": "config/a.txt",
            "name": "a.txt",
            "directory": false,
            "size": 5,
            "deleted": "2026-12-01T00:00:00Z",
            "source": "api",
        });

        archive(&[
            (&format!(".trash/{entry}/meta.json"), &meta.to_string()),
            (&format!(".trash/{entry}/a.txt"), "hello"),
        ])
    }

    async fn transfer(
        state: &State,
        uuid: uuid::Uuid,
        multiplex: Option<(&'static str, &'static str)>,
        archive: &[u8],
    ) -> axum::http::StatusCode {
        let now = jiff::Timestamp::now().as_second();
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &serde_json::json!({
                "scope": "transfer",
                "iss": "panel",
                "aud": ["wings"],
                "sub": uuid,
                "exp": now + 60,
                "iat": now,
                "jti": uuid::Uuid::new_v4(),
            }),
            &jsonwebtoken::EncodingKey::from_secret(state.config.load().token.as_bytes()).unwrap(),
        )
        .unwrap();

        let mut body = b"--B\r\nContent-Disposition: form-data; name=\"archive\"; filename=\"archive.tar\"\r\nContent-Type: application/x-tar\r\n\r\n".to_vec();
        body.extend_from_slice(archive);
        body.extend_from_slice(
            format!(
                "\r\n--B\r\nContent-Disposition: form-data; name=\"checksum\"; filename=\"checksum\"\r\nContent-Type: text/plain\r\n\r\n{}\r\n--B--\r\n",
                hex::encode(sha2::Sha256::digest(archive))
            )
            .as_bytes(),
        );

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
        if let Some((name, value)) = multiplex {
            headers.insert(name, value.parse().unwrap());
        }

        let request = axum::http::Request::builder()
            .header("Content-Type", "multipart/form-data; boundary=B")
            .body(axum::body::Body::from(body))
            .unwrap();
        let multipart = axum::extract::Multipart::from_request(request, &())
            .await
            .unwrap();

        match post::route(axum::extract::State(state.clone()), headers, multipart).await {
            Ok(response) | Err(response) => response.status,
        }
    }

    async fn trash_entries(state: &State, uuid: uuid::Uuid) -> Vec<uuid::Uuid> {
        let server = state.server_manager.get_server(uuid).await.unwrap();

        server
            .filesystem
            .trash
            .visible_entries(&server, &RequestIgnored::default())
            .await
            .into_iter()
            .map(|entry| entry.uuid)
            .collect()
    }

    // post::route
    #[tokio::test(flavor = "multi_thread")]
    async fn transferred_trash_is_listed() {
        let uuid = uuid::Uuid::new_v4();
        let entry = uuid::Uuid::new_v4();
        let (_temp, state) = destination(uuid).await;

        let status = transfer(&state, uuid, None, &trash_archive(entry)).await;

        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(trash_entries(&state, uuid).await, [entry]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn trash_from_multiplex_streams_is_listed() {
        let uuid = uuid::Uuid::new_v4();
        let entry = uuid::Uuid::new_v4();
        let (_temp, state) = destination(uuid).await;

        let main_archive = archive(&[("a.txt", "hello")]);
        let stream_archive = trash_archive(entry);
        let (status, stream_status) = tokio::join!(
            transfer(
                &state,
                uuid,
                Some(("Multiplex-Stream-Count", "1")),
                &main_archive
            ),
            async {
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    while state.server_manager.get_server(uuid).await.is_none() {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                })
                .await
                .unwrap();

                transfer(
                    &state,
                    uuid,
                    Some(("Multiplex-Stream", "0")),
                    &stream_archive,
                )
                .await
            }
        );

        assert_eq!(stream_status, axum::http::StatusCode::OK);
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(trash_entries(&state, uuid).await, [entry]);
    }
}
