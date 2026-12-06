use super::State;
use utoipa_axum::{router::OpenApiRouter, routes};

mod post {
    use std::{
        path::{Path, PathBuf},
        sync::{Arc, atomic::AtomicU64},
    };

    use crate::{
        response::{ApiResponse, ApiResponseResult},
        routes::{ApiError, api::servers::_server_::GetServer},
        server::filesystem::virtualfs::resolve_copy_source,
    };
    use axum::http::StatusCode;
    use serde::{Deserialize, Serialize};
    use utoipa::ToSchema;

    fn foreground() -> bool {
        true
    }

    #[derive(ToSchema, Deserialize)]
    pub struct Payload {
        #[serde(default)]
        root: compact_str::CompactString,

        #[schema(inline)]
        files: Vec<crate::models::CopyFile>,

        #[serde(default)]
        overwrite: bool,
        #[serde(default = "foreground")]
        foreground: bool,

        #[serde(default)]
        ignored: Vec<compact_str::CompactString>,
    }

    #[derive(ToSchema, Serialize)]
    pub struct Response {
        copied: usize,
        skipped: Vec<crate::models::DirectoryEntry>,
    }

    #[derive(ToSchema, Serialize)]
    struct ResponseAccepted {
        identifier: uuid::Uuid,
        skipped: Vec<crate::models::DirectoryEntry>,
    }

    #[utoipa::path(post, path = "/", responses(
        (status = OK, body = inline(Response)),
        (status = ACCEPTED, body = inline(ResponseAccepted)),
        (status = NOT_FOUND, body = ApiError),
        (status = EXPECTATION_FAILED, body = ApiError),
    ), params(
        (
            "server" = uuid::Uuid,
            description = "The server uuid",
            example = "123e4567-e89b-12d3-a456-426614174000",
        ),
    ), request_body = inline(Payload))]
    pub async fn route(
        server: GetServer,
        crate::Payload(data): crate::Payload<Payload>,
    ) -> ApiResponseResult {
        let ignored = crate::routes::token::ignored(&server, &data.ignored, "file not found")?;

        let mut files = Vec::with_capacity(data.files.len());
        let mut skipped = Vec::new();
        for file in data.files {
            if !data.overwrite {
                let to = Path::new(&data.root).join(&file.to);
                if let (Some(to_parent), Some(to_file_name)) = (to.parent(), to.file_name()) {
                    let (destination_root, destination_filesystem) = server
                        .filesystem
                        .resolve_writable_fs_ignoring(&server, to_parent, &ignored)
                        .await;

                    if let Ok(mut entry) = destination_filesystem
                        .async_directory_entry(&destination_root.join(to_file_name))
                        .await
                    {
                        entry.name = file.to;
                        skipped.push(entry);
                        continue;
                    }
                }
            }

            files.push(file);
        }

        let bytes_processed = Arc::new(AtomicU64::new(0));
        let bytes_total = Arc::new(AtomicU64::new(0));
        let files_processed = Arc::new(AtomicU64::new(0));

        let (identifier, task) = server
            .filesystem
            .operations
            .add_operation(
                crate::server::filesystem::operations::FilesystemOperation::CopyMany {
                    path: PathBuf::from(&data.root),
                    files: files.clone(),
                    start_time: jiff::Timestamp::now(),
                    bytes_processed: bytes_processed.clone(),
                    bytes_total: bytes_total.clone(),
                    files_processed: files_processed.clone(),
                },
                {
                    let server = server.clone();
                    let root = PathBuf::from(&data.root);

                    async move {
                        let mut total_size = 0;
                        for file in &files {
                            let path = root.join(&file.from);
                            let parent = match path.parent() {
                                Some(parent) => parent,
                                None => continue,
                            };
                            let file_name = match path.file_name() {
                                Some(name) => name,
                                None => continue,
                            };

                            let (fs_root, filesystem) =
                                server.filesystem.resolve_readable_fs_ignoring(&server, parent, &ignored).await;

                            let directory_entry = match filesystem
                                .async_directory_entry_buffer(&fs_root.join(file_name), &[])
                                .await
                            {
                                Ok(entry) => entry,
                                Err(_) => continue,
                            };

                            total_size += directory_entry.size;
                        }

                        bytes_total.store(total_size, std::sync::atomic::Ordering::Relaxed);

                        let mut copied_count = 0;
                        for file in files {
                            let path = root.join(&file.from);
                            let parent = match path.parent() {
                                Some(parent) => parent,
                                None => continue,
                            };
                            let file_name = match path.file_name() {
                                Some(name) => name,
                                None => continue,
                            };

                            let (fs_root, filesystem) =
                                server.filesystem.resolve_readable_fs_ignoring(&server, parent, &ignored).await;

                            let from = fs_root.join(file_name);
                            if from == fs_root {
                                continue;
                            }

                            let to = root.join(&file.to);
                            let to_parent = match to.parent() {
                                Some(parent) => parent,
                                None => continue,
                            };
                            let to_file_name = match to.file_name() {
                                Some(name) => name,
                                None => continue,
                            };

                            let (destination_root, destination_filesystem) = server
                                .filesystem
                                .resolve_writable_fs_ignoring(&server, to_parent, &ignored)
                                .await;

                            let destination = destination_root.join(to_file_name);
                            if destination.as_os_str().is_empty()
                                || (filesystem.is_primary_server_fs()
                                    && destination_filesystem.is_primary_server_fs()
                                    && from == destination)
                            {
                                continue;
                            }

                            let (metadata, from) =
                                match resolve_copy_source(&*filesystem, &from).await {
                                    Ok(source) => source,
                                    Err(_) => continue,
                                };

                            if destination_filesystem.is_primary_server_fs()
                                && ignored
                                    .is_ignored_resolved(&server, &to, metadata.file_type)
                                    .await
                            {
                                continue;
                            }

                            if server
                                .filesystem
                                .copy_path(
                                    crate::server::filesystem::archive::create::ArchiveProgress::new(
                                        bytes_processed.clone(),
                                        files_processed.clone(),
                                    ),
                                    &server,
                                    metadata,
                                    from,
                                    filesystem.clone(),
                                    destination,
                                    destination_filesystem,
                                )
                                .await
                                .is_ok()
                            {
                                copied_count += 1;
                            }
                        }

                        Ok(copied_count)
                    }
                },
            )
            .await?;

        if data.foreground {
            let copied = match task.await {
                Ok(Some(Ok(copied))) => copied,
                Ok(Some(Err(err))) => {
                    return Err(ApiResponse::error(&format!(
                        "file copy operation failed: {}",
                        err
                    ))
                    .with_status(StatusCode::EXPECTATION_FAILED));
                }
                Ok(None) => {
                    return Err(ApiResponse::error("file copy operation was aborted")
                        .with_status(StatusCode::EXPECTATION_FAILED));
                }
                Err(err) => {
                    tracing::error!("copy many operation task error: {:#?}", err);
                    return Err(ApiResponse::error("file copy operation failed")
                        .with_status(StatusCode::EXPECTATION_FAILED));
                }
            };

            ApiResponse::new_serialized(Response { copied, skipped }).ok()
        } else {
            ApiResponse::new_serialized(ResponseAccepted {
                identifier,
                skipped,
            })
            .with_status(StatusCode::ACCEPTED)
            .ok()
        }
    }
}

pub fn router(state: &State) -> OpenApiRouter<State> {
    OpenApiRouter::new()
        .routes(routes!(post::route))
        .with_state(state.clone())
}
