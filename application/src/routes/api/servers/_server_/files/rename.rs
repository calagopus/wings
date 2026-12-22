use super::State;
use utoipa_axum::{router::OpenApiRouter, routes};

mod put {
    use crate::{
        response::{ApiResponse, ApiResponseResult},
        routes::{ApiError, api::servers::_server_::GetServer},
    };
    use serde::{Deserialize, Serialize};
    use std::path::Path;
    use utoipa::ToSchema;

    fn true_fn() -> bool {
        true
    }

    #[derive(ToSchema, Deserialize)]
    pub struct Payload {
        #[serde(default)]
        root: compact_str::CompactString,

        #[schema(inline)]
        files: Vec<crate::models::RenameFile>,

        #[serde(default)]
        ignored: Vec<compact_str::CompactString>,
        #[serde(default = "true_fn")]
        create_directories: bool,
    }

    #[derive(ToSchema, Serialize)]
    struct Response {
        renamed: usize,
    }

    #[utoipa::path(put, path = "/", responses(
        (status = OK, body = inline(Response)),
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

        let (root, filesystem) = server
            .filesystem
            .resolve_writable_fs_ignoring(&server, &data.root, &ignored)
            .await;

        let parents = if data.create_directories {
            crate::server::filesystem::RenameParents::Create
        } else {
            crate::server::filesystem::RenameParents::Require
        };

        super::super::reject_any_protected(
            &server,
            &data
                .files
                .iter()
                .flat_map(|file| {
                    [
                        Path::new(&data.root).join(&file.from),
                        Path::new(&data.root).join(&file.to),
                    ]
                })
                .collect::<Vec<_>>(),
        )
        .await?;

        let mut renamed_count = 0;
        let mut kept_ignored = false;
        for file in data.files {
            let from = root.join(file.from);
            if from == root {
                continue;
            }

            let to = root.join(file.to);
            if to == root {
                continue;
            }

            if from == to {
                continue;
            }

            let from_metadata = match filesystem.async_symlink_metadata(&from).await {
                Ok(metadata) => metadata,
                Err(_) => continue,
            };

            let (from, to) = if filesystem.is_primary_server_fs() {
                if ignored
                    .is_ignored(&server, &to, from_metadata.file_type)
                    .await
                {
                    continue;
                }

                (
                    server.filesystem.async_canonicalize_parent(&from).await,
                    server.filesystem.async_canonicalize_parent(&to).await,
                )
            } else {
                (from, to)
            };

            if filesystem.is_primary_server_fs()
                && ignored
                    .is_ignored_resolved_parent(&server, &from, from_metadata.file_type)
                    .await
            {
                continue;
            }

            if filesystem.async_metadata(&to).await.is_ok()
                || (filesystem.is_primary_server_fs()
                    && ignored
                        .is_ignored_resolved(&server, &to, from_metadata.file_type)
                        .await)
            {
                continue;
            }

            let holds_ignored = if filesystem.is_primary_server_fs() {
                ignored
                    .contains_ignored(&server, from_metadata.file_type, &from, &[&from, &to])
                    .await
            } else {
                from_metadata.file_type.is_dir()
                    && filesystem.async_holds_ignored(&from, &[&to]).await
            };
            if holds_ignored {
                kept_ignored = true;
                continue;
            }

            if filesystem.is_primary_server_fs() {
                let from_path = server
                    .filesystem
                    .async_canonicalize(&from)
                    .await
                    .unwrap_or_else(|_| server.filesystem.relative_path(&from));
                let to_path = server.filesystem.relative_path(&to);

                if let Err(err) = server.filesystem.rename_path(&from, &to, parents).await {
                    tracing::debug!(
                        server = %server.uuid,
                        "failed to rename file: {:#?}",
                        err
                    );

                    continue;
                }

                renamed_count += 1;

                if let Err(err) = server
                    .diff
                    .rename_file(&from_path.to_string_lossy(), &to_path.to_string_lossy())
                    .await
                {
                    tracing::error!("failed to rename file in diff storage: {:?}", err);
                }
            } else if filesystem
                .async_rename(&from, &to, from_metadata.file_type)
                .await
                .is_ok()
            {
                renamed_count += 1;
            }
        }

        if kept_ignored {
            return super::super::ignored_contents_error();
        }

        ApiResponse::new_serialized(Response {
            renamed: renamed_count,
        })
        .ok()
    }
}

pub fn router(state: &State) -> OpenApiRouter<State> {
    OpenApiRouter::new()
        .routes(routes!(put::route))
        .with_state(state.clone())
}
