use super::State;
use utoipa_axum::{router::OpenApiRouter, routes};

mod post {
    use crate::{
        response::{ApiResponse, ApiResponseResult},
        routes::{ApiError, GetState},
        server::backup::transfer::MAX_DDUP_BAK_CHUNKS,
    };
    use axum::http::{HeaderMap, StatusCode};
    use serde::{Deserialize, Serialize};
    use utoipa::ToSchema;

    #[derive(ToSchema, Deserialize)]
    pub struct Payload {
        backup: uuid::Uuid,
        chunks: Vec<compact_str::CompactString>,
    }

    #[derive(ToSchema, Serialize)]
    struct Response {
        chunks: Vec<String>,
    }

    #[utoipa::path(post, path = "/", responses(
        (status = OK, body = inline(Response)),
        (status = BAD_REQUEST, body = ApiError),
        (status = UNAUTHORIZED, body = ApiError),
        (status = NOT_FOUND, body = ApiError),
    ), request_body = inline(Payload))]
    pub async fn route(
        state: GetState,
        headers: HeaderMap,
        crate::Payload(data): crate::Payload<Payload>,
    ) -> ApiResponseResult {
        let key = headers
            .get("Authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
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

        if data.chunks.len() > MAX_DDUP_BAK_CHUNKS {
            return ApiResponse::error("too many chunks")
                .with_status(StatusCode::BAD_REQUEST)
                .ok();
        }

        let mut hashes = Vec::with_capacity(data.chunks.len());
        for chunk in &data.chunks {
            let mut hash = [0; 32];
            if hex::decode_to_slice(chunk.as_bytes(), &mut hash).is_err() {
                return ApiResponse::error("invalid chunk hash")
                    .with_status(StatusCode::BAD_REQUEST)
                    .ok();
            }

            hashes.push(hash);
        }

        // The source can ask before this node has set the incoming transfer up.
        let mut tries = 0;
        let server = loop {
            if let Some(server) = state.server_manager.get_server(subject).await
                && server.is_transferring()
                && server.incoming_transfer.read().await.is_some()
            {
                break server;
            }

            tries += 1;

            if tries >= 40 {
                return ApiResponse::error("server is not being transferred")
                    .with_status(StatusCode::NOT_FOUND)
                    .ok();
            }

            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        };

        let owned = {
            let configuration = server.configuration.read().await;
            configuration.backups.contains(&data.backup)
                || configuration.database_backups.contains(&data.backup)
        };
        if !owned {
            return ApiResponse::error("backup does not belong to the server")
                .with_status(StatusCode::NOT_FOUND)
                .ok();
        }

        let repository =
            crate::server::backup::adapters::ddup_bak::get_repository(&state.config).await?;

        let deleted = tokio::task::spawn_blocking({
            let repository = std::sync::Arc::clone(&repository);

            move || -> Result<bool, anyhow::Error> {
                let name = data.backup.to_string();
                match repository.archive_path(&name)?.symlink_metadata() {
                    Ok(_) => {
                        repository.delete_archive(&name, None)?;
                        Ok(true)
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
                    Err(err) => Err(err.into()),
                }
            }
        })
        .await??;

        if deleted {
            tracing::info!(
                backup = %data.backup,
                "deleted leftover ddup-bak archive before receiving it again"
            );
            state
                .backup_manager
                .invalidate_cached_backup(data.backup)
                .await;
            state
                .backup_manager
                .invalidate_cached_browse(data.backup)
                .await;
        }

        let existing =
            tokio::task::spawn_blocking(move || repository.existing_chunks(&hashes)).await??;

        ApiResponse::new_serialized(Response {
            chunks: existing.iter().map(hex::encode).collect(),
        })
        .ok()
    }
}

pub fn router(state: &State) -> OpenApiRouter<State> {
    OpenApiRouter::new()
        .routes(routes!(post::route))
        .with_state(state.clone())
}
