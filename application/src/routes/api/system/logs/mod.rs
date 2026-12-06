use super::State;
use utoipa_axum::{router::OpenApiRouter, routes};

mod _file_;

mod get {
    use crate::{
        response::{ApiResponse, ApiResponseResult},
        routes::GetState,
    };
    use serde::Serialize;
    use utoipa::ToSchema;

    #[derive(ToSchema, Serialize)]
    struct ResponseLogFile {
        name: compact_str::CompactString,
        compression_type: crate::io::compression::CompressionType,
        size: u64,
        last_modified: jiff::Timestamp,
    }

    #[derive(ToSchema, Serialize)]
    struct Response {
        #[schema(inline)]
        log_files: Vec<ResponseLogFile>,
    }

    #[utoipa::path(get, path = "/", responses(
        (status = OK, body = inline(Response)),
    ))]
    pub async fn route(state: GetState) -> ApiResponseResult {
        let mut log_files = Vec::new();

        let mut directory = tokio::fs::read_dir(
            state
                .config
                .resolve_as_path(|cfg| &cfg.system.log_directory),
        )
        .await?;
        while let Ok(Some(entry)) = directory.next_entry().await {
            let Ok(metadata) = entry.metadata().await else {
                continue;
            };

            if !metadata.is_file() {
                continue;
            }

            let name: compact_str::CompactString = entry.file_name().to_string_lossy().into();

            log_files.push(ResponseLogFile {
                compression_type: crate::io::compression::CompressionType::from_file_name(&name),
                name,
                size: metadata.len(),
                last_modified: jiff::Timestamp::new(
                    metadata
                        .modified()
                        .map(|t| t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default())
                        .unwrap_or_default()
                        .as_secs() as i64,
                    0,
                )
                .ok()
                .unwrap_or_default(),
            });
        }

        log_files.sort_by_key(|log_file| log_file.last_modified);

        ApiResponse::new_serialized(Response { log_files }).ok()
    }
}

pub fn router(state: &State) -> OpenApiRouter<State> {
    OpenApiRouter::new()
        .routes(routes!(get::route))
        .nest("/{file}", _file_::router(state))
        .with_state(state.clone())
}
