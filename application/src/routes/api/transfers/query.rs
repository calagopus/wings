use super::State;
use utoipa_axum::{router::OpenApiRouter, routes};

mod get {
    use crate::{
        response::{ApiResponse, ApiResponseResult},
        routes::{ApiError, GetState},
        server::transfer::TransferCapabilities,
    };
    use axum::http::{HeaderMap, StatusCode};

    #[utoipa::path(get, path = "/", responses(
        (status = OK, body = TransferCapabilities),
        (status = UNAUTHORIZED, body = ApiError),
    ))]
    pub async fn route(state: GetState, headers: HeaderMap) -> ApiResponseResult {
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

        crate::routes::token::verify::<crate::remote::jwt::BasePayload>(&state, token, "transfer")?;

        let mut capabilities = TransferCapabilities::from_config(&state.config.load());
        match crate::server::backup::adapters::ddup_bak::get_repository(&state.config).await {
            Ok(repository) => {
                capabilities.ddup_bak_hash_algorithm = Some(repository.hash_algorithm().into());
            }
            Err(err) => {
                tracing::warn!("failed to open ddup-bak repository for transfer query: {err:#}");
            }
        }

        ApiResponse::new_serialized(capabilities).ok()
    }
}

pub fn router(state: &State) -> OpenApiRouter<State> {
    OpenApiRouter::new()
        .routes(routes!(get::route))
        .with_state(state.clone())
}
