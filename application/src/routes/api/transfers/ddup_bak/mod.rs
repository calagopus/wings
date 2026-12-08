use super::State;
use utoipa_axum::router::OpenApiRouter;

mod chunks;

pub fn router(state: &State) -> OpenApiRouter<State> {
    OpenApiRouter::new()
        .nest("/chunks", chunks::router(state))
        .with_state(state.clone())
}
