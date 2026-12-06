use serde::Serialize;
use utoipa::ToSchema;

pub mod manager;
pub mod storage;

#[derive(ToSchema, Debug, Clone, Serialize)]
pub struct RevisionInfo {
    pub id: i64,
    pub size: u64,
    pub stored_size: u64,
    pub user: Option<uuid::Uuid>,
    pub is_snapshot: bool,
    pub created: jiff::Timestamp,
}

impl From<storage::RevisionRow> for RevisionInfo {
    fn from(r: storage::RevisionRow) -> Self {
        Self {
            id: r.id,
            created: jiff::Timestamp::from_millisecond(r.created_ms)
                .ok()
                .unwrap_or_else(jiff::Timestamp::now),
            size: r.size,
            stored_size: r.stored_size,
            user: r.user,
            is_snapshot: r.base_id.is_none(),
        }
    }
}
