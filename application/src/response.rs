use crate::{routes::ApiError, server::filesystem::wildcard::WildcardError};
use axum::response::IntoResponse;
use headers_accept::Accept;
use mediatype::{MediaType, names};
use std::str::FromStr;

pub type ApiResponseResult = Result<ApiResponse, ApiResponse>;

tokio::task_local! {
    pub static ACCEPT_HEADER: Option<Accept>;
}

pub fn accept_from_headers(headers: &axum::http::HeaderMap) -> Option<Accept> {
    let header_value = headers.get(axum::http::header::ACCEPT)?;
    let header_str = header_value.to_str().ok()?;

    Accept::from_str(header_str).ok()
}

pub struct ApiResponse {
    pub body: axum::body::Body,
    pub status: axum::http::StatusCode,
    pub headers: axum::http::HeaderMap,
}

impl ApiResponse {
    #[inline]
    pub fn new(body: axum::body::Body) -> Self {
        Self {
            body,
            status: axum::http::StatusCode::OK,
            headers: axum::http::HeaderMap::new(),
        }
    }

    #[inline]
    pub fn new_stream(stream: impl tokio::io::AsyncRead + Send + 'static) -> Self {
        Self::new_stream_with_capacity(stream, crate::BUFFER_SIZE)
    }

    #[inline]
    pub fn new_stream_with_capacity(
        stream: impl tokio::io::AsyncRead + Send + 'static,
        capacity: usize,
    ) -> Self {
        Self {
            body: axum::body::Body::from_stream(tokio_util::io::ReaderStream::with_capacity(
                stream, capacity,
            )),
            status: axum::http::StatusCode::OK,
            headers: axum::http::HeaderMap::new(),
        }
    }

    #[inline]
    pub fn new_read_stream(reader: impl std::io::Read + Send + Unpin + 'static, len: u64) -> Self {
        Self::new(axum::body::Body::from_stream(
            crate::io::read_stream::ReadStream::new(reader, len, crate::FILE_STREAM_BUFFER_SIZE),
        ))
    }

    pub fn new_serialized(body: impl serde::Serialize) -> Self {
        Self::new_serialized_with_capacity(body, 128)
    }

    pub fn new_serialized_with_capacity(body: impl serde::Serialize, capacity: usize) -> Self {
        const APPLICATION_JSON: MediaType = MediaType::new(names::APPLICATION, names::JSON);
        const APPLICATION_MSGPACK: MediaType = MediaType::new(names::APPLICATION, names::MSGPACK);
        const AVAILABLE_SERIALIZERS: &[MediaType] = &[APPLICATION_JSON, APPLICATION_MSGPACK];

        let negotiated = ACCEPT_HEADER
            .try_with(|accept| {
                accept
                    .as_ref()
                    .and_then(|accept| accept.negotiate(AVAILABLE_SERIALIZERS))
            })
            .ok()
            .flatten()
            .cloned()
            .unwrap_or(APPLICATION_JSON);

        let (content_type, body) = match negotiated {
            m if m == APPLICATION_MSGPACK => {
                let mut bytes = Vec::new();
                let mut se = rmp_serde::Serializer::new(&mut bytes)
                    .with_struct_map()
                    .with_human_readable();
                if let Err(err) = body.serialize(&mut se) {
                    tracing::error!(
                        "failed to serialize response body to MessagePack: {:?}",
                        err
                    );

                    (
                        axum::http::HeaderValue::from_static("application/json"),
                        axum::body::Body::from("{}"),
                    )
                } else {
                    (
                        axum::http::HeaderValue::from_static("application/msgpack"),
                        axum::body::Body::from(bytes),
                    )
                }
            }
            _ => {
                let mut bytes = Vec::with_capacity(capacity);
                if let Err(err) = serde_json::to_writer(&mut bytes, &body) {
                    tracing::error!("failed to serialize response body to JSON: {:?}", err);
                    bytes = b"{}".to_vec();
                }

                (
                    axum::http::HeaderValue::from_static("application/json"),
                    axum::body::Body::from(bytes),
                )
            }
        };

        Self {
            body,
            status: axum::http::StatusCode::OK,
            headers: axum::http::HeaderMap::from_iter([
                (axum::http::header::CONTENT_TYPE, content_type),
                (
                    axum::http::header::VARY,
                    axum::http::HeaderValue::from_static("Accept"),
                ),
            ]),
        }
    }

    #[inline]
    pub fn error(err: &str) -> Self {
        Self::new_serialized(ApiError::new(err)).with_status(axum::http::StatusCode::BAD_REQUEST)
    }

    #[inline]
    pub fn with_status(mut self, status: axum::http::StatusCode) -> Self {
        self.status = status;
        self
    }

    #[inline]
    pub fn with_headers(mut self, headers: axum::http::HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    #[inline]
    pub fn with_header(mut self, key: &'static str, value: &str) -> Self {
        if let Ok(header_value) = axum::http::HeaderValue::from_str(value) {
            self.headers.insert(key, header_value);
        }

        self
    }

    #[inline]
    pub fn ok(self) -> ApiResponseResult {
        Ok(self)
    }
}

/// Turns a missing value or a failure into an early-returnable error response,
/// discarding the original error: `value.or_api_error(StatusCode::NOT_FOUND, "server not found")?`.
pub trait ApiErrorExt<T> {
    fn or_api_error(self, status: axum::http::StatusCode, error: &str) -> Result<T, ApiResponse>;
}

impl<T> ApiErrorExt<T> for Option<T> {
    #[inline]
    fn or_api_error(self, status: axum::http::StatusCode, error: &str) -> Result<T, ApiResponse> {
        self.ok_or_else(|| ApiResponse::error(error).with_status(status))
    }
}

impl<T, E> ApiErrorExt<T> for Result<T, E> {
    #[inline]
    fn or_api_error(self, status: axum::http::StatusCode, error: &str) -> Result<T, ApiResponse> {
        self.map_err(|_| ApiResponse::error(error).with_status(status))
    }
}

impl<T> From<T> for ApiResponse
where
    T: Into<anyhow::Error>,
{
    fn from(err: T) -> Self {
        let err = err.into();

        if let Some(err) =
            err.downcast_ref::<crate::server::filesystem::operations::OperationLimitReached>()
        {
            return ApiResponse::error(&err.to_string())
                .with_status(axum::http::StatusCode::EXPECTATION_FAILED);
        }

        tracing::error!("a request error occurred: {:?}", err);

        let message = if let Some(err) = err.downcast_ref::<&str>() {
            err.to_string()
        } else if let Some(err) = err.downcast_ref::<String>() {
            err.to_string()
        } else if let Some(err) = err.downcast_ref::<std::io::Error>() {
            err.to_string()
        } else if let Some(err) = err.downcast_ref::<zip::result::ZipError>() {
            match err {
                zip::result::ZipError::Io(err) => err.to_string(),
                _ => err.to_string(),
            }
        } else if let Some(err) = err.downcast_ref::<sevenz_rust2::Error>() {
            match err {
                sevenz_rust2::Error::Io(err, _) => err.to_string(),
                _ => err.to_string(),
            }
        } else {
            "internal server error".to_string()
        };

        ApiResponse::error(&message).with_status(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
    }
}

impl From<WildcardError> for ApiResponse {
    fn from(err: WildcardError) -> Self {
        match err {
            WildcardError::Failed(message) => {
                ApiResponse::error(&message).with_status(axum::http::StatusCode::EXPECTATION_FAILED)
            }
            WildcardError::Internal(err) => err.into(),
        }
    }
}

impl IntoResponse for ApiResponse {
    #[inline]
    fn into_response(self) -> axum::response::Response {
        let mut response = axum::http::Response::new(self.body);
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers;

        response
    }
}
