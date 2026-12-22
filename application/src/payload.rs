use crate::response::ApiResponse;
use axum::{
    body::Bytes,
    extract::{FromRequest, OptionalFromRequest, Request},
    response::IntoResponse,
};
use serde::de::DeserializeOwned;

pub struct PayloadRejection(anyhow::Error);

impl IntoResponse for PayloadRejection {
    fn into_response(self) -> axum::response::Response {
        ApiResponse::error(&format!("invalid payload: {}", self.0))
            .with_status(axum::http::StatusCode::BAD_REQUEST)
            .into_response()
    }
}

impl From<anyhow::Error> for PayloadRejection {
    fn from(err: anyhow::Error) -> Self {
        Self(err)
    }
}

const AVAILABLE_DESERIALIZERS: &[mime::Mime] = &[mime::APPLICATION_JSON, mime::APPLICATION_MSGPACK];

pub const MAX_MSGPACK_NESTING_DEPTH: usize = 128;

pub struct Payload<T: DeserializeOwned>(pub T);

impl<T: DeserializeOwned> Payload<T> {
    pub fn from_bytes(content_type: mime::Mime, bytes: &Bytes) -> Result<Self, PayloadRejection> {
        match content_type.essence_str() {
            m if m == mime::APPLICATION_JSON.essence_str() => {
                let value = serde_json::from_slice(bytes).map_err(anyhow::Error::from)?;
                Ok(Payload(value))
            }
            m if m == mime::APPLICATION_MSGPACK.essence_str() => {
                let mut de = rmp_serde::Deserializer::new(bytes.as_ref()).with_human_readable();
                de.set_max_depth(MAX_MSGPACK_NESTING_DEPTH);

                let value = T::deserialize(&mut de).map_err(anyhow::Error::from)?;
                Ok(Payload(value))
            }
            _ => Err(PayloadRejection(anyhow::anyhow!(
                "unsupported content type"
            ))),
        }
    }
}

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for Payload<T> {
    type Rejection = PayloadRejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let content_type = req
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<mime::Mime>().ok());

        let Some(content_type) = content_type else {
            return Err(PayloadRejection(anyhow::anyhow!("missing content type")));
        };

        if !AVAILABLE_DESERIALIZERS.contains(&content_type) {
            return Err(PayloadRejection(anyhow::anyhow!(
                "unsupported content type"
            )));
        }

        let bytes = match Bytes::from_request(req, state).await {
            Ok(b) => b,
            Err(_) => return Err(PayloadRejection(anyhow::anyhow!("failed to read body"))),
        };
        Self::from_bytes(content_type, &bytes)
    }
}

impl<T, S> OptionalFromRequest<S> for Payload<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = PayloadRejection;

    async fn from_request(req: Request, state: &S) -> Result<Option<Self>, Self::Rejection> {
        let content_type = req
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<mime::Mime>().ok());
        let Some(content_type) = content_type else {
            return Ok(None);
        };

        if !AVAILABLE_DESERIALIZERS.contains(&content_type) {
            return Err(PayloadRejection(anyhow::anyhow!(
                "unsupported content type"
            )));
        }

        let bytes = match Bytes::from_request(req, state).await {
            Ok(b) => b,
            Err(_) => return Err(PayloadRejection(anyhow::anyhow!("failed to read body"))),
        };
        Self::from_bytes(content_type, &bytes).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Payload::from_bytes (msgpack)
    #[derive(serde::Deserialize)]
    struct TypedPayload {
        known: bool,
    }

    fn msgpack_payload<T: DeserializeOwned>(body: Vec<u8>) -> Result<Payload<T>, PayloadRejection> {
        Payload::from_bytes(mime::APPLICATION_MSGPACK, &Bytes::from(body))
    }

    fn nested_msgpack(container: &[u8], depth: usize) -> Vec<u8> {
        let mut body = container.repeat(depth);
        body.push(0xc0);
        body
    }

    fn typed_msgpack_with_unknown_field(unknown: &[u8]) -> Vec<u8> {
        [b"\x82\xa5known\xc3\xa7unknown", unknown].concat()
    }

    #[test]
    fn deeply_nested_msgpack_payloads_are_rejected() {
        for container in [b"\x91".as_slice(), b"\x81\xa1a"] {
            let body = nested_msgpack(container, MAX_MSGPACK_NESTING_DEPTH * 2);

            assert!(msgpack_payload::<serde_json::Value>(body).is_err());
        }
    }

    #[test]
    fn deeply_nested_msgpack_in_unknown_fields_is_rejected() {
        let shallow = typed_msgpack_with_unknown_field(&nested_msgpack(b"\x91", 2));
        assert!(msgpack_payload::<TypedPayload>(shallow).is_ok_and(|payload| payload.0.known));

        for container in [b"\x91".as_slice(), b"\x81\xa1a"] {
            let body = typed_msgpack_with_unknown_field(&nested_msgpack(
                container,
                MAX_MSGPACK_NESTING_DEPTH * 2,
            ));

            assert!(msgpack_payload::<TypedPayload>(body).is_err());
        }
    }

    #[test]
    fn msgpack_siblings_do_not_accumulate_depth() {
        let siblings = MAX_MSGPACK_NESTING_DEPTH * 4;
        let mut body = vec![0xdc];
        body.extend((siblings as u16).to_be_bytes());
        body.extend(b"\x91\xc0".repeat(siblings));

        let payload = match msgpack_payload::<serde_json::Value>(body) {
            Ok(payload) => payload,
            Err(err) => panic!("payload rejected: {}", err.0),
        };

        assert_eq!(payload.0.as_array().unwrap().len(), siblings);
    }

    #[test]
    fn nested_msgpack_payloads_deserialize() {
        let payload =
            match msgpack_payload::<serde_json::Value>(b"\x81\xa1a\x92\x01\x81\xa1b\xa1c".to_vec())
            {
                Ok(payload) => payload,
                Err(err) => panic!("payload rejected: {}", err.0),
            };

        assert_eq!(payload.0, serde_json::json!({ "a": [1, { "b": "c" }] }));
    }
}
