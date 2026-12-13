//! Verified private chat transport and the local OpenAI adapter.
#![forbid(unsafe_code)]
use axum::{
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event, Sse},
        IntoResponse, Response,
    },
    routing::post,
    Json, Router,
};
use flotilla_protocol::{
    private::{verify_attestation_bundle, Decoder},
    AttestationPolicy, PaddingProfile,
};
use futures_util::stream;
use serde_json::{json, Value};
use std::{
    convert::Infallible,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc;

pub use flotilla_protocol::private::client_policy;
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("TruncatedStream")]
    TruncatedStream,
    #[error("invalid sealed response")]
    InvalidResponse,
    #[error("no locally verified v3 provider: {0}")]
    Attestation(String),
    #[error("invalid completion request")]
    Request,
    #[error("upstream transport failed")]
    Transport(#[from] reqwest::Error),
}

#[derive(Clone)]
pub struct FlotillaPrivateClient {
    http: reqwest::Client,
    base: String,
    token: String,
    policy: AttestationPolicy,
    pub require_post_quantum: bool,
    pub padding_profile: PaddingProfile,
}
type Result<T> = std::result::Result<T, ClientError>;
type Output = mpsc::Sender<Result<Value>>;
fn coordinator_url(text: &str) -> Result<String> {
    let url = reqwest::Url::parse(text).map_err(|_| ClientError::Request)?;
    let local = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if !(url.scheme() == "https" || url.scheme() == "http" && local)
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ClientError::Request);
    }
    Ok(url
        .as_str()
        .trim_end_matches('/')
        .trim_end_matches("/v1")
        .into())
}

impl FlotillaPrivateClient {
    /// A typed policy is explicit. Use client_policy when loading JSON defaults.
    pub fn new(url: &str, token: String, policy: AttestationPolicy) -> Result<Self> {
        policy
            .check()
            .map_err(|e| ClientError::Attestation(e.to_string()))?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
        Ok(Self {
            http,
            base: coordinator_url(url)?,
            token,
            policy,
            require_post_quantum: true,
            padding_profile: PaddingProfile::Standard,
        })
    }

    /// Each item is authenticated before delivery. A missing terminal chunk is an error item.
    pub async fn stream(&self, mut chat: Value) -> Result<mpsc::Receiver<Result<Value>>> {
        let model = chat["model"]
            .as_str()
            .ok_or(ClientError::Request)?
            .to_owned();
        chat["stream"] = json!(true);
        let mut response = self
            .http
            .get(format!("{}/v1/sealed/providers", self.base))
            .query(&[("model", &model)])
            .send()
            .await?
            .error_for_status()?;
        let mut body = Vec::new();
        while let Some(part) = response.chunk().await? {
            if body.len() + part.len() > 64 * 1024 * 1024 {
                return Err(ClientError::InvalidResponse);
            }
            body.extend_from_slice(&part);
        }
        let mut providers: Value =
            serde_json::from_slice(&body).map_err(|_| ClientError::InvalidResponse)?;
        let entries = providers["data"]
            .as_array_mut()
            .ok_or(ClientError::InvalidResponse)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ClientError::InvalidResponse)?
            .as_secs();
        let mut error = String::from("empty listing");
        let provider = entries
            .drain(..)
            .find_map(
                |entry| match verify_attestation_bundle(entry, &self.policy, now) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        error = e;
                        None
                    }
                },
            )
            .ok_or(ClientError::Attestation(error))?;
        let mut random = zeroize::Zeroizing::new([0; 80]);
        rand::fill(&mut random[..]);
        let (request, decoder) = provider
            .seal(
                chat,
                self.require_post_quantum,
                self.padding_profile,
                &random,
            )
            .map_err(|_| ClientError::Request)?;
        let response = self
            .http
            .post(format!("{}/v1/sealed/chat/completions", self.base))
            .bearer_auth(&self.token)
            .json(&request)
            .send()
            .await?
            .error_for_status()?;
        let (tx, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            if let Err(err) = read_stream(response, decoder, &tx).await {
                let _ = tx.send(Err(err)).await;
            }
        });
        Ok(rx)
    }

    pub async fn create(&self, chat: Value) -> Result<Value> {
        let model = chat["model"].clone();
        let mut chunks = self.stream(chat).await?;
        let mut text = String::new();
        while let Some(item) = chunks.recv().await {
            let chunk = item?;
            text.push_str(
                chunk["delta"]
                    .as_str()
                    .ok_or(ClientError::InvalidResponse)?,
            );
            if chunk["last"] == true {
                return Ok(
                    json!({"object":"chat.completion","model":model,"choices":[{"index":0,"message":{"role":"assistant","content":text},"finish_reason":chunk["finish_reason"]}]}),
                );
            }
        }
        Err(ClientError::TruncatedStream)
    }
}

async fn read_stream(
    mut response: reqwest::Response,
    mut decoder: Decoder,
    tx: &Output,
) -> Result<()> {
    let mut line = Vec::new();
    loop {
        let part = tokio::select! {
            _=tx.closed()=>return Ok(()),
            item=response.chunk()=>item.map_err(|_|ClientError::TruncatedStream)?.ok_or(ClientError::TruncatedStream)?,
        };
        for byte in part {
            if byte != b'\n' {
                if line.len() >= 128 * 1024 {
                    return Err(ClientError::InvalidResponse);
                }
                line.push(byte);
                continue;
            }
            let bytes = std::mem::take(&mut line);
            let Some(data) = bytes.strip_prefix(b"data:") else {
                continue;
            };
            let data = data.trim_ascii();
            if data == b"[DONE]" {
                return Err(ClientError::TruncatedStream);
            }
            let value: Value =
                serde_json::from_slice(data).map_err(|_| ClientError::InvalidResponse)?;
            if value["object"] != "flotilla.sealed.chunk" {
                return Err(ClientError::TruncatedStream);
            }
            let plain = decoder
                .open(value)
                .map_err(|_| ClientError::InvalidResponse)?;
            if tx.send(Ok(plain)).await.is_err() || decoder.ended() {
                return Ok(());
            }
        }
    }
}

#[derive(Clone)]
struct Proxy {
    client: FlotillaPrivateClient,
    token: String,
}
pub fn proxy_router(client: FlotillaPrivateClient, token: String) -> Router {
    assert!(!token.trim().is_empty(), "empty proxy token");
    let proxy = Proxy { client, token };
    Router::new()
        .route("/v1/chat/completions", post(completions))
        .layer(middleware::from_fn_with_state(proxy.clone(), proxy_auth))
        .with_state(proxy)
}
async fn proxy_auth(State(proxy): State<Proxy>, req: Request, next: Next) -> Response {
    if let Err(status) = authorize(req.headers(), &proxy.token) {
        return status.into_response();
    }
    next.run(req).await
}
fn loopback(authority: &str) -> bool {
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, None), |(h, p)| (h, Some(p)));
    (host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost"))
        && port.is_none_or(|p| {
            !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok()
        })
}
fn authorize(headers: &HeaderMap, token: &str) -> std::result::Result<(), StatusCode> {
    if headers.get_all("host").iter().count() != 1
        || !headers
            .get("host")
            .and_then(|h| h.to_str().ok())
            .is_some_and(loopback)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    for origin in headers.get_all("origin") {
        let origin = origin.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
        if !origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .is_some_and(loopback)
        {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    use subtle::ConstantTimeEq;
    if headers.get_all("authorization").iter().count() != 1
        || headers
            .get("authorization")
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .is_none_or(|value| !bool::from(value.as_bytes().ct_eq(token.as_bytes())))
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}
fn failure(error: ClientError) -> Response {
    let status = if matches!(error, ClientError::Request) {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::BAD_GATEWAY
    };
    (status, Json(json!({"error":{"message":error.to_string()}}))).into_response()
}
async fn completions(State(proxy): State<Proxy>, Json(chat): Json<Value>) -> Response {
    if chat["stream"] != true {
        return match proxy.client.create(chat).await {
            Ok(v) => Json(v).into_response(),
            Err(e) => failure(e),
        };
    }
    let model = chat["model"].clone();
    let rx = match proxy.client.stream(chat).await {
        Ok(rx) => rx,
        Err(e) => return failure(e),
    };
    let events = stream::unfold(
        (rx, model, Some(false)),
        |(mut rx, model, state)| async move {
            let (data, next) = if state? {
                ("[DONE]".to_string(), None)
            } else {
                match rx.recv().await.unwrap_or(Err(ClientError::TruncatedStream)) {
                    Ok(chunk) => {
                        let event = json!({
                            "object": "chat.completion.chunk",
                            "model": model,
                            "choices": [{
                                "index": 0,
                                "delta": {"content": chunk["delta"]},
                                "finish_reason": chunk["finish_reason"]
                            }]
                        });
                        (event.to_string(), Some(chunk["last"] == true))
                    }
                    Err(e) => (json!({"error":{"message":e.to_string()}}).to_string(), None),
                }
            };
            Some((
                Ok::<_, Infallible>(Event::default().data(data)),
                (rx, model, next),
            ))
        },
    );
    Sse::new(events).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restrict_plain_http_to_loopback() {
        for url in [
            "http://remote.test",
            "http://127.0.0.1@remote.test",
            "http://localhost.remote.test",
            "file:///etc",
        ] {
            assert!(coordinator_url(url).is_err());
        }
        assert!(coordinator_url("https://remote.test").is_ok());
        assert!(coordinator_url("http://127.0.0.1:1234").is_ok());
    }

    #[test]
    fn proxy_rejects_rebinding_and_cross_site_origins() {
        let mut h = HeaderMap::new();
        h.insert("host", "localhost:8080".parse().unwrap());
        assert_eq!(authorize(&h, "secret"), Err(StatusCode::UNAUTHORIZED));
        h.insert("authorization", "Bearer secret".parse().unwrap());
        assert!(authorize(&h, "secret").is_ok());
        for wrong in ["Secret", "secreT", "secre", "secret!"] {
            assert_eq!(authorize(&h, wrong), Err(StatusCode::UNAUTHORIZED));
        }
        for value in [
            "https://evil.test",
            "null",
            "http://localhost:42@evil.test",
            "http://127.0.0.1.evil.test",
        ] {
            h.insert("origin", value.parse().unwrap());
            assert_eq!(authorize(&h, "secret"), Err(StatusCode::FORBIDDEN));
        }
        h.insert("origin", "http://127.0.0.1:8000".parse().unwrap());
        h.insert("host", "evil.test".parse().unwrap());
        assert_eq!(authorize(&h, "secret"), Err(StatusCode::FORBIDDEN));
    }
}
