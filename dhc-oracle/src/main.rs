#![forbid(unsafe_code)]
mod store;

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{Path, Request, State, rejection::JsonRejection},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use hdk::{
    contract::events::Receipt, ladder::Events as StageAnnouncement, oracle::Digest, signing::Key,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{env, net::Ipv4Addr, sync::Arc};
use store::Oracle;
use subtle::ConstantTimeEq;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct HexDigest(Digest);

impl Serialize for HexDigest {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for HexDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(&raw, &mut bytes).map_err(serde::de::Error::custom)?;
        Ok(Self(bytes))
    }
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(untagged, deny_unknown_fields)]
enum Menu {
    Enum { labels: Vec<String> },
    Numeric { bits: u8 },
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Choice {
    Label { label: String },
    Number { value: u64 },
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ExclusiveGroup {
    events: [HexDigest; 2],
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum ExclusiveChoice {
    Label { event: HexDigest, label: String },
    Number { event: HexDigest, value: u64 },
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ExclusiveReceipt {
    event: HexDigest,
    receipt: Receipt,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StageSpec {
    main: HexDigest,
    winner: HexDigest,
    buyers: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StageChoiceInput {
    label: String,
    buyer: Option<String>,
}

enum StageChoice {
    Repay,
    Sell { buyer: String },
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct StageReceipt {
    main: Receipt,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    winner: Option<Receipt>,
}

enum Error {
    Invalid,
    Absent,
    Conflict,
    Internal(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for Error {
    fn from(error: E) -> Self {
        Self::Internal(error.into())
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        match self {
            Self::Invalid => StatusCode::BAD_REQUEST,
            Self::Absent => StatusCode::NOT_FOUND,
            Self::Conflict => StatusCode::CONFLICT,
            Self::Internal(error) => {
                eprintln!("oracle operation failed: {error}");
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
        .into_response()
    }
}

fn event_id(id: &str) -> Result<Digest, Error> {
    let mut event = [0; 32];
    hex::decode_to_slice(id, &mut event).map_err(|_| Error::Invalid)?;
    Ok(event)
}

fn validate_labels(labels: &mut [String]) -> Result<(), Error> {
    labels.sort_unstable();
    if labels.len() < 2 || labels[0].is_empty() || labels.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::Invalid);
    }
    Ok(())
}

type Shared = State<Arc<Oracle>>;
type Input<T> = Result<Json<T>, JsonRejection>;

async fn key(State(db): Shared) -> Json<Key> {
    Json(db.signer.public_key())
}

async fn announcement(
    State(db): Shared,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, Error> {
    Ok(Json(db.announcement(event_id(&id)?).await?))
}

async fn receipt(State(db): Shared, Path(id): Path<String>) -> Result<impl IntoResponse, Error> {
    Ok(Json(db.receipt(event_id(&id)?).await?))
}

async fn announce(
    State(db): Shared,
    Path(id): Path<String>,
    input: Input<Menu>,
) -> Result<impl IntoResponse, Error> {
    let Json(mut menu) = input.map_err(|_| Error::Invalid)?;
    match &mut menu {
        Menu::Enum { labels } => validate_labels(labels)?,
        Menu::Numeric { bits: 1..=63 } => (),
        _ => return Err(Error::Invalid),
    }
    Ok(Json(db.announce(event_id(&id)?, menu).await?))
}

async fn decide(
    State(db): Shared,
    Path(id): Path<String>,
    input: Input<Choice>,
) -> Result<impl IntoResponse, Error> {
    let Json(choice) = input.map_err(|_| Error::Invalid)?;
    Ok(Json(db.decide(event_id(&id)?, choice).await?))
}

async fn exclusive(State(db): Shared, Path(id): Path<String>) -> Result<impl IntoResponse, Error> {
    Ok(Json(db.exclusive_group(event_id(&id)?).await?))
}

async fn create_exclusive(
    State(db): Shared,
    Path(id): Path<String>,
    input: Input<ExclusiveGroup>,
) -> Result<impl IntoResponse, Error> {
    let Json(group) = input.map_err(|_| Error::Invalid)?;
    let events = [group.events[0].0, group.events[1].0];
    Ok(Json(db.create_exclusive(event_id(&id)?, events).await?))
}

async fn exclusive_receipt(
    State(db): Shared,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, Error> {
    Ok(Json(db.exclusive_receipt(event_id(&id)?).await?))
}

async fn decide_exclusive(
    State(db): Shared,
    Path(id): Path<String>,
    input: Input<ExclusiveChoice>,
) -> Result<impl IntoResponse, Error> {
    let Json(choice) = input.map_err(|_| Error::Invalid)?;
    let (event, inner) = match choice {
        ExclusiveChoice::Label { event, label } => (event.0, Choice::Label { label }),
        ExclusiveChoice::Number { event, value } => (event.0, Choice::Number { value }),
    };
    Ok(Json(
        db.decide_exclusive(event_id(&id)?, event, inner).await?,
    ))
}

async fn stage_announcement(
    State(db): Shared,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, Error> {
    Ok(Json(db.stage_announcement(event_id(&id)?).await?))
}

async fn announce_stage(
    State(db): Shared,
    Path(id): Path<String>,
    input: Input<StageSpec>,
) -> Result<impl IntoResponse, Error> {
    let Json(mut spec) = input.map_err(|_| Error::Invalid)?;
    validate_labels(&mut spec.buyers)?;
    Ok(Json(
        db.announce_stage(event_id(&id)?, spec.main.0, spec.winner.0, spec.buyers)
            .await?,
    ))
}

async fn stage_receipt(
    State(db): Shared,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, Error> {
    Ok(Json(db.stage_receipt(event_id(&id)?).await?))
}

async fn decide_stage(
    State(db): Shared,
    Path(id): Path<String>,
    input: Input<StageChoiceInput>,
) -> Result<impl IntoResponse, Error> {
    let Json(raw) = input.map_err(|_| Error::Invalid)?;
    let choice = match (raw.label.as_str(), raw.buyer) {
        ("repay", None) => StageChoice::Repay,
        ("sell", Some(buyer)) if !buyer.is_empty() => StageChoice::Sell { buyer },
        _ => return Err(Error::Invalid),
    };
    Ok(Json(db.decide_stage(event_id(&id)?, choice).await?))
}

async fn authorize(State(expected): State<Arc<str>>, req: Request, next: Next) -> Response {
    let mut headers = req.headers().get_all(AUTHORIZATION).iter();
    if headers
        .next()
        .is_some_and(|h| bool::from(h.as_bytes().ct_eq(expected.as_bytes())))
        && headers.next().is_none()
    {
        next.run(req).await
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let token = env::var("DHC_ADMIN_TOKEN")?;
    ensure!(
        token.len() >= 32 && token.bytes().all(|b| b.is_ascii_graphic()),
        "DHC_ADMIN_TOKEN must be at least 32 visible ASCII characters"
    );
    let auth =
        middleware::from_fn_with_state(Arc::<str>::from(format!("Bearer {token}")), authorize);
    let port = env::var("DHC_PORT")
        .unwrap_or_else(|_| "8787".into())
        .parse::<u16>()?;
    let db = Oracle::connect(&env::var("DHC_DATABASE_URL")?)
        .await
        .context("initialize local oracle database")?;
    let app = Router::new()
        .route("/v1/key", get(key))
        .route(
            "/v1/events/{id}/announcement",
            axum::routing::post(announce)
                .layer(auth.clone())
                .get(announcement),
        )
        .route(
            "/v1/events/{id}/receipt",
            axum::routing::post(decide).layer(auth.clone()).get(receipt),
        )
        .route(
            "/v1/exclusive/{id}",
            axum::routing::post(create_exclusive)
                .layer(auth.clone())
                .get(exclusive),
        )
        .route(
            "/v1/exclusive/{id}/receipt",
            axum::routing::post(decide_exclusive)
                .layer(auth.clone())
                .get(exclusive_receipt),
        )
        .route(
            "/v1/stages/{id}/announcement",
            axum::routing::post(announce_stage)
                .layer(auth.clone())
                .get(stage_announcement),
        )
        .route(
            "/v1/stages/{id}/receipt",
            axum::routing::post(decide_stage)
                .layer(auth)
                .get(stage_receipt),
        )
        .with_state(Arc::new(db));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    println!("http://{}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}
