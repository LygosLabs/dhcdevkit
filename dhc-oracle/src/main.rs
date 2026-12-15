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
use hdk::{oracle::Digest, signing::Key};
use serde::{Deserialize, Serialize};
use std::{env, net::Ipv4Addr, sync::Arc};
use store::Oracle;
use subtle::ConstantTimeEq;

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
        Menu::Enum { labels } => {
            labels.sort_unstable();
            if labels.len() < 2 || labels[0].is_empty() || labels.windows(2).any(|w| w[0] == w[1]) {
                return Err(Error::Invalid);
            }
        }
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
            axum::routing::post(decide).layer(auth).get(receipt),
        )
        .with_state(Arc::new(db));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    println!("http://{}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}
