//! WebSocket client & connection-scaling runner via `tokio-tungstenite` (`rustls` / `ring`)
//! with ping/pong keepalives and frame RTT recorded in `Histogram<u32>` / `Histogram<u64>`.

mod connection;
mod graphql_ws;
mod runner;

pub use connection::{WsConfig, WsConnection};
pub use graphql_ws::{
    GRAPHQL_TRANSPORT_WS, GraphQlWsOutcome, GraphQlWsRequest, MAX_RETAINED_SUBSCRIPTION_BYTES,
    MAX_RETAINED_SUBSCRIPTION_EVENTS, run_graphql_subscription,
};
pub use runner::{WsRunSummary, run_ws_scenario};
