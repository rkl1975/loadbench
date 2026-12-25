//! HTTP/3 (QUIC) client behind the `http3` Cargo feature (`quinn` + `h3` + `h3-quinn`
//! using `rustls` `ring` ONLY), routing all UDP/QUIC dials through `safety::ssrf`
//! canonical IP validation and `EffectivePolicy` enforcement.

mod alt_svc;
mod client;
mod timing;

pub use alt_svc::{AltSvcEntry, parse_alt_svc, parse_alt_svc_headers, supports_h3_alt_svc};
pub use client::{
    H3Client, H3Config, H3Response, MAX_H3_RESPONSE_BODY_BYTES, run_h3_request, run_h3_requests,
};
pub use timing::{H3RunSummary, H3TimingRecorder};

#[cfg(test)]
#[path = "h3_tests.rs"]
mod tests;
