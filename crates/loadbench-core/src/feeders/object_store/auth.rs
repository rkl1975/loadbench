//! Authenticated `s3://` / `gs://` / `az://` request preparation for [`super`]
//! (ADR-0015, #150 / #178).
//!
//! * `s3://`: AWS SigV4 via [`SigV4RequestSigner`](crate::transport::SigV4RequestSigner)
//!   installed on the store's [`TransportPool`](crate::transport::TransportPool) (signed inside
//!   `prepare_request`, after `Host` insertion; service `s3` ⇒ single URI encoding +
//!   `x-amz-content-sha256`). Credentials come from
//!   [`AwsCredentialProvider`](crate::transport::AwsCredentialProvider) (`static` / `env` /
//!   `imds` gated on `allow_metadata` / `web_identity`).
//! * `gs://`: `Authorization: Bearer` from a service-account JSON (RS256 assertion ->
//!   OAuth2 JWT-bearer grant, cached and refreshed at `expires_in * 0.8`) or a pre-minted
//!   `access_token`. The token endpoint is fetched through a dedicated SSRF-pinned pool
//!   (`allow_hosts` = token host, `max_redirects: 0`).
//! * `az://`: Azure Shared Key (`ring` HMAC-SHA256) or a SAS token appended to the query.
//!
//! Every secret (static keys, SAS, fetched tokens) is registered with the store's
//! [`Redactor`](crate::safety::Redactor); error messages are scrubbed through it and never
//! contain credentials.

mod bearer;
mod store_auth;

pub use bearer::GCS_READ_ONLY_SCOPE;
pub use store_auth::{DEFAULT_S3_REGION, resolve_object_store_uri};
pub(crate) use store_auth::{StoreAuth, build_store_auth, store_dns};
