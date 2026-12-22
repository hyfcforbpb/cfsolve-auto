//! HTTP transport and response handling for challenge sessions.

mod client;
mod decode;
mod header_order;
mod referrer;
mod requests;

#[cfg(feature = "internals")]
pub(crate) use client::Proxied;
pub use client::{BrowserClient, ClientHello, Http2, Requests, TransportProfile};
pub use decode::{ResponseMetrics, header_text, read_encoded, text_headers};
#[cfg(feature = "internals")]
pub(crate) use decode::{decode_body, encode_body};
pub use header_order::HeaderOrder;
pub(crate) use header_order::RequestKind;
pub use referrer::ReferrerPolicy;
pub(crate) use requests::{challenge_body_uses_binary, validate_cleared_origin};
pub use requests::{
    FetchOptions, GetResponse, Iframe, PageDocument, ScriptLoad, fetch_from_worker, fetch_iframe,
    fetch_image, fetch_jsd_script, fetch_orchestrator, fetch_page_image, fetch_script, get,
    navigate, open_websocket, post_challenge, post_jsd, post_orchestrator, post_orchestrator_raw,
    submit_form,
};
