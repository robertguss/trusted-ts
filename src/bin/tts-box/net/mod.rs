//! Outbound HTTP/HTTPS client, keep-alive pooling, circuit breaker, and shared TLS/HTTP utilities.

pub(crate) mod http;
pub(crate) mod http_cb;
pub(crate) mod http_pool;
pub(crate) mod http_util;
pub(crate) mod tls_load;
