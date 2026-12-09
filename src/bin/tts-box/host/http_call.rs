use std::io::Write;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use tts_kernel::crypto::{decode_base64_strict, encode_base64};

use super::super::json::{Json, Kind, quoted};
use super::super::listen;
use super::super::net::http::{self, HttpOutcome, HttpResult, HttpSpec, LiveWorkerPermit};
use super::super::net::http_cb::CircuitTransition;
use super::super::net::http_util::{
    is_header_token, is_header_value, is_reserved_header, valid_path,
};
use super::super::router::FrameId;
use super::calls::valid_tag;
use super::core::{Host, HttpParse, PendingHttp};

struct ParsedHttpCall<'a> {
    origin_name: &'a str,
    method: &'a str,
    path: &'a str,
    tag_raw: &'a str,
    parse: HttpParse,
    req_headers: Vec<(String, String)>,
    payload: Option<Vec<u8>>,
    default_json_ct: bool,
}

fn parse_http_call<'a>(call: &'a Json<'a>, require_tag: bool) -> Option<ParsedHttpCall<'a>> {
    const ALLOWED: [&str; 9] = [
        "origin",
        "method",
        "path",
        "headers",
        "body",
        "bodyBase64",
        "json",
        "parse",
        "tag",
    ];
    let allowed = if require_tag {
        &ALLOWED[..]
    } else {
        &ALLOWED[..8]
    };
    if !matches!(call.kind, Kind::Object(_))
        || call
            .entries()
            .iter()
            .any(|(k, _)| !allowed.contains(&k.as_str()))
    {
        return None;
    }
    let (origin_name, method, path) = (
        call.get("origin")?.text()?,
        call.get("method")?.text()?,
        call.get("path")?.text()?,
    );
    let tag_raw = if require_tag {
        call.get("tag").filter(|t| valid_tag(t))?.raw
    } else {
        r#""cm""#
    };
    if !matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE") {
        return None;
    }
    let parse = match call.get("parse").map(Json::text) {
        None | Some(Some("text")) => HttpParse::Text,
        Some(Some("json")) => HttpParse::Json,
        Some(Some("base64")) => HttpParse::Base64,
        _ => return None,
    };
    let mut req_headers = Vec::new();
    if let Some(hdrs) = call.get("headers") {
        for tuple in hdrs.items()? {
            let [k, v] = tuple.items()? else { return None };
            req_headers.push((k.text()?.into(), v.text()?.into()));
        }
    }
    let has_body = !matches!(method, "GET" | "HEAD");
    let (payload, default_json_ct) =
        match (call.get("body"), call.get("json"), call.get("bodyBase64")) {
            (Some(b), None, None) if has_body => (Some(b.text()?.as_bytes().to_vec()), false),
            (None, Some(j), None) if has_body => (Some(j.raw.as_bytes().to_vec()), true),
            (None, None, Some(b)) if has_body => (Some(decode_base64_strict(b.text()?)?), false),
            (None, None, None) => (None, false),
            _ => return None,
        };
    Some(ParsedHttpCall {
        origin_name,
        method,
        path,
        tag_raw,
        parse,
        req_headers,
        payload,
        default_json_ct,
    })
}

fn response_body(parse: HttpParse, body: &[u8], depth: usize) -> Result<String, &'static str> {
    if matches!(parse, HttpParse::Base64) {
        return Ok(quoted(&encode_base64(body)));
    }
    let body = std::str::from_utf8(body).map_err(|_| "too_large")?;
    if matches!(parse, HttpParse::Text) {
        return Ok(quoted(body));
    }
    Json::parse(body, depth)
        .map(|j| j.raw.to_string())
        .ok_or_else(|| {
            if Json::parse(body, 1024).is_some() {
                "too_large"
            } else {
                "bad_json"
            }
        })
}

impl Host {
    pub(super) fn expire_http(&mut self, now: Instant) {
        let late_http: Vec<u64> = self
            .http_open
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in late_http {
            let Some(pending) = self.http_open.remove(&id) else {
                continue;
            };
            self.http_counts[pending.origin] -= 1;
            self.record_http_failure(pending.origin, now);
            self.http_answer(pending.frame, &pending.tag, r#""error":"timeout""#, false);
        }
    }

    fn http_answer(&mut self, frame: FrameId, tag: &str, body: &str, from_http: bool) {
        self.crossing_answer("http", frame, tag, body, from_http);
    }

    fn apply_breaker_transition(&self, origin_idx: usize, tr: Option<CircuitTransition>) {
        if let Some(tr) = tr {
            let (lvl, ev) = if matches!(tr, CircuitTransition::Opened) {
                ("warn", "circuit_open")
            } else {
                ("info", "circuit_closed")
            };
            let origin = &self.manifest.http[origin_idx].name;
            listen::log::emit(self.log_format, lvl, ev, || {
                format!(r#""origin":{}"#, quoted(origin))
            });
        }
    }

    fn record_http_failure(&mut self, origin_idx: usize, now: Instant) {
        let tr = self.http_breakers[origin_idx]
            .as_mut()
            .and_then(|cb| cb.on_failure(now));
        self.apply_breaker_transition(origin_idx, tr);
    }

    pub(super) fn http_call(&mut self, frame: FrameId, call: &Json) {
        let Some((actor_id, traceparent)) = self
            .router
            .frame(frame)
            .map(|f| (f.actor, f.traceparent.clone()))
        else {
            return;
        };
        let origins = self.router.actor_http(&self.manifest, actor_id).to_vec();
        self.dispatch_http_with_grants(frame, &origins, traceparent, call, true);
    }

    pub(super) fn http_call_codemode(
        &mut self,
        frame: FrameId,
        origins: &[usize],
        traceparent: Option<String>,
        call: &Json,
    ) {
        self.dispatch_http_with_grants(frame, origins, traceparent, call, false);
    }

    fn dispatch_http_with_grants(
        &mut self,
        frame: FrameId,
        origins: &[usize],
        traceparent: Option<String>,
        call: &Json,
        require_tag: bool,
    ) {
        let Some(ParsedHttpCall {
            origin_name,
            method,
            path,
            tag_raw,
            parse,
            mut req_headers,
            payload,
            default_json_ct,
        }) = parse_http_call(call, require_tag)
        else {
            if !require_tag {
                self.http_outbound_requests_total += 1;
                return self.http_answer(frame, r#""cm""#, r#""error":"invalid_request""#, false);
            }
            if let Some(tag) = call.get("tag").filter(|t| valid_tag(t))
                && call.get("bodyBase64").is_some()
            {
                self.http_outbound_requests_total += 1;
                return self.http_answer(frame, tag.raw, r#""error":"invalid_request""#, false);
            }
            return self.fail_frame(frame, "bad_return");
        };
        self.http_outbound_requests_total += 1;
        let Some(&oid) = origins
            .iter()
            .find(|&&i| self.manifest.http[i].name == origin_name)
        else {
            return self.http_answer(frame, tag_raw, r#""error":"no_origin""#, false);
        };
        if !valid_path(path) {
            return self.http_answer(frame, tag_raw, r#""error":"bad_path""#, false);
        }
        let origin = &self.manifest.http[oid];
        if req_headers.iter().any(|(k, v)| {
            !is_header_token(k)
                || !is_header_value(v)
                || is_reserved_header(k)
                || origin
                    .secret_headers
                    .iter()
                    .any(|(sk, _)| sk.eq_ignore_ascii_case(k))
        }) {
            return self.http_answer(frame, tag_raw, r#""error":"forbidden_header""#, false);
        }
        if let Some(tp) = traceparent
            && !req_headers
                .iter()
                .chain(&origin.secret_headers)
                .any(|(k, _)| k.eq_ignore_ascii_case("traceparent"))
        {
            req_headers.push(("traceparent".into(), tp));
        }
        if self.http_counts[oid] >= self.manifest.waiting {
            return self.http_answer(frame, tag_raw, r#""error":"http_busy""#, false);
        }
        let now = Instant::now();
        if let Some(cb) = self.http_breakers[oid].as_mut()
            && !cb.allow(now)
        {
            self.http_outbound_circuit_open_total += 1;
            return self.http_answer(frame, tag_raw, r#""error":"circuit_open""#, false);
        }
        let call_id = self.next;
        self.next += 1;
        let deadline = now + origin.timeout.unwrap_or(self.manifest.deadline);
        self.http_counts[oid] += 1;
        self.http_open.insert(
            call_id,
            PendingHttp {
                frame,
                origin: oid,
                tag: tag_raw.into(),
                deadline,
                parse,
            },
        );
        let tls = self
            .http_tls
            .get(&oid)
            .cloned()
            .or_else(|| self.tls.clone());
        let spec = HttpSpec {
            origin_idx: oid,
            tls_gen: self.http_pool.generation(),
            https: origin.https,
            host: origin.host.clone(),
            port: origin.port,
            host_header: origin.host_header.clone(),
            allow_private: origin.allow_private,
            keep_alive: origin.keep_alive,
            retry: origin.retry,
            method: method.into(),
            path: path.into(),
            headers: req_headers,
            secret_headers: origin.secret_headers.clone(),
            body: payload,
            default_json_ct,
            deadline,
            max_body: origin
                .max_response_bytes
                .unwrap_or(self.manifest.line)
                .min(self.manifest.line),
            require_utf8: !matches!(parse, HttpParse::Base64),
        };
        let (pool, done, wake) = (
            Arc::clone(&self.http_pool),
            Arc::clone(&self.http_done),
            Arc::clone(&self.http_tx),
        );
        let worker_limit = self
            .manifest
            .waiting
            .saturating_mul(self.manifest.http.len().max(1))
            .saturating_mul(4)
            .max(64);
        let spawned = LiveWorkerPermit::try_acquire(&self.http_live_workers, worker_limit)
            .and_then(|permit| {
                thread::Builder::new()
                    .stack_size(256 * 1024)
                    .spawn(move || {
                        let _permit = permit;
                        let outcome = http::execute(spec, tls.as_ref(), &pool);
                        done.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push_back((call_id, outcome));
                        let _ = (&*wake).write_all(b"!");
                    })
                    .ok()
            });
        if spawned.is_none() {
            self.http_open.remove(&call_id);
            self.http_counts[oid] -= 1;
            self.record_http_failure(oid, Instant::now());
            self.http_answer(frame, tag_raw, r#""error":"network_error""#, false);
        }
    }

    pub(super) fn http_answered(&mut self, call_id: u64, outcome: HttpOutcome) {
        self.http_outbound_pool_reuses_total += outcome.pool_reuses;
        self.http_outbound_retries_total += outcome.retries;
        let Some(p) = self.http_open.remove(&call_id) else {
            return;
        };
        self.http_counts[p.origin] -= 1;
        let tr = self.http_breakers[p.origin]
            .as_mut()
            .and_then(|cb| cb.on_result(outcome.result.circuit_outcome(), Instant::now()));
        self.apply_breaker_transition(p.origin, tr);
        match outcome.result {
            HttpResult::Err(c) => {
                self.http_answer(p.frame, &p.tag, &format!(r#""error":"{c}""#), false)
            }
            HttpResult::Ok {
                status,
                headers,
                body,
            } => {
                let hdrs: Vec<_> = headers
                    .iter()
                    .map(|(k, v)| format!("[{},{}]", quoted(k), quoted(v)))
                    .collect();
                let body_json = match response_body(p.parse, &body, self.manifest.depth) {
                    Ok(body) => body,
                    Err(code) => {
                        return self.http_answer(
                            p.frame,
                            &p.tag,
                            &format!(r#""error":"{code}""#),
                            false,
                        );
                    }
                };
                let ok = format!(
                    r#""ok":{{"status":{status},"headers":[{}],"body":{body_json}}}"#,
                    hdrs.join(",")
                );
                self.http_answer(p.frame, &p.tag, &ok, true);
            }
        }
    }
}
