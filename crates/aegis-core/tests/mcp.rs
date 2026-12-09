//! Drives the real MCP server and the device approval page over loopback HTTP.

mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use aegis_core::engine::SettingsUpdate;
use aegis_core::mcp::Transport;
use aegis_core::tls::TlsMaterial;
use common::{ready, Fixture, PIN};
use serde_json::{json, Value};

struct Server {
    f: Fixture,
    url: String,
    base: String,
    token: String,
    http: reqwest::Client,
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn server() -> Server {
    server_on(None).await
}

async fn server_on(host: Option<String>) -> Server {
    let f = ready().await;
    let view = f
        .engine
        .update_settings(SettingsUpdate { mcp_enabled: Some(true), mcp_host: host, mcp_port: Some(free_port()), ..Default::default() })
        .await
        .unwrap();
    assert!(view.mcp.status.running, "{:?}", view.mcp.status);
    let url = view.mcp.status.url.clone().unwrap();
    let base = url.trim_end_matches("/mcp").to_owned();
    let token = f.engine.reveal_mcp_token(PIN.into()).await.unwrap();
    Server { f, url, base, token, http: reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap() }
}

impl Server {
    async fn rpc(&self, method: &str, params: Value) -> Value {
        let response = self
            .http
            .post(&self.url)
            .bearer_auth(&self.token)
            .header("accept", "application/json, text/event-stream")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        response.json().await.unwrap()
    }

    async fn call(&self, name: &str, arguments: Value) -> Value {
        self.rpc("tools/call", json!({ "name": name, "arguments": arguments })).await["result"].clone()
    }

    /// Turns on Approve from another device and gets a code for `ticket_id`:
    /// the page URL and the code, as the app would show them.
    async fn device_code(&self, ticket_id: &str) -> (String, String) {
        self.f.engine.set_device_approval(true, Some(PIN.into())).await.unwrap();
        let code = self.f.engine.device_code(ticket_id).await.unwrap();
        assert!(code.qr.size > 21 && !code.qr.path.is_empty());
        (code.url, code.code)
    }
}

#[tokio::test]
async fn handshake_and_tool_listing() {
    let s = server().await;
    let init = s.rpc("initialize", json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "t", "version": "1" } })).await;
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "aegis-win");
    assert_eq!(init["result"]["capabilities"]["tools"]["listChanged"], false);

    let note = s
        .http
        .post(&s.url)
        .bearer_auth(&s.token)
        .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .send()
        .await
        .unwrap();
    assert_eq!(note.status(), 202);

    let list = s.rpc("tools/list", json!({})).await;
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"demo__echo") && names.contains(&"demo__fix") && names.contains(&"aegis__check_ticket"));
    assert!(names.iter().all(|n| n.len() <= 64 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')));
    let fix = tools.iter().find(|t| t["name"] == "demo__fix").unwrap();
    assert_eq!(fix["annotations"]["readOnlyHint"], false);
    assert!(fix["description"].as_str().unwrap().contains("approval in the AegisWin app"));
    assert!(fix["description"].as_str().unwrap().contains("dryRun: true shows the exact commands without running them or needing approval."));
    let old = tools.iter().find(|t| t["name"] == "demo__old_fix").unwrap();
    assert!(old["description"].as_str().unwrap().contains("dryRun: true still needs the owner's approval"), "{old}");
    assert!(!list.to_string().contains("approvalUrl"));

    assert_eq!(s.rpc("ping", json!({})).await["result"], json!({}));
    assert_eq!(s.rpc("resources/list", json!({})).await["error"]["code"], -32601);
}

#[tokio::test]
async fn requests_need_the_token_and_the_right_host() {
    let s = server().await;
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });
    let r = s.http.post(&s.url).json(&body).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = s.http.post(&s.url).bearer_auth("wrong").json(&body).send().await.unwrap();
    assert_eq!(r.status(), 401);
    // DNS rebinding: a page on evil.example resolving to 127.0.0.1.
    let r = s.http.post(&s.url).bearer_auth(&s.token).header("host", "evil.example").json(&body).send().await.unwrap();
    assert_eq!(r.status(), 403);
    let r = s.http.post(&s.url).bearer_auth(&s.token).header("origin", "http://evil.example").json(&body).send().await.unwrap();
    assert_eq!(r.status(), 403);
    let r = s.http.get(&s.url).bearer_auth(&s.token).send().await.unwrap();
    assert_eq!(r.status(), 405);
    let r = s.http.post(&s.url).bearer_auth(&s.token).json(&json!([body])).send().await.unwrap();
    assert_eq!(r.status(), 400);
}

#[tokio::test]
async fn auto_tools_return_structured_content_and_errors_are_tool_results() {
    let s = server().await;
    let out = s.call("demo__echo", json!({ "text": "hello" })).await;
    assert_eq!(out["isError"], false);
    assert_eq!(out["structuredContent"]["echo"]["text"], "hello");
    assert_eq!(out["content"][0]["type"], "text");

    let out = s.call("demo__admin_fix", json!({})).await;
    assert_eq!(out["isError"], true);
    assert_eq!(out["structuredContent"]["error"]["code"], "REQUIRES_ADMIN");

    let unknown = s.rpc("tools/call", json!({ "name": "demo__nope", "arguments": {} })).await;
    assert_eq!(unknown["error"]["code"], -32602);
}

fn extract_csrf(html: &str) -> String {
    let marker = "name=\"csrf\" value=\"";
    let start = html.find(marker).unwrap() + marker.len();
    html[start..start + 32].to_owned()
}

#[tokio::test]
async fn pin_gated_tools_are_approved_with_a_device_code() {
    let s = server().await;
    let pending = s.call("demo__fix", json!({ "note": "<script>alert(1)</script>" })).await;
    let content = &pending["structuredContent"];
    assert_eq!(content["status"], "pending_approval");
    assert!(content.get("csrf").is_none());
    assert!(content.get("approvalUrl").is_none(), "agents get no link to hand the owner (ADR 0004 §1.1)");
    assert!(content["message"].as_str().unwrap().contains("approve in the AegisWin app"), "{content}");
    let ticket_id = content["ticketId"].as_str().unwrap().to_owned();
    let page_url = format!("{}/approve/{ticket_id}", s.base);

    // The page does not exist until the owner turns the feature on.
    assert_eq!(s.http.get(&page_url).send().await.unwrap().status(), 404);
    let err = s.f.engine.set_device_approval(true, Some("000000".into())).await.unwrap_err();
    assert_eq!(err.code, aegis_core::ErrorCode::PinInvalid, "turning it on needs the PIN");
    let (approval_url, code) = s.device_code(&ticket_id).await;
    assert_eq!(approval_url, page_url);

    let page = s.http.get(&approval_url).send().await.unwrap();
    assert_eq!(page.status(), 200);
    let csp = page.headers()["content-security-policy"].to_str().unwrap().to_owned();
    assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
    assert_eq!(page.headers()["x-frame-options"], "DENY");
    // Browsers send `Origin: null` on a form post from a `no-referrer` page, and
    // the guard rejects that, so the page must keep its real origin.
    assert_eq!(page.headers()["referrer-policy"], "same-origin");
    let html = page.text().await.unwrap();
    assert!(html.contains("Fix &lt;it&gt;"), "tool name is escaped");
    assert!(!html.contains("<script>"), "arguments are escaped");
    // The plugin's own description of the call is shown, escaped.
    assert!(html.contains("<li>Fixes &lt;script&gt;alert(1)&lt;/script&gt;.</li>"), "{html}");
    assert!(html.contains("Fixing &lt;b&gt;cannot&lt;/b&gt; be undone."));
    assert_eq!(content["review"]["warnings"][0], "Fixing <b>cannot</b> be undone.", "agents see the same review");
    assert!(!html.contains("name=\"pin\"") && html.contains("name=\"code\""), "the page asks for the code, never the PIN");
    assert!(html.contains("AegisWin never asks for your PIN on a web page"));
    let csrf = extract_csrf(&html);

    let post = |origin: &str, csrf: &str, code: &str, decision: &str| {
        s.http
            .post(&approval_url)
            .header("origin", origin)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(
                url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs([("csrf", csrf), ("code", code), ("decision", decision), ("comment", "ok from test")])
                    .finish(),
            )
    };
    let form = |csrf: &str, code: &str, decision: &str| post(&s.base, csrf, code, decision);
    assert_eq!(form("0".repeat(32).as_str(), &code, "approve").send().await.unwrap().status(), 403, "bad CSRF");
    let null_origin = post("null", &csrf, &code, "approve").send().await.unwrap();
    assert_eq!(null_origin.status(), 403, "an opaque origin is still refused");
    let typo = form(&csrf, "123", "approve").send().await.unwrap();
    assert_eq!(typo.status(), 403);
    assert!(typo.text().await.unwrap().contains("3 attempt(s) left"), "something that is not a code costs no attempt");
    assert_eq!(form(&csrf, PIN, "approve").send().await.unwrap().status(), 403, "the PIN is not a code");
    let wrong = if code == "ZZZZ-ZZZZ" { "YYYY-YYYY" } else { "ZZZZ-ZZZZ" };
    let missed = form(&csrf, wrong, "approve").send().await.unwrap();
    assert_eq!(missed.status(), 403, "wrong code");
    assert!(missed.text().await.unwrap().contains("2 attempt(s) left"));
    let approved = form(&csrf, &code.to_lowercase(), "approve").send().await.unwrap();
    assert_eq!(approved.status(), 200);
    assert!(approved.text().await.unwrap().contains("Approved"));

    let mut status = Value::Null;
    for _ in 0..100 {
        let out = s.call("aegis__check_ticket", json!({ "ticketId": ticket_id })).await;
        status = out["structuredContent"].clone();
        if status["status"] != "running" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(status["status"], "approved", "{status}");
    assert_eq!(status["result"]["done"], "fix");
    assert_eq!(status["decidedVia"], "device code");
    assert_eq!(status["comment"], "ok from test");

    assert_eq!(form(&csrf, &code, "approve").send().await.unwrap().status(), 409, "no double approval");
    assert_eq!(s.http.get(format!("{}/approve/../../x", s.base)).send().await.unwrap().status(), 404);
}

#[tokio::test]
async fn locking_stops_the_server() {
    let s = server().await;
    s.f.engine.lock().await;
    assert!(s.http.post(&s.url).bearer_auth(&s.token).json(&json!({})).send().await.is_err());
}

#[tokio::test]
async fn stop_drops_connections_that_outlive_the_grace_period() {
    let f = ready().await;
    let handle = aegis_core::mcp::start(f.engine.clone(), Ipv4Addr::LOCALHOST, 0, false, false, Transport::PlainHttp).await.unwrap();
    let addr = handle.status().url.unwrap().trim_start_matches("http://").trim_end_matches("/mcp").to_owned();
    // Headers never finish, so graceful shutdown would wait on this connection forever.
    let mut slow = tokio::net::TcpStream::connect(&addr).await.unwrap();
    slow.write_all(b"GET /approve/x HTTP/1.1\r\nHost: ").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    handle.stop().await;
    assert!(tokio::net::TcpStream::connect(&addr).await.is_err(), "the listener outlived stop()");

    // Finishing the request must not reach the stopped server's handlers.
    let _ = slow.write_all(format!("{addr}\r\nConnection: close\r\n\r\n").as_bytes()).await;
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), slow.read_to_end(&mut reply)).await;
    let reply = String::from_utf8_lossy(&reply);
    assert!(reply.is_empty() || reply.starts_with("HTTP/1.1 503"), "a stopped server answered: {reply}");
}

#[tokio::test]
async fn a_request_whose_body_arrives_after_stop_runs_nothing() {
    // SECURITY_MODEL §5: no agent request lands while a plugin stops. This one
    // passed the host check before stop(), and its body comes only after stop()
    // gave up waiting on it.
    let f = ready().await;
    let token = f.engine.reveal_mcp_token(PIN.into()).await.unwrap();
    let handle = aegis_core::mcp::start(f.engine.clone(), Ipv4Addr::LOCALHOST, 0, false, false, Transport::PlainHttp).await.unwrap();
    let addr = handle.status().url.unwrap().trim_start_matches("http://").trim_end_matches("/mcp").to_owned();
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "demo__fix", "arguments": { "note": "late" } } }).to_string();
    let mut slow = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    slow.write_all(head.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    handle.stop().await;

    let _ = slow.write_all(body.as_bytes()).await;
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), slow.read_to_end(&mut reply)).await;
    let reply = String::from_utf8_lossy(&reply);
    assert!(reply.is_empty() || reply.starts_with("HTTP/1.1 503"), "a stopped server ran the request: {reply}");
    assert!(f.engine.list_tickets().is_empty(), "the late request asked the owner for nothing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quitting_copy_only_answers_how_a_request_stands() {
    // SECURITY_MODEL §5: once a restart is accepted, until the server stops,
    // every agent tool but aegis__check_ticket is refused. A server started
    // apart from the engine's own stays up through the exit, so the calls can
    // be made while it runs.
    use aegis_core::engine::{Origin, RunOutcome};
    use std::sync::Arc;
    let f = ready().await;
    let RunOutcome::PendingApproval { ticket } = f.engine.run_tool(Origin::Mcp, "demo", "fix", json!({ "note": "x" })).await.unwrap() else {
        panic!("expected a ticket");
    };
    let token = f.engine.reveal_mcp_token(PIN.into()).await.unwrap();
    let handle = aegis_core::mcp::start(f.engine.clone(), Ipv4Addr::LOCALHOST, 0, false, false, Transport::PlainHttp).await.unwrap();
    let url = handle.status().url.unwrap();
    let http = reqwest::Client::new();
    let call = |name: &'static str, arguments: Value| {
        let (http, url, token) = (http.clone(), url.clone(), token.clone());
        async move {
            let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": arguments } });
            let response = http.post(&url).bearer_auth(&token).header("accept", "application/json, text/event-stream").json(&body).send().await.unwrap();
            assert_eq!(response.status(), 200);
            response.json::<Value>().await.unwrap()["result"].clone()
        }
    };

    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let (entered_tx, go_rx) = (std::sync::Mutex::new(entered_tx), std::sync::Mutex::new(go_rx));
    f.engine.set_exit_hook(Some(Arc::new(move || {
        let _ = entered_tx.lock().unwrap().send(());
        let _ = go_rx.lock().unwrap().recv_timeout(Duration::from_secs(30));
    })));
    let engine = f.engine.clone();
    let restart = tokio::spawn(async move { aegis_core::restart::restart_elevated(&engine, || Ok(()), || {}, || {}).await });
    tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(30))).await.unwrap().expect("the exit begins");

    let status = call("aegis__check_ticket", json!({ "ticketId": ticket.ticket_id })).await;
    assert_eq!(status["isError"], false, "{status}");
    assert_eq!(status["structuredContent"]["status"], "pending_approval");
    for (name, arguments) in [
        ("aegis__cancel_ticket", json!({ "ticketId": ticket.ticket_id })),
        ("demo__fix", json!({ "note": "y" })),
        ("aegis__propose_plan", json!({ "steps": [{ "tool": "demo__fix", "args": { "note": "p" } }] })),
        ("aegis__diagnose", json!({})),
    ] {
        let out = call(name, arguments).await;
        assert_eq!(out["isError"], true, "{name}: {out}");
        assert!(out["content"][0]["text"].as_str().unwrap().contains("restarting as administrator"), "{name}: {out}");
    }
    assert_eq!(f.engine.list_tickets().len(), 1, "nothing new was opened, and the request was not cancelled");
    go_tx.send(()).unwrap();
    restart.await.unwrap().unwrap();
    handle.stop().await;
    f.engine.set_exit_hook(None);
}

#[tokio::test]
async fn loopback_bind_has_no_separate_local_url() {
    let s = server().await;
    assert!(s.url.starts_with("http://127.0.0.1:"));
    assert_eq!(s.f.engine.mcp_status().await.local_url, None);
}

/// Checks a running non-loopback bind on `host` and its 127.0.0.1 companion, then stops it.
/// A client that trusts only `cert_pem`, as an agent given `mcp-cert.pem` would.
fn trusting(cert_pem: &str) -> reqwest::Client {
    let cert = reqwest::Certificate::from_pem(cert_pem.as_bytes()).unwrap();
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).add_root_certificate(cert).build().unwrap()
}

async fn assert_dual_listener(s: &Server, host: Ipv4Addr, local: &str) {
    let port = s.url.trim_end_matches("/mcp").rsplit(':').next().unwrap().to_owned();
    assert_eq!(s.url, format!("https://{host}:{port}/mcp"), "the network address serves HTTPS");
    assert_eq!(local, format!("http://127.0.0.1:{port}/mcp"));

    let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });
    for url in [s.url.as_str(), local] {
        let r = s.http.post(url).bearer_auth(&s.token).json(&ping).send().await.unwrap();
        assert_eq!(r.status(), 200, "{url}");
    }
    // Each listener accepts only its own address in Host.
    let r = s.http.post(local).bearer_auth(&s.token).header("host", format!("{host}:{port}")).json(&ping).send().await.unwrap();
    assert_eq!(r.status(), 403);
    let r = s.http.post(&s.url).bearer_auth(&s.token).header("host", format!("127.0.0.1:{port}")).json(&ping).send().await.unwrap();
    assert_eq!(r.status(), 403);

    // Agents get no approval link, whichever listener they use.
    let out: Value = s
        .http
        .post(local)
        .bearer_auth(&s.token)
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "demo__fix", "arguments": { "note": "from loopback" } } }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(out["result"]["structuredContent"]["status"], "pending_approval", "{out}");
    assert!(out["result"]["structuredContent"].get("approvalUrl").is_none());
}

/// Runs everywhere: 127.0.0.2 is not 127.0.0.1, so it gets the same companion
/// listener and HTTPS as a LAN bind.
#[tokio::test]
async fn non_loopback_bind_also_serves_127_0_0_1() {
    let f = ready().await;
    let host = Ipv4Addr::new(127, 0, 0, 2);
    let tls = TlsMaterial::generate(host, chrono::Utc::now().date_naive()).unwrap();
    let https = Transport::Https { config: tls.server_config().unwrap(), info: tls.info(std::path::Path::new("mcp-cert.pem")), notice: None };
    let handle = aegis_core::mcp::start(f.engine.clone(), host, 0, false, false, https).await.unwrap();
    let status = handle.status();
    assert_eq!(status.tls.as_ref().unwrap().fingerprint, tls.info(std::path::Path::new("x")).fingerprint);
    assert!(!status.plain_http);
    let local = status.local_url.clone().expect("companion listener");
    let token = f.engine.reveal_mcp_token(PIN.into()).await.unwrap();
    let s = Server { f, url: status.url.unwrap(), base: String::new(), token, http: trusting(&tls.cert_pem) };
    assert_dual_listener(&s, host, &local).await;
    assert!(reqwest::Client::new().post(&s.url).json(&json!({})).send().await.is_err(), "a client without the certificate cannot connect");

    // A form post must come from the HTTPS origin, not the plain HTTP one.
    let base = s.url.trim_end_matches("/mcp");
    let form = |origin: String| s.http.post(format!("{base}/approve/nope")).header("origin", origin).header("content-type", "application/x-www-form-urlencoded").body("csrf=x");
    assert_eq!(form(base.replace("https://", "http://")).send().await.unwrap().status(), 403);
    assert_ne!(form(base.to_owned()).send().await.unwrap().status(), 403);

    handle.stop().await;
    for url in [s.url.as_str(), local.as_str()] {
        assert!(s.http.post(url).bearer_auth(&s.token).json(&json!({})).send().await.is_err(), "{url} still answers after stop");
    }
}

#[tokio::test]
async fn non_loopback_bind_refuses_to_start_when_127_0_0_1_is_taken() {
    let f = ready().await;
    let squatter = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = squatter.local_addr().unwrap().port();
    let err = aegis_core::mcp::start(f.engine.clone(), Ipv4Addr::new(127, 0, 0, 2), port, false, false, Transport::PlainHttp).await.err().expect("must not start");
    assert_eq!(err.code, aegis_core::ErrorCode::Conflict);
    assert!(err.message.contains("127.0.0.1"), "{}", err.message);
}

/// Through the settings path with this PC's real LAN address. Skipped (with a
/// message) without one; `non_loopback_bind_also_serves_127_0_0_1` covers the logic.
#[tokio::test]
async fn lan_bind_from_settings_also_serves_loopback() {
    let Some(lan) = aegis_core::os::primary_lan_ipv4() else {
        eprintln!("skipped: this PC has no private IPv4 address");
        return;
    };
    let mut s = server_on(Some(lan.to_string())).await;
    let status = s.f.engine.mcp_status().await;
    let local = status.local_url.clone().expect("companion listener");
    let tls = status.tls.clone().expect("a LAN bind serves HTTPS");
    assert!(!tls.own && tls.not_after.is_some() && status.certificate_notice.is_none(), "{status:?}");
    // Agents get the public certificate from the data folder; the key stays in the vault.
    assert_eq!(std::fs::read_to_string(&tls.cert_path).unwrap(), tls.cert_pem);
    assert!(!std::path::Path::new(&tls.cert_path).with_file_name("mcp-key.pem").exists());
    s.http = trusting(&tls.cert_pem);
    assert_dual_listener(&s, lan, &local).await;

    // The device page link uses the bind address, so a phone can open it.
    let pending = s.call("demo__fix", json!({ "note": "phone" })).await["structuredContent"].clone();
    let (url, _) = s.device_code(pending["ticketId"].as_str().unwrap()).await;
    assert!(url.starts_with(&format!("https://{lan}:")), "{url}");

    // A restart keeps the certificate, so phones and agents keep trusting it.
    let again = s.f.engine.start_mcp().await.unwrap();
    assert_eq!(again.tls.unwrap().fingerprint, tls.fingerprint);
    // Plain HTTP (with the PIN) drops it and says so.
    let plain = s.f.engine.set_mcp_plain_http(true, Some(PIN.into())).await.unwrap();
    assert!(plain.plain_http && plain.tls.is_none() && plain.url.unwrap().starts_with("http://"));
    let back = s.f.engine.set_mcp_plain_http(false, None).await.unwrap();
    assert_eq!(back.tls.unwrap().fingerprint, tls.fingerprint);
    // A new certificate, on request, is announced.
    let fresh = s.f.engine.reset_mcp_certificate(PIN.into()).await.unwrap();
    let fresh_tls = fresh.tls.clone().unwrap();
    assert_ne!(fresh_tls.fingerprint, tls.fingerprint);
    assert!(fresh.certificate_notice.is_none(), "the owner asked for it");
    s.http = trusting(&fresh_tls.cert_pem);
    let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });
    assert_eq!(s.http.post(&s.url).bearer_auth(&s.token).json(&ping).send().await.unwrap().status(), 200);

    s.f.engine.lock().await;
    for url in [s.url.as_str(), local.as_str()] {
        assert!(s.http.post(url).bearer_auth(&s.token).json(&json!({})).send().await.is_err(), "{url} still answers after lock");
    }
}

async fn poll_until_final(s: &Server, ticket_id: &str) -> Value {
    for _ in 0..250 {
        let out = s.call("aegis__check_ticket", json!({ "ticketId": ticket_id })).await["structuredContent"].clone();
        if !matches!(out["status"].as_str(), Some("running" | "queued" | "pending_approval")) {
            return out;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("ticket {ticket_id} did not finish");
}

fn step_statuses(ticket: &Value) -> Vec<&str> {
    ticket["steps"].as_array().unwrap().iter().map(|s| s["status"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn plans_are_proposed_over_mcp_and_approved_with_their_fingerprint() {
    let s = server().await;
    let list = s.rpc("tools/list", json!({})).await;
    let tools = list["result"]["tools"].as_array().unwrap();
    let propose = tools.iter().find(|t| t["name"] == "aegis__propose_plan").expect("listed");
    assert_eq!(propose["inputSchema"]["properties"]["steps"]["items"]["properties"]["tool"]["enum"], json!(["demo__fix"]), "only eligible tools");
    assert!(tools.iter().any(|t| t["name"] == "aegis__cancel_ticket"));

    let refused = s.call("aegis__propose_plan", json!({ "steps": [{ "tool": "demo__echo" }] })).await;
    assert_eq!(refused["isError"], true);
    assert!(refused["structuredContent"]["error"]["message"].as_str().unwrap().contains("cannot be a plan step"));

    let plan = json!({
        "title": "Fix <both>",
        "reasoning": "First a, then <b>b</b>.",
        "steps": [{ "tool": "demo__fix", "args": { "note": "a" }, "reasoning": "<i>a</i> first" }, { "tool": "demo__fix", "args": { "note": "b" } }],
    });
    let pending = s.call("aegis__propose_plan", plan).await["structuredContent"].clone();
    assert_eq!(pending["status"], "pending_approval", "{pending}");
    assert!(pending.get("csrf").is_none());
    let (hash, short) = (pending["plan"]["hash"].as_str().unwrap().to_owned(), pending["plan"]["shortHash"].as_str().unwrap().to_owned());
    assert!(pending["message"].as_str().unwrap().contains(&short), "the agent is told the fingerprint to share");
    assert_eq!(pending["steps"][0]["commands"], json!([r"C:\demo\fix.exe a"]));
    let id = pending["ticketId"].as_str().unwrap().to_owned();
    let (url, code) = s.device_code(&id).await;

    let html = s.http.get(&url).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("Supplied by the requesting agent"));
    assert!(html.contains("Fix &lt;both&gt;") && html.contains("First a, then &lt;b&gt;b&lt;/b&gt;.") && html.contains("&lt;i&gt;a&lt;/i&gt; first"), "{html}");
    assert!(!html.contains("<b>b</b>") && !html.contains("<i>a</i>"));
    assert!(html.contains("<code>") && html.contains(&short));
    assert!(html.contains(r"C:\demo\fix.exe a") && html.contains(r"C:\demo\fix.exe b"));
    assert!(html.contains("Approve and run 2 steps"));
    assert!(html.contains(&format!("name=\"plan_hash\" value=\"{hash}\"")));
    let csrf = extract_csrf(&html);

    let post = |pairs: Vec<(&str, &str)>| {
        s.http
            .post(&url)
            .header("origin", &s.base)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish())
    };
    let stale = "0".repeat(64);
    for pairs in [vec![("csrf", csrf.as_str()), ("code", &code), ("decision", "approve")], vec![("csrf", &csrf), ("code", &code), ("decision", "approve"), ("plan_hash", &stale)]] {
        let r = post(pairs).send().await.unwrap();
        assert_eq!(r.status(), 409);
        assert!(r.text().await.unwrap().contains("3 attempt(s) left"), "a stale page costs no attempt");
    }
    let approved = post(vec![("csrf", &csrf), ("code", &code), ("decision", "approve"), ("plan_hash", &hash)]).send().await.unwrap();
    assert_eq!(approved.status(), 200);
    let done = poll_until_final(&s, &id).await;
    assert_eq!(done["status"], "approved", "{done}");
    assert_eq!(step_statuses(&done), ["succeeded", "succeeded"]);
    assert_eq!(done["decidedVia"], "device code");
    assert_eq!(*s.f.plugin.fixed.lock().unwrap(), ["a", "b"]);
}

#[tokio::test]
async fn plans_can_be_cancelled_over_mcp_and_stopped_from_the_page() {
    let s = server().await;
    let missing = s.call("aegis__cancel_ticket", json!({ "ticketId": "0".repeat(32) })).await;
    assert_eq!(missing["structuredContent"]["error"]["code"], "NOT_FOUND");

    let pending = s.call("aegis__propose_plan", json!({ "steps": [{ "tool": "demo__fix", "args": { "note": "never" } }] })).await["structuredContent"].clone();
    let withdrawn = s.call("aegis__cancel_ticket", json!({ "ticketId": pending["ticketId"] })).await["structuredContent"].clone();
    assert_eq!(withdrawn["status"], "cancelled");
    assert_eq!(step_statuses(&withdrawn), ["cancelled"]);

    let pending = s.call("aegis__propose_plan", json!({ "steps": [{ "tool": "demo__fix", "args": { "note": "wait-a" } }, { "tool": "demo__fix", "args": { "note": "b" } }] })).await["structuredContent"].clone();
    let (id, hash) = (pending["ticketId"].as_str().unwrap().to_owned(), pending["plan"]["hash"].as_str().unwrap().to_owned());
    let (url, code) = s.device_code(&id).await;
    let csrf = extract_csrf(&s.http.get(&url).send().await.unwrap().text().await.unwrap());
    let post = |pairs: Vec<(&str, &str)>| {
        s.http
            .post(&url)
            .header("origin", &s.base)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish())
    };
    let approved = post(vec![("csrf", &csrf), ("code", &code), ("decision", "approve"), ("plan_hash", &hash)]).send().await.unwrap();
    assert!(approved.text().await.unwrap().contains("Stop after this step"), "the running plan offers a stop button");
    for _ in 0..250 {
        if !s.f.plugin.started.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let running = s.call("aegis__check_ticket", json!({ "ticketId": id })).await["structuredContent"].clone();
    assert!(running["message"].as_str().unwrap().contains("Running step 1 of 2"), "{running}");

    assert_eq!(post(vec![("csrf", &"0".repeat(32)), ("decision", "cancel")]).send().await.unwrap().status(), 403, "cancel still needs the form token");
    let stopped = post(vec![("csrf", &csrf), ("decision", "cancel")]).send().await.unwrap();
    assert_eq!(stopped.status(), 200);
    assert!(stopped.text().await.unwrap().contains("Stopping after the step"));
    s.f.plugin.release.add_permits(1);
    let done = poll_until_final(&s, &id).await;
    assert_eq!(done["status"], "cancelled", "{done}");
    assert_eq!(step_statuses(&done), ["succeeded", "cancelled"]);
    assert_eq!(*s.f.plugin.fixed.lock().unwrap(), ["wait-a"]);
}

#[tokio::test]
async fn declining_on_the_device_page_needs_no_code() {
    let s = server().await;
    let pending = s.call("demo__fix", json!({ "note": "no" })).await["structuredContent"].clone();
    let id = pending["ticketId"].as_str().unwrap().to_owned();
    let (url, _) = s.device_code(&id).await;
    let csrf = extract_csrf(&s.http.get(&url).send().await.unwrap().text().await.unwrap());
    let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs([("csrf", csrf.as_str()), ("decision", "decline")]).finish();
    let r = s.http.post(&url).header("origin", &s.base).header("content-type", "application/x-www-form-urlencoded").body(body).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let done = s.call("aegis__check_ticket", json!({ "ticketId": id })).await["structuredContent"].clone();
    assert_eq!((done["status"].as_str(), done["decidedVia"].as_str()), (Some("declined"), Some("device code")));
}

#[tokio::test]
async fn wrong_codes_turn_device_approval_off_and_locking_resets_it() {
    use aegis_core::engine::DEVICE_MISSES_PER_HOUR;
    let s = server().await;
    s.f.engine.set_device_approval(true, Some(PIN.into())).await.unwrap();
    let mut misses = 0;
    while misses < DEVICE_MISSES_PER_HOUR {
        let pending = s.call("demo__fix", json!({ "note": "guess" })).await["structuredContent"].clone();
        let id = pending["ticketId"].as_str().unwrap().to_owned();
        let code = s.f.engine.device_code(&id).await.unwrap().code;
        let wrong = if code == "ZZZZ-ZZZZ" { "YYYY-YYYY" } else { "ZZZZ-ZZZZ" };
        for _ in 0..3 {
            if misses == DEVICE_MISSES_PER_HOUR {
                break;
            }
            let err = s.f.engine.decide_on_device(&id, true, wrong, None, None).unwrap_err();
            assert_eq!(err.code, aegis_core::ErrorCode::CodeInvalid);
            misses += 1;
        }
    }
    assert!(!s.f.engine.device_approval_on(), "too many wrong codes turn it off");
    let mcp = s.f.engine.settings().await.unwrap().mcp;
    assert!(!mcp.device_approval && mcp.device_approval_notice.unwrap().contains("wrong codes"));
    // Wrong codes never count toward the vault's PIN guard.
    assert!(s.f.engine.check_pin(PIN).await.is_ok());

    // Turning it off needs no PIN; turning it on clears the notice.
    s.f.engine.set_device_approval(true, Some(PIN.into())).await.unwrap();
    assert!(s.f.engine.settings().await.unwrap().mcp.device_approval_notice.is_none());
    s.f.engine.set_device_approval(false, None).await.unwrap();
    s.f.engine.set_device_approval(true, Some(PIN.into())).await.unwrap();
    s.f.engine.lock().await;
    s.f.engine.unlock(PIN.into()).await.unwrap();
    assert!(!s.f.engine.device_approval_on(), "locking turns it off");
}

#[tokio::test]
async fn plain_http_on_the_network_needs_the_pin_and_loopback_stays_plain_http() {
    let s = server().await;
    assert!(s.url.starts_with("http://127.0.0.1:"), "loopback is plain HTTP: {}", s.url);
    let status = s.f.engine.mcp_status().await;
    assert!(status.tls.is_none() && !status.plain_http, "no certificate and no warning on loopback");

    let err = s.f.engine.set_mcp_plain_http(true, Some("000000".into())).await.unwrap_err();
    assert_eq!(err.code, aegis_core::ErrorCode::PinInvalid, "turning plain HTTP on needs the PIN");
    assert!(!s.f.engine.settings().await.unwrap().mcp.plain_http);
    let status = s.f.engine.set_mcp_plain_http(true, Some(PIN.into())).await.unwrap();
    assert!(status.running && !status.plain_http, "still loopback, so no warning: {status:?}");
    assert!(s.f.engine.settings().await.unwrap().mcp.plain_http);
    s.f.engine.set_mcp_plain_http(false, None).await.unwrap();
    assert!(!s.f.engine.settings().await.unwrap().mcp.plain_http, "turning it off needs no PIN");

    let err = s.f.engine.reset_mcp_certificate("000000".into()).await.unwrap_err();
    assert_eq!(err.code, aegis_core::ErrorCode::PinInvalid);
    assert!(s.f.engine.reset_mcp_certificate(PIN.into()).await.unwrap().running);
}

#[tokio::test]
async fn agents_run_diagnose_read_only_unless_the_owner_turned_it_off() {
    let s = server().await;
    let listed = |list: &Value| list["result"]["tools"].as_array().unwrap().iter().find(|t| t["name"] == "aegis__diagnose").cloned();
    let tool = listed(&s.rpc("tools/list", json!({})).await).expect("listed by default");
    assert_eq!(tool["annotations"]["readOnlyHint"], true);
    assert_eq!(tool["inputSchema"]["properties"]["lookbackDays"]["enum"], json!([1, 7, 30]));

    let report = s.call("aegis__diagnose", json!({})).await;
    assert_eq!(report["isError"], false, "{report}");
    assert_eq!(report["structuredContent"]["lookbackDays"], 7);
    assert!(report["structuredContent"]["findings"].is_array());
    let bad = s.call("aegis__diagnose", json!({ "lookbackDays": 3 })).await;
    assert_eq!(bad["isError"], true);

    s.f.engine.set_agents_may_diagnose(false, None).await.unwrap();
    assert!(listed(&s.rpc("tools/list", json!({})).await).is_none());
    let off = s.call("aegis__diagnose", json!({})).await;
    assert_eq!(off["isError"], true);
    assert!(off["structuredContent"]["error"]["message"].as_str().unwrap().contains("turned off Diagnose"));
}

#[tokio::test]
async fn a_device_code_survives_a_failed_decision_but_is_still_single_use_and_still_limited() {
    use aegis_core::tickets::TicketStatus;
    let s = server().await;
    let pending = s.call("demo__fix", json!({ "note": "retry" })).await["structuredContent"].clone();
    let id = pending["ticketId"].as_str().unwrap().to_owned();
    let (_, code) = s.device_code(&id).await;

    // Applying fails (the approval record cannot be written): the ticket stays pending.
    s.f.engine.set_approval_record_limits(0, 0);
    let err = s.f.engine.decide_on_device(&id, true, &code, None, None).unwrap_err();
    assert!(err.message.contains("approval record"), "{err:?}");
    assert_eq!(s.f.engine.ticket(&id).unwrap().status, TicketStatus::PendingApproval);

    // The same code still works once the fault is gone, and a wrong code still strikes.
    s.f.engine.set_approval_record_limits(u64::MAX, u64::MAX);
    let wrong = if code == "ZZZZ-ZZZZ" { "YYYY-YYYY" } else { "ZZZZ-ZZZZ" };
    let err = s.f.engine.decide_on_device(&id, true, wrong, None, None).unwrap_err();
    assert_eq!(err.code, aegis_core::ErrorCode::CodeInvalid);
    let approved = s.f.engine.decide_on_device(&id, true, &code, None, None).unwrap();
    assert_ne!(approved.status, TicketStatus::PendingApproval);

    // Single use once a decision is applied: replaying the code is refused.
    let err = s.f.engine.decide_on_device(&id, true, &code, None, None).unwrap_err();
    assert_eq!(err.code, aegis_core::ErrorCode::Conflict);
}

#[tokio::test]
async fn failed_decisions_do_not_give_unlimited_guesses_at_a_kept_code() {
    let s = server().await;
    let pending = s.call("demo__fix", json!({ "note": "guess" })).await["structuredContent"].clone();
    let id = pending["ticketId"].as_str().unwrap().to_owned();
    let (_, code) = s.device_code(&id).await;
    s.f.engine.set_approval_record_limits(0, 0);
    let _ = s.f.engine.decide_on_device(&id, true, &code, None, None).unwrap_err();
    let wrong = if code == "ZZZZ-ZZZZ" { "YYYY-YYYY" } else { "ZZZZ-ZZZZ" };
    for _ in 0..3 {
        let _ = s.f.engine.decide_on_device(&id, true, wrong, None, None).unwrap_err();
    }
    s.f.engine.set_approval_record_limits(u64::MAX, u64::MAX);
    assert_eq!(s.f.engine.ticket(&id).unwrap().status, aegis_core::tickets::TicketStatus::LockedOut, "three wrong codes lock it, whatever failed before");
}

#[tokio::test]
async fn cancelling_a_ticket_checks_who_made_it_with_the_app_and_an_agent_acting_in_turn() {
    use aegis_core::plan::PlanOrigin;
    use aegis_core::tickets::TicketStatus;
    let s = server().await;
    // The owner writes a plan in the app; an agent also asks for a fix.
    let owner = s.f.engine.propose_plan(PlanOrigin::Owner, json!({ "steps": [{ "tool": "demo__fix", "args": { "note": "mine" } }] })).await.unwrap();
    let agent_own = s.call("demo__fix", json!({ "note": "theirs" })).await["structuredContent"].clone();
    let agent_id = agent_own["ticketId"].as_str().unwrap().to_owned();

    // The agent cannot touch the owner's plan, and is told only that there is no such request.
    let r = s.call("aegis__cancel_ticket", json!({ "ticketId": owner.ticket_id })).await;
    assert_eq!(r["isError"], true, "{r}");
    assert!(r["content"][0]["text"].as_str().unwrap().contains("No such"), "{r}");
    assert_eq!(s.f.engine.ticket(&owner.ticket_id).unwrap().status, TicketStatus::PendingApproval);

    // The agent can withdraw its own request.
    let r = s.call("aegis__cancel_ticket", json!({ "ticketId": agent_id })).await;
    assert_ne!(r["isError"], true, "{r}");
    assert_eq!(s.f.engine.ticket(&agent_id).unwrap().status, TicketStatus::Cancelled);

    // The owner, in the app, still cancels the owner's plan.
    assert_eq!(s.f.engine.cancel_ticket(&owner.ticket_id).unwrap().status, TicketStatus::Cancelled);

    // An agent's plan is cancelled by the agent too.
    let plan = s.f.engine.propose_plan(PlanOrigin::Agent, json!({ "steps": [{ "tool": "demo__fix", "args": { "note": "p" } }] })).await.unwrap();
    let r = s.call("aegis__cancel_ticket", json!({ "ticketId": plan.ticket_id })).await;
    assert_ne!(r["isError"], true, "{r}");
}

#[tokio::test]
async fn the_device_page_cancels_only_what_an_agent_could_cancel_with_the_app_acting_after() {
    use aegis_core::plan::PlanOrigin;
    use aegis_core::tickets::TicketStatus;
    // Issue #71: the page hands its form token to anyone who knows the ticket id, so its
    // cancel is the weaker caller. An agent that learned the id of the owner's plan gets
    // no further on the page than it does with aegis__cancel_ticket.
    let s = server().await;
    let owner = s.f.engine.propose_plan(PlanOrigin::Owner, json!({ "steps": [{ "tool": "demo__fix", "args": { "note": "mine" } }] })).await.unwrap();
    let (url, _) = s.device_code(&owner.ticket_id).await;
    let csrf = extract_csrf(&s.http.get(&url).send().await.unwrap().text().await.unwrap());
    let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs([("csrf", csrf.as_str()), ("decision", "cancel")]).finish();
    let r = s.http.post(&url).header("origin", &s.base).header("content-type", "application/x-www-form-urlencoded").body(body).send().await.unwrap();
    assert_eq!(r.status(), 409);
    assert!(r.text().await.unwrap().contains("Only the AegisWin app can decline or stop a plan you or the assistant wrote"));
    assert_eq!(s.f.engine.ticket(&owner.ticket_id).unwrap().status, TicketStatus::PendingApproval, "the owner's plan is untouched");

    // The owner, in the app, still cancels it.
    assert_eq!(s.f.engine.cancel_ticket(&owner.ticket_id).unwrap().status, TicketStatus::Cancelled);

    // An agent's own plan is still cancelled from the page.
    let agent = s.call("aegis__propose_plan", json!({ "steps": [{ "tool": "demo__fix", "args": { "note": "theirs" } }] })).await["structuredContent"].clone();
    let id = agent["ticketId"].as_str().unwrap().to_owned();
    let (url, _) = s.device_code(&id).await;
    let csrf = extract_csrf(&s.http.get(&url).send().await.unwrap().text().await.unwrap());
    let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs([("csrf", csrf.as_str()), ("decision", "cancel")]).finish();
    let r = s.http.post(&url).header("origin", &s.base).header("content-type", "application/x-www-form-urlencoded").body(body).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(s.f.engine.ticket(&id).unwrap().status, TicketStatus::Cancelled);
}

#[tokio::test]
async fn the_page_offers_no_stop_button_on_a_plan_the_owner_wrote() {
    use aegis_core::plan::PlanOrigin;
    let s = server().await;
    let owner = s.f.engine.propose_plan(PlanOrigin::Owner, json!({ "steps": [{ "tool": "demo__fix", "args": { "note": "wait-owner" } }] })).await.unwrap();
    let (url, code) = s.device_code(&owner.ticket_id).await;
    let html = s.http.get(&url).send().await.unwrap().text().await.unwrap();
    let csrf = extract_csrf(&html);
    let hash = owner.plan.as_ref().map(|p| p.hash.clone()).unwrap();
    let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs([("csrf", csrf.as_str()), ("code", code.as_str()), ("decision", "approve"), ("plan_hash", hash.as_str())]).finish();
    let approved = s.http.post(&url).header("origin", &s.base).header("content-type", "application/x-www-form-urlencoded").body(body).send().await.unwrap().text().await.unwrap();
    assert!(!approved.contains("value=\"cancel\""), "no stop button the page could not honour");
    assert!(approved.contains("Stop it in the AegisWin app"));
    s.f.plugin.release.add_permits(1);
}

/// Runs `engine.set_device_approval(true, PIN)` from inside the apply hook,
/// which is synchronous. Needs a multi-thread runtime.
fn turn_on_again(engine: &aegis_core::engine::Engine) {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(engine.set_device_approval(true, Some(PIN.into())))).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_held_while_device_approval_is_turned_off_is_not_given_back() {
    use aegis_core::tickets::TicketStatus;
    // Issue #72: turning the feature off forgets every code, even one that a failing
    // decision had taken out of the ticket at that moment, and even when the owner
    // turns it on again before that decision finishes.
    let s = server().await;
    let pending = s.call("demo__fix", json!({ "note": "off" })).await["structuredContent"].clone();
    let id = pending["ticketId"].as_str().unwrap().to_owned();
    let (_, code) = s.device_code(&id).await;
    s.f.engine.set_approval_record_limits(0, 0);
    let engine = s.f.engine.clone();
    s.f.engine.set_device_apply_hook(Some(std::sync::Arc::new(move || {
        engine.turn_off_device_approval();
        turn_on_again(&engine);
    })));
    let _ = s.f.engine.decide_on_device(&id, true, &code, None, None).unwrap_err();
    s.f.engine.set_device_apply_hook(None);
    s.f.engine.set_approval_record_limits(u64::MAX, u64::MAX);
    assert_eq!(s.f.engine.ticket(&id).unwrap().status, TicketStatus::PendingApproval);
    assert!(s.f.engine.device_approval_on());

    // The old code is dead, and no submission is stuck as "being applied".
    let err = s.f.engine.decide_on_device(&id, true, &code, None, None).unwrap_err();
    assert_eq!(err.code, aegis_core::ErrorCode::CodeInvalid, "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_held_while_wrong_codes_trip_device_approval_is_not_given_back() {
    use aegis_core::engine::DEVICE_MISSES_PER_HOUR;
    // Issue #72, the hourly trip: wrong codes on other requests turn the feature off
    // while a decision holds its code, and the owner turns it on again at once.
    let s = server().await;
    let pending = s.call("demo__fix", json!({ "note": "trip" })).await["structuredContent"].clone();
    let id = pending["ticketId"].as_str().unwrap().to_owned();
    let (_, code) = s.device_code(&id).await;
    let mut others = Vec::new();
    for n in 0..DEVICE_MISSES_PER_HOUR.div_ceil(3) {
        let other = s.call("demo__fix", json!({ "note": format!("guess {n}") })).await["structuredContent"].clone();
        let other = other["ticketId"].as_str().unwrap().to_owned();
        s.device_code(&other).await;
        others.push(other);
    }
    s.f.engine.set_approval_record_limits(0, 0);
    let engine = s.f.engine.clone();
    s.f.engine.set_device_apply_hook(Some(std::sync::Arc::new(move || {
        for n in 0..DEVICE_MISSES_PER_HOUR {
            let _ = engine.decide_on_device(&others[n / 3], true, "ZZZZ-ZZZZ", None, None);
        }
        assert!(!engine.device_approval_on(), "the wrong codes tripped it");
        turn_on_again(&engine);
    })));
    let _ = s.f.engine.decide_on_device(&id, true, &code, None, None).unwrap_err();
    s.f.engine.set_device_apply_hook(None);
    s.f.engine.set_approval_record_limits(u64::MAX, u64::MAX);
    let err = s.f.engine.decide_on_device(&id, true, &code, None, None).unwrap_err();
    assert_eq!(err.code, aegis_core::ErrorCode::CodeInvalid, "{err:?}");
}

#[tokio::test]
async fn a_panic_while_a_decision_is_applied_leaves_no_request_stuck() {
    // Issue #73: the marker that turns a second submission into "being applied" is
    // cleared however the first one ends, a panic included, and its code is used up.
    let s = server().await;
    let pending = s.call("demo__fix", json!({ "note": "panic" })).await["structuredContent"].clone();
    let id = pending["ticketId"].as_str().unwrap().to_owned();
    let (_, code) = s.device_code(&id).await;
    s.f.engine.set_device_apply_hook(Some(std::sync::Arc::new(|| panic!("applying failed"))));
    let engine = s.f.engine.clone();
    let (id_in, code_in) = (id.clone(), code.clone());
    assert!(std::thread::spawn(move || engine.decide_on_device(&id_in, true, &code_in, None, None)).join().is_err());
    s.f.engine.set_device_apply_hook(None);
    let err = s.f.engine.decide_on_device(&id, true, &code, None, None).unwrap_err();
    assert_eq!(err.code, aegis_core::ErrorCode::CodeInvalid, "not a conflict: nothing is being applied, and the code was used: {err:?}");
    let (_, fresh) = s.device_code(&id).await;
    assert!(s.f.engine.decide_on_device(&id, true, &fresh, None, None).is_ok(), "a new code from the app works");
}

#[tokio::test]
async fn the_device_page_declines_only_what_an_agent_could_decline_with_the_app_acting_after() {
    use aegis_core::plan::PlanOrigin;
    use aegis_core::tickets::TicketStatus;
    // Issue #71: declining needs no code, so the page ends no plan the owner or the
    // assistant wrote. It shows no Decline button there and refuses one posted anyway.
    let s = server().await;
    let owner = s.f.engine.propose_plan(PlanOrigin::Owner, json!({ "steps": [{ "tool": "demo__fix", "args": { "note": "keep" } }] })).await.unwrap();
    let (url, _) = s.device_code(&owner.ticket_id).await;
    let html = s.http.get(&url).send().await.unwrap().text().await.unwrap();
    assert!(!html.contains("value=\"decline\""), "no Decline button on the owner's plan");
    assert!(html.contains("To decline it, use the AegisWin app."));
    assert!(html.contains("3 wrong codes cancel this code.") && !html.contains("attempt(s) left for this request"), "codes cannot lock the owner's plan, so the page counts none for it");
    let csrf = extract_csrf(&html);
    let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs([("csrf", csrf.as_str()), ("decision", "decline")]).finish();
    let r = s.http.post(&url).header("origin", &s.base).header("content-type", "application/x-www-form-urlencoded").body(body).send().await.unwrap();
    assert_eq!(r.status(), 409);
    assert!(r.text().await.unwrap().contains("Only the AegisWin app can decline or stop a plan you or the assistant wrote"));
    assert_eq!(s.f.engine.ticket(&owner.ticket_id).unwrap().status, TicketStatus::PendingApproval, "the owner's plan is untouched");

    // The owner, in the app, still declines it.
    let declined = s.f.engine.decide(&owner.ticket_id, false, PIN.into(), None, "app", None).await.unwrap();
    assert_eq!(declined.status, TicketStatus::Declined);

    // An agent's own plan is still declined from the page.
    let agent = s.call("aegis__propose_plan", json!({ "steps": [{ "tool": "demo__fix", "args": { "note": "theirs" } }] })).await["structuredContent"].clone();
    let id = agent["ticketId"].as_str().unwrap().to_owned();
    let (url, _) = s.device_code(&id).await;
    let html = s.http.get(&url).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("value=\"decline\""));
    assert!(html.contains("3 attempt(s) left for this request."));
    // Once: the plan page showed the old words after the new line before 32f37c4 (ledger row 125).
    assert_eq!(html.matches("attempt(s) left").count(), 1, "{html}");
    let csrf = extract_csrf(&html);
    let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs([("csrf", csrf.as_str()), ("decision", "decline")]).finish();
    let r = s.http.post(&url).header("origin", &s.base).header("content-type", "application/x-www-form-urlencoded").body(body).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(s.f.engine.ticket(&id).unwrap().status, TicketStatus::Declined);
}

#[tokio::test]
async fn wrong_codes_on_the_device_page_cancel_the_code_but_never_end_a_plan_only_the_app_may_end() {
    use aegis_core::plan::PlanOrigin;
    use aegis_core::tickets::TicketStatus;
    // Anyone who knows the id can post codes, so for a plan the owner or the assistant
    // wrote, three wrong ones cancel the code and leave the plan waiting for the app.
    let s = server().await;
    let owner = s.f.engine.propose_plan(PlanOrigin::Owner, json!({ "steps": [{ "tool": "demo__fix", "args": { "note": "keep" } }] })).await.unwrap();
    let id = owner.ticket_id.clone();
    let hash = owner.plan.as_ref().unwrap().hash.clone();
    let (_, code) = s.device_code(&id).await;
    let wrong = if code == "ZZZZ-ZZZZ" { "YYYY-YYYY" } else { "ZZZZ-ZZZZ" };
    for _ in 0..3 {
        let err = s.f.engine.decide_on_device(&id, true, wrong, None, Some(&hash)).unwrap_err();
        assert_eq!(err.code, aegis_core::ErrorCode::CodeInvalid);
    }
    let ticket = s.f.engine.ticket(&id).unwrap();
    assert_eq!(ticket.status, TicketStatus::PendingApproval, "the owner's plan is still waiting");
    assert_eq!(ticket.attempts_remaining, aegis_core::tickets::STRIKES_PER_TICKET, "the app's PIN attempts are untouched");
    let err = s.f.engine.decide_on_device(&id, true, &code, None, Some(&hash)).unwrap_err();
    assert_eq!(err.code, aegis_core::ErrorCode::CodeInvalid, "the cancelled code no longer approves");

    // A new code from the app starts a fresh count: two misses, a new code, two more
    // misses, and the newest code still approves. (Codes come straight from the engine
    // here, so the hourly count is not reset by turning the feature on again.)
    let next = s.f.engine.device_code(&id).await.unwrap().code;
    for _ in 0..2 {
        let _ = s.f.engine.decide_on_device(&id, true, wrong, None, Some(&hash)).unwrap_err();
    }
    let fresh = s.f.engine.device_code(&id).await.unwrap().code;
    assert_ne!(next, fresh);
    for _ in 0..2 {
        let _ = s.f.engine.decide_on_device(&id, true, wrong, None, Some(&hash)).unwrap_err();
    }
    assert_ne!(s.f.engine.decide_on_device(&id, true, &fresh, None, Some(&hash)).unwrap().status, TicketStatus::PendingApproval);

    // Wrong codes on such a plan still count toward the hourly limit: 8 so far, and two
    // more on another owner plan turn the feature off, with that plan still waiting.
    use aegis_core::engine::DEVICE_MISSES_PER_HOUR;
    assert_eq!(DEVICE_MISSES_PER_HOUR, 10, "the counts below assume the limit");
    let other = s.f.engine.propose_plan(PlanOrigin::Owner, json!({ "steps": [{ "tool": "demo__fix", "args": { "note": "also mine" } }] })).await.unwrap();
    let other_hash = other.plan.as_ref().unwrap().hash.clone();
    s.f.engine.device_code(&other.ticket_id).await.unwrap();
    let _ = s.f.engine.decide_on_device(&other.ticket_id, true, wrong, None, Some(&other_hash)).unwrap_err();
    assert!(s.f.engine.device_approval_on(), "nine misses leave it on");
    let _ = s.f.engine.decide_on_device(&other.ticket_id, true, wrong, None, Some(&other_hash)).unwrap_err();
    assert!(!s.f.engine.device_approval_on(), "the tenth turns it off");
    assert_eq!(s.f.engine.ticket(&other.ticket_id).unwrap().status, TicketStatus::PendingApproval);

    // An agent's request is still locked by three wrong codes, as before.
    let agent = s.call("demo__fix", json!({ "note": "theirs" })).await["structuredContent"].clone();
    let agent_id = agent["ticketId"].as_str().unwrap().to_owned();
    s.device_code(&agent_id).await;
    for _ in 0..3 {
        let _ = s.f.engine.decide_on_device(&agent_id, true, wrong, None, None).unwrap_err();
    }
    assert_eq!(s.f.engine.ticket(&agent_id).unwrap().status, TicketStatus::LockedOut);
}

#[tokio::test]
async fn a_submission_while_a_decision_is_applied_is_a_conflict_not_a_wrong_code() {
    use aegis_core::tickets::TicketStatus;
    // Issue #73: a double-click while the first decision is being written gets "being
    // applied", with no strike on the ticket and no miss toward the hourly limit.
    let s = server().await;
    let pending = s.call("demo__fix", json!({ "note": "double" })).await["structuredContent"].clone();
    let id = pending["ticketId"].as_str().unwrap().to_owned();
    let (_, code) = s.device_code(&id).await;
    // One short of the hourly limit, so a single miss counted below would turn it off.
    use aegis_core::engine::DEVICE_MISSES_PER_HOUR;
    let mut misses = 0;
    while misses < DEVICE_MISSES_PER_HOUR - 1 {
        let other = s.call("demo__fix", json!({ "note": format!("guess {misses}") })).await["structuredContent"].clone();
        let other = other["ticketId"].as_str().unwrap().to_owned();
        s.device_code(&other).await;
        for _ in 0..3.min(DEVICE_MISSES_PER_HOUR - 1 - misses) {
            let _ = s.f.engine.decide_on_device(&other, true, "ZZZZ-ZZZZ", None, None);
            misses += 1;
        }
    }
    assert!(s.f.engine.device_approval_on());
    s.f.engine.set_approval_record_limits(0, 0);
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (engine, seen_in, again, id_in) = (s.f.engine.clone(), seen.clone(), code.clone(), id.clone());
    s.f.engine.set_device_apply_hook(Some(std::sync::Arc::new(move || {
        for _ in 0..4 {
            seen_in.lock().unwrap().push(engine.decide_on_device(&id_in, true, &again, None, None).unwrap_err().code);
        }
        seen_in.lock().unwrap().push(engine.decide_on_device(&id_in, false, "", None, None).unwrap_err().code);
    })));
    let _ = s.f.engine.decide_on_device(&id, true, &code, None, None).unwrap_err();
    s.f.engine.set_device_apply_hook(None);
    s.f.engine.set_approval_record_limits(u64::MAX, u64::MAX);
    assert!(seen.lock().unwrap().iter().all(|c| *c == aegis_core::ErrorCode::Conflict), "{:?}", seen.lock().unwrap());

    // Nothing was counted: the ticket keeps its three attempts and the code still works.
    let ticket = s.f.engine.ticket(&id).unwrap();
    assert_eq!(ticket.status, TicketStatus::PendingApproval);
    assert_eq!(ticket.attempts_remaining, 3);
    assert!(s.f.engine.device_approval_on(), "no hourly misses were counted");
    let approved = s.f.engine.decide_on_device(&id, true, &code, None, None).unwrap();
    assert_ne!(approved.status, TicketStatus::PendingApproval);
}
