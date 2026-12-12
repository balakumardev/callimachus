use callimachus_core::agent::{distill, DistillInput};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::Duration;

/// Exercise the real adapter on loopback, outside the shipped core's egress scan.
fn completion_server(text: &str) -> (String, std::thread::JoinHandle<Value>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let body = json!({
        "id": "test", "object": "chat.completion", "created": 0, "model": "test",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
    })
    .to_string();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut reader = BufReader::new(socket.try_clone().unwrap());
        let mut length = None;
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = Some(value.trim().parse::<usize>().unwrap());
            }
        }
        let mut request = vec![0; length.unwrap()];
        reader.read_exact(&mut request).unwrap();
        write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
        serde_json::from_slice(&request).unwrap()
    });
    (url, server)
}

#[tokio::test]
async fn distill_reserves_deepseek_reasoning_tokens_without_changing_other_models() {
    let input = DistillInput {
        transcript: "Finished the change.".into(),
        memory: String::new(),
        refs: Default::default(),
        grounding: Default::default(),
    };
    for (model, expected) in [
        ("deepseek-v4.1-flash", 8192),
        ("deepseek/deepseek-v4.1-flash", 8192),
        ("gpt-4o-mini", 1500),
    ] {
        let (url, server) =
            completion_server(r#"{"summary":"Complete answer","decisions":[],"gotchas":[]}"#);
        let result = distill("openai", model, Some("test"), Some(&url), &input).await;
        let request = server.join().unwrap();
        assert_eq!(result.unwrap().0.summary, "Complete answer");
        assert_eq!(request["max_tokens"], expected, "{model}");
    }
}

#[tokio::test]
async fn malformed_provider_output_is_an_error_not_a_successful_summary() {
    let input = DistillInput {
        transcript: String::new(),
        memory: String::new(),
        refs: Default::default(),
        grounding: Default::default(),
    };
    let (url, server) = completion_server(r#"{"summary":"Truncated"#);
    let result = distill(
        "openai",
        "deepseek-v4.1-flash",
        Some("test"),
        Some(&url),
        &input,
    )
    .await;
    server.join().unwrap();
    assert!(
        result.is_err(),
        "truncated JSON must not be returned to a writer"
    );
}

#[tokio::test]
async fn keyed_model_catalogs_send_auth_only_to_the_custom_host() {
    for provider in ["anthropic", "openai"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1/", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(socket.try_clone().unwrap());
            let mut request = String::new();
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                request.push_str(&line);
            }
            let body = r#"{"data":[{"id":"deepseek-v4.1-flash"}]}"#;
            write!(socket,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
            request.to_ascii_lowercase()
        });
        let models = tokio::time::timeout(
            Duration::from_secs(5),
            callimachus_core::agent::list_models(provider, Some(&url), Some("test-key")),
        )
        .await
        .unwrap()
        .unwrap();
        let request = server.join().unwrap();
        assert_eq!(models, ["deepseek-v4.1-flash"]);
        if provider == "anthropic" {
            assert!(request.starts_with("get /v1/models?limit=1000 "));
            assert!(request.contains("x-api-key: test-key"));
        } else {
            assert!(request.starts_with("get /v1/models "));
            assert!(request.contains("authorization: bearer test-key"));
        }
    }
}
