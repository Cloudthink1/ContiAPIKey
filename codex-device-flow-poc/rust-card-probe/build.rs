//! Extract the first-step request from the pinned Codex release sources.
//! The probe links codex-http-client directly, leaving out the login UI and token store.

use std::{env, fs, path::PathBuf};

fn section<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let (_, rest) = source
        .split_once(start)
        .unwrap_or_else(|| panic!("Codex source layout changed: missing {start}"));
    let relative_start = source.len() - rest.len() - start.len();
    let (part, _) = source[relative_start..]
        .split_once(end)
        .unwrap_or_else(|| panic!("Codex source layout changed: missing {end}"));
    part
}

fn main() {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"))
        .join(".upstream/codex-rs/login/src");
    let device_path = root.join("device_code_auth.rs");
    let credentials_path = root.join("auth/manager.rs");
    let server_path = root.join("server.rs");
    let default_client_path = root.join("auth/default_client.rs");
    let route_path = root.join("outbound_proxy.rs");
    for path in [&device_path, &credentials_path, &server_path, &default_client_path, &route_path] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    let device = fs::read_to_string(device_path)
        .expect("read Codex device authorization source")
        .replace("\r\n", "\n");
    let credentials = fs::read_to_string(credentials_path).expect("read Codex client ID");
    let server = fs::read_to_string(server_path).expect("read Codex issuer");
    let default_client = fs::read_to_string(default_client_path).expect("read Codex auth builder");
    let request = section(
        &device, "/// Request the user code and polling interval.",
        "/// Poll token endpoint",
    );
    let types = section(
        &device, "#[derive(Deserialize)]\nstruct UserCodeResp",
        "#[derive(Serialize)]\nstruct TokenPollReq",
    );
    let interval = section(
        &device, "fn deserialize_interval", "#[derive(Deserialize)]\nstruct CodeSuccessResp",
    );
    let client_id = section(&credentials, "pub const CLIENT_ID: &str", ";");
    let client_id_override = section(&credentials, "pub const CLIENT_ID_OVERRIDE_ENV_VAR: &str", ";");
    let oauth_client_id = section(&credentials, "pub fn oauth_client_id()", "fn refresh_token_endpoint");
    let issuer = section(&server, "const DEFAULT_ISSUER: &str", ";");
    let raw_auth_client = section(
        &default_client, "/// Builds an HTTP client for an auth endpoint without Codex default headers.",
        "/// Builds the default Codex HTTP client wrapper",
    );
    let route_source = fs::read_to_string(route_path).expect("read Codex auth routing adapter");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("build output directory"));
    fs::write(
        out.join("codex_device_request.rs"),
        format!(
            "mod outbound_proxy {{ {route_source} }}\n\
             {client_id};\n{client_id_override};\n{issuer};\n\
             {oauth_client_id}\n{raw_auth_client}\n{types}\n{interval}\n{request}"
        ),
    )
    .expect("write build-time Codex device request source");
}
