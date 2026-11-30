use ours_config::schema::{block, fields_of, renamed, with};
use ours_json::Value;
use ours_tls_options::{
    InboundRealityOptions, InboundTLSOptions, OutboundRealityOptions, OutboundTLSOptions,
    OutboundUTLSOptions,
};

pub(crate) fn schema(_: &ours_api::config::Decoders) -> Value {
    // The fields that only mean something together are blocks of their own (`ours_tls_options::block`).
    let grouped = [
        "fragment",
        "record_fragment",
        "fragment_fallback_delay",
        "kernel_tx",
        "kernel_rx",
        "spoof",
        "spoof_method",
        "client_authentication",
        "client_certificate",
        "client_certificate_path",
        "client_certificate_public_key_sha256",
        "client_key",
        "client_key_path",
    ];
    let mut names = fields_of::<OutboundTLSOptions>(&["enabled", "reality", "utls", "ech"]);
    names.extend(fields_of::<InboundTLSOptions>(&[
        "enabled", "reality", "ech",
    ]));
    names.retain(|name| !grouped.contains(&name.as_str()));
    let mut reality = fields_of::<OutboundRealityOptions>(&["enabled"]);
    reality.extend(fields_of::<InboundRealityOptions>(&["enabled"]));
    with(
        renamed(names, &[("server_name", "sni")]),
        &[
            ("reality", block(renamed(reality, &[]))),
            (
                "utls",
                block(fields_of::<OutboundUTLSOptions>(&["enabled"])),
            ),
            (
                "fragment",
                block(
                    ["packet", "record", "fallback_delay"]
                        .map(String::from)
                        .to_vec(),
                ),
            ),
            ("ktls", block(["tx", "rx"].map(String::from).to_vec())),
            ("spoof", block(["sni", "method"].map(String::from).to_vec())),
            (
                "client",
                block(
                    ["certificate", "certificate_path", "key", "key_path"]
                        .map(String::from)
                        .to_vec(),
                ),
            ),
            (
                "client_auth",
                block(
                    [
                        "mode",
                        "certificate",
                        "certificate_path",
                        "public_key_sha256",
                    ]
                    .map(String::from)
                    .to_vec(),
                ),
            ),
        ],
    )
}
