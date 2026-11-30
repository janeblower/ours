//! V2Ray HTTP camouflage, HTTP/1.1 tunnels and multiplexed HTTP/2 bodies.
#![forbid(unsafe_code)]

const KIND: ours_transport_api::Kind<ours_proto::h2::Config> = ours_transport_api::Kind {
    name: "http",
    gives: ours_transport_api::Caps::STREAM,
    client: |o, s| Ok(std::sync::Arc::new(ours_proto::h2::options::client(o, s)?)),
    server: |o, s| Ok(std::sync::Arc::new(ours_proto::h2::options::server(o, s)?)),
};

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "transport-http",
    requires: &["transport"],
    provides: &[
        ours_api::Provide::Block {
            block: "transport",
            key: "http",
            decode: |node| ours_transport_api::variant::decode(node, &KIND),
        },
        ours_api::Provide::Schema {
            name: "transport.http",
            schema: |_| {
                ours_config::schema::block(ours_config::schema::fields_of::<
                    ours_transport_api::options::V2RayHTTPOptions,
                >(&[]))
            },
        },
    ],
};
