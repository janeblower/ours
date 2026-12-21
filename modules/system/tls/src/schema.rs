use ours_config::schema::{block, fields_of, renamed, with};
use ours_json::Value;
use ours_tls_options::{
    ClientAuth, ClientCertificate, Fragment, InboundRealityOptions, InboundTLSOptions, Ktls,
    OutboundRealityOptions, OutboundTLSOptions, OutboundUTLSOptions, Spoof,
};

pub(crate) fn schema(_: &ours_api::config::Decoders) -> Value {
    let blocks = [
        "reality",
        "utls",
        "ech",
        "fragment",
        "ktls",
        "spoof",
        "client",
        "client_auth",
    ];
    let mut names = fields_of::<OutboundTLSOptions>(&blocks);
    names.extend(fields_of::<InboundTLSOptions>(&blocks));
    let mut reality = fields_of::<OutboundRealityOptions>(&[]);
    reality.extend(fields_of::<InboundRealityOptions>(&[]));
    with(
        renamed(names, &[]),
        &[
            ("reality", block(renamed(reality, &[]))),
            ("utls", block(fields_of::<OutboundUTLSOptions>(&[]))),
            ("fragment", block(fields_of::<Fragment>(&[]))),
            ("ktls", block(fields_of::<Ktls>(&[]))),
            ("spoof", block(fields_of::<Spoof>(&[]))),
            ("client", block(fields_of::<ClientCertificate>(&[]))),
            ("client_auth", block(fields_of::<ClientAuth>(&[]))),
        ],
    )
}
