//! `auto_nft` of a tproxy inbound: defaults written out, and what it asks of the rest.

use crate::common;

use ours_codec::Encode;

fn loaded(source: &str) -> String {
    let options = ours_native_config::load(source, &common::decoders())
        .unwrap_or_else(|error| panic!("{}\n{source}", error.located(source.as_bytes())));
    ours_json::to_string_pretty(&common::view::sing_box(&options).encode())
        .split_whitespace()
        .collect()
}

fn error(source: &str) -> String {
    match ours_native_config::load(source, &common::decoders()) {
        Ok(_) => panic!("loaded, expected an error:\n{source}"),
        Err(error) => error.located(source.as_bytes()),
    }
}

const REST: &str = "outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
";

fn tproxy(auto_nft: &str) -> String {
    format!(
        "inbounds:\n  transparent:\n    tproxy:\n      listen: \":7895\"\n      auto_nft:\n{auto_nft}{REST}"
    )
}

#[test]
fn every_default_is_written_out() {
    let json = loaded(&tproxy("        interfaces: br-lan\n"));
    assert!(
        json.contains(r#""auto_nft":{"interfaces":"br-lan","capture":"rules","mark":16777216,"mark_mask":50331648,"route_table":100}"#),
        "{json}"
    );
    let json = loaded(&tproxy(
        "        interfaces: [br-lan, wg0]\n        capture: all\n        router: true\n        exclude: [192.168.1.50, 192.168.1.64/28]\n        mark: 0x10/0x30\n        route_table: 1000\n",
    ));
    assert!(
        json.contains(r#""capture":"all","router":true"#)
            && json.contains(r#""exclude":["192.168.1.50","192.168.1.64/28"]"#),
        "{json}"
    );
    assert!(
        json.contains(r#""mark":16,"mark_mask":48,"route_table":1000"#),
        "{json}"
    );
}

#[test]
fn the_block_is_checked() {
    assert_eq!(
        error(&tproxy("        capture: rules\n")),
        "5:7: auto_nft: `interfaces` is required"
    );
    assert_eq!(
        error(&tproxy(
            "        interfaces: br-lan\n        capture: some\n"
        )),
        "7:18: auto_nft.capture: `rules` or `all`"
    );
    assert_eq!(
        error(&tproxy(
            "        interfaces: br-lan\n        mark: 0x1000000/0x1000000\n"
        )),
        "7:15: auto_nft.mark: the mask needs a bit outside the value, for the proxy's own sockets"
    );
    assert_eq!(
        error(&tproxy(
            "        interfaces: br-lan\n        route_table: 254\n"
        )),
        "7:22: auto_nft.route_table: 0, 253, 254 and 255 are the kernel's"
    );
    assert!(
        error(&tproxy(
            "        interfaces: br-lan\n        exclude: [10.0.0.0/33]\n"
        ))
        .starts_with("7:")
    );
    assert!(
        error(&tproxy(
            "        interfaces: br-lan\n        flowtable: true\n"
        ))
        .contains("flowtable")
    );
}

#[test]
fn one_inbound_has_it() {
    let source = format!(
        "inbounds:
  a:
    tproxy:
      listen: \":7895\"
      auto_nft:
        interfaces: br-lan
  b:
    tproxy:
      listen: \":7896\"
      auto_nft:
        interfaces: br-lan
{REST}"
    );
    assert_eq!(
        error(&source),
        "10:7: auto_nft: only one tproxy inbound may have it (first at 5:7)"
    );
}

#[test]
fn dns_needs_a_listener_the_redirect_reaches() {
    let with_listen = |listen: &str, router: bool| {
        format!(
            "inbounds:
  t:
    tproxy:
      listen: \":7895\"
      auto_nft:
        interfaces: br-lan
        dns: true
        router: {router}
{REST}dns:
  upstreams:
    local:
      udp: 192.168.1.1
  listen: [{listen}]
  final:
    upstream: local
"
        )
    };
    loaded(&with_listen("\":53\"", true));
    loaded(&with_listen("\"192.168.1.1:53\"", false));
    loaded(&with_listen("\"192.168.1.1:53\", \"127.0.0.1:53\"", true));
    assert!(
        error(&with_listen("\"127.0.0.42:53\"", false))
            .contains("the redirect from the interfaces")
    );
    assert!(error(&with_listen("\"192.168.1.1:53\"", true)).contains("the router's own queries"));
}

#[test]
fn an_outbound_mark_stays_out_of_the_mask() {
    let source = "inbounds:
  t:
    tproxy:
      listen: \":7895\"
      auto_nft:
        interfaces: br-lan
outbounds:
  direct:
    direct:
  wan2:
    direct:
    dial:
      fwmark: 0x2000000
route:
  final:
    outbound: direct
";
    assert_eq!(
        error(source),
        "13:15: outbound `wan2`: dial.fwmark overlaps the auto_nft.mark mask 0x3000000 (first at 5:7)"
    );
    loaded(&source.replace("0x2000000", "0x100"));
}
