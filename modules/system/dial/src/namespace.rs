use ours_json::{Node, Value};

use ours_codec::{Cx, Decode, Encode, Options, Result, decode_struct, encode_struct, goany, typed};

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct NetworkNamespace {
    #[config(rename = "type")]
    pub type_name: String,
    #[config(always)]
    pub tag: String,
    #[config(skip)]
    pub default_options: DefaultNetworkNamespaceOptions,
    #[config(skip)]
    pub unshare_options: UnshareNetworkNamespaceOptions,
}

impl Decode for NetworkNamespace {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        match self.type_name.as_str() {
            "" | "default" => {
                self.type_name = "default".to_string();
                typed::decode_excluded::<NetworkNamespace, _>(&mut self.default_options, node, cx)
            }
            "unshare" => {
                typed::decode_excluded::<NetworkNamespace, _>(&mut self.unshare_options, node, cx)
            }
            other => Err(cx.error(
                node,
                format_args!("unknown network namespace type: {other}"),
            )),
        }
    }
}

impl Encode for NetworkNamespace {
    fn encode(&self) -> Value {
        let mut base = NetworkNamespace {
            type_name: self.type_name.clone(),
            tag: self.tag.clone(),
            ..Default::default()
        };
        let options = match self.type_name.as_str() {
            "default" => {
                base.type_name.clear();
                self.default_options.encode()
            }
            "unshare" => self.unshare_options.encode(),
            _ => return encode_struct(&base),
        };
        goany::merge([encode_struct(&base), options])
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct DefaultNetworkNamespaceOptions {
    #[config(always)]
    pub path: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct UnshareNetworkNamespaceOptions {
    pub pid_file: String,
}
