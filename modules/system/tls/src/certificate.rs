use ours_json::{Node, Value};

use ours_codec::types::Listable;
use ours_codec::{Cx, Decode, Encode, Options, Result, decode_struct, encode_struct};

/// `CertificateOptions`; an empty store means the system store.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct CertificateOptions {
    pub store: String,
    pub certificate: Listable<String>,
    pub certificate_path: Listable<String>,
    pub certificate_directory_path: Listable<String>,
}

impl Decode for CertificateOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        if self.store.is_empty() {
            self.store = "system".to_string();
        }
        Ok(())
    }
}

impl Encode for CertificateOptions {
    fn encode(&self) -> Value {
        if self.store == "system" {
            return encode_struct(&CertificateOptions {
                store: String::new(),
                ..self.clone()
            });
        }
        encode_struct(self)
    }
}
