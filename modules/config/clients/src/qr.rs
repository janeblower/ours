//! A QR code as SVG: one path of dark modules, four modules of quiet zone, as the WireGuard and
//! v2rayN apps scan it.

use qrcodegen::{QrCode, QrCodeEcc};

pub fn svg(text: &str) -> Result<String, String> {
    // A client configuration with AmneziaWG signatures is long: a low level still fits it.
    let code = QrCode::encode_text(text, QrCodeEcc::Low)
        .map_err(|_| format!("qr: {} bytes do not fit a QR code", text.len()))?;
    let border = 4;
    let size = code.size() + border * 2;
    let mut path = String::new();
    for y in 0..code.size() {
        for x in 0..code.size() {
            if code.get_module(x, y) {
                path.push_str(&format!("M{},{}h1v1h-1z", x + border, y + border));
            }
        }
    }
    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" shape-rendering=\"crispEdges\"><rect width=\"100%\" height=\"100%\" fill=\"#fff\"/><path d=\"{path}\" fill=\"#000\"/></svg>\n"
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_configuration_becomes_one_path() {
        let svg = super::svg("[Interface]\nPrivateKey = x\n").unwrap();
        assert!(svg.starts_with("<svg ") && svg.ends_with("</svg>\n"));
        assert_eq!(svg.matches("<path").count(), 1);
        assert!(super::svg(&"x".repeat(4000)).is_err());
    }
}
