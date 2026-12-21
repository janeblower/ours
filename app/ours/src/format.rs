//! `format`: the configuration, once it loads, with its whitespace tidied. The YAML reader keeps
//! no comments and there is no writer, so the text is tidied line by line instead of written
//! anew, and kept as written when tidying would change what it reads as.

use std::io::Write;

use crate::Loaded;

pub fn run(loaded: &[Loaded], write: bool) -> Result<(), String> {
    for file in loaded {
        let text =
            std::str::from_utf8(&file.source).map_err(|error| format!("{}: {error}", file.path))?;
        let tidied = tidy(text);
        let output = if same_document(text, &tidied)? {
            tidied
        } else {
            eprintln!(
                "WARN {}: tidying would change a block scalar; printed as written",
                file.path
            );
            text.to_string()
        };
        if !write {
            if loaded.len() > 1 {
                println!("{}", file.path);
            }
            std::io::stdout()
                .write_all(output.as_bytes())
                .map_err(|error| error.to_string())?;
            continue;
        }
        if file.path == "stdin" || file.path == "-" {
            return Err("format -w: the configuration came from stdin".to_string());
        }
        if output.as_bytes() == file.source {
            continue;
        }
        ours_journal::journal::replace(std::path::Path::new(&file.path), output.as_bytes())
            .map_err(|error| format!("write {}: {error}", file.path))?;
        eprintln!(
            "{}",
            std::path::absolute(&file.path)
                .map_or_else(|_| file.path.clone(), |path| path.display().to_string())
        );
    }
    Ok(())
}

/// Line endings as LF, no trailing whitespace, no blank lines at the start, one blank line at
/// most between others, and one newline at the end.
fn tidy(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut blank = 0;
    for line in text.lines() {
        let line = line.trim_end_matches([' ', '\t', '\r']);
        if line.is_empty() {
            blank += 1;
            continue;
        }
        if blank > 0 && !out.is_empty() {
            out.push('\n');
        }
        blank = 0;
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Whether both texts read as the same YAML document.
fn same_document(original: &str, tidied: &str) -> Result<bool, String> {
    let read =
        |text: &str| ours_yaml::parse(text).map(|node| ours_json::to_string_pretty(&node.value));
    let original = read(original).map_err(|error| error.located(original.as_bytes()))?;
    Ok(read(tidied).is_ok_and(|tidied| tidied == original))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitespace_is_tidied_and_comments_stay() {
        let text =
            "\r\n\n# servers  \r\noutbounds:   \n  direct:\t\n\n\n\n    direct:  # a comment \n";
        assert_eq!(
            tidy(text),
            "# servers\noutbounds:\n  direct:\n\n    direct:  # a comment\n"
        );
        assert!(same_document(text, &tidy(text)).unwrap());
    }

    #[test]
    fn block_scalars_that_tidying_changes_are_noticed() {
        let text = "key: |\n  line  \n\n\n  next\n";
        assert!(!same_document(text, &tidy(text)).unwrap());
        let text = "key: |\n  line\n\n  next\n";
        assert!(same_document(text, &tidy(text)).unwrap());
    }
}
