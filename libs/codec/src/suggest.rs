//! Telling a misspelt name: the closest of the known names, and the list of them.

/// The list of allowed names is cut here: a block with dozens of fields would bury the message.
const LISTED: usize = 20;

/// The known name `name` is most likely a misspelling of: within an edit distance of a third
/// of its length (at least one), and closer than any other.
pub fn closest<'a>(name: &str, known: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let limit = (name.chars().count() / 3).max(1);
    let lower = name.to_ascii_lowercase();
    let mut best: Option<(usize, &str)> = None;
    let mut tie = false;
    for candidate in known {
        let distance = distance(&lower, &candidate.to_ascii_lowercase());
        if candidate == name || distance > limit {
            continue;
        }
        match best {
            Some((found, _)) if distance > found => {}
            Some((found, _)) if distance == found => tie = true,
            _ => {
                best = Some((distance, candidate));
                tie = false;
            }
        }
    }
    best.filter(|_| !tie).map(|(_, candidate)| candidate)
}

/// `, did you mean `x`?` when one known name is close to `name`, else nothing.
pub fn did_you_mean<'a>(name: &str, known: impl IntoIterator<Item = &'a str>) -> String {
    closest(name, known)
        .map(|candidate| format!(", did you mean `{candidate}`?"))
        .unwrap_or_default()
}

/// `{what}: unknown field `key`` with the closest allowed name and the allowed names.
pub fn unknown_field(what: &str, key: &str, allowed: &[&str]) -> String {
    let what = if what.is_empty() {
        String::new()
    } else {
        format!("{what}: ")
    };
    let hint = did_you_mean(key, allowed.iter().copied());
    match allowed.len() {
        0 => format!("{what}unknown field `{key}`"),
        count if count <= LISTED => format!(
            "{what}unknown field `{key}`{hint}{}expected one of: {}",
            separator(&hint),
            allowed.join(", ")
        ),
        count => format!(
            "{what}unknown field `{key}`{hint}{}expected one of: {}, … ({} more)",
            separator(&hint),
            allowed[..LISTED].join(", "),
            count - LISTED
        ),
    }
}

fn separator(hint: &str) -> &'static str {
    if hint.is_empty() { ", " } else { " " }
}

/// Levenshtein distance with transpositions counted as one edit.
fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut rows = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in rows.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in rows[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut value = (rows[i - 1][j] + 1)
                .min(rows[i][j - 1] + 1)
                .min(rows[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                value = value.min(rows[i - 2][j - 2] + 1);
            }
            rows[i][j] = value;
        }
    }
    rows[a.len()][b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closest_names_a_misspelling() {
        let fields = ["server", "uuid", "flow", "packet_encoding"];
        assert_eq!(closest("uuuid", fields), Some("uuid"));
        assert_eq!(closest("sever", fields), Some("server"));
        assert_eq!(closest("flwo", fields), Some("flow"));
        assert_eq!(
            closest("outbound", ["outbounds", "inbounds", "route"]),
            Some("outbounds")
        );
        assert_eq!(
            closest(
                "domain_sufix",
                ["domain", "domain_suffix", "domain_keyword"]
            ),
            Some("domain_suffix")
        );
        assert_eq!(closest("Server", fields), Some("server"));
        assert_eq!(closest("password", fields), None);
        assert_eq!(closest("a", ["b", "c"]), None, "a tie names nothing");
    }

    #[test]
    fn unknown_field_lists_the_allowed() {
        assert_eq!(
            unknown_field("tls", "insecur", &["sni", "insecure"]),
            "tls: unknown field `insecur`, did you mean `insecure`? expected one of: sni, insecure"
        );
        assert_eq!(
            unknown_field("", "zzz", &["a"]),
            "unknown field `zzz`, expected one of: a"
        );
        let many: Vec<String> = (0..25).map(|i| format!("f{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(unknown_field("x", "zzz", &many).ends_with(", f19, … (5 more)"));
    }
}
