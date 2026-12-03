//! Name, role and URL normalization shared by the crawler, submissions and search.

use unicode_normalization::UnicodeNormalization;

/// Canonical key for matching people by name: accent-folded, lowercased, punctuation dropped,
/// whitespace collapsed. "Griffin McElroy", "griffin  mcelroy" and "Griffin Mcélroy" all map to
/// "griffin mcelroy".
pub fn normalize_name(name: &str) -> String {
    let folded: String = name
        .nfkd()
        .filter(|c| !unicode_normalization::char::is_combining_mark(*c))
        .flat_map(|c| c.to_lowercase())
        .map(|c| match c {
            'ß' => 's',
            'ø' => 'o',
            'æ' => 'a',
            'đ' | 'ð' => 'd',
            'ł' => 'l',
            other => other,
        })
        .collect();
    let mut out = String::with_capacity(folded.len());
    for c in folded.chars() {
        if c.is_alphanumeric() {
            out.push(c);
        } else if c.is_whitespace() || c == '-' || c == '_' {
            out.push(' ');
        }
        // Other punctuation (".", "'", ...) is dropped: "J.R.R. Tolkien" ~ "JRR Tolkien".
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// URL slug for a person page: "Griffin McElroy" -> "griffin-mcelroy".
pub fn slugify(name: &str) -> String {
    let slug = normalize_name(name).replace(' ', "-");
    if slug.is_empty() {
        "person".into()
    } else {
        slug.chars().take(80).collect()
    }
}

/// Tidy a display name: trim, collapse internal whitespace, cap length.
pub fn clean_name(name: &str) -> String {
    name.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(120).collect()
}

/// Podcasting 2.0 roles (https://podcasttaxonomy.com), lowercased, mapped to their group.
const ROLES: &[(&str, &str)] = &[
    ("host", "cast"),
    ("co-host", "cast"),
    ("guest", "cast"),
    ("guest host", "cast"),
    ("announcer", "cast"),
    ("voice actor", "cast"),
    ("narrator", "cast"),
    ("cover art designer", "visuals"),
    ("producer", "creative direction"),
    ("executive producer", "creative direction"),
    ("director", "creative direction"),
    ("editor", "post production"),
    ("audio editor", "audio post-production"),
    ("sound designer", "audio production"),
    ("composer", "audio production"),
    ("writer", "writing"),
    ("researcher", "writing"),
    ("social media manager", "misc."),
];

/// Lowercase and canonicalize a role. Unknown roles are kept (feeds use free text), so this only
/// fixes spelling variants of the common ones. Empty input means "host" (the spec's default).
pub fn normalize_role(role: &str) -> String {
    let r = role.trim().to_lowercase().replace(['_'], " ");
    let r = r.split_whitespace().collect::<Vec<_>>().join(" ");
    match r.as_str() {
        "" => "host".into(),
        "cohost" | "co host" => "co-host".into(),
        "guests" => "guest".into(),
        "hosts" => "host".into(),
        _ => r.chars().take(60).collect(),
    }
}

/// Group for a role, per the taxonomy; unknown roles fall back to the given group or "cast".
pub fn group_for_role(role: &str, given: Option<&str>) -> String {
    if let Some(g) = given.map(str::trim).filter(|g| !g.is_empty()) {
        return g.to_lowercase();
    }
    ROLES
        .iter()
        .find(|(r, _)| *r == role)
        .map(|(_, g)| g.to_string())
        .unwrap_or_else(|| "cast".into())
}

/// Roles that mean "regular on the show" when credited at podcast level.
pub fn is_host_role(role: &str) -> bool {
    matches!(role, "host" | "co-host")
}

/// Split a free-text list of names the way people type them: "Alice, Bob and Carol",
/// "Alice & Bob", or one per line. Used by the contribute form so pasting several names creates
/// several people.
pub fn split_names(input: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in input.split(['\n', ',', ';']) {
        for part in split_on_conjunctions(line) {
            let n = clean_name(&part);
            if !n.is_empty() && !names.iter().any(|x: &String| normalize_name(x) == normalize_name(&n)) {
                names.push(n);
            }
        }
    }
    names
}

fn split_on_conjunctions(s: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    for word in s.split_whitespace() {
        if matches!(word.to_lowercase().as_str(), "and" | "&" | "+" | "with") {
            out.push(String::new());
        } else {
            let cur = out.last_mut().unwrap();
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(word);
        }
    }
    out.into_iter().filter(|p| !p.is_empty()).collect()
}

/// Canonical form of a feed URL for dedup: trimmed, scheme/host lowercased, no fragment.
pub fn normalize_feed_url(raw: &str) -> Option<String> {
    let mut u = url::Url::parse(raw.trim()).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    u.set_fragment(None);
    Some(u.to_string())
}

/// A feed URL as given to us by a client: like [`normalize_feed_url`], but None when it looks
/// like it carries a secret (credentials, a key in the query string or path, a paid-feed host).
/// Those are never stored, fetched or published. Feed URLs from the Podcast Index skip this.
pub fn normalize_client_feed_url(raw: &str) -> Option<String> {
    let url = normalize_feed_url(raw)?;
    (!looks_private(&url::Url::parse(&url).ok()?)).then_some(url)
}

const PLAIN_QUERY_KEYS: &[&str] = &["format", "type", "output", "fmt", "feed", "lang", "language"];
const PRIVATE_SEGMENTS: &[&str] = &["private", "premium", "members", "member", "subscriber", "subscribers", "token", "auth"];
const PREMIUM_HOSTS: &[&str] = &["patreon.com", "supercast.com", "memberful.com", "glow.fm", "supportingcast.fm", "supporter.fm"];

fn looks_private(u: &url::Url) -> bool {
    if !u.username().is_empty() || u.password().is_some() {
        return true;
    }
    let host = u.host_str().unwrap_or_default().to_ascii_lowercase();
    if PREMIUM_HOSTS.iter().any(|h| host == *h || host.ends_with(&format!(".{h}"))) {
        return true;
    }
    if u.query_pairs().any(|(k, v)| !PLAIN_QUERY_KEYS.contains(&k.to_ascii_lowercase().as_str()) || looks_like_token(&v)) {
        return true;
    }
    if u.query().is_some_and(|q| !q.is_empty()) && u.query_pairs().next().is_none() {
        return true;
    }
    u.path_segments().into_iter().flatten().any(|seg| {
        let seg = seg.to_ascii_lowercase();
        let stem = seg.rsplit_once('.').map_or(seg.as_str(), |(s, _)| s);
        PRIVATE_SEGMENTS.contains(&stem) || looks_like_token(stem)
    })
}

/// A long run of letters and digits with no separators: a key, not a name or a UUID.
fn looks_like_token(s: &str) -> bool {
    s.len() >= 24
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && s.chars().any(|c| c.is_ascii_digit())
        && s.chars().any(|c| c.is_ascii_alphabetic())
}

/// Accept only http(s) URLs for user-supplied links and images.
pub fn clean_url(raw: Option<&str>) -> Option<String> {
    let raw = raw?.trim();
    if raw.is_empty() {
        return None;
    }
    let u = url::Url::parse(raw).ok()?;
    matches!(u.scheme(), "http" | "https").then(|| u.to_string())
}

pub fn clean_text(raw: Option<&str>, max: usize) -> Option<String> {
    let t = raw?.trim();
    (!t.is_empty()).then(|| t.chars().take(max).collect())
}

/// Accept an integer as a JSON number or a string. Query strings go through serde's flatten as
/// strings, so every flattened numeric query field needs this.
pub fn de_opt_i64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum NumOrStr {
        Num(i64),
        Str(String),
    }
    match <Option<NumOrStr> as serde::Deserialize>::deserialize(d)? {
        None => Ok(None),
        Some(NumOrStr::Num(n)) => Ok(Some(n)),
        Some(NumOrStr::Str(s)) if s.trim().is_empty() => Ok(None),
        Some(NumOrStr::Str(s)) => s.trim().parse().map(Some).map_err(serde::de::Error::custom),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_feed_urls_with_secrets_are_refused() {
        for url in [
            "https://feeds.megaphone.fm/ADL9840290619",
            "https://anchor.fm/s/1234abcd/podcast/rss",
            "http://feeds.feedburner.com/show?format=xml",
            "https://www.omnycontent.com/d/playlist/e73c998e-6e60-432f-8610-ae210140c5b1/A91018A4-EA4F-4130-BF55-AE270180C327/podcast.rss",
        ] {
            assert!(normalize_client_feed_url(url).is_some(), "{url}");
        }
        for url in [
            "https://www.patreon.com/rss/creator?auth=abc",
            "https://show.supercast.com/feeds/aB3dE5gH7jK9mN1pQ3sT5vX7",
            "https://api.substack.com/feed/podcast/123/private/2b1c.rss",
            "https://example.com/feed.xml?token=whatever",
            "https://user:pass@example.com/feed.xml",
            "https://example.com/feeds/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b.xml",
        ] {
            assert!(normalize_client_feed_url(url).is_none(), "{url}");
        }
    }

    #[test]
    fn normalizes_names() {
        assert_eq!(normalize_name("  Griffin   McElroy "), "griffin mcelroy");
        assert_eq!(normalize_name("Beyoncé"), "beyonce");
        assert_eq!(normalize_name("J.R.R. Tolkien"), "jrr tolkien");
        assert_eq!(normalize_name("Jean-Luc Picard"), "jean luc picard");
        assert_eq!(slugify("Jean-Luc Picard"), "jean-luc-picard");
    }

    #[test]
    fn splits_name_lists() {
        assert_eq!(split_names("Alice, Bob and Carol"), vec!["Alice", "Bob", "Carol"]);
        assert_eq!(split_names("Alice & Bob\nDave"), vec!["Alice", "Bob", "Dave"]);
        assert_eq!(split_names("Alice, alice"), vec!["Alice"]);
        assert_eq!(split_names("  "), Vec::<String>::new());
    }

    #[test]
    fn normalizes_roles() {
        assert_eq!(normalize_role("Host"), "host");
        assert_eq!(normalize_role(""), "host");
        assert_eq!(normalize_role("CoHost"), "co-host");
        assert_eq!(group_for_role("producer", None), "creative direction");
        assert_eq!(group_for_role("guest", Some("Cast")), "cast");
    }
}
